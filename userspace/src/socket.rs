// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Socket dispatcher + AF_UNIX SOCK_STREAM backend.
//!
//! Two entry shapes call into this module:
//! - POSIX-shaped syscalls (`sys_socket`/`sys_bind`/...) in
//!   `handlers.rs`, which copy buffers across the syscall ABI.
//! - Ring opcodes from the io-submission ring (`SockRegisterBuf`,
//!   `SockSendZc`) for the zerocopy fast path.
//!
//! Both paths land in `dispatch_op`. The dispatcher routes based
//! on `SocketDomain`; per-family backends own connection state.
//! `SocketFile` implements `narf_filesystem::FileOps` so socket
//! fds live in the same per-task fd table as regular files; the
//! existing `read`/`write`/`close` syscalls work on a socket fd
//! transparently.
//!
//! Stage-1 family: AF_UNIX SOCK_STREAM. A bound socket
//! registers its path in a global `LISTENERS` map; `connect()`
//! finds it, builds two SPSC ring buffers (one per direction),
//! and pushes a fresh accepted endpoint into the listener's
//! pending-accept queue. AF_INET TCP slots into the same shape
//! when the IP stack lands — `dispatch_op` switches on family,
//! everything below shares the SocketFile/FdEntry plumbing.

use crate::errno;
use crate::perf_event::KernelCharge;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_filesystem::bluetooth::{MgmtAudience, MgmtSocket};
#[cfg(feature = "cgroup")]
use narf_filesystem::cgroupfs::SockCgroup;
use narf_filesystem::{FileOps, FsError, FsFuture, InodeHold, InodeKey, Mode, Stat};
use narf_lib::byte_queue::ByteQueue;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::{TcbChunks, TcbQueue};
use narf_memory::SockMemcg;
use narf_net::sk_mem::{SkMem, UdpRmem, Want, TCP_MEM};
use narf_net::tcp::within_host::End;
use narf_net::tcp_stack::OwnHeaders;

mod accept_queue;
pub(crate) mod af_alg;
mod alt;
mod alt_addr;
pub(crate) mod can;
#[cfg(all(feature = "kernel-test", feature = "cgroup"))]
mod cgroup_tests;
mod confirm;
#[cfg(feature = "kernel-test")]
mod crossing_tests;
mod diag_attributes;
mod flow_label;
mod inet6_dgram;
mod inet6_raw;
mod inet_connect;
mod inet_dgram;
mod inet_listen;
mod inet_port;
mod inet_raw;
mod ktls;
#[cfg(feature = "kernel-test")]
mod lock_order_tests;
mod loopback_end;
#[cfg(feature = "kernel-test")]
mod msg_more_tests;
mod netlink_groups;
mod netlink_nsid;
mod netlink_port;
mod netlink_queue;
mod netlink_uevent;
mod optmem;
mod original_dst;
mod pkt_options;
mod pmtu;
#[cfg(feature = "kernel-test")]
mod queue_limit_tests;
mod raw6_options;
#[cfg(feature = "kernel-test")]
mod raw_drops_tests;
mod raw_err;
#[cfg(feature = "kernel-test")]
mod rcvlowat_tests;
mod recv_ctl;
mod reuseport;
mod rtnl_net;
mod scm;
mod send_ctl;
mod send_room;
mod sk_cgroup;
mod sockmap;
#[cfg(feature = "kernel-test")]
mod sockmap_tests;
pub(crate) use flow_label::FLOW_LABEL_REQUEST_MAX;
pub(crate) use ktls::{render_tls_stat, TlsPass, TlsRecv};
pub(crate) mod packet;
pub(crate) mod pfkey;
pub(crate) mod ping;
pub(crate) mod proc_sockets;
mod sockopt;
mod splice;
mod syn_wait;
mod tcp_diag;
pub(crate) mod tcp_port;
mod tcp_window;
mod tstamp;
mod udp_demux;
mod udp_diag;
mod udp_rcv;
#[cfg(feature = "kernel-test")]
mod udp_rcv_tests;
pub(crate) mod ulp;
pub(crate) mod xfrm;
use accept_queue::{AcceptQueue, HalfOpen};
pub use af_alg::{AF_ALG, SOL_ALG};
pub use can::{
    AF_CAN, CAN_BCM, CAN_ISOTP, CAN_J1939, CAN_NPROTO, CAN_RAW, SOL_CAN_BCM, SOL_CAN_ISOTP,
    SOL_CAN_J1939, SOL_CAN_RAW,
};
pub use inet_dgram::{MSG_ERRQUEUE, SOCKADDR_IN_BODY_LEN};
pub use original_dst::SO_ORIGINAL_DST;
pub use packet::{AF_PACKET, SOCK_PACKET, SOL_PACKET};
pub use pfkey::{AF_KEY, PF_KEY_V2};
pub use proc_sockets::{
    raw4_snapshot_in, raw6_snapshot_in, tcp4_loopback_snapshot_in, tcp6_loopback_snapshot_in,
    tcp_established_within_host,
};
pub(crate) use recv_ctl::push_ip6_cmsgs;
pub(crate) use scm::{collect_if_needed, note_close, ScmRightsFile};
pub(crate) use send_ctl::{SendIpCmsg, PKTOPTIONS_MAX};
#[cfg(target_arch = "x86_64")]
pub(crate) use sockopt::FILTER_HEADER;
pub(crate) use sockopt::IPV6_2292PKTOPTIONS;
pub use sockopt::{timeo_ns, SockOptExt};
use tcp_port::TcpAddr;
pub(crate) use tstamp::{ErrQueueEntry, SendTsCmsg};

// ── POSIX-numbered constants ────────────────────────────────────

/// `AF_UNSPEC`: on connect(2) it dissolves an association
/// (`inet_dgram_connect` / `__inet_stream_connect` / `unix_dgram_connect` /
/// `netlink_connect`).
pub const AF_UNSPEC: u16 = 0;
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
/// Standard Linux `AF_XDP` address family.
pub const AF_XDP: u16 = 44;
/// NARF kernel-bypass family — equivalent of Linux's AF_XDP (44).
/// Picks 45 because Linux's number is taken; carries our four-ring
/// model rather than mmap'd shared pages.
pub const AF_BYPASS: u16 = 45;
/// Linux `AF_NETLINK`. Kernel-backed route, diagnostics, audit, netfilter,
/// uevent, and generic protocols are implemented explicitly. Other protocol
/// numbers retain user-to-user delivery but reject sends to an absent kernel
/// endpoint with `ECONNREFUSED`.
pub const AF_NETLINK: u16 = 16;
/// `SOL_NETLINK` — the get/setsockopt level for netlink-specific options
/// (NETLINK_ADD_MEMBERSHIP, NETLINK_EXT_ACK, NETLINK_GET_STRICT_CHK, …).
/// sd-netlink sets a handful of these best-effort right after `socket()`.
pub const SOL_NETLINK: u32 = 270;
pub const NETLINK_ADD_MEMBERSHIP: u32 = 1;
pub const NETLINK_DROP_MEMBERSHIP: u32 = 2;
pub const NETLINK_PKTINFO: u32 = 3;
pub const NETLINK_BROADCAST_ERROR: u32 = 4;
pub const NETLINK_NO_ENOBUFS: u32 = 5;
pub const NETLINK_LISTEN_ALL_NSID: u32 = 8;
pub const NETLINK_LIST_MEMBERSHIPS: u32 = 9;
pub const NETLINK_CAP_ACK: u32 = 10;
pub const NETLINK_EXT_ACK: u32 = 11;
pub const NETLINK_GET_STRICT_CHK: u32 = 12;
/// `NETLINK_ROUTE` (rtnetlink) — the interface/address/route dump protocol.
/// systemd-udevd, systemd-networkd, and `ip link`/`ip addr` open
/// `socket(AF_NETLINK, SOCK_RAW, 0)` and send RTM_GETLINK/RTM_GETADDR dump
/// requests; we answer them from `narf_net::netlink_route::build_dump`.
pub const NETLINK_ROUTE: u32 = 0;
/// `NETLINK_USERSOCK` — reserved for protocols between user programs; there is
/// no kernel side.
pub const NETLINK_USERSOCK: u32 = 2;
/// `NETLINK_SOCK_DIAG` — Linux socket-table diagnostics used by `ss`.
/// IPv4 TCP and UDP dumps are sourced from the kernel stack snapshots.
pub const NETLINK_SOCK_DIAG: u32 = 4;
/// `NETLINK_XFRM` — the IPsec key-manager protocol (`ip xfrm`, IKE daemons).
pub const NETLINK_XFRM: u32 = 6;
/// `NETLINK_AUDIT` — the kernel audit status and rule-enumeration protocol.
pub const NETLINK_AUDIT: u32 = 9;
/// `NETLINK_NETFILTER` — nfnetlink: nf_tables and conntrack listings.
pub const NETLINK_NETFILTER: u32 = 12;
/// `NETLINK_CRYPTO` — the crypto API registry (`crypto_user`), answered by
/// `narf_net::netlink_crypto`.
pub const NETLINK_CRYPTO: u32 = narf_net::netlink_crypto::NETLINK_CRYPTO;
/// `NETLINK_KOBJECT_UEVENT` — the udev hotplug-monitor netlink protocol.
/// libudev opens `socket(AF_NETLINK, SOCK_DGRAM|SOCK_RAW, 15)` and reads
/// device-uevent messages off it; we bridge it to the kernel uevent ring.
pub const NETLINK_KOBJECT_UEVENT: u32 = 15;
/// `NETLINK_GENERIC` (genetlink) — the family-multiplexing protocol used by
/// nl80211, taskstats, thermal, etc. Note the numeric value coincides with
/// `AF_NETLINK` (16); they occupy different argument slots.
pub const NETLINK_GENERIC: u32 = 16;

/// Linux `AF_BLUETOOTH` (include/linux/socket.h). BlueZ (`bluetoothd`,
/// `btmgmt`) opens `socket(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)` and selects a
/// channel via `bind(sockaddr_hci)`; the mgmt API is `HCI_CHANNEL_CONTROL`.
pub const AF_BLUETOOTH: u16 = 31;
/// Linux `AF_VSOCK`.
pub const AF_VSOCK: u16 = 40;
/// `BT_MAX_PROTO` = `BTPROTO_LAST(ISO=8) + 1` (net/bluetooth/af_bluetooth.c).
pub const BT_MAX_PROTO: i32 = 9;
/// Bluetooth protocols (include/net/bluetooth/bluetooth.h). BTPROTO_HCI is the
/// raw HCI + mgmt surface; L2CAP/RFCOMM/SCO are the connection-oriented
/// protocol families (bind/getsockname implemented; L2CAP/RFCOMM connect is
/// #889/#1532; SCO connect/send/recv is issue #814).
pub const BTPROTO_L2CAP: u32 = 0;
pub const BTPROTO_HCI: u32 = 1;
pub const BTPROTO_SCO: u32 = 2;

/// `SOL_SCO` and its options (`include/net/bluetooth/sco.h`).
pub const SOL_SCO: u32 = 17;
pub const SCO_OPTIONS: u32 = 0x01;
pub const SCO_CONNINFO: u32 = 0x02;
/// Option levels every connection-oriented Bluetooth socket, L2CAP and
/// RFCOMM sockets have (`include/linux/socket.h`).
pub const SOL_BLUETOOTH: u32 = 274;
pub const SOL_L2CAP: u32 = 6;
pub const SOL_RFCOMM: u32 = 18;
/// `L2CAP_LM` and `RFCOMM_LM`: the link modes older programs ask for
/// security with. Both have the same name number and mode bits.
pub const BT_LINK_MODE: u32 = 3;
const BT_LM_CENTRAL: u32 = 0x0001;
const BT_LM_AUTH: u32 = 0x0002;
const BT_LM_ENCRYPT: u32 = 0x0004;
const BT_LM_RELIABLE: u32 = 0x0008;
const BT_LM_SECURE: u32 = 0x0020;
const BT_LM_FIPS: u32 = 0x0040;
/// SOL_BLUETOOTH option names (`include/net/bluetooth/bluetooth.h`).
pub const BT_SECURITY: u32 = 4;
pub const BT_DEFER_SETUP: u32 = 7;
pub const BT_VOICE: u32 = 11;
pub const BT_SNDMTU: u32 = 12;
pub const BT_RCVMTU: u32 = 13;
pub const BT_PHY: u32 = 14;
pub const BT_PKT_STATUS: u32 = 16;
pub const BT_CODEC: u32 = 19;
/// `BT_VOICE_CVSD_16BIT`, the setting `sco_sock_init` starts a socket with.
pub const BT_VOICE_CVSD_16BIT: u16 = 0x0060;

/// Per-socket SCO state (`struct sco_pinfo` + the `bt_sk` flags it uses).
#[derive(Debug, Clone, Copy)]
pub struct ScoSockState {
    /// BT_LISTEN.
    pub listening: bool,
    /// BT_SK_DEFER_SETUP.
    pub defer_setup: bool,
    /// BT_SK_PKT_STATUS.
    pub pkt_status: bool,
    /// `sco_pi(sk)->setting` (BT_VOICE).
    pub voice_setting: u16,
}

impl Default for ScoSockState {
    fn default() -> Self {
        Self {
            listening: false,
            defer_setup: false,
            pkt_status: false,
            voice_setting: BT_VOICE_CVSD_16BIT,
        }
    }
}

/// Listener half of a connection-oriented AF_BLUETOOTH socket
/// (L2CAP/RFCOMM; issue #814).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtListenState {
    /// Controller index the PSM/server channel is registered on.
    pub dev: u16,
    /// L2CAP PSM (BTPROTO_L2CAP) or RFCOMM server channel
    /// (BTPROTO_RFCOMM, 1..=30).
    pub psm: u16,
    /// True for LE CoC listeners (L2CAP only).
    pub le: bool,
    /// `listen(2)` backlog, clamped to `net.core.somaxconn`.
    pub backlog: u32,
    /// Bound to the address of the controller, not to any.
    pub exact: bool,
}

impl BtListenState {
    /// What the pump is told of this listener, whose socket has `sec_level`
    /// and the bits `link_mode`.
    fn listener(
        &self,
        rfcomm: bool,
        sec_level: u8,
        link_mode: u32,
    ) -> narf_filesystem::bluetooth::BtListener {
        narf_filesystem::bluetooth::BtListener {
            psm: self.psm,
            le: self.le,
            rfcomm,
            sec_level,
            backlog: self.backlog,
            central: link_mode & BT_LM_CENTRAL != 0,
            exact: self.exact,
        }
    }
}

/// An in-flight outbound L2CAP/RFCOMM channel open (issue
/// #1532): the socket's `connect()` started it and a later
/// `connect()` (or poll) completes it. `psm` is the L2CAP PSM or
/// the RFCOMM server channel; `le` is false for RFCOMM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtConnectState {
    /// Controller index the open runs on.
    pub dev: u16,
    /// Peer address (`[address type, bdaddr...]`).
    pub peer: [u8; 7],
    /// L2CAP PSM (BTPROTO_L2CAP) or RFCOMM server channel
    /// (BTPROTO_RFCOMM, 1..=30).
    pub psm: u16,
    /// True for LE CoC opens (L2CAP only).
    pub le: bool,
}

/// An accepted L2CAP/RFCOMM channel (issue #814). A socket holds at
/// most one: `accept` fills it, `shutdown`/drop clears it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtChannelState {
    /// Controller index the channel lives on.
    pub dev: u16,
    /// ACL connection handle.
    pub handle: u16,
    /// Our local CID (the CID the peer sends to).
    pub local_cid: u16,
    /// The peer's CID (the CID we send to).
    pub peer_cid: u16,
    /// LE CoC PSM, BR/EDR PSM, or RFCOMM server channel.
    pub psm: u16,
    /// True for LE CoC channels.
    pub le: bool,
    /// RFCOMM DLCI (BTPROTO_RFCOMM only; 0 for L2CAP).
    pub dlci: u8,
    /// Peer address (`[address type, bdaddr...]`).
    pub peer_addr: [u8; 7],
}

/// Listening SCO sockets by local bdaddr (`sco_sk_list` +
/// `__sco_get_sock_listen_by_addr`); a dropped socket's entry is pruned on
/// the next lookup.
static SCO_LISTENERS: IrqSafeSpinLock<TcbChunks<([u8; 6], TcbWeak<SocketFile>)>> =
    IrqSafeSpinLock::new(TcbChunks::new());

/// A live SCO link owned by one socket (`struct sco_conn` +
/// `sco_pi(sk)->conn`, issue #814). One socket holds at most one:
/// `connect` fills it, `shutdown`/drop clears it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtScoState {
    /// Controller index the link lives on.
    pub dev: u16,
    /// SCO connection handle.
    pub handle: u16,
    /// Peer bdaddr.
    pub peer: [u8; 6],
    /// SCO MTU (controller `sco_data_mtu`, else 60).
    pub mtu: u16,
    /// Peer class of device (from the inquiry record, else zero).
    pub dev_class: [u8; 3],
}

/// Map an HCI setup-refusal status onto an errno (issue #814):
/// 0x04 Page Timeout → ETIMEDOUT; every other nonzero status →
/// ECONNREFUSED. Only a partial `bt_to_errno` — the full
/// HCI-status→errno table is a remainder.
fn bt_sco_refused_errno(status: u8) -> SockError {
    if status == 0x04 {
        SockError::Stack(errno::ETIMEDOUT as i32)
    } else {
        SockError::ConnectionRefused
    }
}

/// Listening RFCOMM sockets by (controller, server channel);
/// a dropped socket's entry is pruned on the next lookup. L2CAP
/// listeners need no socket-side registry — the pump's PSM
/// registry is the authority and refuses a second listener with
/// EADDRINUSE.
static RFCOMM_LISTENERS: IrqSafeSpinLock<TcbChunks<(u16, u8, TcbWeak<SocketFile>)>> =
    IrqSafeSpinLock::new(TcbChunks::new());

/// `hci_get_route` found something: a registered controller that is up
/// (`struct hci_dev_info.flags` bit HCI_UP).
fn bt_controller_up() -> bool {
    const HCI_DEV_INFO_FLAGS: usize = 16;
    (0..narf_filesystem::bluetooth::hci_dev_count()).any(|dev| {
        narf_filesystem::bluetooth::hci_dev_info(dev as u16)
            .and_then(|info| {
                info.get(HCI_DEV_INFO_FLAGS..HCI_DEV_INFO_FLAGS + 4)
                    .map(|f| f[0] & 1 != 0)
            })
            .unwrap_or(false)
    })
}
pub const BTPROTO_RFCOMM: u32 = 3;
/// BNEP (PAN): a control-only socket for the `BNEPCONNADD` ioctls
/// (net/bluetooth/bnep/sock.c).
pub const BTPROTO_BNEP: u32 = 4;
/// ISO (LE Audio): CIS/BIG isochronous socket
/// (net/bluetooth/iso_sock.c). Admitted only once the
/// pump ISO datapath installs its handler (#4062).
pub const BTPROTO_ISO: u32 = 8;
/// `sockaddr_hci.hci_channel` values (include/net/bluetooth/hci_sock.h).
pub const HCI_CHANNEL_RAW: u16 = 0;
pub const HCI_CHANNEL_USER: u16 = 1;
pub const HCI_CHANNEL_MONITOR: u16 = 2;
pub const HCI_CHANNEL_CONTROL: u16 = 3;
pub const HCI_CHANNEL_LOGGING: u16 = 4;
/// `sockaddr_hci.hci_dev` sentinel meaning "no specific controller" — used by
/// the mgmt/monitor channels (include/net/bluetooth/hci_sock.h).
pub const HCI_DEV_NONE: u16 = 0xffff;
/// HCI packet types on a raw socket (include/net/bluetooth/hci.h).
const HCI_COMMAND_PKT: u8 = 0x01;
const HCI_EVENT_PKT: u8 = 0x04;
/// `sizeof(struct hci_ufilter)`: a 32-bit packet type mask, a 64-bit event
/// mask, a 16-bit opcode and padding.
const HCI_FILTER_LEN: usize = 16;
/// Messages that wait unread on one HCI socket; any more are dropped.
const HCI_RX_LIMIT: usize = 256;
/// `hci_sec_filter` (net/bluetooth/hci_sock.c): the packet types, the events
/// and, by command group and in-group number, the commands that a raw HCI
/// socket may use without `CAP_NET_RAW`. The commands query the controller,
/// look for devices or read the state of a link.
const HCI_SEC_TYPE_MASK: u32 = 0x10;
const HCI_SEC_EVENT_MASK: u64 = 0x0000_b00c_1000_d9fe;
const HCI_SEC_OCF_MASK: [[u32; 4]; 6] = [
    [0, 0, 0, 0],
    // OGF_LINK_CTL
    [0xbe00_0006, 0x0000_0001, 0, 0],
    // OGF_LINK_POLICY
    [0x0000_5200, 0, 0, 0],
    // OGF_HOST_CTL
    [0xaab0_0200, 0x2b40_2aaa, 0x0522_0154, 0],
    // OGF_INFO_PARAM
    [0x0000_02be, 0, 0, 0],
    // OGF_STATUS_PARAM
    [0x0000_00ea, 0, 0, 0],
];

/// `sockaddr_nl` body (the bytes after the 2-byte `nl_family`) identifying
/// the KERNEL as a uevent's sender: `nl_pad=0`, `nl_pid=0` (kernel),
/// `nl_groups=1` (the KERNEL uevent group). libudev/udevd reject monitor
/// messages whose source pid is non-zero, so a uevent recv must report this.
fn kernel_nl_sockaddr_body() -> Vec<u8> {
    // nl_pad(2)=0, nl_pid(4)=0, nl_groups(4)=1 — little-endian.
    alloc::vec![0u8, 0, 0, 0, 0, 0, 1, 0, 0, 0]
}

/// Durable readiness cells of every subscribed uevent monitor. Registered when
/// the socket joins group 1 of NETLINK_KOBJECT_UEVENT; `uevent_wake_hook`
/// sets POLL_IN on each so a uevent emit wakes ONLY the monitors. Weak so a
/// closed monitor's cell is pruned lazily and never leaks.
static UEVENT_READINESS_SUBS: IrqSafeSpinLock<
    TcbChunks<alloc::sync::Weak<narf_lib::readiness::Readiness>>,
> = IrqSafeSpinLock::new(TcbChunks::new());

/// Register a monitor's cell for `uevent_wake_hook` to fire, once. The cells of
/// closed monitors go at the same time.
fn register_uevent_readiness(cell: &Arc<narf_lib::readiness::Readiness>) {
    let cell = Arc::downgrade(cell);
    let mut subs = UEVENT_READINESS_SUBS.lock();
    subs.retain(|held| held.strong_count() != 0 && !held.ptr_eq(&cell));
    subs.push(cell);
}

/// Post-uevent-emit wake. A new uevent makes EVERY subscribed monitor readable
/// (they all see it), so set POLL_IN on each registered cell — a targeted wake
/// of just the parked monitors, not the whole io-waiter herd. Dead cells are
/// pruned in the same pass. The `notify(0)` stays belt-and-suspenders (it also
/// bumps the readiness generation the epoll_park_gen guard relies on).
/// Installed into `narf_filesystem::uevent` when a netlink socket is created.
fn uevent_wake_hook() {
    {
        let mut subs = UEVENT_READINESS_SUBS.lock();
        subs.retain(|weak| {
            if let Some(cell) = weak.upgrade() {
                cell.set(narf_filesystem::POLL_IN, 0);
                // Linux wait-queue: fire on EVERY emit even when the monitor's
                // queue is already non-empty (same readable level), so an EPOLLET
                // monitor re-fires on a second uevent it has not yet drained.
                cell.notify(narf_filesystem::POLL_IN);
                true
            } else {
                false
            }
        });
    }
    narf_net::readiness::notify(0);
}

/// `syscall-trace` D-Bus peek. When the current task is a trace target, and
/// `buf` looks like a D-Bus wire message (endianness byte + type + version 1),
/// print `DBUS t=<tid> comm=<c> <TX|RX> <TYPE> serial=<n> hdr=[...ascii...]`.
/// The header-field region carries the DESTINATION / INTERFACE / MEMBER /
/// PATH strings as plain ASCII, so a raw string scan (no fragile field-array
/// alignment parse) is enough to name a METHOD_CALL's target + method and
/// spot the last unanswered call before a nested-event-loop park. Used to
/// pin which synchronous D-Bus reply the CachyOS greeter's main thread is
/// blocked awaiting.
#[cfg(feature = "syscall-trace")]
pub(crate) fn dbg_dbus_peek(dir: &str, buf: &[u8]) {
    use core::fmt::Write as _;
    if buf.len() < 16 {
        return;
    }
    // Only look at buffers whose FIRST byte is a D-Bus endianness marker.
    let le = match buf[0] {
        b'l' => true,
        b'B' => false,
        _ => return,
    };
    if buf[3] != 1 {
        return;
    }
    let tid = crate::handlers::current_task_id();
    let comm = crate::handlers::proc_comm_of_task(tid).unwrap_or_default();
    // Fire for explicit trace targets.  Keep the historical broker-router
    // view only when no explicit selector is installed, or when the selector
    // itself includes dbus-broker.  Otherwise a narrow late-boot trace still
    // turns into a system-bus firehose before the selected process starts.
    let is_target = crate::syscall::syscall_trace_target_task();
    let is_broker =
        comm.starts_with("dbus-broker") && crate::syscall::unix_latency_line_wanted(&comm);
    if !is_target && !is_broker {
        return;
    }
    let rd32 = |o: usize| -> u32 {
        let b = [buf[o], buf[o + 1], buf[o + 2], buf[o + 3]];
        if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    // A single recvmsg on a busy connection (dbus-broker's, notably) carries
    // SEVERAL framed messages; decoding only the first hid routed calls that
    // arrived batched behind a signal. Walk every message in the buffer.
    let mut off = 0usize;
    let mut guard = 0u32;
    while off + 16 <= buf.len() && guard < 64 {
        guard += 1;
        // A mid-buffer byte that is not a fresh header means we lost frame
        // sync (e.g. an unaligned body) — stop rather than emit garbage.
        if (buf[off] != b'l' && buf[off] != b'B') || buf[off + 3] != 1 {
            break;
        }
        let ty = buf[off + 1];
        if ty == 0 || ty > 4 {
            break;
        }
        let body_len = rd32(off + 4) as usize;
        let serial = rd32(off + 8);
        let fields_len = rd32(off + 12) as usize;
        // Framed length = 16-byte fixed header + fields, padded to 8, + body.
        let after_fields = off + 16 + fields_len;
        let body_start = (after_fields + 7) & !7;
        let msg_end = body_start.saturating_add(body_len);
        let tyname = match ty {
            1 => "CALL",
            2 => "RETURN",
            3 => "ERROR",
            4 => "SIGNAL",
            _ => "?",
        };
        // Broker firehose suppression: skip SIGNAL unless an explicit target.
        if is_target || ty != 4 {
            let _ = write!(
                narf_console::Writer,
                "DBUS t={tid} comm={comm} {dir} {tyname} serial={serial} hdr=[",
            );
            let end = core::cmp::min(buf.len(), off + 16 + fields_len);
            let mut run: usize = 0;
            let mut start = off + 16;
            for i in (off + 16)..end {
                let b = buf[i];
                if b.is_ascii_graphic() && b != b' ' {
                    if run == 0 {
                        start = i;
                    }
                    run += 1;
                } else {
                    if run >= 3 {
                        for &c in &buf[start..start + run] {
                            let _ = write!(narf_console::Writer, "{}", c as char);
                        }
                        let _ = write!(narf_console::Writer, " ");
                    }
                    run = 0;
                }
            }
            if run >= 3 {
                for &c in &buf[start..start + run] {
                    let _ = write!(narf_console::Writer, "{}", c as char);
                }
            }
            let _ = writeln!(narf_console::Writer, "]");
        }
        // No forward progress (malformed length) → stop to avoid a spin.
        if msg_end <= off {
            break;
        }
        off = msg_end;
    }
}

pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_RAW: u32 = 3;
/// `SOCK_SEQPACKET` — reliable, connection-oriented, message-boundary-
/// preserving. systemd-udev's control socket (`udev_ctrl`) uses this over
/// AF_UNIX. We back it with the AF_UNIX stream machinery; udev_ctrl frames
/// its own fixed-size messages, so byte-stream delivery is sufficient.
pub const SOCK_SEQPACKET: u32 = 5;

pub const SHUT_RD: u32 = 0;
pub const SHUT_WR: u32 = 1;
pub const SHUT_RDWR: u32 = 2;

/// `sk_shutdown` bits (Linux `include/net/sock.h`): `shutdown(SHUT_RD)`
/// sets `RCV_SHUTDOWN`, `SHUT_WR` sets `SEND_SHUTDOWN`, `SHUT_RDWR` both
/// (`(how + 1) & SHUTDOWN_MASK`).
const RCV_SHUTDOWN: u32 = 0b01;
const SEND_SHUTDOWN: u32 = 0b10;
const SHUTDOWN_MASK: u32 = RCV_SHUTDOWN | SEND_SHUTDOWN;

/// `ioctl(fd, SIOCINQ, &int)` — bytes immediately readable. On Linux the
/// value is shared with `FIONREAD`/`TIOCINQ` (0x541B). For a datagram
/// socket it reports the size of the *next* pending datagram (0 when the
/// queue is empty); for a stream socket, the total buffered bytes. systemd
/// PID 1 issues this on its `$NOTIFY_SOCKET` AF_UNIX/SOCK_DGRAM socket to
/// size the read of a pending notification.
pub const SIOCINQ: u32 = 0x541B;

/// `ioctl(fd, SIOCOUTQ, &int)` — bytes still queued in the socket's SEND
/// buffer (unsent). Shares its value with `TIOCOUTQ` (0x5411). A send on an
/// AF_UNIX socket puts the bytes straight into the receiver's queue, where they
/// are charged to the sender: that charge is the answer
/// (`SocketFile::unix_outq_len`), 0 once everything was received. dbus-broker's
/// `socket_dispatch_write` issues SIOCOUTQ after every write and treats a failure
/// (ENOTTY) as a FATAL error (the broker exit(1)s, dbus.service restarts, and
/// the whole system bus splits), so it MUST be recognised.
pub const SIOCOUTQ: u32 = 0x5411;

/// `ioctl(fd, SIOCATMARK, &int)` — 1 when the read position is at
/// the TCP urgent mark (`tcp_at_mark`, #4124), else 0.
pub const SIOCATMARK: u32 = 0x8905;

// ── Socket-option levels and names ──────────────────────────────
// Numbers match Linux `<linux/socket.h>` / `<netinet/tcp.h>` /
// `<linux/in.h>`. Used by both handlers.rs and the dispatcher.

pub const SOL_SOCKET: u32 = 1;
pub const IPPROTO_IP: u32 = 0;
pub const IPPROTO_ICMP: u32 = 1;
pub const IPPROTO_TCP: u32 = 6;
pub const IPPROTO_UDP: u32 = 17;
pub const IPPROTO_IPV6: u32 = 41;
pub const IPPROTO_ICMPV6: u32 = 58;
pub const IPPROTO_RAW: u32 = 255;
/// `IPPROTO_DCCP` / `IPPROTO_SCTP` / `IPPROTO_MPTCP` (#4092).
pub const IPPROTO_DCCP: u32 = 33;
pub const IPPROTO_SCTP: u32 = 132;
pub const IPPROTO_MPTCP: u32 = 262;

pub const SO_REUSEADDR: u32 = 2;
pub const SO_TYPE: u32 = 3;
pub const SO_ERROR: u32 = 4;
pub const SO_BROADCAST: u32 = 6;
pub const SO_SNDBUF: u32 = 7;
pub const SO_RCVBUF: u32 = 8;
pub const SO_KEEPALIVE: u32 = 9;
pub const SO_LINGER: u32 = 13;
pub const SO_REUSEPORT: u32 = 15;
/// `SO_PASSCRED` — when set, `recvmsg` attaches an `SCM_CREDENTIALS`
/// ancillary message naming the sending peer's (pid, uid, gid).
pub const SO_PASSCRED: u32 = 16;
pub const SO_PEERCRED: u32 = 17;
pub const SO_BINDTODEVICE: u32 = 25;
pub const SO_ATTACH_FILTER: u32 = 26;
pub const SO_ATTACH_BPF: u32 = 50;

/// `bpf_prog_get_type(fd, prog_type)`: the program behind `fd` in the
/// calling task's table — `EBADF` for no such fd, `EINVAL` for an fd that is
/// not a program or a program of another type (positive errno).
pub(crate) fn bpf_prog_get_type(
    fd: u32,
    prog_type: u32,
) -> Result<Arc<narf_bpf::prog::BpfProg>, i32> {
    let ops = match crate::fd::with_table(crate::handlers::current_task_id(), |t| {
        t.get(fd).map(|e| e.ops.clone())
    }) {
        Some(Some(o)) => o,
        _ => return Err(errno::EBADF as i32),
    };
    let Some(file) = ops
        .as_any()
        .and_then(|a| a.downcast_ref::<narf_bpf::prog::ProgFile>())
    else {
        return Err(errno::EINVAL as i32);
    };
    let prog = file.prog();
    if prog.linux_prog_type() != Some(prog_type) {
        return Err(errno::EINVAL as i32);
    }
    Ok(prog)
}
pub const SO_TIMESTAMP_OLD: u32 = 29;
pub const SO_ACCEPTCONN: u32 = 30;
pub const SO_SNDBUFFORCE: u32 = 32;
pub const SO_RCVBUFFORCE: u32 = 33;
/// Linux Security Module peer label. NARF has no LSM label namespace, so
/// getsockopt reports ENOPROTOOPT rather than fabricating an authority label.
pub const SO_PEERSEC: u32 = 31;
pub const SO_TIMESTAMPNS_OLD: u32 = 35;
pub const SO_PROTOCOL: u32 = 38;
pub const SO_DOMAIN: u32 = 39;
/// Supplementary groups captured from a Unix peer at connection time.
pub const SO_PEERGROUPS: u32 = 59;
pub const SO_TIMESTAMP_NEW: u32 = 63;
pub const SO_TIMESTAMPNS_NEW: u32 = 64;
/// pidfd naming the Unix peer. Socket peer credentials currently carry a PID
/// value but not a retained pidfd object, so getsockopt reports ENOPROTOOPT.
pub const SO_PEERPIDFD: u32 = 77;

pub const TCP_NODELAY: u32 = 1;
pub const TCP_MAXSEG: u32 = 2;
pub const TCP_CORK: u32 = 3;
pub const TCP_KEEPIDLE: u32 = 4;
pub const TCP_KEEPINTVL: u32 = 5;
pub const TCP_KEEPCNT: u32 = 6;
pub const TCP_SYNCNT: u32 = 7;
pub const TCP_LINGER2: u32 = 8;
pub const TCP_DEFER_ACCEPT: u32 = 9;
pub const TCP_WINDOW_CLAMP: u32 = 10;
pub const TCP_INFO: u32 = 11;
pub const TCP_QUICKACK: u32 = 12;
pub const TCP_CONGESTION: u32 = 13;
pub const TCP_THIN_LINEAR_TIMEOUTS: u32 = 16;
pub const TCP_THIN_DUPACK: u32 = 17;
/// `TCP_ULP` — attach an upper-layer protocol (kTLS). include/uapi/linux/tcp.h.
pub const TCP_ULP: u32 = 31;
/// `SOL_TLS` — kernel-TLS option level. include/linux/socket.h.
pub const SOL_TLS: u32 = 282;
pub const TCP_USER_TIMEOUT: u32 = 18;
pub const TCP_FASTOPEN_NO_COOKIE: u32 = 34;
pub const TCP_INQ: u32 = 36;
pub const TCP_NOTSENT_LOWAT: u32 = 25;
pub const TCP_TX_DELAY: u32 = 37;
pub const TCP_IS_MPTCP: u32 = 43;
pub const TCP_RTO_MAX_MS: u32 = 44;
pub const TCP_RTO_MIN_US: u32 = 45;

pub const IP_TOS: u32 = 1;
pub const IP_TTL: u32 = 2;
pub const IP_PKTINFO: u32 = 8;
pub const IP_RECVTTL: u32 = 12;
pub const IP_MTU: u32 = 14;
pub const IP_MULTICAST_TTL: u32 = 33;
pub const IPV6_V6ONLY: u32 = 26;
pub const IPV6_UNICAST_HOPS: u32 = 16;
pub const IPV6_MTU_DISCOVER: u32 = 23;
pub const IPV6_FLOWLABEL_MGR: u32 = 32;
pub const IPV6_MTU: u32 = 24;
pub const IPV6_RECVERR: u32 = 25;
pub const IPV6_RECVPKTINFO: u32 = 49;
pub const IPV6_PKTINFO: u32 = 50;
pub const IPV6_RECVHOPLIMIT: u32 = 51;
pub const IPV6_HOPLIMIT: u32 = 52;
pub const IPV6_DONTFRAG: u32 = 62;
pub const ICMP6_FILTER: u32 = 1;

/// `fcntl(F_SETFL, O_NONBLOCK)` bit. Used by the sys_fcntl path
/// to flip per-fd nonblock state on a SocketFile.
pub const O_NONBLOCK: u32 = 0o4000;
/// `MSG_OOB` (include/linux/socket.h): out-of-band data. AF_UNIX supports it
/// only under `CONFIG_AF_UNIX_OOB`, which NARF does not implement, so a send
/// with MSG_OOB is `-EOPNOTSUPP` (Linux `unix_dgram_sendmsg`/`unix_stream_sendmsg`).
pub const MSG_OOB: u32 = 0x01;
pub const MSG_PEEK: u32 = 0x02;
pub const MSG_TRUNC: u32 = 0x20;
/// `MSG_NOSIGNAL` (include/linux/socket.h): suppress the `SIGPIPE` that a
/// broken-pipe send would otherwise raise to the caller.
pub const MSG_NOSIGNAL: u32 = 0x4000;
pub const MSG_MORE: u32 = 0x8000;
/// Whether the mgmt frame `reply` is the Command Complete of a
/// READ_LOCAL_OOB_EXT_DATA (0x003b) that has succeeded.
fn has_read_oob(reply: &[u8]) -> bool {
    matches!(reply, [0x01, 0x00, _, _, _, _, 0x3b, 0x00, 0x00, ..])
}

/// Whether the mgmt frame `reply` is the Command Complete of a READ_EXT_INFO
/// (0x0042) that has succeeded.
fn has_read_ext_info(reply: &[u8]) -> bool {
    matches!(reply, [0x01, 0x00, _, _, _, _, 0x42, 0x00, 0x00, ..])
}

impl SocketFile {
    /// Whether an AF_UNIX datagram of `sender` has to wait while `queued` of
    /// them are here (`unix_recvq_full`, #4095 item 1). Those of a socket that
    /// this one is connected to, its `peer`, do not (`unix_dgram_sendmsg`), nor
    /// its own; what `sender` may have on its way still limits them.
    fn unix_recvq_full(
        &self,
        queued: usize,
        peer: Option<&(UnixAddr, TcbWeak<Self>)>,
        sender: &Self,
    ) -> bool {
        queued > self.dgram_backlog as usize
            && !core::ptr::eq(self, sender)
            && !peer.is_some_and(|(_, peer)| core::ptr::eq(peer.as_ptr(), sender))
    }

    /// UDP cork gate (`udp_sendmsg` corking, #4093): when
    /// `UDP_CORK` is set or the send carries `MSG_MORE`, payload
    /// accumulates and the send reports success without emitting;
    /// the first uncorked send (or uncork via setsockopt) flushes
    /// the accumulated bytes as ONE datagram through `flush`.
    /// Returns `Some(result)` when the send is fully handled.
    pub(crate) fn udp_cork_gate(
        self: &TcbArc<Self>,
        buf: &[u8],
        flags: u32,
        addr: Option<&SockAddr>,
        flush: impl FnOnce(&TcbArc<Self>, &[u8], u32, Option<&SockAddr>) -> SocketOpResult,
    ) -> Option<SocketOpResult> {
        let (corked, buffered) = {
            let o = self.options.lock();
            (o.ext.udp_cork, !o.ext.udp_cork_buf.is_empty())
        };
        if self.options.lock().ext.udp_cork_flushing {
            return None;
        }
        if confirm::WayFlags::of(flags).probe {
            // `ip_append_data`: it adds nothing to what waits.
            return buffered.then(|| SocketOpResult::Ok(buf.len() as u64));
        }
        if corked || flags & MSG_MORE != 0 {
            // A longer buffer, allocated with the lock free.
            let mut longer = Vec::new();
            let mut o = loop {
                let mut o = self.options.lock();
                let corked = &mut o.ext.udp_cork_buf;
                let need = corked.len() + buf.len();
                if need > narf_net::udp_cork::MAX_UDP_PAYLOAD {
                    return Some(SocketOpResult::Err(SockError::MsgSize));
                }
                if need <= corked.capacity() {
                    break o;
                }
                if need <= longer.capacity() {
                    longer.append(corked);
                    core::mem::swap(corked, &mut longer);
                    break o;
                }
                drop(o);
                longer.reserve(need.max(2 * longer.capacity()));
            };
            if o.ext.udp_cork_buf.is_empty() {
                o.ext.udp_cork_addr = addr.cloned();
                // `__ip_append_data`: only the first part says so.
                o.ext.udp_cork_flags = flags & confirm::MSG_CONFIRM;
            }
            o.ext.udp_cork_buf.extend_from_slice(buf);
            return Some(SocketOpResult::Ok(buf.len() as u64));
        }
        if buffered {
            // Final send of a MSG_MORE sequence: append and flush
            // as one datagram to the captured destination.
            let (mut combined, saved_addr, flags) = {
                let mut o = self.options.lock();
                if o.ext.udp_cork_buf.len() + buf.len() > narf_net::udp_cork::MAX_UDP_PAYLOAD {
                    return Some(SocketOpResult::Err(SockError::MsgSize));
                }
                let combined = core::mem::take(&mut o.ext.udp_cork_buf);
                let saved = o.ext.udp_cork_addr.take();
                o.ext.udp_cork_flushing = true;
                (combined, saved, o.ext.udp_cork_flags)
            };
            combined.extend_from_slice(buf);
            let result = flush(self, &combined, flags, saved_addr.as_ref().or(addr));
            self.options.lock().ext.udp_cork_flushing = false;
            return Some(match result {
                SocketOpResult::Ok(_) => SocketOpResult::Ok(buf.len() as u64),
                other => other,
            });
        }
        None
    }

    /// Flush any corked datagram (uncork / close), #4093.
    pub(crate) fn udp_cork_flush(self: &TcbArc<Self>) {
        let (combined, saved_addr, flags) = {
            let mut o = self.options.lock();
            if o.ext.udp_cork_buf.is_empty() || o.ext.udp_cork_flushing {
                return;
            }
            let combined = core::mem::take(&mut o.ext.udp_cork_buf);
            let saved = o.ext.udp_cork_addr.take();
            o.ext.udp_cork_flushing = true;
            (combined, saved, o.ext.udp_cork_flags)
        };
        if self.domain == AF_INET6 {
            let _ = self.inet6_dgram_send(&combined, flags, saved_addr.as_ref());
        } else {
            let _ = self.inet_dgram_send(&combined, flags, saved_addr.as_ref());
        }
        self.options.lock().ext.udp_cork_flushing = false;
    }
}

// ── Address shape ───────────────────────────────────────────────

/// Wire-stable address. POSIX sockaddr_* unions translate to/from
/// this shape libc-side; the kernel only deals with `(family, body)`.
/// Body length is up to 108 bytes (matches Unix sun_path max).
#[derive(Clone, Debug)]
pub struct SockAddr {
    pub family: u16,
    pub body: Vec<u8>,
}

/// Peer/local credentials attached to a socket end. Mirrors Linux
/// `struct ucred { pid_t pid; uid_t uid; gid_t gid; }`. Stamped at
/// socket() creation from the creating task and copied to the peer
/// end on connect/accept so `SO_PEERCRED` and `SCM_CREDENTIALS`
/// report the real identity of the process on the other side.
// The all-zero default (pid 0 / root) is the identity an unstamped socket
// reads back — matching the synthetic ucred NARF reported before per-socket
// credential tracking.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Ucred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

/// A parsed AF_UNIX destination. Linux keys three distinct address
/// shapes off the `sockaddr_un` layout:
/// - `Path` — a NUL-terminated pathname in `sun_path`; a filesystem
///   node backs it.
/// - `Abstract` — `sun_path[0] == '\0'`; the key is the bytes after
///   the leading NUL up to `addrlen`, living ONLY in the in-kernel
///   abstract-namespace registry (no filesystem node).
/// - `Unnamed` — `addrlen == sizeof(sa_family_t)` (2); an autobind
///   request that mints a fresh abstract name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnixAddr {
    Path(String),
    Abstract(Vec<u8>),
    Unnamed,
}

/// A pathname UNIX socket is identified by the directory entry the caller
/// resolves, not by the spelling in `sun_path`. The backing filesystem plus
/// parent inode preserves aliases through a bind mount while a private
/// overmount remains distinct. This mirrors the VFS boundary without
/// pretending a mount-namespace ID is an inode.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct UnixPathKey {
    filesystem: usize,
    /// The node or, where there is none yet, the directory that `name` is in.
    inode: InodeKey,
    /// Legacy initramfs directory handles are rebuilt on every lookup and do
    /// not expose an inode. In that case retain the mount-relative parent
    /// spelling as the stable portion of the VFS key.
    fallback_parent_path: Option<String>,
    name: String,
}

/// Building a key walks the path, and a walk that misses the dcache sleeps on
/// the filesystem. Build it before taking any spinlock (a registry's or a
/// socket's `state`): a task that sleeps holding one leaves every other CPU
/// spinning on it with interrupts off, and nothing is left to wake the sleeper.
/// Linux orders it the same way: `unix_find_bsd` and `unix_bind_bsd`
/// (net/unix/af_unix.c) finish `kern_path` / `kern_path_create` before
/// `unix_table_lock`.
impl UnixPathKey {
    /// Bind/listen identity: name the LITERAL path (do not follow a final
    /// symlink) — `bind(2)` on an AF_UNIX path names the path itself.
    fn for_current_path(path: &str) -> Self {
        Self::compute(path, false)
    }

    /// Connect identity: FOLLOW a final symlink so a symlinked socket alias
    /// (e.g. systemd's io.systemd.DropIn -> io.systemd.Multiplexer) resolves
    /// to the target listener's identity. See `unix_socket_path_key`.
    fn for_connect_path(path: &str) -> Self {
        Self::compute(path, true)
    }

    /// `unix_find_bsd`: [`Self::for_connect_path`] of a path that the calling
    /// task asks to connect or send to, which it must be allowed to reach and
    /// to write to.
    fn find(path: &str) -> Result<(Self, Option<crate::handlers::UnixInode>), SockError> {
        let (found, inode) =
            crate::handlers::unix_find_path(path).map_err(|errno| match errno {
                errno::EACCES => SockError::Access,
                errno => SockError::Stack(errno as i32),
            })?;
        Ok((Self::from_parts(found, path), inode))
    }

    fn compute(path: &str, follow_final: bool) -> Self {
        Self::from_parts(
            crate::handlers::unix_socket_path_key(path, follow_final),
            path,
        )
    }

    /// `parts` is `None` for a path in no directory that there is.
    fn from_parts(parts: Option<crate::handlers::UnixNodeKey>, path: &str) -> Self {
        const NO_INODE: InodeKey = InodeKey {
            dev: 0,
            space: 0,
            ino: 0,
        };
        let (filesystem, inode, fallback_parent_path, name) =
            parts.unwrap_or_else(|| (0, NO_INODE, None, String::from(path)));
        Self {
            filesystem,
            inode,
            fallback_parent_path,
            name,
        }
    }

    /// Whether there was a file when the key was made, so that it is that of an
    /// inode and not of a name in a directory.
    fn is_of_node(&self) -> bool {
        self.name.is_empty()
    }
}

impl UnixAddr {
    /// Parse the `body` bytes of an AF_UNIX `SockAddr` (everything after
    /// the 2-byte family). `body.len()` equals `addrlen - 2`, so an empty
    /// body is the autobind (`Unnamed`) case. A leading NUL selects the
    /// abstract namespace; otherwise the pathname is NUL-trimmed.
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.is_empty() {
            return Some(UnixAddr::Unnamed);
        }
        // `unix_validate_addr`: addr_len > sizeof(struct sockaddr_un) (110,
        // i.e. a 108-byte sun_path) → EINVAL.
        if body.len() > 108 {
            return None;
        }
        if body[0] == 0 {
            // Abstract: the name is the raw bytes after the leading NUL,
            // NOT NUL-trimmed (abstract names may embed NULs).
            return Some(UnixAddr::Abstract(body[1..].to_vec()));
        }
        let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
        let s = core::str::from_utf8(&body[..end]).ok()?;
        if s.is_empty() {
            return None;
        }
        Some(UnixAddr::Path(String::from(s)))
    }

    /// Encode back into the `SockAddr` body Linux reports for this address
    /// (`getsockname`, `getpeername`, a datagram's `recvfrom` source).
    /// Abstract keeps the leading NUL and its exact bytes; unnamed is empty;
    /// a pathname is the path PLUS its terminating NUL — `unix_mkname_bsd`
    /// stores it as `strlen(path) + offsetof(sun_path) + 1` however the
    /// binder sized it. Socket-activated services rely on that length:
    /// `sd_is_socket_unix` / PipeWire's `is_socket_unix` reject a listener
    /// whose reported length leaves out the NUL.
    fn to_body(&self) -> Vec<u8> {
        match self {
            UnixAddr::Path(p) => {
                let mut b = Vec::with_capacity(p.len() + 1);
                b.extend_from_slice(p.as_bytes());
                b.push(0);
                b
            }
            UnixAddr::Abstract(name) => {
                let mut b = Vec::with_capacity(name.len() + 1);
                b.push(0u8);
                b.extend_from_slice(name);
                b
            }
            UnixAddr::Unnamed => Vec::new(),
        }
    }
}

// ── Socket op dispatcher ────────────────────────────────────────

#[derive(Debug)]
pub enum SocketOp<'a> {
    Bind {
        addr: SockAddr,
    },
    Listen {
        backlog: u32,
    },
    Accept,
    Connect {
        addr: SockAddr,
    },
    Send {
        buf: &'a [u8],
        flags: u32,
        addr: Option<SockAddr>,
    },
    Recv {
        buf: &'a mut [u8],
        flags: u32,
    },
    Shutdown {
        how: u32,
    },
    /// `getsockname` — return the locally-bound address.
    GetSockName,
    /// `getpeername` — return the connected peer's address.
    GetPeerName,
    /// `setsockopt(fd, level, optname, value)`.
    SetSockOpt {
        level: u32,
        name: u32,
        value: &'a [u8],
    },
    /// `getsockopt(fd, level, optname, &out_buf)`. The dispatcher
    /// writes into `buf` and returns the byte count via `OptValue`.
    GetSockOpt {
        level: u32,
        name: u32,
        buf: &'a mut [u8],
    },
}

/// Ancillary data carried by one received connectionless AF_UNIX datagram,
/// held between its dequeue and the recvmsg syscall's extraction of it.
/// Keyed per receiving task — see `SocketFile::dgram_recv_ancillary`.
#[derive(Default)]
struct DgramRecvAncillary {
    cred: Option<Ucred>,
    fds: Vec<ScmRightsFile>,
}

#[derive(Debug)]
pub enum SocketOpResult {
    Ok(u64),
    Accepted {
        socket: TcbArc<SocketFile>,
        peer: Option<SockAddr>,
    },
    Received {
        n: usize,
        peer: Option<SockAddr>,
    },
    /// Datagram exceeded the caller's buffer. `copied` bytes were written;
    /// `full_len` is returned only when the call requested `MSG_TRUNC`.
    ReceivedTruncated {
        copied: usize,
        full_len: usize,
        peer: Option<SockAddr>,
    },
    /// Result of GetSockName / GetPeerName.
    Addr(SockAddr),
    /// Result of GetSockOpt — bytes written into the user-supplied
    /// buffer (the dispatcher wrote them directly through the
    /// `&mut [u8]` borrow on the op).
    OptValue {
        n: usize,
    },
    Err(SockError),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SockError {
    BadFd,
    /// EBADFD: the socket is in the wrong state for the call (Bluetooth's
    /// `sco_sock_listen` / `sco_sock_accept` / `sco_sock_bind`).
    BadFdState,
    NoMemory,
    InvalidArg,
    NotSupported,
    NotConnected,
    AlreadyConnected,
    WouldBlock,
    AddrInUse,
    AddrNotAvail,
    ConnectionRefused,
    Pipe,
    InProgress,
    Range,
    /// ENOENT — an AF_UNIX pathname connect/sendto whose path does not exist in
    /// the filesystem (Linux `unix_find_bsd` `kern_path` failure). Distinct from
    /// ConnectionRefused, which is "path present but no live listener".
    NoEntry,
    /// EMSGSIZE — a datagram larger than the socket send buffer (Linux
    /// `unix_dgram_sendmsg`: `len > sk_sndbuf - 32`).
    MsgSize,
    /// EPROTOTYPE — connect/sendto to a bound socket of the WRONG type (Linux
    /// `unix_find_bsd`: `sk->sk_type != type`), e.g. a stream connect to a path
    /// where only a datagram socket is bound.
    ProtoType,
    /// `ENODEV` — `SO_BINDTODEVICE` named an interface that does not exist
    /// (`net/core/sock.c:719`, via `dev_get_by_name_rcu`).
    NoDevice,
    /// `EPERM` — the operation needs a capability the caller lacks.
    PermDenied,
    /// `ENOBUFS` — a multicast listener fell behind and the kernel dropped
    /// events it had not read. Linux raises this once per congestion episode
    /// from `netlink_overrun` (`net/netlink/af_netlink.c:350`); it is how
    /// libudev learns to re-enumerate /sys instead of trusting its event
    /// stream, so it must be distinguishable from "no events".
    NoBufs,
    /// `EDESTADDRREQ` — an unconnected datagram send with no destination
    /// (`udp_sendmsg`, `net/ipv4/udp.c:1128`).
    DestAddrReq,
    /// `EACCES` — a broadcast send or connect without `SO_BROADCAST`
    /// (`net/ipv4/udp.c:1247`, `net/ipv4/datagram.c:61`).
    Access,
    /// `EAFNOSUPPORT` — an AF_INET operation given another address family
    /// (`net/ipv4/af_inet.c:483`, `net/ipv4/datagram.c:34`,
    /// `net/ipv4/udp.c:1119`).
    AfNoSupport,
    /// `ENETUNREACH` — no route to the destination.
    NetUnreach,
    /// `EBUSY` — a SCO link (or its setup) is already owned by
    /// another socket (Linux `sco_chan_add` on an owned conn).
    Busy,
    /// `ENOPROTOOPT` — `setsockopt` of a read-only `SOL_SOCKET` option
    /// (Linux `sk_setsockopt`, net/core/sock.c: SO_TYPE / SO_PROTOCOL /
    /// SO_DOMAIN / SO_ERROR).
    NoProtoOpt,
    /// `ETOOMANYREFS` — SCM_RIGHTS inflight cap (`unix_attach_fds`).
    TooManyRefs,
    /// `ETIMEDOUT` — a listener of this host has no room for the connection.
    /// A blocking connect waits for that first.
    AcceptQueueFull,
    /// `-ERESTARTSYS`: a signal ended the call before it did anything, and it
    /// may be made again.
    Restart,
    /// An errno produced by the kernel TCP stack (`narf_net::tcp::core`'s
    /// `*_errno` calls), which already chose Linux's errno for the condition
    /// (e.g. ECONNRESET, ETIMEDOUT, EHOSTUNREACH). Positive value.
    Stack(i32),
}

impl SockError {
    /// Wrap a kernel-TCP errno, folding the two that callers act on (EAGAIN
    /// parks the task; EPIPE raises SIGPIPE) into their dedicated variants.
    pub(crate) fn from_stack(e: i32) -> Self {
        if e == errno::EAGAIN as i32 {
            Self::WouldBlock
        } else if e == errno::EPIPE as i32 {
            Self::Pipe
        } else if e == errno::ENOTCONN as i32 {
            Self::NotConnected
        } else {
            Self::Stack(e)
        }
    }

    /// ECONNRESET.
    fn is_reset(self) -> bool {
        self == Self::Stack(errno::ECONNRESET as i32)
    }

    /// Map onto the libc-style errno value the user sees on -1.
    pub fn errno(self) -> i32 {
        match self {
            Self::BadFd => errno::EBADF as i32,
            Self::BadFdState => errno::EBADFD as i32,
            Self::NoMemory => errno::ENOMEM as i32,
            Self::InvalidArg => errno::EINVAL as i32,
            Self::NotSupported => errno::EOPNOTSUPP as i32, // ENOTSUP
            Self::NotConnected => errno::ENOTCONN as i32,
            Self::AlreadyConnected => errno::EISCONN as i32,
            Self::WouldBlock => errno::EAGAIN as i32,
            Self::AddrInUse => errno::EADDRINUSE as i32,
            Self::AddrNotAvail => errno::EADDRNOTAVAIL as i32,
            Self::ConnectionRefused => errno::ECONNREFUSED as i32,
            Self::Pipe => errno::EPIPE as i32,
            Self::InProgress => errno::EINPROGRESS as i32,
            Self::Range => errno::ERANGE as i32,
            Self::NoEntry => errno::ENOENT as i32,
            Self::NoDevice => errno::ENODEV as i32,
            Self::PermDenied => errno::EPERM as i32,
            Self::MsgSize => errno::EMSGSIZE as i32,
            Self::ProtoType => errno::EPROTOTYPE as i32,
            Self::NoBufs => errno::ENOBUFS as i32,
            Self::DestAddrReq => errno::EDESTADDRREQ as i32,
            Self::Access => errno::EACCES as i32,
            Self::AfNoSupport => errno::EAFNOSUPPORT as i32,
            Self::NetUnreach => errno::ENETUNREACH as i32,
            Self::Busy => errno::EBUSY as i32,
            Self::NoProtoOpt => errno::ENOPROTOOPT as i32,
            Self::TooManyRefs => errno::ETOOMANYREFS as i32,
            Self::AcceptQueueFull => errno::ETIMEDOUT as i32,
            Self::Restart => errno::EINTR as i32,
            Self::Stack(e) => e,
        }
    }
}

/// A queued extended socket error for `MSG_ERRQUEUE` / `IP_RECVERR` — the
/// `sock_extended_err` a datagram socket reports after an ICMP error (QUIC
/// PMTU discovery reads these to learn the path MTU) or a local send failure
/// (`ip_local_error`). Delivered by the `net`-layer ICMP hook or the send
/// path; drained by `recvmsg(MSG_ERRQUEUE)`.
#[derive(Clone, Debug)]
pub(crate) struct ExtSockError {
    /// `ee_errno` (e.g. EMSGSIZE for fragmentation-needed).
    pub errno: u32,
    /// `ee_origin` — [`SO_EE_ORIGIN_LOCAL`] or [`SO_EE_ORIGIN_ICMP`].
    pub origin: u8,
    /// `ee_type` / `ee_code` — the ICMP type/code (0 for a local error).
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// `ee_info` — the next-hop MTU for a frag-needed error, the path MTU
    /// for a local EMSGSIZE.
    pub info: u32,
    /// The router/host that sent the ICMP error (cmsg offender address).
    /// `ip_recv_error` reports an offender only for ICMP-origin errors
    /// (`ipv4_datagram_support_cmsg`); a local error's is all-zero.
    pub offender_ip: [u8; 4],
    /// `msg_name`: the address `serr->addr_offset` points at and
    /// `serr->port` — the errored datagram's destination address and port.
    pub name_ip: [u8; 4],
    pub name_port: u16,
    /// What the ICMP error quotes of the datagram's payload; empty for a
    /// local error (`ip_local_error`).
    pub payload: Vec<u8>,
    /// `ee_data`: where RFC 4884 extensions are in `payload`, for a socket that asked.
    pub data: [u8; 4],
    /// How the ICMP error arrived.
    pub rx: narf_net::icmp_err::ErrorRx<[u8; 4]>,
}

impl ExtSockError {
    /// `msg_name` on a socket of `family`.
    fn name(&self, family: u16) -> SockAddr {
        sockaddr_of_inet(family, self.name_ip, self.name_port)
    }

    /// The control message on a socket of `family`: IP_RECVERR
    /// (`ip_recv_error`), or IPV6_RECVERR (`ipv6_recv_error`). It holds a
    /// `struct sock_extended_err`, from which QUIC reads the next-hop MTU, and
    /// the offender's address, all zero for a local error
    /// (`ipv4_datagram_support_cmsg`).
    pub(crate) fn cmsg(&self, family: u16) -> (i32, i32, Vec<u8>) {
        const SOL_IP: i32 = 0;
        const IP_RECVERR: i32 = 11;
        const SOL_IPV6: i32 = 41;
        let mut data = Vec::with_capacity(44);
        data.extend_from_slice(&self.errno.to_ne_bytes());
        data.extend_from_slice(&[self.origin, self.icmp_type, self.icmp_code, 0]);
        data.extend_from_slice(&self.info.to_ne_bytes());
        data.extend_from_slice(&self.data);
        let offender = sockaddr_of_inet(family, self.offender_ip, 0);
        if self.origin == SO_EE_ORIGIN_ICMP {
            data.extend_from_slice(&offender.family.to_ne_bytes());
            data.extend_from_slice(&offender.body);
        } else {
            data.resize(data.len() + 2 + offender.body.len(), 0);
        }
        if family == AF_INET6 {
            (SOL_IPV6, IPV6_RECVERR as i32, data)
        } else {
            (SOL_IP, IP_RECVERR, data)
        }
    }
}

/// `SO_EE_ORIGIN_LOCAL` (`include/uapi/linux/errqueue.h`).
pub(crate) const SO_EE_ORIGIN_LOCAL: u8 = 1;
/// `SO_EE_ORIGIN_ICMP` (`include/uapi/linux/errqueue.h`).
pub(crate) const SO_EE_ORIGIN_ICMP: u8 = 2;

/// `SO_EE_ORIGIN_ICMP6`.
pub(crate) const SO_EE_ORIGIN_ICMP6: u8 = 3;

/// [`ExtSockError`] of an AF_INET6 datagram socket: an ICMPv6 error
/// (`ipv6_icmp_error`) or a local one (`ipv6_local_error`).
#[derive(Clone, Debug)]
pub(crate) struct ExtSockError6 {
    pub errno: u32,
    /// [`SO_EE_ORIGIN_LOCAL`] or [`SO_EE_ORIGIN_ICMP6`].
    pub origin: u8,
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// `ee_info`: the ICMPv6 header's second word.
    pub info: u32,
    /// Who sent the error.
    pub offender_ip: [u8; 16],
    /// `msg_name`: where the errored datagram went.
    pub name_ip: [u8; 16],
    pub name_port: u16,
    /// What the error quotes of the datagram's payload.
    pub payload: Vec<u8>,
    /// As [`ExtSockError::data`].
    pub data: [u8; 4],
    /// How the ICMPv6 error arrived. Its device is the scope of a link-local address.
    pub rx: narf_net::icmp_err::ErrorRx<[u8; 16]>,
    pub headers: narf_net::rx_headers::RxHeaders,
}

impl ExtSockError6 {
    /// `ipv6_iface_scope_id`.
    pub(crate) fn scope_of(&self, addr: &[u8; 16]) -> u32 {
        if addr[0] == 0xfe && addr[1] & 0xc0 == 0x80 {
            self.rx.ifindex
        } else {
            0
        }
    }

    /// The `IPV6_RECVERR` control message: `struct sock_extended_err`, then the
    /// offender's `sockaddr_in6` (`ipv6_recv_error`).
    /// A local error has none.
    pub(crate) fn cmsg(&self) -> (i32, i32, Vec<u8>) {
        const SOL_IPV6: i32 = 41;
        let mut data = Vec::with_capacity(44);
        data.extend_from_slice(&self.errno.to_ne_bytes());
        data.extend_from_slice(&[self.origin, self.icmp_type, self.icmp_code, 0]);
        data.extend_from_slice(&self.info.to_ne_bytes());
        data.extend_from_slice(&self.data);
        if self.origin == SO_EE_ORIGIN_LOCAL {
            data.resize(44, 0);
            return (SOL_IPV6, IPV6_RECVERR as i32, data);
        }
        data.extend_from_slice(&AF_INET6.to_ne_bytes());
        data.extend_from_slice(&[0; 6]); // sin6_port, sin6_flowinfo
        data.extend_from_slice(&self.offender_ip);
        data.extend_from_slice(&self.scope_of(&self.offender_ip).to_ne_bytes());
        (SOL_IPV6, IPV6_RECVERR as i32, data)
    }
}

// ── SocketFile (FileOps impl, lives in fd table) ────────────────

pub struct SocketFile {
    pub domain: u16,
    pub kind: u32,
    /// IPPROTO_* recorded at socket() time; surfaced via SO_PROTOCOL.
    pub protocol: u32,
    /// This socket's sockfs inode. Linux `sock_alloc` gives every socket
    /// (each end of a socketpair, each accepted connection) its own
    /// `new_inode_pseudo(sock_mnt->mnt_sb)` numbered by `get_next_ino`.
    inode: narf_filesystem::inode_id::InodeId,
    /// `sk->sk_uid`: the creator's fsuid (Linux `sock_init_data` →
    /// `current_fsuid()`). The uid column of `/proc/net/{tcp,udp}*`.
    sk_uid: u32,
    /// `sk->sk_uid` of the end of a connection within the host that a listener
    /// accepts: the listener's, and then the fsuid of who accepts it
    /// (`sock_graft`). `u32::MAX`, which is no uid, for any other socket.
    child_uid: AtomicU32,
    /// `sk->sk_memcg`: the memory cgroup of the task that made or accepted the
    /// socket, to which its buffers are charged. Only TCP and UDP have it.
    memcg: IrqSafeSpinLock<SockMemcg>,
    /// `sk->sk_cgrp_data`, see [`sk_cgroup`]: the id of the cgroup.
    sk_cgroup: AtomicU64,
    /// The cgroup itself, which is not gone while the socket is there.
    #[cfg(feature = "cgroup")]
    cgroup: IrqSafeSpinLock<SockCgroup>,
    /// `tp->mss_cache` of the last connection that connect(AF_UNSPEC) ended, 0 for none.
    mss_cache: AtomicU32,
    /// The socket itself, see [`Self::memory`].
    own_memory: IrqSafeSpinLock<narf_memory::KernelCharge>,
    /// The Landlock domain that the socket was made in
    /// (`sock->file->f_cred`).
    landlock: Option<Arc<crate::landlock::Domain>>,
    /// Back-reference to this socket's own Arc (set by `TcbArc::new_cyclic` in
    /// `new`). `FileOps::read`/`write` only receive `&self`, but the
    /// per-family dispatchers need `&TcbArc<Self>` (bind registration holds
    /// `Weak` owners); upgrading this bridges read(2)/write(2) onto the same
    /// dispatch path as recv(2)/send(2).
    self_weak: TcbWeak<SocketFile>,
    /// Its place among the sockets on its port, and its SO_REUSEPORT group.
    in_chain: reuseport::InChain,
    /// The end of a connection within the host that waits in the accept queue
    /// has no file inode visible until accept.
    pending_accept: AtomicBool,
    /// unix_dgram_connect marks both endpoints established, even when only
    /// one of them has an outgoing peer. A self-connect needs no second lock.
    unix_dgram_established: AtomicBool,
    /// Taken before [`Self::options`], never with it held.
    state: IrqSafeSpinLock<SocketState>,
    /// Per-socket option storage. Setsockopt writes here; getsockopt
    /// reads. Values that affect packet shape (TCP_NODELAY,
    /// SO_BROADCAST) push down into the kernel TCP/UDP stack when
    /// the socket actually wires up; the rest are passive storage.
    options: IrqSafeSpinLock<SockOptions>,
    /// What calls being served take of `sk_omem_alloc` (`socket/optmem.rs`).
    optmem_in_calls: core::sync::atomic::AtomicUsize,
    /// O_NONBLOCK — flipped by sys_fcntl(F_SETFL). recv/send/accept/
    /// connect short-circuit to WouldBlock instead of yielding.
    nonblock: AtomicBool,
    /// `sock->state == SS_CONNECTING`: a kernel-TCP `connect(2)` started the
    /// handshake and no `connect(2)` has observed its outcome yet.
    inet_connecting: AtomicBool,
    /// What a blocking `connect(2)` parked on the handshake returns if
    /// `SO_SNDTIMEO` runs out: EINPROGRESS for the call that started the
    /// connect, EALREADY for one that joined it (`__inet_stream_connect`
    /// keeps the err of its state switch). Kept across the re-executions.
    connect_timeo_errno: core::sync::atomic::AtomicI32,
    /// The connection within the host whose listener has no room yet
    /// (`socket/syn_wait.rs`).
    syn_wait: IrqSafeSpinLock<Option<inet_listen::Arriving>>,
    /// Pending async error. connect/send/recv set on failure;
    /// getsockopt(SO_ERROR) consumes (returns + clears) it.
    pending_error: IrqSafeSpinLock<Option<SockError>>,
    /// `sk_error_queue`: ICMP errors queued for `recvmsg(MSG_ERRQUEUE)` when
    /// IP_RECVERR is set, filled by the net-layer ICMP hook, and the
    /// `SO_TIMESTAMPING` reports (`sock_queue_err_skb`); drained by the
    /// errqueue recv path. QUIC reads the ICMP errors for PMTU discovery.
    inet_err_queue: IrqSafeSpinLock<TcbQueue<ErrQueueEntry>>,
    /// Per-recv handoff of the dequeued entry from the errqueue recv to the
    /// `recvmsg` cmsg builder (keyed by task, like the RX ancillary stash).
    inet_err_ancillary: IrqSafeSpinLock<BTreeMap<u64, ErrQueueEntry>>,
    /// The bytes of the queued timestamp reports, charged against
    /// `SO_RCVBUF` (`sock_queue_err_skb`'s `sk_rmem_alloc`).
    err_rmem: core::sync::atomic::AtomicUsize,
    /// `SO_TIMESTAMPING`: `sk_tsflags`, `sk_tskey`, `SOCK_TSTAMP_NEW`.
    _err_sink: narf_lib::tcb_arena::TcbArc<tstamp::SocketErrSink>,
    tstamp: Arc<narf_net::sock_tstamp::SockTstamp>,
    /// Per-task `SO_TIMESTAMPING` / `SCM_TS_OPT_ID` sendmsg control
    /// messages (`__sock_cmsg_send`).
    send_tscmsg: IrqSafeSpinLock<BTreeMap<u64, SendTsCmsg>>,
    /// Bytes a loopback stream end has written: its `write_seq` for
    /// `SOF_TIMESTAMPING_OPT_ID` (initial sequence 0).
    loopback_tx_seq: AtomicU32,
    /// What a socket that accepted a connection within the host knows of its packets.
    packets_within_host: IrqSafeSpinLock<Option<narf_net::tcp::pkt_options::Packets>>,
    /// Per-task `tcp_recv_timestamp` control messages of the read in flight.
    tcp_rx_tstamp: IrqSafeSpinLock<BTreeMap<u64, Vec<narf_net::sock_tstamp::Cmsg>>>,
    /// The socket asks for receive timestamps (`SO_TIMESTAMP*`, or
    /// `SO_TIMESTAMPING` reporting / receive flags): a kernel TCP connection
    /// keeps its segments' stamps only then.
    rx_tstamp_wanted: AtomicBool,
    /// `inet->inet_id`: the IP ID counter a connected AF_INET datagram
    /// socket's packets take (`ip_select_ident_segs`); seeded randomly at
    /// connect (`__ip4_datagram_connect`).
    pub(crate) inet_id: core::sync::atomic::AtomicU16,
    /// Per-send handoff of the `SOL_IP` and `SOL_IPV6` control messages from
    /// the `sendmsg` cmsg parser to the datagram send path (keyed by task).
    send_ip_cmsg: IrqSafeSpinLock<BTreeMap<u64, SendIpCmsg>>,
    /// Per-task `SOL_UDP` sendmsg cmsg outcome (`udp_cmsg_send`): the GSO
    /// size a `UDP_SEGMENT` record sets, or its -EINVAL.
    send_udp_gso: IrqSafeSpinLock<BTreeMap<u64, Result<u16, i64>>>,
    /// Per-task `SCM_TXTIME` hardware launch time (`u64` nanoseconds).
    send_txtime: IrqSafeSpinLock<BTreeMap<u64, u64>>,
    /// This task's in-flight `sendmsg` `SO_PRIORITY` cmsg.
    send_priority: IrqSafeSpinLock<BTreeMap<u64, u32>>,
    /// `sk_shutdown`: `RCV_SHUTDOWN` / `SEND_SHUTDOWN` bits set by
    /// shutdown(2) on every family (#4193) — recorded before the state
    /// error is returned where Linux does (fresh/bound TCP is ENOTCONN
    /// yet gains the bits), never cleared by a later `listen()`, and
    /// folded into poll bits for Fresh/bound/listener states.
    sk_shutdown: AtomicU8,
    /// `sk->sk_rxhash` of a connected AF_INET / AF_INET6 datagram socket:
    /// the hash of the last datagram it queued (`sock_rps_save_rxhash`),
    /// which `recvmsg` records for RFS (`sock_rps_record_flow`).
    sk_rxhash: core::sync::atomic::AtomicU32,
    /// Network-namespace id this socket belongs to (0 = host/default
    /// netns). Stamped by `sys_socket` from the creator's net-ns at
    /// socket() time. Keys AF_INET bind tables and selects namespace-scoped
    /// netlink, routing, interface, and netfilter views.
    net_ns_id: core::sync::atomic::AtomicU64,
    /// `SOCK_DGRAM` state with `IPPROTO_ICMP` or `IPPROTO_ICMPV6`. It is deliberately
    /// separate from the UDP endpoint state: ICMP echo identifiers are not
    /// UDP ports, and the packet/RX queues live in `narf_net::icmp_sock`.
    ping: IrqSafeSpinLock<ping::PingState>,
    /// Filesystem identity of this socket's bound pathname, if any.  Keep it
    /// with the endpoint so close/listen unregister the same inode even if an
    /// fd crossed into a different mount namespace.
    bound_unix_path: IrqSafeSpinLock<Option<UnixPathKey>>,
    /// Kernel services that use the socket, whether a descriptor is left or
    /// not (`narf_filesystem::stream_socket`).
    keepers: core::sync::atomic::AtomicUsize,
    /// The inode that `bound_unix_path` names (`u->path`). For as long as this
    /// socket has it, no other inode gets that key.
    bound_unix_node: IrqSafeSpinLock<Option<InodeHold>>,
    /// Filesystem identity captured by a connected pathname datagram socket.
    /// `connect(2)` resolves its peer once; subsequent `send(2)` calls do not
    /// re-resolve it in whichever namespace happens to own a passed fd.
    connected_unix_path: IrqSafeSpinLock<Option<UnixPathKey>>,
    /// Name of the connected AF_UNIX stream/seqpacket peer, captured at
    /// connect() (the listener's address on the client end, the client's
    /// bound address — if any — on the accepted end). `getpeername` and
    /// accept()'s address report it; `None` is an unnamed peer (socketpair,
    /// or a client that never bound), reported as family-only.
    peer_unix_addr: IrqSafeSpinLock<Option<UnixAddr>>,
    #[cfg(feature = "container")]
    net_namespace: IrqSafeSpinLock<Option<Arc<crate::namespaces::NetNamespace>>>,
    /// Credentials of the process that owns this socket end. Stamped by
    /// `sys_socket`/`sys_socketpair` at creation; surfaced to the peer via
    /// `SO_PEERCRED` and to a `SO_PASSCRED` recvmsg via `SCM_CREDENTIALS`.
    local_cred: IrqSafeSpinLock<Ucred>,
    /// Credentials of the connected peer. Filled in at connect()/accept()
    /// time (each end copies the other's `local_cred`). Read by
    /// `getsockopt(SO_PEERCRED)`.
    peer_cred: IrqSafeSpinLock<Ucred>,
    /// Supplementary groups owned by this endpoint and captured from its peer.
    /// Values are host-absolute gids; getsockopt translates them into the
    /// reader's user namespace.
    local_groups: IrqSafeSpinLock<Vec<u32>>,
    peer_groups: IrqSafeSpinLock<Vec<u32>>,
    /// `SO_PASSCRED` — recvmsg attaches an `SCM_CREDENTIALS` cmsg when set.
    passcred: AtomicBool,
    /// Ancillary data of the connectionless AF_UNIX datagram most recently
    /// dequeued BY EACH RECEIVING TASK, keyed by that task.
    ///
    /// Datagram ancillary data belongs to the RECORD that carried it, not to
    /// the socket, and dequeue is not atomic with extraction: `dispatch_op
    /// (Recv)` pops the packet and stashes its credentials here, and the
    /// recvmsg syscall reads them back only after copying the payload out to
    /// userspace. Socket-global slots therefore lose the association the
    /// moment a SECOND receiver dequeues inside that window — the first
    /// receiver goes on to report the second sender's identity.
    ///
    /// `systemd-udevd` is precisely that topology: many workers sending to
    /// one manager, which identifies the sender purely from SCM_CREDENTIALS
    /// (`hashmap_get(manager->workers, &sender)`). Attributing a worker's
    /// `INOTIFY_WATCH_REMOVE=1` to a different, idle worker makes the manager
    /// fail `assert(worker->event)` and abort.
    ///
    /// ORDER MATTERS for consumers: `unix_take_recv_fds` takes the rights and
    /// leaves the entry; `recvmsg_cred` REMOVES it. Take the fds first, or
    /// they are dropped with the entry. A plain `read(2)` wants neither and
    /// calls `recvmsg_cred` after dropping any rights.
    dgram_recv_ancillary: IrqSafeSpinLock<BTreeMap<u64, DgramRecvAncillary>>,
    inet6_recv_ancillary: IrqSafeSpinLock<BTreeMap<u64, Inet6RecvAncillary>>,
    /// The IPv4 receive info of the datagram each task last received, for
    /// its recvmsg's control messages. Keyed like `inet6_recv_ancillary`.
    inet4_recv_ancillary: IrqSafeSpinLock<BTreeMap<u64, Inet4RxInfo>>,
    /// AF_PACKET ancillary state belongs to the dequeued frame and is keyed
    /// by receiver task for the same reason as datagram credentials above.
    packet_recv_ancillary: IrqSafeSpinLock<BTreeMap<u64, packet::PacketRecvAncillary>>,
    /// Durable per-fd readiness cell for a connectionless datagram inbox
    /// (AF_UNIX/AF_INET SOCK_DGRAM). The inbox lives INSIDE the `state` enum
    /// behind the lock, so — unlike a `RingBuf` Arc — the cell can't be a field
    /// of the queue; it lives here on the `SocketFile` and `arm_readiness`
    /// serves it. POLL_IN when the inbox is non-empty, POLL_OUT always (a dgram
    /// socket is always sendable). A send that enqueues sets POLL_IN (targeted
    /// wake of the parked reader); a recv that drains to empty clears it. A send
    /// also `notify`s POLL_IN so a same-level refill (drain→refill before epoll
    /// observes empty) is still an epoll ready-list edge.
    dgram_readiness: narf_lib::readiness::Readiness,
    /// `sk->sk_drops` of a UDP or a raw socket.
    sk_drops: AtomicU32,
    /// Room to send, of a datagram AF_UNIX or an AF_NETLINK socket: what it
    /// sent and nobody received yet, and the cell that a send without room
    /// waits on. `POLL_OUT` is that cell's, not `dgram_readiness`'s.
    send_room: Option<Arc<send_room::SendRoom>>,
    /// `sk_max_ack_backlog` of an AF_UNIX datagram socket.
    dgram_backlog: u32,
    /// Durable per-fd readiness cell for a listener's pending accept queue.
    /// POLL_IN when a connection is pending (accept won't block). A `connect`
    /// that enqueues a pending server end sets it; an `accept` that drains to
    /// empty clears it. A `connect` also `notify`s POLL_IN so a same-level accept
    /// refill is still an epoll ready-list edge.
    listener_readiness: Arc<narf_lib::readiness::Readiness>,
    /// `unix-latency-trace` only: tid that called `listen()` on this socket.
    /// The starved-accept sweep runs inside the watchdog's timer trap, where
    /// walking every task's fd table to find the acceptor would take the fd
    /// lock the interrupted CPU may already hold. Recording the acceptor at
    /// listen() time makes the sweep a pure read.
    #[cfg(feature = "unix-latency-trace")]
    listen_owner_tid: AtomicU64,
    /// `unix-latency-trace`: the fd `listen()` was called on, recorded by
    /// `sys_socket_listen` (the dispatch layer below does not see it).
    /// Compared against the acceptor's recorded poll fd set.
    #[cfg(feature = "unix-latency-trace")]
    listen_owner_fd: AtomicU32,
    /// Durable per-fd readiness cell for an AF_NETLINK reply/monitor queue
    /// (Route/Generic/SockDiag/Netfilter/Audit). Like `dgram_readiness`, the
    /// queue lives inside the `state` enum behind the lock, so the cell lives
    /// here and `arm_readiness` serves it. POLL_IN when the queue is non-empty,
    /// POLL_OUT always. Each enqueue `notify`s POLL_IN so a same-level refill —
    /// a monitor draining one message between EPOLLET scans, then a new message
    /// arriving while the mask stays POLL_IN — is still an epoll ready-list edge
    /// (the Linux wait-queue wakeup; this replaced the old per-queue token).
    netlink_readiness: narf_lib::readiness::Readiness,
    /// AF_NETLINK local and connected peer addresses. Port ID zero means
    /// unbound; an explicit bind with nl_pid=0 allocates a unique ID.
    netlink_portid: AtomicU32,
    native_source: IrqSafeSpinLock<narf_net::native_emission::ProviderLifetime>,
    netlink_groups: AtomicU32,
    /// Full Linux multicast group-number membership. `sockaddr_nl.nl_groups`
    /// mirrors groups 1..=32; SOL_NETLINK can address higher group numbers.
    netlink_memberships: IrqSafeSpinLock<BTreeSet<u32>>,
    /// `nlk->ngroups`: the highest group the socket can be a member of
    /// ([`Self::netlink_realloc_groups`]); 0 before it asks for one.
    netlink_ngroups: AtomicU32,
    netlink_peer_portid: AtomicU32,
    /// `sk->sk_state == NETLINK_CONNECTED`: only the peer may send to it.
    netlink_connected: AtomicBool,
    netlink_peer_groups: AtomicU32,
    netlink_pktinfo: AtomicBool,
    netlink_broadcast_error: AtomicBool,
    netlink_no_enobufs: AtomicBool,
    netlink_cap_ack: AtomicBool,
    netlink_ext_ack: AtomicBool,
    netlink_strict_check: AtomicBool,
    /// `NETLINK_F_LISTEN_ALL_NSID`.
    netlink_listen_all_nsid: AtomicBool,
    /// Multicast group, and namespace, associated with each kernel-originated
    /// queued datagram, and what it is charged. Kept parallel to the
    /// protocol-specific reply queue so NETLINK_PKTINFO can report the group of
    /// the datagram actually read.
    netlink_reply_groups: IrqSafeSpinLock<TcbQueue<(netlink_nsid::Origin, usize)>>,
    /// Numeric multicast group for the record each task most recently
    /// dequeued. recvmsg consumes its own entry when constructing pktinfo.
    netlink_recv_groups: IrqSafeSpinLock<BTreeMap<u64, u32>>,
    /// The same for the namespace that a message is from
    /// (`NETLINK_LISTEN_ALL_NSID`).
    netlink_recv_nsids: IrqSafeSpinLock<BTreeMap<u64, i32>>,
    /// Send-time credentials for a userspace-originated netlink datagram,
    /// held between dequeue and recvmsg ancillary construction. Kernel
    /// replies/notifications deliberately have no entry and therefore use
    /// the kernel credential after the receive path clears any stale value.
    /// Keyed by receiving task for the same dequeue/interleaving reason as
    /// `dgram_recv_ancillary`.
    netlink_user_recv_creds: IrqSafeSpinLock<BTreeMap<u64, Ucred>>,
    /// Explicitly delegated NARF network-control authority. Never inferred
    /// from uid or Linux ambient capability bits.
    netlink_admin: IrqSafeSpinLock<Option<narf_net::AdminHandle>>,
    /// Explicit fresh control-child grants from this exact socket's
    /// authorized create operation; never a namespace/port-id registry.
    netlink_controls: IrqSafeSpinLock<Vec<narf_net::AdminHandle>>,
    /// The opener held CAP_NET_ADMIN over this socket's network namespace when
    /// it created the socket — the `file_ns_capable(file, ...)` half of Linux
    /// `netlink_net_capable`, which judges the socket's `f_cred`, not only the
    /// task sending on it.
    opener_net_admin: AtomicBool,
    /// The opener held CAP_NET_ADMIN in the initial user namespace — the
    /// `file_ns_capable(file, &init_user_ns, ...)` half of Linux
    /// `netlink_capable`, which generic netlink's `GENL_ADMIN_PERM` ops use.
    opener_init_net_admin: AtomicBool,
    /// The same for CAP_SYS_ADMIN, which some generic netlink families ask
    /// for (`netlink_capable(skb, CAP_SYS_ADMIN)`).
    opener_init_sys_admin: AtomicBool,
    /// The opener's credential, for `file_ns_capable` over the network
    /// namespaces that a request names.
    #[cfg(feature = "container")]
    opener_cred: IrqSafeSpinLock<crate::handlers::CapCred>,
    /// Authority over the namespace's netfilter that a launcher handed to this
    /// socket. Without it, CAP_NET_ADMIN decides for each request.
    netfilter_admin: IrqSafeSpinLock<Option<narf_net::netfilter::NetfilterAdminHandle>>,
    /// Userspace-to-userspace unicast datagrams, independent of each
    /// protocol's kernel reply queue so sender port IDs remain attributable.
    netlink_user_inbox: IrqSafeSpinLock<TcbQueue<NetlinkUserPacket>>,
    /// `sk_rmem_alloc` of an AF_NETLINK socket: the charges of all that waits
    /// to be received, in `netlink_user_inbox` and in the kernel's queue.
    netlink_rmem: core::sync::atomic::AtomicUsize,
    /// `NETLINK_S_CONGESTED`: messages were lost, and what was queued before
    /// them has not all been read.
    netlink_congested: AtomicBool,
    /// The largest buffer that a receive had (`nlk->max_recvmsg_len`), which
    /// says how large the datagrams of a dump are.
    netlink_max_recv: core::sync::atomic::AtomicUsize,
    /// The dump that this socket reads (`nlk->cb`).
    netlink_dump: IrqSafeSpinLock<netlink_queue::RunningDump>,
    /// Sockets whose unicast to this one waits for room (`nlk->wait`).
    netlink_send_waiters: IrqSafeSpinLock<send_room::SendWaiters>,
    /// Membership in the KERNEL uevent multicast group (group 1) for a
    /// `NETLINK_KOBJECT_UEVENT` socket. False until a `bind` whose
    /// `sockaddr_nl.nl_groups` has bit 0 set, or `NETLINK_ADD_MEMBERSHIP` for
    /// group 1.
    ///
    /// Linux ref: `net/netlink/af_netlink.c` — `netlink_bind` is what
    /// establishes multicast membership, and kernel broadcast
    /// (`netlink_broadcast` → `do_one_broadcast`) walks `mc_list` and skips
    /// any socket that is not a member of the destination group. So an
    /// unbound socket, or one bound with `nl_groups == 0`, receives no
    /// kernel uevents at all.
    ///
    /// This matters because groups=0 is a shape udev uses ON PURPOSE:
    /// `systemd-udevd` builds each worker's device monitor with
    /// `device_monitor_new_full(&worker_monitor, MONITOR_GROUP_NONE, -1)`,
    /// meaning "deliver me only the manager's unicast hand-offs". NARF used
    /// to attach the kernel uevent ring to every proto-15 socket, so every
    /// worker also replayed the boot coldplug set — SEQNUM=2 was processed
    /// seven times by workers forked once each, and a worker re-processing a
    /// device-node device answers with `INOTIFY_WATCH_REMOVE=1` for an event
    /// the manager never assigned it, tripping `assert(worker->event)` in
    /// `udev-manager.c:1199` and aborting the daemon.
    ///
    /// The ring READER is still created at `socket()` time, unchanged — the
    /// cursor position, and the boot-coldplug-replay decision that depends
    /// on the opening task's comm, must stay exactly as they were, because
    /// the replay window is chosen relative to socket creation and a
    /// bind-time reader would start at the wrong place. Only DELIVERY is
    /// gated, at the same read-side points Linux gates multicast:
    /// `recv`, poll readiness, the edge-trigger token, and `SIOCINQ`.
    ///
    /// Deliberately NOT gated: `netlink_user_inbox`. Manager unicasts and
    /// group-2 (`MONITOR_GROUP_UDEV`) user broadcasts are membership-checked
    /// separately in `broadcast_netlink_user`, and must keep flowing to a
    /// groups=0 socket — receiving those is the entire purpose of a worker
    /// monitor.
    netlink_uevent_subscribed: AtomicBool,
    /// Durable readiness cell for a NETLINK_KOBJECT_UEVENT monitor. The uevent
    /// source is a SHARED broadcast (every subscriber sees every event), so the
    /// cell is an `Arc` registered in `UEVENT_READINESS_SUBS` at subscribe time;
    /// `uevent_wake_hook` sets POLL_IN on every registered cell when a uevent is
    /// emitted, waking ONLY the parked monitors — not the whole io-waiter herd
    /// the old `notify(0)` kicked (an SMP IPI storm on a busy desktop).
    /// poll_readiness reconciles it against `subscribed && reader.has_pending()`.
    /// notify(0) stays belt-and-suspenders during the migration.
    uevent_readiness: Arc<narf_lib::readiness::Readiness>,
    /// The `tls` upper-layer protocol (`TCP_ULP`), see `socket/ktls.rs`.
    ktls: ktls::KtlsSlot,
    /// The psock of a socket some sockmap or sockhash holds, see
    /// `socket/sockmap.rs`.
    psock: sockmap::PsockSlot,
}

static NETLINK_SOCKETS: IrqSafeSpinLock<TcbChunks<TcbWeak<SocketFile>>> =
    IrqSafeSpinLock::new(TcbChunks::new());
/// Open `AF_BLUETOOTH` sockets, tracked weakly so the mgmt/HCI event sink can
/// fan asynchronous events (INDEX_ADDED, …) out to subscribed channels.
static BLUETOOTH_SOCKETS: IrqSafeSpinLock<TcbChunks<TcbWeak<SocketFile>>> =
    IrqSafeSpinLock::new(TcbChunks::new());

/// The open sockets in `list`. Room for them is allocated with its lock free,
/// and the caller lets go of them without it: a reference may turn out to be the
/// last one, and what closes with that socket may look at the list.
fn live_sockets(list: &IrqSafeSpinLock<TcbChunks<TcbWeak<SocketFile>>>) -> Vec<TcbArc<SocketFile>> {
    list.lock().retain(|weak| weak.strong_count() != 0);
    narf_lib::sync::snapshot_pre_reserved(
        || list.lock(),
        |sockets| sockets.len(),
        |sockets, live| live.extend(sockets.iter().filter_map(TcbWeak::upgrade)),
    )
}

/// Faithful per-socket storage for set/getsockopt values. Defaults
/// match Linux's documented defaults. Fields that affect packet
/// shape get pushed down to the kernel stack when wired; the rest
/// are passive storage faithful to setsockopt round-trips.
#[derive(Clone, Debug)]
pub struct SockOptions {
    pub reuseaddr: bool,
    pub reuseport: bool,
    pub keepalive: bool,
    pub broadcast: bool,
    pub linger_on: bool,
    pub linger_sec: u32,
    pub rcvbuf: u32,
    pub sndbuf: u32,
    /// The resolved `sk_bound_dev_if`. Linux stores the INDEX, not the
    /// name, and resolves it back for getsockopt — an index survives a
    /// rename, which a stored string would not.
    pub bindtodevice_index: u32,
    /// Linux's SOCK_RCVTSTAMP / SOCK_RCVTSTAMPNS state. The four
    /// SO_TIMESTAMP{,NS}_{OLD,NEW} names select the same Linux state bits;
    /// disabling any variant clears receive timestamping. SOCK_TSTAMP_NEW,
    /// which `SO_TIMESTAMPING_NEW` shares, is in the socket's
    /// `narf_net::sock_tstamp::SockTstamp`.
    pub timestamp_enabled: bool,
    pub timestamp_ns: bool,
    /// Validated Linux classic-BPF image supplied through SO_ATTACH_FILTER.
    /// Synthetic uevent delivery is already kernel-source/group restricted;
    /// retaining the image preserves attachment lifetime and rejects malformed
    /// programs instead of silently accepting arbitrary data.
    pub classic_filter: Option<Arc<narf_net::cbpf::Program>>,
    /// The `BPF_PROG_TYPE_SOCKET_FILTER` program `SO_ATTACH_BPF` attached.
    /// `sk->sk_filter` is one slot: attaching either kind replaces the other.
    pub bpf_filter: Option<Arc<narf_bpf::prog::BpfProg>>,
    // TCP
    pub tcp_nodelay: bool,
    /// `tp->keepalive_time`, `tp->keepalive_intvl` and `tp->keepalive_probes`; 0
    /// takes the sysctl, here and in the others that say so.
    pub tcp_keepidle: u32,
    pub tcp_keepintvl: u32,
    pub tcp_keepcnt: u32,
    /// `icsk_syn_retries`; 0 takes `net.ipv4.tcp_syn_retries`.
    pub tcp_syncnt: u32,
    /// `TCP_RTO_MAX_MS` / `TCP_RTO_MIN_US`; 0 takes the sysctl.
    pub tcp_rto_max_ms: u32,
    pub tcp_rto_min_us: u32,
    /// `tp->linger2`; 0 takes `net.ipv4.tcp_fin_timeout`.
    pub tcp_linger2: i32,
    pub tcp_defer_accept: u32,
    pub tcp_window_clamp: u32,
    pub tcp_thin_linear_timeouts: bool,
    pub tcp_user_timeout: u32,
    /// `rx_opt.user_mss`: 0 for what the way takes.
    pub tcp_maxseg: u32,
    pub tcp_cork: bool,
    pub tcp_quickack: bool,
    pub tcp_congestion: String,
    pub tcp_fastopen_no_cookie: bool,
    /// `tp->notsent_lowat`; 0 takes `net.ipv4.tcp_notsent_lowat`.
    pub tcp_notsent_lowat: u32,
    pub tcp_inq: bool,
    pub tcp_tx_delay: u32,
    pub ipv6_v6only: bool,
    pub ipv6_unicast_hops: i32,
    pub ipv6_mtu_discover: u32,
    pub ipv6_mtu: u32,
    pub ipv6_mtu_set: bool,
    pub ipv6_recverr: bool,
    pub ipv6_recvpktinfo: bool,
    pub ipv6_recvhoplimit: bool,
    pub ipv6_dontfrag: bool,
    // IP
    /// `inet->uc_ttl`: `None` takes `net.ipv4.ip_default_ttl`, see [`Self::ttl`].
    pub ip_ttl: Option<u8>,
    pub ip_tos: u32,
    pub ip_pktinfo: bool,
    pub ip_recvttl: bool,
    pub ip_multicast_ttl: u32,
    /// IP_FREEBIND (and IPV6_FREEBIND, the same inet bit): permit binding
    /// an address no local interface owns (`inet_addr_valid_or_nonlocal`).
    pub ip_freebind: bool,
    /// Options owned by `socket/sockopt.rs`.
    pub ext: SockOptExt,
}

impl SockOptions {
    /// Those of a new socket (`sock_init_data`, `inet6_create`,
    /// `tcp_init_sock`, `mptcp_init_sock`), in namespace `net_ns_id`.
    fn of_new_socket(domain: u16, kind: u32, protocol: u32, net_ns_id: u64) -> Self {
        use narf_net::ip_sysctl;
        let ping = kind == SOCK_DGRAM
            && matches!(
                (domain, protocol),
                (AF_INET, IPPROTO_ICMP) | (AF_INET6, IPPROTO_ICMPV6)
            );
        let (sndbuf, rcvbuf) = narf_filesystem::procfs::sys_net::socket_buffer_defaults();
        let mut options = Self {
            sndbuf,
            rcvbuf,
            // `inet6_create`, `ping_init_sock`.
            ipv6_v6only: domain == AF_INET6
                && (ping || ip_sysctl::get(net_ns_id, ip_sysctl::Key::BindV6Only) != 0),
            // `INET_PROTOSW_REUSE`.
            reuseaddr: ping || matches!(domain, AF_INET | AF_INET6) && kind == SOCK_RAW,
            // `inet_create`, `inet6_create`.
            ext: SockOptExt {
                ip_pmtudisc: match ip_sysctl::get(net_ns_id, ip_sysctl::Key::NoPmtuDisc) {
                    0 => narf_net::ip_output::IP_PMTUDISC_WANT,
                    _ => narf_net::ip_output::IP_PMTUDISC_DONT,
                },
                ..Default::default()
            },
            ..Self::default()
        };
        if has_tcp_options(domain, kind, protocol) {
            options.take_tcp_sysctls(&narf_lib::sysctl::tcp::of(net_ns_id));
        }
        options
    }

    /// `inet_create`, `tcp_init_sock`: the buffers, the congestion control and
    /// `SO_TXREHASH` of a socket that is made in the namespace of `sysctls`.
    fn take_tcp_sysctls(&mut self, sysctls: &narf_lib::sysctl::tcp::Tunables) {
        self.sndbuf = sysctls.wmem[1].unsigned();
        self.rcvbuf = sysctls.rmem[1].unsigned();
        self.tcp_congestion = String::from(sysctls.congestion_control_name());
        self.ext.txrehash = sysctls.txrehash.get() as u8;
    }

    /// `ip_select_ttl`: the TTL of a packet over IPv4 to one host, of a socket of
    /// namespace `net_ns_id`.
    fn ttl(&self, net_ns_id: u64) -> u8 {
        self.ip_ttl
            .unwrap_or_else(|| narf_net::ip_sysctl::default_ttl(net_ns_id))
    }

    /// What a TCP connection or listener with these puts into IP headers.
    fn ip_fields(&self) -> narf_net::tcp::ip_fields::IpFields {
        narf_net::tcp::ip_fields::IpFields {
            ttl: self.ip_ttl,
            tos: self.ip_tos as u8,
            min_ttl: self.ext.ip_minttl as u8,
            pmtudisc: self.ext.ip_pmtudisc,
            hop_limit: u8::try_from(self.ipv6_unicast_hops).ok(),
            tclass: self.ext.ipv6_tclass as u8,
            min_hop_limit: self.ext.ipv6_minhopcount as u8,
            label: flow_label::of_connection(self),
            txrehash: self.ext.txrehash == 1,
            recverr: self.ext.ip_recverr,
            recverr6: self.ipv6_recverr,
            wanted: narf_net::tcp::pkt_options::Wanted {
                info: self.ipv6_recvpktinfo || self.ext.ipv6_2292pktinfo,
                hop_limit: self.ipv6_recvhoplimit || self.ext.ipv6_2292hoplimit,
                class: self.ext.ipv6_recvtclass,
                headers: self.ext.asked_headers(),
            },
        }
    }

    /// `opt_flen + opt_nflen` of `np->opt`: what the extension headers take of each packet.
    fn sticky_headers_len(&self) -> usize {
        let headers = self.ext.ipv6_headers.as_ref();
        headers.map_or(0, |headers| headers.len())
    }

    /// What a handshake within the host has of them.
    fn own_headers(&self) -> OwnHeaders {
        OwnHeaders {
            ip: self.ip_fields(),
            extension: self.ext.ipv6_headers.clone(),
        }
    }

    /// `sk_clone`, `inet_csk_clone_lock`: those that a socket has which this listener
    /// accepts. The cookie and the multicast groups stay with the listener.
    fn of_accepted(&self) -> Self {
        let mut options = self.clone();
        options.ext.cookie = 0;
        options.ext.forget_groups();
        options
    }

    fn sk_filter(&self) -> Option<narf_net::raw_sock::SkFilter> {
        use narf_net::raw_sock::SkFilter;
        match self.bpf_filter.as_ref() {
            Some(prog) => Some(SkFilter::Ebpf(prog.clone())),
            None => self.classic_filter.clone().map(SkFilter::Classic),
        }
    }
}

/// Whether such a socket is TCP or MPTCP, which start with the sysctls of TCP.
fn has_tcp_options(domain: u16, kind: u32, protocol: u32) -> bool {
    matches!(domain, AF_INET | AF_INET6) && kind == SOCK_STREAM && protocol != IPPROTO_SCTP
}

impl Default for SockOptions {
    fn default() -> Self {
        Self {
            reuseaddr: false,
            reuseport: false,
            keepalive: false,
            broadcast: false,
            linger_on: false,
            linger_sec: 0,
            rcvbuf: 212_992,
            sndbuf: 212_992,
            bindtodevice_index: 0,
            timestamp_enabled: false,
            timestamp_ns: false,
            classic_filter: None,
            bpf_filter: None,
            tcp_nodelay: false,
            tcp_keepidle: 0,
            tcp_keepintvl: 0,
            tcp_keepcnt: 0,
            tcp_syncnt: 0,
            tcp_rto_max_ms: 0,
            tcp_rto_min_us: 0,
            tcp_linger2: 0,
            tcp_defer_accept: 0,
            tcp_window_clamp: 0,
            tcp_thin_linear_timeouts: false,
            tcp_user_timeout: 0,
            tcp_maxseg: 0,
            tcp_cork: false,
            tcp_quickack: true,
            tcp_congestion: String::from("cubic"),
            tcp_fastopen_no_cookie: false,
            tcp_notsent_lowat: 0,
            tcp_inq: false,
            tcp_tx_delay: 0,
            ipv6_v6only: false,
            ipv6_unicast_hops: -1,
            ipv6_mtu_discover: 1,
            ipv6_mtu: 1280,
            ipv6_mtu_set: false,
            ipv6_recverr: false,
            ipv6_recvpktinfo: false,
            ipv6_recvhoplimit: false,
            ipv6_dontfrag: false,
            ip_ttl: None,
            ip_tos: 0,
            ip_pktinfo: false,
            ip_recvttl: false,
            ip_multicast_ttl: 1,
            ip_freebind: false,
            ext: SockOptExt::default(),
        }
    }
}

enum SocketState {
    /// Freshly-created, no bind/connect yet.
    Fresh,
    /// AF_VSOCK / SCTP / DCCP / MPTCP endpoint (#4092), backed by
    /// `narf_net::alt_proto`.
    AltProto { id: u32 },
    /// AF_UNIX socket with a local address but not listening or connected.
    UnixBound { addr: UnixAddr },
    /// AF_UNIX listening socket at the named address (pathname or abstract).
    UnixListener {
        addr: UnixAddr,
        /// Connections that have been initiated by `connect()` but
        /// haven't yet been picked up by `accept()`. The other
        /// half of each pair is given to the connecter.
        pending: TcbQueue<TcbArc<SocketFile>>,
        /// `sk_max_ack_backlog`: the `listen(2)` backlog clamped to
        /// `net.core.somaxconn` (#4094). The queue is full when
        /// `pending.len() > backlog` (Linux `unix_recvq_full`).
        backlog: u32,
        /// `sk_shutdown` bits (`RCV_SHUTDOWN`/`SEND_SHUTDOWN`) recorded by
        /// `shutdown()` on the listener. Linux keeps the socket in
        /// TCP_LISTEN: a receive shutdown refuses new connects and polls
        /// `IN|RDNORM|RDHUP` (plus `HUP` once both directions shut), but
        /// connections already queued stay acceptable.
        shutdown: u32,
    },
    /// AF_UNIX listening socket whose last descriptor closed:
    /// `unregister()` removed its name from the registry and retired
    /// it here, so an in-flight `connect()` that cloned the listener
    /// `Arc` before the close cannot enqueue into its now-unreachable
    /// pending queue — the enqueue-time state check refuses instead
    /// (issue #1103). The pending queue drops with the old state.
    /// (A unit variant: nothing reads a dead listener's address.)
    UnixListenerClosed,
    /// AF_UNIX connected endpoint. Two ring buffers — one for
    /// each direction — shared between this end and the peer.
    UnixConnected {
        /// Bytes the local end SENDS (peer reads).
        tx: Arc<RingBuf>,
        /// Bytes the local end RECEIVES (peer writes).
        rx: Arc<RingBuf>,
        /// Local address retained when a client binds before connect().
        local_addr: Option<UnixAddr>,
    },
    /// AF_INET SOCK_STREAM bound listener at (addr, port). The
    /// `pending` queue + `INET_LISTENERS` map serve loopback
    /// (127.0.0.1) connects in-process. When the bind address is NOT
    /// loopback (0.0.0.0 / a wired iface IP), `listen()` ALSO opens a
    /// listener in the kernel TCP-over-NIC stack and records its
    /// `listen_id` here, so `accept()` pulls off-box connections (whose
    /// SYNs arrive via `tcp_stack::rx_handler`) from the kernel
    /// accept-queue and wraps each as an `InetWired` endpoint.
    InetListener {
        addr: u32,
        port: u16,
        backlog: u32,
        pending: AcceptQueue,
        /// `Some(id)` once a kernel-stack listener is open (non-loopback
        /// binds); `None` for loopback-only listeners.
        listen_id: Option<u32>,
        /// TCP_LISTEN vs bound-only TCP_CLOSE: a merely-bound socket fails
        /// accept with EINVAL, may still connect, and reports SO_ACCEPTCONN 0.
        listening: bool,
    },
    /// AF_INET connected endpoint — same ring shape as UnixConnected.
    InetConnected {
        tx: Arc<RingBuf>,
        rx: Arc<RingBuf>,
        peer_addr: u32,
        peer_port: u16,
        /// `inet_rcv_saddr` / `inet_sport`: this end's own name, which
        /// `getsockname` reports and the other end sees as its peer.
        local_addr: u32,
        local_port: u16,
    },
    /// AF_INET SOCK_STREAM connection routed through the
    /// kernel-side TCP-over-NIC stack. `tcb_id` indexes
    /// `narf_net::tcp_stack::TCB_TABLE`. send/recv forward to the
    /// stack's helpers.
    InetWired {
        tcb_id: u32,
        peer_addr: u32,
        peer_port: u16,
    },
    /// AF_INET SOCK_DGRAM endpoint. UDP is connectionless: a single
    /// per-socket inbox holds (peer_addr, peer_port, payload)
    /// records pushed by other UDP sockets that sendto'd here.
    InetDgram {
        local_addr: u32,
        local_port: u16,
        inbox: TcbQueue<DgramPacket>,
        /// Optional connect()'d peer — when set, send() goes there
        /// without an explicit destination addr.
        peer: Option<(u32, u16)>,
        /// `SOCK_BINDADDR_LOCK`: bind() named a specific address, so a
        /// disconnect keeps it.
        addr_locked: bool,
        /// `SOCK_BINDPORT_LOCK`: bind() named a port, so a disconnect keeps
        /// it; an autobound port is released instead.
        port_locked: bool,
        /// What the queued datagrams are charged (`sk_rmem_alloc`).
        rmem: UdpRmem,
    },
    /// AF_INET6 SOCK_DGRAM endpoint. Native IPv6 bindings remain separate
    /// from IPv4; dual-stack wildcard arbitration is explicit rather than
    /// relying on address truncation or aliases.
    Inet6Dgram {
        local_addr: [u8; 16],
        local_port: u16,
        local_scope_id: u32,
        inbox: TcbQueue<DgramPacket6>,
        peer: Option<([u8; 16], u16, u32)>,
        /// `SOCK_BINDADDR_LOCK`: bind() named a specific address, so a
        /// disconnect keeps it.
        addr_locked: bool,
        port_locked: bool,
        rmem: UdpRmem,
    },
    /// AF_UNIX SOCK_DGRAM endpoint. Same shape as InetDgram but keyed by
    /// a unix address (pathname or abstract name).
    UnixDgram {
        addr: Option<UnixAddr>,
        inbox: TcbQueue<DgramPacket>,
        peer: Option<(UnixAddr, TcbWeak<SocketFile>)>,
        /// Senders that found `inbox` full.
        send_waiters: send_room::SendWaiters,
    },
    /// AF_INET6 SOCK_STREAM — same ring shape as InetConnected,
    /// addressed by 16-byte IPv6 addr instead of u32 IPv4.
    Inet6Listener {
        addr: [u8; 16],
        port: u16,
        backlog: u32,
        pending: AcceptQueue,
        listen_id: Option<u32>,
        /// TCP_LISTEN vs bound-only, as for `InetListener`.
        listening: bool,
    },
    Inet6Connected {
        tx: Arc<RingBuf>,
        rx: Arc<RingBuf>,
        peer_addr: [u8; 16],
        peer_port: u16,
        /// `sk_v6_rcv_saddr` / `inet_sport`, as for `InetConnected`.
        local_addr: [u8; 16],
        local_port: u16,
    },
    Inet6Wired {
        tcb_id: u32,
        peer_addr: [u8; 16],
        peer_port: u16,
    },
    /// AF_INET raw sockets queue full IPv4 datagrams received by local IP input.
    InetRaw {
        protocol: u32,
        local_addr: u32,
        peer: Option<(u32, u16)>,
        inbox: TcbQueue<DgramPacket>,
        rx_bytes: usize,
        icmp_filter: u32,
    },
    /// AF_INET6 SOCK_RAW. `protocol` is the IPv6 next-header / protocol number
    /// (e.g. IPPROTO_ICMPV6 = 58).
    Inet6Raw {
        protocol: u32,
        local_addr: [u8; 16],
        peer: Option<([u8; 16], u16)>,
        inbox: TcbQueue<DgramPacket6>,
        /// Bytes charged against `SO_RCVBUF` by `inbox`, as for `InetRaw`.
        rx_bytes: usize,
        icmp6_filter: [u32; 8],
        icmp6_sock_id: Option<u32>,
    },
    /// AF_PACKET socket state, registered with the net-side protocol hooks.
    Packet {
        sock: narf_lib::tcb_arena::TcbArc<narf_net::raw_sock::PacketSock>,
    },
    /// `AF_KEY` (PF_KEY v2) socket in its network namespace's table.
    Key { sock: Arc<narf_net::key::PfkeySock> },
    /// `PF_CAN`/`CAN_RAW` socket in the CAN framework's fan-out.
    Can { sock: Arc<narf_net::can::CanSock> },
    /// AF_BYPASS / AF_XDP-equivalent socket. Carries an Arc to a
    /// kernel-bypass state struct so `dispatch_op` can route into
    /// `crate::xdp_socket` for the four-ring setup, bind, and
    /// frame-level send/recv.
    Bypass {
        state: Arc<crate::xdp_socket::XdpSocketState>,
    },
    /// `AF_NETLINK` / `NETLINK_KOBJECT_UEVENT` monitor. Each socket carries
    /// its own cursor into the kernel uevent ring; `recv` drains one
    /// device-uevent message at a time (Linux netlink wire text), `poll`
    /// reports readable when the ring has events past the cursor.
    NetlinkUevent {
        reader: narf_filesystem::uevent::UeventReader,
    },
    /// `AF_NETLINK` / `NETLINK_ROUTE` (rtnetlink) dump socket. A `send` of an
    /// RTM_GET* dump request builds the reply message stream via
    /// `narf_net::netlink_route::build_dump` and queues each message here;
    /// `recv` dequeues one message per call (the kernel dumps stream over
    /// netlink as one datagram per message, terminated by NLMSG_DONE).
    NetlinkRoute { replies: TcbQueue<Vec<u8>> },
    /// `AF_NETLINK` for a protocol NARF does not model. A coherent no-op sink: `bind`,
    /// `connect`, and `send` succeed (messages are dropped — audit/netfilter
    /// are disabled), `recv` reports empty (WouldBlock). This lets
    /// best-effort openers (systemd PID 1's audit setup) get a usable fd and
    /// proceed instead of failing the socket open with EPERM.
    NetlinkSink,
    /// `NETLINK_AUDIT` status and rule-enumeration response queue.
    NetlinkAudit { replies: TcbQueue<Vec<u8>> },
    /// `NETLINK_CRYPTO` registry report / update response queue.
    NetlinkCrypto { replies: TcbQueue<Vec<u8>> },
    /// `AF_ALG`: unbound, bound to an algorithm, or an operation socket
    /// accepted from a bound one (`af_alg`).
    Alg(af_alg::AlgState),
    /// `NETLINK_XFRM`: replies, dumps and IPsec events.
    NetlinkXfrm { replies: TcbQueue<Vec<u8>> },
    /// `NETLINK_GENERIC` control-family socket. Requests to `nlctrl` queue
    /// generic-netlink family discovery replies here.
    NetlinkGeneric { replies: TcbQueue<Vec<u8>> },
    /// `NETLINK_SOCK_DIAG` response queue for `inet_diag_req_v2` dumps.
    NetlinkSockDiag { replies: TcbQueue<Vec<u8>> },
    /// `NETLINK_NETFILTER` response queue for nfnetlink conntrack dumps.
    NetlinkNetfilter { replies: TcbQueue<Vec<u8>> },
    /// `AF_BLUETOOTH` / `BTPROTO_HCI`. `channel` (HCI_CHANNEL_*) is chosen by
    /// `bind(sockaddr_hci)` and selects the semantics: `CONTROL` is the mgmt
    /// API, `RAW`/`USER` carry raw HCI for controller `dev`. mgmt/HCI replies
    /// and asynchronous events queue in `replies`.
    Bluetooth {
        dev: u16,
        channel: u16,
        /// `bind` has succeeded (Linux `BT_BOUND`).
        bound: bool,
        /// `HCI_SOCK_TRUSTED`: `bind` ran with `CAP_NET_ADMIN`. A mgmt socket
        /// without it may only read adapter information.
        trusted: bool,
        replies: TcbQueue<Vec<u8>>,
        /// `struct hci_filter` from setsockopt(SOL_HCI, HCI_FILTER), which
        /// decides what the `RAW` channel receives. It starts out empty and
        /// lets nothing through.
        filter: [u8; HCI_FILTER_LEN],
        /// The socket has read this side's out of band data, and is told of
        /// new (`HCI_MGMT_OOB_DATA_EVENTS`).
        reads_oob: bool,
        /// The socket has used READ_EXT_INFO, and gets the event of that in
        /// place of those for the class and the name
        /// (`HCI_MGMT_EXT_INFO_EVENTS`).
        reads_ext_info: bool,
    },
    /// Connection-oriented AF_BLUETOOTH protocols (L2CAP/RFCOMM/SCO; the
    /// protocol is `self.protocol`). `bound` holds the raw sockaddr body set
    /// by bind; `sco` the SCO per-socket state. `listen` is an L2CAP/RFCOMM
    /// listen registration (issue #814); `channel` is an accepted channel.
    /// `connect` is an in-flight outbound open (issue #1532); a socket is
    /// CONNECTED once `channel` is filled by connect or accept.
    /// `sco_link` is a live SCO link (issue #814) and `sco_pending` an
    /// outbound SCO setup in flight (`(dev, peer)`).
    BluetoothConn {
        bound: Option<Vec<u8>>,
        sco: ScoSockState,
        listen: Option<BtListenState>,
        channel: Option<BtChannelState>,
        connect: Option<BtConnectState>,
        /// Live SCO link (BTPROTO_SCO only).
        sco_link: Option<BtScoState>,
        /// Outbound SCO setup in flight (BTPROTO_SCO only).
        sco_pending: Option<(u16, [u8; 6])>,
        /// Staged inbound SDUs / RFCOMM payloads awaiting recv.
        rx: TcbQueue<Vec<u8>>,
        /// `BT_SECURITY_*` level a link must have for this socket's
        /// channels (L2CAP/RFCOMM; setsockopt BT_SECURITY).
        sec_level: u8,
        /// The bits of `L2CAP_LM` and `RFCOMM_LM` that are no level: this side
        /// is to be the central (Linux `FLAG_ROLE_SWITCH`, `role_switch`), and
        /// for L2CAP that the link is to be reliable, which is only reported.
        link_mode: u32,
    },
}

/// Whether an AF_INET6 datagram socket sends from `(local_ip, local_port)` to
/// `(peer_ip, peer_port)`: `__udp6_lib_err`'s socket lookup for an ICMPv6
/// error that arrived on `in_ifindex`. Installed into `narf_net::ipv6_stack`
/// with the first datagram socket.
pub fn udp6_socket_sends(
    net_ns_id: u64,
    local_ip: [u8; 16],
    local_port: u16,
    peer_ip: [u8; 16],
    peer_port: u16,
    in_ifindex: u32,
) -> bool {
    inet6_dgram::sends(
        net_ns_id, local_ip, local_port, peer_ip, peer_port, in_ifindex,
    )
}

/// Tell the AF_INET6 datagram socket that sent a datagram of an ICMPv6 error
/// about it (`__udp6_lib_err`). Installed into `narf_net::ipv6_stack` with the first
/// datagram socket.
pub fn deliver_udp6_icmp_error(e: &narf_net::ipv6_stack::Udp6IcmpError) {
    inet6_dgram::deliver_icmp_error(e);
}

/// Deliver a UDP datagram that arrived from the wire to a bound AF_INET or
/// AF_INET6 datagram socket. Address slices are exactly 4 or 16 bytes.
///
/// Installed into `narf_net::udp_sock` with the first datagram socket, because the
/// RX demux there cannot see this crate's port table. In-kernel sockets are matched first
/// and this is the fallback, so a port claimed by an in-kernel consumer
/// (DHCP, DNS) keeps it.
///
/// Socket selection is the loopback path's: Linux's `__udp4_lib_lookup` /
/// `compute_score`, including connected-peer filtering and SO_BINDTODEVICE
/// against `in_ifindex` (0 = unknown, which matches any binding). An IPv4
/// datagram is also for an AF_INET6 socket that takes IPv4.
#[allow(clippy::too_many_arguments)]
pub fn deliver_wire_datagram(
    net_ns_id: u64,
    src_ip: &[u8],
    src_port: u16,
    dst_ip: &[u8],
    dst_port: u16,
    payload: &[u8],
    in_ifindex: u32,
    meta: narf_net::udp_sock::RxIpMeta,
) -> bool {
    match (src_ip.try_into(), dst_ip.try_into()) {
        (Ok(src), Ok(dst)) => inet_dgram::deliver_wire(
            net_ns_id, src, src_port, dst, dst_port, payload, in_ifindex, meta,
        ),
        _ if src_ip.len() == 16 && dst_ip.len() == 16 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(src_ip);
            dst.copy_from_slice(dst_ip);
            inet6_dgram::deliver_wire(
                net_ns_id, src, src_port, dst, dst_port, payload, in_ifindex, meta,
            )
        }
        _ => false,
    }
}

/// One enqueued UDP-style datagram. Owns the payload bytes (UDP
/// has no concept of partial reads — each recv yields one whole
/// packet, padded or truncated to the user buffer size).
pub struct DgramPacket {
    /// Source AF_UNIX address (pathname or abstract), if the sender was
    /// bound. `None` for an unbound sender or an AF_INET datagram.
    pub peer_unix: Option<UnixAddr>,
    /// Sender credentials captured when either endpoint requested them, or
    /// supplied explicitly. `None` means no credential existed at send time.
    pub sender_cred: Option<Ucred>,
    pub peer_addr: u32,
    pub peer_port: u16,
    pub payload: Vec<u8>,
    /// Per-datagram SCM_RIGHTS payload. AF_UNIX datagrams preserve message
    /// boundaries, so these descriptors must not share the stream ring.
    pub(crate) fds: scm::QueuedRights,
    /// What an AF_UNIX datagram is charged to its sender, given back when the
    /// datagram is dropped. Nothing reads it.
    pub(crate) _wmem: Option<send_room::WmemCharge>,
    /// What an AF_INET datagram's IPv4 receive control messages report.
    /// `None` for AF_UNIX.
    pub(crate) inet4_rx: Option<Inet4RxInfo>,
    /// What is known of the checksum of one of UDP.
    pub(crate) sum: narf_net::udp_rx::UdpSum,
}

/// The per-packet facts Linux's IPv4 receive control messages carry
/// (`ip_cmsg_recv_offset`): `ip_hdr(skb)->daddr/ttl/tos`, the UDP
/// destination port, and the `PKTINFO_SKB_CB` `ipv4_pktinfo_prepare` fills
/// (arrival ifindex, `fib_compute_spec_dst`). Addresses in host order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Inet4RxInfo {
    pub dst: u32,
    pub dport: u16,
    pub ifindex: u32,
    pub spec_dst: u32,
    pub ttl: u8,
    pub tos: u8,
    pub options: narf_net::ip_options::RxOptions,
    /// Segment size of a coalesced UDP GSO datagram delivered whole to a
    /// `UDP_GRO` socket (`skb_shinfo(skb)->gso_size` under
    /// `SKB_GSO_UDP_L4`); 0 for an ordinary datagram. `udp_cmsg_recv`
    /// reports it as the `UDP_GRO` control message.
    pub gso_size: u16,
    /// CLOCK_REALTIME nanoseconds at which the datagram was queued to the
    /// socket — `skb->tstamp`, which `__sock_recv_timestamp` reports as
    /// `SCM_TIMESTAMP{,NS}` to a socket with `SO_TIMESTAMP{,NS}` set.
    pub tstamp_ns: i64,
    /// `skb_hwtstamps(skb)->hwtstamp`: the driver's receive timestamp.
    pub hwtstamp_ns: Option<u64>,
    /// `skb->len - skb_mac_offset(skb)` for `SCM_TIMESTAMPING_PKTINFO`.
    pub pkt_len: u32,
    /// `IPCB(skb)->frag_max_size`: the length of the longest fragment, 0 for none.
    pub frag_max: u32,
    /// `SOCK_SKB_CB(skb)->dropcount`: how many datagrams its socket had dropped before,
    /// if `SO_RXQ_OVFL` was set.
    pub dropcount: u32,
}

/// `ktime_get_real()` for a datagram being queued to a socket: what Linux's
/// `net_timestamp_set` stores in `skb->tstamp` on receive.
pub(crate) fn rx_tstamp_now_ns() -> i64 {
    let now = narf_time::now_wall();
    now.secs
        .saturating_mul(1_000_000_000)
        .saturating_add(i64::from(now.nanos))
}

/// Which IPv4 receive control messages a socket asked for.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Inet4CmsgOptions {
    pub pktinfo: bool,
    pub recvttl: bool,
    pub recvtos: bool,
    pub recvopts: bool,
    pub retopts: bool,
    pub origdstaddr: bool,
    /// The namespace of the socket, which an answer would be from.
    pub net_ns_id: u64,
    pub fragsize: bool,
}

/// Which IPv6 receive control messages a socket asked for (`np->rxopt`).
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Inet6CmsgOptions {
    pub pktinfo: bool,
    pub hoplimit: bool,
    pub tclass: bool,
    pub origdstaddr: bool,
    /// The flow label and the extension headers.
    pub headers: narf_net::rx_headers::Asked,
    /// `IPV6_2292PKTINFO` and `IPV6_2292HOPLIMIT`.
    pub old_pktinfo: bool,
    pub old_hoplimit: bool,
    pub fragsize: bool,
}

#[derive(Clone, Debug)]
pub struct Udp6SocketSnapshot {
    pub local_addr: [u8; 16],
    pub local_port: u16,
    pub remote_addr: [u8; 16],
    pub remote_port: u16,
    pub state_code: u8,
    pub tx_queue: u32,
    pub rx_queue: u32,
    pub uid: u32,
    pub inode: u64,
    /// How many datagrams the socket has dropped.
    pub drops: u32,
    /// `sk_ipv6only`.
    pub v6only: bool,
}

pub fn udp6_snapshot_in(net_ns_id: u64) -> Vec<Udp6SocketSnapshot> {
    inet6_dgram::snapshot_in(net_ns_id)
}

/// One user AF_INET datagram socket for `/proc/net/udp`.
#[derive(Clone, Debug)]
pub struct UdpSocketSnapshot {
    pub local_addr: [u8; 4],
    pub local_port: u16,
    pub remote_addr: [u8; 4],
    pub remote_port: u16,
    pub state_code: u8,
    pub tx_queue: u32,
    pub rx_queue: u32,
    pub uid: u32,
    pub inode: u64,
    /// How many datagrams the socket has dropped.
    pub drops: u32,
}

/// Bound user AF_INET datagram sockets. Kernel-internal UDP endpoints
/// (DHCP, DNS) live in `narf_net::udp_sock` and are listed separately.
pub fn udp_snapshot_in(net_ns_id: u64) -> Vec<UdpSocketSnapshot> {
    inet_dgram::snapshot_in(net_ns_id)
}

/// `vlan_ioctl_handler`'s errno as the ioctl path carries it.
fn vlan_ioctl_error(errno: i32) -> FsError {
    match errno {
        1 => FsError::OperationNotPermitted,
        12 => FsError::OutOfMemory,
        17 => FsError::AlreadyExists,
        19 => FsError::NoDevice,
        34 => FsError::OutOfRange,
        95 => FsError::Unsupported,
        _ => FsError::InvalidData,
    }
}

/// `bond_do_ioctl`'s errno as the ioctl path carries it.
fn bond_ioctl_error(errno: i32) -> FsError {
    match errno {
        1 => FsError::OperationNotPermitted,
        12 => FsError::OutOfMemory,
        13 => FsError::PermissionDenied,
        14 => FsError::BadAddress,
        16 => FsError::Busy,
        17 => FsError::AlreadyExists,
        19 => FsError::NoDevice,
        31 => FsError::TooManyLinks,
        34 => FsError::OutOfRange,
        95 => FsError::OperationNotSupported,
        99 => FsError::AddressNotAvailable,
        _ => FsError::InvalidData,
    }
}

/// Copy in the ethtool request whose command word, read once and checked by
/// the caller, is `word`. `copy` fills a buffer from the start of the user's
/// command struct: first the command's fixed header, then the whole request
/// the header sizes. That memory stays shared with the program between the
/// copies, so each keeps `word`, as `__dev_ethtool` keeps `ethcmd`: the
/// command that runs is the one that was checked.
pub(crate) fn copy_ethtool_request(
    word: [u8; 4],
    mut copy: impl FnMut(&mut [u8]) -> Result<(), FsError>,
) -> Result<alloc::vec::Vec<u8>, FsError> {
    let header_len =
        narf_net::ethtool::header_size(u32::from_ne_bytes(word)).ok_or(FsError::Unsupported)?;
    let mut request = alloc::vec![0u8; header_len];
    copy(&mut request)?;
    request[..word.len()].copy_from_slice(&word);
    let size = narf_net::ethtool::request_size(&request).map_err(|_| FsError::InvalidPath)?;
    request.resize(size, 0);
    copy(&mut request)?;
    request[..word.len()].copy_from_slice(&word);
    Ok(request)
}

/// Linux v6.12 net/ipv4/devinet.c, `inet_abc_len`: the initial prefix
/// before ifconfig supplies an explicit mask. Multicast has no such prefix.
fn ifreq_default_prefix(addr: [u8; 4]) -> Result<u8, FsError> {
    match addr {
        [0, ..] | [255, 255, 255, 255] => Ok(0),
        [1..=127, ..] => Ok(8),
        [128..=191, ..] => Ok(16),
        [192..=223, ..] => Ok(24),
        [224..=239, ..] => Err(FsError::InvalidPath),
        _ => Ok(32),
    }
}

/// The first binding supplies the transmit address. A boot-time address
/// (in particular the initial lo) can exist only in the device snapshot.
fn ifreq_prefix(dev: &narf_net::iface::NetIfaceSnapshot) -> Result<u8, FsError> {
    if dev.ipv4 == [0; 4] {
        return Err(FsError::NoData);
    }
    if dev.net_ns_id != 0 && dev.ifindex == narf_net::iface::LOOPBACK_IFINDEX {
        return narf_net::iface::namespace_loopback(dev.net_ns_id)
            .and_then(|lo| lo.ipv4.first().map(|&(_, prefix)| prefix))
            .ok_or(FsError::NoData);
    }
    match narf_net::ifaddr::iface_primary_addr(&dev.name) {
        Some(binding) if binding.addr.0 == dev.ipv4 => Ok(binding.prefix_len),
        _ => ifreq_default_prefix(dev.ipv4),
    }
}

impl SocketFile {
    /// `dev_ifsioc(SIOCSIFNAME)`: `ifr_newname` for the device `name` of the
    /// socket's namespace.
    #[inline(never)]
    fn change_ifname(&self, name: &str, new: &[u8]) -> Result<u64, FsError> {
        if !self.task_net_admin(crate::handlers::current_task_id()) {
            return Err(FsError::OperationNotPermitted);
        }
        let _rtnl = narf_net::rtnl::rtnl_lock();
        let net_ns_id = self.net_ns_id();
        let dev = narf_net::iface::dev_get_by_name(net_ns_id, name).ok_or(FsError::NoDevice)?;
        // "ifr->ifr_newname[IFNAMSIZ-1] = '\0'". Names are text here.
        let end = new.iter().take(15).position(|byte| *byte == 0);
        let new = core::str::from_utf8(&new[..end.unwrap_or(15)]);
        let new = new.map_err(|_| FsError::InvalidPath)?;
        narf_net::iface::dev_change_name(net_ns_id, &dev.name, new)
            .map(|()| 0)
            .map_err(|errno| match errno {
                17 => FsError::AlreadyExists,
                19 => FsError::NoDevice,
                // ENFILE, as `sys_ioctl` returns it for this request.
                23 => FsError::TooManyOpenFiles,
                _ => FsError::InvalidPath,
            })
    }
}

fn map_admin_ioctl_error(error: narf_net::AdminError) -> FsError {
    match error {
        narf_net::AdminError::DeviceError(22 | 34) => FsError::InvalidPath,
        narf_net::AdminError::DeviceError(19) => FsError::NoDevice,
        narf_net::AdminError::DeviceError(16) => FsError::Busy,
        // No room in the memory cgroup of the task.
        narf_net::AdminError::DeviceError(12 | 105) => FsError::OutOfMemory,
        narf_net::AdminError::DeviceError(95) => FsError::OperationNotSupported,
        narf_net::AdminError::DeviceError(_) => FsError::Io(narf_block::BlockError::IOError),
        narf_net::AdminError::AuthorityRevoked => FsError::OperationNotPermitted,
        narf_net::AdminError::NoIface => FsError::NotFound,
        // `eth_prepare_mac_addr_change`.
        narf_net::AdminError::InvalidMac => FsError::AddressNotAvailable,
        narf_net::AdminError::InvalidMtu | narf_net::AdminError::InvalidPrefix => {
            FsError::InvalidPath
        }
    }
}

#[derive(Clone, Debug)]
struct DgramPacket6 {
    peer_addr: [u8; 16],
    peer_port: u16,
    /// The port that it was sent to.
    dport: u16,
    /// The source address's `sin6_scope_id` as recvfrom reports it.
    scope_id: u32,
    /// The arrival device, `IP6CB(skb)->iif`, which IPV6_PKTINFO reports
    /// (`ip6_datagram_recv_specific_ctl`). Never 0: every datagram arrives
    /// on some device, a looped-back one on its local route's device.
    ifindex: u32,
    destination: [u8; 16],
    hop_limit: i32,
    traffic_class: u8,
    payload: Vec<u8>,
    /// `UDP_GRO` segment size of a coalesced loopback GSO datagram; 0
    /// otherwise (see [`Inet4RxInfo::gso_size`]).
    gso_size: u16,
    /// Arrival time (see [`Inet4RxInfo::tstamp_ns`]).
    tstamp_ns: i64,
    /// [`Inet4RxInfo::hwtstamp_ns`].
    hwtstamp_ns: Option<u64>,
    /// [`Inet4RxInfo::pkt_len`].
    pkt_len: u32,
    /// What the IPv4 control messages say, when it came over IPv4
    /// (`skb->protocol == htons(ETH_P_IP)`).
    inet4_rx: Option<Inet4RxInfo>,
    /// What else control messages show of it.
    headers: narf_net::rx_headers::RxHeaders,
    /// What is known of the checksum of one of UDP.
    sum: narf_net::udp_rx::UdpSum,
    /// [`Inet4RxInfo::dropcount`].
    dropcount: u32,
}

impl DgramPacket6 {
    /// `skb->truesize`: the payload, the extension headers and the buffer's own cost.
    fn truesize(&self) -> usize {
        self.payload.len() + self.headers.size() + narf_net::raw_sock::SKB_TRUESIZE_OVERHEAD
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Inet6RecvAncillary {
    pub destination: [u8; 16],
    pub dport: u16,
    pub ifindex: u32,
    pub hop_limit: i32,
    pub traffic_class: u8,
    /// The `UDP_GRO` cmsg's segment size, or 0 for no cmsg.
    pub gso_size: u16,
    /// Arrival time, as [`Inet4RxInfo::tstamp_ns`].
    pub tstamp_ns: i64,
    /// [`Inet4RxInfo::hwtstamp_ns`].
    pub hwtstamp_ns: Option<u64>,
    /// [`Inet4RxInfo::pkt_len`].
    pub pkt_len: u32,
    /// Of a datagram that came over IPv4.
    pub inet4: Option<Inet4RxInfo>,
    /// What else control messages show of it.
    pub headers: narf_net::rx_headers::RxHeaders,
    /// [`Inet4RxInfo::dropcount`].
    pub dropcount: u32,
}

impl core::fmt::Debug for DgramPacket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DgramPacket")
            .field("peer_unix", &self.peer_unix)
            .field("sender_cred", &self.sender_cred)
            .field("peer_addr", &self.peer_addr)
            .field("peer_port", &self.peer_port)
            .field("payload", &self.payload)
            .field("fd_count", &self.fds.len())
            .finish()
    }
}

#[derive(Debug)]
struct NetlinkUserPacket {
    payload: Vec<u8>,
    sender_portid: u32,
    /// Sender's real uid/gid and visible pid, captured at send time.
    sender_cred: Ucred,
    /// One-based numeric multicast group for NETLINK_PKTINFO (0 for unicast).
    group: u32,
    /// Destination multicast group as a `sockaddr_nl.nl_groups` MASK
    /// (0 for unicast). Linux reports this to the receiver via
    /// `netlink_group_mask(NETLINK_CB(skb).dst_group)` in `netlink_recvmsg`,
    /// and libudev's `device_monitor_receive_device` uses it to tell a
    /// multicast broadcast from a unicast message: anything arriving with
    /// `nl_groups == 0` is treated as unicast and DISCARDED unless it comes
    /// from the monitor's trusted sender. Dropping this field would make
    /// every udev broadcast silently ignored by its listeners.
    group_mask: u32,
    /// The id of the sender's namespace, for `NETLINK_LISTEN_ALL_NSID`.
    nsid: Option<i32>,
}

/// The options that a TCB takes as a number, as `options` stores them.
fn tcb_int_options(opts: &SockOptions) -> [(i32, i32); 14] {
    [
        (narf_net::tcp_stack::TCP_NODELAY, opts.tcp_nodelay as i32),
        (narf_net::tcp_stack::TCP_KEEPALIVE, opts.keepalive as i32),
        (narf_net::tcp_stack::TCP_KEEPIDLE, opts.tcp_keepidle as i32),
        (
            narf_net::tcp_stack::TCP_KEEPINTVL,
            opts.tcp_keepintvl as i32,
        ),
        (narf_net::tcp_stack::TCP_KEEPCNT, opts.tcp_keepcnt as i32),
        (
            narf_net::tcp_stack::TCP_USER_TIMEOUT,
            opts.tcp_user_timeout as i32,
        ),
        (narf_net::tcp_stack::TCP_LINGER2, opts.tcp_linger2),
        (narf_net::tcp_stack::TCP_MAXSEG, opts.tcp_maxseg as i32),
        (narf_net::tcp_stack::TCP_CORK, opts.tcp_cork as i32),
        (narf_net::tcp_stack::TCP_SYNCNT, opts.tcp_syncnt as i32),
        (
            narf_net::tcp_stack::TCP_DEFER_ACCEPT,
            opts.tcp_defer_accept as i32,
        ),
        (
            narf_net::tcp_stack::TCP_WINDOW_CLAMP,
            opts.tcp_window_clamp as i32,
        ),
        (
            narf_net::tcp_stack::TCP_THIN_LINEAR_TIMEOUTS,
            opts.tcp_thin_linear_timeouts as i32,
        ),
        (
            narf_net::tcp_stack::TCP_NOTSENT_LOWAT,
            opts.tcp_notsent_lowat as i32,
        ),
    ]
}

impl SocketFile {
    // Serialize with listen and reread the current option in state -> options
    // lock order so concurrent binds cannot install an obsolete value.
    fn update_bound_device(&self) {
        if !matches!(self.domain, AF_INET | AF_INET6) {
            return;
        }
        self.update_bind();
        if self.kind != SOCK_STREAM {
            self.router_alert_follows();
            return;
        }
        let connection = match &*self.state.lock() {
            SocketState::InetListener {
                listen_id: Some(id),
                ..
            }
            | SocketState::Inet6Listener {
                listen_id: Some(id),
                ..
            } => {
                let oif = self.options.lock().bindtodevice_index;
                narf_net::tcp::core::set_bound_device(*id, oif);
                return;
            }
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                *tcb_id
            }
            _ => return,
        };
        // A connection asks for its new neighbour, so not under the lock, but
        // until it has the device that the option names by then.
        loop {
            let oif = self.options.lock().bindtodevice_index;
            narf_net::tcp::core::set_bound_device(connection, oif);
            if self.options.lock().bindtodevice_index == oif {
                return;
            }
        }
    }

    /// The rings of a loopback TCP connection that this socket opens, whose ends are
    /// `ends`, its own first: the ring that it writes to, and the one it reads. What waits
    /// in a ring is memory of the socket that reads it. The other end has no cgroup until
    /// it is accepted.
    fn tcp_loopback_rings(
        &self,
        [end, other]: [End; 2],
        half_open: Option<Arc<HalfOpen>>,
    ) -> (Arc<RingBuf>, Arc<RingBuf>) {
        let ns = self.net_ns_id();
        let mine = self.memcg.lock().clone();
        (
            Arc::new(RingBuf {
                half_open,
                ..RingBuf::new_tcp(ns, SockMemcg::default(), end)
            }),
            Arc::new(RingBuf::new_tcp(ns, mine, other)),
        )
    }

    /// Tell this end of a loopback connection whether, and when, it probes the
    /// other one.
    fn keepalive_within_host(&self) {
        let Some((_, tx)) = self.loopback_rings() else {
            return;
        };
        let (on, idle) = {
            let opts = self.options.lock();
            (opts.keepalive, opts.tcp_keepidle)
        };
        if let Some(end) = &tx.writer {
            end.set_keepalive(on, idle);
        }
    }

    /// This end of a loopback connection, if the socket has one.
    fn end_within_host(&self) -> Option<End> {
        self.loopback_rings()?.1.writer.clone()
    }

    /// Tell this end of a new loopback connection the options that its socket has.
    fn options_within_host(&self) {
        self.keepalive_within_host();
        self.rto_max_within_host();
        let (nodelay, cork, algorithm) = {
            let opts = self.options.lock();
            (opts.tcp_nodelay, opts.tcp_cork, opts.tcp_congestion.clone())
        };
        if let Some(end) = self.end_within_host() {
            end.set_congestion_control(&algorithm);
            end.set_nodelay(nodelay);
            end.set_cork(cork);
            end.set_port_bound(self.tcp_port_is_bound());
            end.set_extension(self.options.lock().sticky_headers_len(), true);
        }
        self.ip_fields_within_host();
        self.window_within_host(true);
    }

    /// Tell this end of a loopback connection what its socket says for IP headers.
    fn ip_fields_within_host(&self) {
        if let Some(end) = self.end_within_host() {
            let fields = self.options.lock().ip_fields();
            end.set_ip_fields(&fields);
        }
    }

    /// An option of `level` was stored: if it is one of IP, the connection or the listener
    /// goes by it from its next segment on.
    fn ip_option_was_set(&self, level: u32) {
        if matches!(level, IPPROTO_IP | IPPROTO_IPV6) {
            self.update_tcb(|id, opts| narf_net::tcp::core::set_ip_fields(id, opts.ip_fields()));
            self.ip_fields_within_host();
        }
    }

    /// Tell this end of a loopback connection the TCP_RTO_MAX_MS of its socket.
    fn rto_max_within_host(&self) {
        let Some((_, tx)) = self.loopback_rings() else {
            return;
        };
        let most_ms = self.options.lock().tcp_rto_max_ms;
        if let Some(end) = &tx.writer {
            end.set_rto_max(most_ms);
        }
    }

    /// `__inet_accept`: this end of a loopback connection, with what it holds
    /// by now, belongs to the cgroup of the task that accepts it.
    fn accepted_by_current(&self) {
        let memcg = SockMemcg::current();
        if let SocketState::InetConnected { rx, tx, .. }
        | SocketState::Inet6Connected { rx, tx, .. } = &*self.state.lock()
        {
            if let Some(end) = &tx.writer {
                end.accepted();
            }
            if let Some(mem) = rx.inner.lock().tcp.as_mut() {
                mem.adopt(memcg.clone());
            }
        }
        *self.memcg.lock() = memcg;
        // `sock_graft`.
        self.child_uid
            .store(crate::handlers::current_fsuid(), Ordering::Release);
        self.pending_accept.store(false, Ordering::Release);
        self.charge_accepted();
    }

    /// `__inet_accept`: the socket itself belongs to who accepts it, also past
    /// `memory.max` (`kmem_cache_charge(newsk, __GFP_NOFAIL)`).
    fn charge_accepted(&self) {
        let own = narf_memory::KernelCharge::current_anyway(size_of::<Self>() as u64);
        self.set_memory(own);
    }

    /// Memory for one socket more, charged to the cgroup of the current task:
    /// the slabs of sockets are SLAB_ACCOUNT (`proto_register`). `None` when it
    /// has no room for it.
    pub(crate) fn memory() -> Option<narf_memory::KernelCharge> {
        narf_memory::KernelCharge::current(size_of::<Self>() as u64)
    }

    /// Keep what [`Self::memory`] gave for this socket until it is gone.
    pub(crate) fn set_memory(&self, memory: narf_memory::KernelCharge) {
        let _before = core::mem::replace(&mut *self.own_memory.lock(), memory);
    }

    /// `sk_uid`: whose the socket is, a stream socket that was accepted or not.
    fn sk_uid(&self) -> u32 {
        match self.child_uid.load(Ordering::Acquire) {
            u32::MAX => self.sk_uid,
            uid => uid,
        }
    }

    /// What the packets of this socket, whose options are `options`, are routed
    /// by.
    fn route_by(&self, options: &SockOptions) -> narf_net::route::RouteBy {
        narf_net::route::RouteBy {
            mark: options.ext.mark,
            uid: self.sk_uid(),
            tos: options.ip_tos as u8,
        }
    }

    /// [`Self::route_by`] for the IPv6 packets of this socket: the traffic class
    /// is that of IPV6_TCLASS.
    fn route_by6(&self, options: &SockOptions) -> narf_net::route::RouteBy {
        narf_net::route::RouteBy {
            tos: options.ext.ipv6_tclass as u8,
            ..self.route_by(options)
        }
    }

    /// Bind the socket to the device `ifindex`, 0 for none
    /// (`sk->sk_bound_dev_if`), as `SO_BINDTODEVICE` reports it.
    fn set_device_option(&self, ifindex: u32) {
        self.options.lock().bindtodevice_index = ifindex;
    }

    /// `ipv6_iface_scope_id(addr, sk->sk_bound_dev_if)`: the `sin6_scope_id`
    /// of a stream or raw socket's name is the device it is bound to when the
    /// address is link-local, else 0.
    fn stream_sockaddr_in6(&self, addr: [u8; 16], port: u16) -> SockAddr {
        let scope_id = if inet6_is_link_local(&addr) {
            self.options.lock().bindtodevice_index
        } else {
            0
        };
        make_sockaddr_in6_scoped(addr, port, scope_id)
    }

    /// Called at every point a socket is wired to a kernel TCB (listen,
    /// accept, connect), so it also records the TCB's socket identity.
    fn apply_tcp_options_to_tcb(&self, id: u32) {
        crate::handlers::set_tcb_socket(id, self.sk_uid(), self.inode.ino);
        narf_net::tcp::core::set_memcg(id, self.memcg.lock().clone());
        self.tcp_share_port(id);
        narf_net::tcp_stack::set_rx_tstamp(id, self.rx_tstamp_wanted.load(Ordering::Acquire));
        let mut opts = self.options.lock();
        for (name, value) in tcb_int_options(&opts) {
            let _ = narf_net::tcp_stack::setsockopt_int(id, name, value);
        }
        // Unset, the connection keeps what the sysctls gave it.
        for (name, value) in [
            (narf_net::tcp_stack::TCP_RTO_MAX_MS, opts.tcp_rto_max_ms),
            (narf_net::tcp_stack::TCP_RTO_MIN_US, opts.tcp_rto_min_us),
        ] {
            if value != 0 {
                let _ = narf_net::tcp_stack::setsockopt_int(id, name, value as i32);
            }
        }
        if !opts.tcp_quickack {
            let _ = narf_net::tcp_stack::setsockopt_int(id, narf_net::tcp_stack::TCP_QUICKACK, 0);
        }
        let _ = narf_net::tcp::core::set_rcvlowat(id, opts.ext.rcvlowat);
        let _ = narf_net::tcp_stack::setsockopt_str(
            id,
            narf_net::tcp_stack::TCP_CONGESTION,
            &opts.tcp_congestion,
        );
        if let Some(name) = narf_net::tcp::dst::congestion_control_of_route(id) {
            opts.tcp_congestion = String::from(name);
        }
        // A user-set SO_SNDBUF / SO_RCVBUF (SOCK_*BUF_LOCK) sizes the queues.
        const SOCK_SNDBUF_LOCK: i32 = 1;
        const SOCK_RCVBUF_LOCK: i32 = 2;
        let snd = (opts.ext.buf_lock & SOCK_SNDBUF_LOCK != 0).then_some(opts.sndbuf);
        let rcv = (opts.ext.buf_lock & SOCK_RCVBUF_LOCK != 0).then_some(opts.rcvbuf);
        if snd.is_some() || rcv.is_some() {
            let _ = narf_net::tcp::core::set_buffer_limits(id, snd, rcv);
        }
        // `sk->sk_priority`: every segment's `skb->priority`.
        let _ = narf_net::tcp::core::set_priority(id, opts.ext.priority);
        let _ = narf_net::tcp::core::set_route_by(id, self.route_by(&opts));
        narf_net::tcp::core::set_ip_fields(id, opts.ip_fields());
        narf_net::tcp::ext_headers::begin(id, opts.ext.ipv6_headers.as_deref());
        narf_net::tcp_stack::set_oobinline(id, opts.ext.oobinline);
        // `sk->sk_max_pacing_rate` (`SO_MAX_PACING_RATE` set before
        // connect): the EDT pacing ceiling.
        let _ = narf_net::tcp::core::set_max_pacing_rate(id, opts.ext.max_pacing_rate);
        narf_net::tcp::core::set_pmtudisc6(id, opts.ipv6_mtu_discover);
    }

    /// The type of service, the traffic class and the mark of a socket that accept(2)
    /// makes for the connection `id` are those of the connection, which may have them of
    /// the peer's SYN (`net.ipv4.tcp_reflect_tos`, `net.ipv4.tcp_fwmark_accept`).
    fn take_from_syn(&self, id: u32) {
        if let Some(mark) = narf_net::tcp::core::mark_of(id) {
            self.options.lock().ext.mark = mark;
        }
        if let Some(fields) = narf_net::tcp::core::ip_fields_of(id) {
            let mut options = self.options.lock();
            options.ip_tos = u32::from(fields.tos);
            options.ext.ipv6_tclass = i32::from(fields.tclass);
        }
        // Those of the listener, but for a connection over IPv4 (`tcp_v6_mapped_child_init`).
        self.options.lock().ext.ipv6_headers = narf_net::tcp::ext_headers::of(id);
    }

    /// Give the TCB of this connection or listener, if there is one, what
    /// `options` says now. A `setsockopt` calls this once it has stored the
    /// value. `state` stays locked meanwhile, as it does in
    /// [`Self::inet_connect_begun`]: a connect that begins now has copied the
    /// value itself, or its TCB is found here. Of two calls, the later value
    /// is the one that stays. `give` must send nothing.
    fn update_tcb(&self, give: impl FnOnce(u32, &SockOptions)) {
        let state = self.state.lock();
        if let SocketState::InetWired { tcb_id: id, .. }
        | SocketState::Inet6Wired { tcb_id: id, .. }
        | SocketState::InetListener {
            listen_id: Some(id),
            ..
        }
        | SocketState::Inet6Listener {
            listen_id: Some(id),
            ..
        } = &*state
        {
            give(*id, &self.options.lock());
        }
    }

    /// What `getsockopt` has for `option` from the TCB of this connection, if there is
    /// one.
    fn tcb_int_option(&self, option: i32) -> Option<i32> {
        let tcb = match &*self.state.lock() {
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                *tcb_id
            }
            _ => return None,
        };
        narf_net::tcp_stack::getsockopt_int(tcb, option).ok()
    }

    pub fn new(domain: u16, kind: u32) -> TcbArc<Self> {
        Self::with_protocol(domain, kind, 0)
    }

    /// Create a SocketFile with an explicit IP protocol. Used by
    /// `socket(domain, type, protocol)` so SOCK_RAW carries its
    /// IPPROTO_*, and so SO_PROTOCOL round-trips. Also seeds the
    /// state with InetRaw for AF_INET/SOCK_RAW.
    pub fn with_protocol(domain: u16, kind: u32, protocol: u32) -> TcbArc<Self> {
        // The sysctls of its namespace say how an inet socket begins.
        let net_ns_id = if matches!(domain, AF_INET | AF_INET6)
            || proc_sockets::tracked(domain, kind, protocol)
        {
            proc_sockets::current_net_ns_id()
        } else {
            0
        };
        Self::with_protocol_in(domain, kind, protocol, net_ns_id, false, None)
    }

    /// Wrap an already-created alt-protocol endpoint (an accepted
    /// AF_VSOCK/SCTP/DCCP/MPTCP connection) in a socket file.
    fn with_alt_endpoint(
        domain: u16,
        kind: u32,
        protocol: u32,
        net_ns_id: u64,
        alt_id: u32,
    ) -> TcbArc<Self> {
        Self::with_protocol_in(domain, kind, protocol, net_ns_id, false, Some(alt_id))
    }

    fn with_protocol_in(
        domain: u16,
        kind: u32,
        protocol: u32,
        net_ns_id: u64,
        pending_accept: bool,
        alt_id: Option<u32>,
    ) -> TcbArc<Self> {
        // `inet_create` resolves protocol 0 to the type's default
        // (`net/ipv4/af_inet.c:281-283`), so SO_PROTOCOL on a
        // socket(AF_INET, SOCK_DGRAM, 0) reports IPPROTO_UDP.
        let protocol = if domain == AF_INET && kind == SOCK_DGRAM && protocol == 0 {
            IPPROTO_UDP
        } else {
            protocol
        };
        let state = if let Some(id) = alt_id {
            SocketState::AltProto { id }
        } else if domain == AF_VSOCK
            || (matches!(domain, AF_INET | AF_INET6)
                && kind != SOCK_RAW
                && matches!(protocol, IPPROTO_SCTP | IPPROTO_DCCP | IPPROTO_MPTCP))
        {
            let alt_kind = if domain == AF_VSOCK {
                match kind {
                    SOCK_DGRAM => narf_net::alt_proto::AltKind::VsockDgram,
                    SOCK_SEQPACKET => narf_net::alt_proto::AltKind::VsockSeqpacket,
                    _ => narf_net::alt_proto::AltKind::VsockStream,
                }
            } else if protocol == IPPROTO_SCTP {
                narf_net::alt_proto::AltKind::Sctp
            } else if protocol == IPPROTO_DCCP {
                narf_net::alt_proto::AltKind::Dccp
            } else {
                narf_net::alt_proto::AltKind::Mptcp
            };
            SocketState::AltProto {
                id: narf_net::alt_proto::alt_create(alt_kind),
            }
        } else if domain == AF_INET && kind == SOCK_RAW {
            narf_net::icmp_sock::raw::install_sender_hook(inet_raw::has_sender);
            if let Ok(protocol) = u8::try_from(protocol) {
                narf_net::icmp_sock::raw::install_rx_hook(protocol, inet_raw::deliver);
            }
            SocketState::InetRaw {
                rx_bytes: 0,
                icmp_filter: 0,
                protocol,
                local_addr: 0,
                peer: None,
                inbox: TcbQueue::new(),
            }
        } else if domain == AF_INET6 && kind == SOCK_RAW {
            let icmp6_sock_id = if protocol == IPPROTO_ICMPV6 {
                let id = narf_net::ipv6::icmp6_sock::open_in(net_ns_id, 0);
                let room = narf_net::ipv6::icmp6_sock::Room {
                    rcvbuf: narf_filesystem::procfs::sys_net::rmem_default(),
                    tells_drops: false,
                };
                narf_net::ipv6::icmp6_sock::set_room(id, room);
                Some(id)
            } else {
                if let Ok(protocol) = u8::try_from(protocol) {
                    narf_net::ipv6::raw::opened(protocol, inet6_raw::deliver);
                }
                None
            };
            SocketState::Inet6Raw {
                protocol,
                local_addr: [0u8; 16],
                peer: None,
                inbox: TcbQueue::new(),
                rx_bytes: 0,
                icmp6_filter: [0u32; 8],
                icmp6_sock_id,
            }
        } else if (domain == AF_XDP || domain == AF_BYPASS) && kind == SOCK_RAW {
            // AF_XDP / AF_BYPASS. Kernel-bypass state is
            // built lazily on setsockopt(XDP_UMEM_REG); here we just
            // stamp a fresh per-socket state record.
            SocketState::Bypass {
                state: Arc::new(crate::xdp_socket::XdpSocketState::new()),
            }
        } else if domain == AF_ALG {
            SocketState::Alg(af_alg::AlgState::Unbound)
        } else if domain == AF_NETLINK && protocol == NETLINK_ROUTE {
            // rtnetlink dump socket: replies are built on-demand from a
            // send(RTM_GET*) request, so start with an empty reply queue.
            // Kernel-originated multicasts (a driver's carrier change) reach
            // route sockets through the net crate's sink; installing it here
            // covers listen-only sockets that never send a request.
            narf_net::netlink_route::install_event_sink(SocketFile::broadcast_netlink_route_kernel);
            narf_net::netlink_route::install_report_sink(
                SocketFile::broadcast_netlink_route_except,
            );
            narf_net::netlink_route::addr_groups::install_group_sink(
                SocketFile::broadcast_netlink_route_group,
            );
            SocketState::NetlinkRoute {
                replies: TcbQueue::new(),
            }
        } else if domain == AF_NETLINK && protocol == NETLINK_GENERIC {
            SocketState::NetlinkGeneric {
                replies: TcbQueue::new(),
            }
        } else if domain == AF_NETLINK && protocol == NETLINK_SOCK_DIAG {
            SocketState::NetlinkSockDiag {
                replies: TcbQueue::new(),
            }
        } else if domain == AF_NETLINK && protocol == NETLINK_NETFILTER {
            SocketState::NetlinkNetfilter {
                replies: TcbQueue::new(),
            }
        } else if domain == AF_NETLINK && protocol == NETLINK_AUDIT {
            SocketState::NetlinkAudit {
                replies: TcbQueue::new(),
            }
        } else if domain == AF_NETLINK && protocol == NETLINK_CRYPTO {
            SocketState::NetlinkCrypto {
                replies: TcbQueue::new(),
            }
        } else if domain == AF_NETLINK && protocol == NETLINK_XFRM {
            narf_net::xfrm::install_event_sink(SocketFile::broadcast_netlink_xfrm);
            SocketState::NetlinkXfrm {
                replies: TcbQueue::new(),
            }
        } else if domain == AF_NETLINK && protocol != NETLINK_KOBJECT_UEVENT {
            // Unregistered kernel protocol. The socket still participates in
            // protocol-isolated user-to-user netlink; only kernel-directed
            // requests are rejected.
            SocketState::NetlinkSink
        } else if domain == AF_NETLINK {
            // NETLINK_KOBJECT_UEVENT → the udev hotplug monitor. Wire the
            // post-emit wake so a uevent emitted
            // while this monitor is parked in poll/epoll wakes it (the ring
            // lives in the fs crate, which can't reach the net readiness layer
            // directly). Idempotent — a plain atomic store.
            narf_filesystem::uevent::set_wake_hook(uevent_wake_hook);
            // A generic monitor starts at the ring TAIL: Linux
            // `NETLINK_KOBJECT_UEVENT` is not replayed on connect, and replaying
            // boot-time ADDs to libinput can tear down an already-created input
            // device.  systemd-udevd and PID 1 are the two deliberate
            // exceptions. NARF's systemd boot path queues the storage ADDs
            // before either has opened its monitor; without a bounded replay,
            // PID 1 never activates the fstab-generated UUID .device unit.
            // Replay only NARF's post-sysfs storage-coldplug window to the
            // systemd's device manager and udev daemon. Replaying every early
            // bring-up event is unsafe:
            // some precede their completed kobject and make udevd open a stale
            // DEVPATH. The marker is set immediately before the canonical
            // block ADDs that satisfy fstab UUID dependencies.
            let task = crate::handlers::current_task_id();
            let reader = if crate::handlers::proc_comm_of_task_matches(task, "systemd-udevd$")
                || crate::handlers::proc_comm_of_task_matches(task, "systemd$")
            {
                narf_filesystem::uevent::boot_udevd_replay_reader()
            } else {
                narf_filesystem::uevent::UeventReader::new()
            };
            // Debug-feature only: which task opened a uevent monitor, and
            // whether it got the bounded boot-coldplug replay. udevd opening
            // MANY monitors, or a monitor opened without replay, are both
            // invisible from inside the guest.
            #[cfg(feature = "unix-latency-trace")]
            {
                use core::fmt::Write as _;
                let comm = crate::handlers::proc_comm_of_task(task)
                    .unwrap_or_else(|| alloc::string::String::from("?"));
                let _ = writeln!(
                    narf_console::Writer,
                    "  uevent-sock: created tid={} comm={} replay={}",
                    task,
                    comm,
                    crate::handlers::proc_comm_of_task_matches(task, "systemd-udevd$")
                        || crate::handlers::proc_comm_of_task_matches(task, "systemd$")
                );
            }
            SocketState::NetlinkUevent { reader }
        } else if domain == AF_BLUETOOTH && protocol == BTPROTO_HCI {
            // The HCI channel is chosen later by bind(sockaddr_hci); an
            // unbound HCI socket defaults to the RAW channel (Linux
            // hci_sock_create sets hci_pi(sk)->channel = HCI_CHANNEL_RAW).
            SocketState::Bluetooth {
                dev: HCI_DEV_NONE,
                channel: HCI_CHANNEL_RAW,
                bound: false,
                trusted: false,
                replies: TcbQueue::new(),
                filter: [0; HCI_FILTER_LEN],
                reads_oob: false,
                reads_ext_info: false,
            }
        } else if domain == AF_BLUETOOTH {
            // L2CAP / RFCOMM / SCO — connection-oriented protocol family.
            SocketState::BluetoothConn {
                bound: None,
                sco: ScoSockState::default(),
                listen: None,
                channel: None,
                connect: None,
                sco_link: None,
                sco_pending: None,
                rx: TcbQueue::new(),
                sec_level: narf_filesystem::bluetooth::BT_SECURITY_LOW,
                link_mode: 0,
            }
        } else {
            SocketState::Fresh
        };
        let mut options = SockOptions::of_new_socket(domain, kind, protocol, net_ns_id);
        options.ext.ipv6_repflow = domain == AF_INET6 && flow_label::reflects(net_ns_id);
        let sndbuf = options.sndbuf as usize;
        let socket = TcbArc::new_cyclic(|self_weak| {
            let err_sink =
                narf_lib::tcb_arena::TcbArc::new(tstamp::SocketErrSink::new(self_weak.clone()));
            Self {
                domain,
                kind,
                protocol,
                inode: narf_filesystem::inode_id::PseudoFs::Sock.new_inode(),
                sk_uid: crate::handlers::current_fsuid(),
                child_uid: AtomicU32::new(u32::MAX),
                memcg: IrqSafeSpinLock::new(
                    matches!(domain, AF_INET | AF_INET6)
                        .then(SockMemcg::current)
                        .unwrap_or_default(),
                ),
                sk_cgroup: sk_cgroup::of_new_socket(),
                #[cfg(feature = "cgroup")]
                cgroup: IrqSafeSpinLock::new(sk_cgroup::kept_by_new_socket()),
                mss_cache: AtomicU32::new(0),
                own_memory: IrqSafeSpinLock::new(Default::default()),
                landlock: crate::landlock::domain_of(crate::handlers::current_task_id()),
                self_weak: self_weak.clone(),
                in_chain: reuseport::InChain::new(),
                pending_accept: AtomicBool::new(pending_accept),
                unix_dgram_established: AtomicBool::new(false),
                state: IrqSafeSpinLock::new(state),
                options: IrqSafeSpinLock::new(options),
                // `unix_create1`.
                dgram_backlog: narf_filesystem::procfs::net_values::NetValue::UnixMaxDgramQlen
                    .get(proc_sockets::current_net_ns_id()),
                nonblock: AtomicBool::new(false),
                inet_connecting: AtomicBool::new(false),
                connect_timeo_errno: core::sync::atomic::AtomicI32::new(0),
                syn_wait: IrqSafeSpinLock::new(None),
                optmem_in_calls: core::sync::atomic::AtomicUsize::new(0),
                pending_error: IrqSafeSpinLock::new(None),
                inet_err_queue: IrqSafeSpinLock::new(TcbQueue::new()),
                inet_err_ancillary: IrqSafeSpinLock::new(BTreeMap::new()),
                err_rmem: core::sync::atomic::AtomicUsize::new(0),
                // `sk_is_tcp`; `skb_may_tx_timestamp` asks for the opener's
                // CAP_NET_RAW.
                _err_sink: err_sink.clone(),
                tstamp: {
                    let tstamp = narf_net::sock_tstamp::SockTstamp::new(
                        matches!(domain, AF_INET | AF_INET6) && kind == SOCK_STREAM,
                        crate::handlers::capable(crate::handlers::CAP_NET_RAW),
                        narf_lib::tcb_arena::TcbArc::downgrade(&err_sink)
                            as narf_lib::tcb_arena::TcbWeak<dyn narf_net::sock_tstamp::ErrQueue>,
                    );
                    tstamp.set_net_ns(net_ns_id);
                    Arc::new(tstamp)
                },
                send_tscmsg: IrqSafeSpinLock::new(BTreeMap::new()),
                loopback_tx_seq: AtomicU32::new(0),
                packets_within_host: IrqSafeSpinLock::new(None),
                tcp_rx_tstamp: IrqSafeSpinLock::new(BTreeMap::new()),
                rx_tstamp_wanted: AtomicBool::new(false),
                inet_id: core::sync::atomic::AtomicU16::new(0),
                send_ip_cmsg: IrqSafeSpinLock::new(BTreeMap::new()),
                send_udp_gso: IrqSafeSpinLock::new(BTreeMap::new()),
                send_txtime: IrqSafeSpinLock::new(BTreeMap::new()),
                send_priority: IrqSafeSpinLock::new(BTreeMap::new()),
                sk_shutdown: AtomicU8::new(0),
                sk_rxhash: core::sync::atomic::AtomicU32::new(0),
                net_ns_id: core::sync::atomic::AtomicU64::new(net_ns_id),
                ping: IrqSafeSpinLock::new(ping::PingState::default()),
                bound_unix_path: IrqSafeSpinLock::new(None),
                keepers: core::sync::atomic::AtomicUsize::new(0),
                bound_unix_node: IrqSafeSpinLock::new(None),
                connected_unix_path: IrqSafeSpinLock::new(None),
                peer_unix_addr: IrqSafeSpinLock::new(None),
                #[cfg(feature = "container")]
                net_namespace: IrqSafeSpinLock::new(None),
                local_cred: IrqSafeSpinLock::new(Ucred::default()),
                peer_cred: IrqSafeSpinLock::new(Ucred::default()),
                local_groups: IrqSafeSpinLock::new(Vec::new()),
                peer_groups: IrqSafeSpinLock::new(Vec::new()),
                passcred: AtomicBool::new(false),
                dgram_recv_ancillary: IrqSafeSpinLock::new(BTreeMap::new()),
                inet6_recv_ancillary: IrqSafeSpinLock::new(BTreeMap::new()),
                inet4_recv_ancillary: IrqSafeSpinLock::new(BTreeMap::new()),
                packet_recv_ancillary: IrqSafeSpinLock::new(BTreeMap::new()),
                // A fresh dgram socket is always sendable, not yet readable; a fresh
                // listener has no pending connection; a fresh netlink queue is empty
                // (readable only once a reply/monitor message is enqueued) but always
                // sendable.
                dgram_readiness: narf_lib::readiness::Readiness::new(narf_filesystem::POLL_OUT),
                sk_drops: AtomicU32::new(0),
                send_room: ((domain == AF_UNIX && kind == SOCK_DGRAM) || domain == AF_NETLINK)
                    .then(|| Arc::new(send_room::SendRoom::new(sndbuf))),
                listener_readiness: Arc::new(narf_lib::readiness::Readiness::new(0)),
                #[cfg(feature = "unix-latency-trace")]
                listen_owner_tid: AtomicU64::new(0),
                #[cfg(feature = "unix-latency-trace")]
                listen_owner_fd: AtomicU32::new(u32::MAX),
                netlink_readiness: narf_lib::readiness::Readiness::new(narf_filesystem::POLL_OUT),
                netlink_portid: AtomicU32::new(0),
                native_source: IrqSafeSpinLock::new(
                    narf_net::native_emission::ProviderLifetime::new(),
                ),
                netlink_groups: AtomicU32::new(0),
                netlink_memberships: IrqSafeSpinLock::new(BTreeSet::new()),
                netlink_ngroups: AtomicU32::new(0),
                netlink_peer_portid: AtomicU32::new(0),
                netlink_connected: AtomicBool::new(false),
                netlink_peer_groups: AtomicU32::new(0),
                netlink_pktinfo: AtomicBool::new(false),
                netlink_broadcast_error: AtomicBool::new(false),
                netlink_no_enobufs: AtomicBool::new(false),
                netlink_cap_ack: AtomicBool::new(false),
                netlink_ext_ack: AtomicBool::new(false),
                netlink_strict_check: AtomicBool::new(false),
                netlink_listen_all_nsid: AtomicBool::new(false),
                netlink_reply_groups: IrqSafeSpinLock::new(TcbQueue::new()),
                netlink_recv_groups: IrqSafeSpinLock::new(BTreeMap::new()),
                netlink_recv_nsids: IrqSafeSpinLock::new(BTreeMap::new()),
                netlink_user_recv_creds: IrqSafeSpinLock::new(BTreeMap::new()),
                netlink_admin: IrqSafeSpinLock::new(None),
                netlink_controls: IrqSafeSpinLock::new(Vec::new()),
                opener_net_admin: AtomicBool::new(false),
                opener_init_net_admin: AtomicBool::new(false),
                #[cfg(feature = "container")]
                opener_cred: IrqSafeSpinLock::new(crate::handlers::CapCred::default()),
                opener_init_sys_admin: AtomicBool::new(false),
                netfilter_admin: IrqSafeSpinLock::new(None),
                netlink_user_inbox: IrqSafeSpinLock::new(TcbQueue::new()),
                netlink_rmem: core::sync::atomic::AtomicUsize::new(0),
                netlink_congested: AtomicBool::new(false),
                netlink_max_recv: core::sync::atomic::AtomicUsize::new(0),
                netlink_dump: IrqSafeSpinLock::new(netlink_queue::RunningDump::None),
                netlink_send_waiters: IrqSafeSpinLock::new(send_room::SendWaiters::default()),
                netlink_uevent_subscribed: AtomicBool::new(false),
                uevent_readiness: Arc::new(narf_lib::readiness::Readiness::new(0)),
                ktls: ktls::KtlsSlot::new(),
                psock: sockmap::PsockSlot::new(),
            }
        });
        if let Some(id) = socket.alt_id() {
            // An accepted endpoint has the sizes of its listener.
            if alt_id.is_none() {
                if domain == AF_INET6 {
                    let v6only = socket.options.lock().ipv6_v6only;
                    narf_net::alt_proto::alt_set_inet6(id, v6only);
                }
                socket.set_alt_buffers(id);
            }
            alt::register_alt_socket(id, &socket);
        }
        if proc_sockets::tracked(domain, kind, protocol) && !pending_accept {
            proc_sockets::track(&socket);
        }
        if domain == AF_NETLINK {
            NETLINK_SOCKETS.lock().push(TcbArc::downgrade(&socket));
        }
        if domain == AF_BLUETOOTH {
            // Install the mgmt-event fan-out once; the native stack publishes
            // INDEX_ADDED / NEW_SETTINGS through the filesystem broker.
            narf_filesystem::bluetooth::install_mgmt_event_sink(Self::broadcast_bluetooth_mgmt);
            // Install the channel-event wake once; the pump publishes
            // when a peer opens a socket-claimable channel or stages
            // data on one (issue #814).
            narf_filesystem::bluetooth::install_bt_channel_sink(Self::wake_bt_channel_event);
            // `rfcomm_sock_alloc`.
            if protocol == BTPROTO_RFCOMM {
                let both = narf_filesystem::bluetooth::RFCOMM_SOCKET_BUFFER as u32;
                let mut options = socket.options.lock();
                options.sndbuf = both;
                options.rcvbuf = both;
            }
            BLUETOOTH_SOCKETS.lock().push(TcbArc::downgrade(&socket));
        }
        if domain == AF_INET || domain == AF_INET6 {
            // Route net-layer ICMP errors for UDP datagrams into this socket
            // layer's error queues (IP_RECVERR / MSG_ERRQUEUE). Idempotent —
            // `install_udp_icmp_hook` just replaces the single sink slot.
            narf_net::udp_sock::install_udp_icmp_hook(Self::deliver_udp_icmp_error);
            narf_net::icmp_err::install(raw_err::raw_or_ping4, raw_err::raw_or_ping6);
            narf_net::icmp_err::install_opening(raw_err::opening4, raw_err::opening6);
            if kind == SOCK_DGRAM {
                // The port table of datagram sockets is here, so that the net layer asks
                // for the socket of a datagram, and tells of the errors about one.
                // Without such a socket there is nobody to ask.
                narf_net::udp_sock::install_user_deliver_hook(deliver_wire_datagram);
                narf_net::ipv6_stack::install_udp6_socket_hook(udp6_socket_sends);
                narf_net::ipv6_stack::install_udp6_error_hook(deliver_udp6_icmp_error);
            }
        }
        socket
    }

    /// Does `task` hold `cap` over this socket's network namespace —
    /// `ns_capable(net->user_ns, cap)`?
    fn task_net_capable(&self, task: u64, cap: u32) -> bool {
        #[cfg(feature = "container")]
        if let Some(ns) = self.net_namespace.lock().as_ref() {
            return crate::handlers::task_ns_capable(task, &ns.owner_user_ns(), cap);
        }
        crate::handlers::task_capable(task, cap)
    }

    /// [`Self::task_net_capable`] for CAP_NET_ADMIN.
    pub(crate) fn task_net_admin(&self, task: u64) -> bool {
        self.task_net_capable(task, crate::handlers::CAP_NET_ADMIN)
    }

    /// `__inet_bind` / `__inet6_bind`: a non-zero port below the namespace's
    /// `ip_unprivileged_port_start` needs CAP_NET_BIND_SERVICE over it
    /// (EACCES).
    fn port_denied(&self, port: u16) -> bool {
        port != 0
            && narf_net::local_ports::requires_bind_service(self.net_ns_id(), port)
            && !self.task_net_capable(crate::handlers::current_task_id(), CAP_NET_BIND_SERVICE)
    }

    /// `dev_ioctl` for the bonding ioctls: `SIOCBOND*`, the same requests
    /// under their old `SIOCDEVPRIVATE` numbers, and `SIOCGMIIPHY` /
    /// `SIOCGMIIREG`. `None`: none of these, or an old number or MII request
    /// for a device that is no bond.
    fn bond_ioctl(&self, cmd: u32, arg: u64) -> Result<Option<u64>, FsError> {
        use narf_net::bonding;
        const SIOCGMIIPHY: u32 = 0x8947;
        const SIOCGMIIREG: u32 = 0x8948;
        let old = bonding::siocdevprivate(cmd);
        let mii = matches!(cmd, SIOCGMIIPHY | SIOCGMIIREG);
        let named = (bonding::SIOCBONDENSLAVE..=bonding::SIOCBONDCHANGEACTIVE).contains(&cmd);
        if old.is_none() && !mii && !named {
            return Ok(None);
        }
        let cmd = old.unwrap_or(cmd);
        let mut ifr = [0u8; 40];
        // SAFETY: the fixed-size `struct ifreq` is copied in.
        unsafe { crate::handlers::copy_from_user(&mut ifr, arg) }
            .map_err(|_| FsError::BadAddress)?;
        // A name of at most IFNAMSIZ - 1 bytes, without an alias's ":n".
        let name_of = |raw: &[u8], alias: bool| {
            let end = raw[..15]
                .iter()
                .position(|b| *b == 0 || (alias && *b == b':'))
                .unwrap_or(15);
            core::str::from_utf8(&raw[..end]).map_or_else(|_| String::new(), String::from)
        };
        let name = name_of(&ifr[..16], true);
        let query = matches!(
            cmd,
            bonding::SIOCBONDINFOQUERY | bonding::SIOCBONDSLAVEINFOQUERY
        );
        let net_admin = self.task_net_admin(crate::handlers::current_task_id());
        // `dev_ioctl` checks before it looks the device up, but not for the
        // private numbers: there `bond_do_ioctl` does.
        if old.is_none() && !query && !net_admin {
            return Err(FsError::OperationNotPermitted);
        }
        let name = narf_net::iface::dev_get_by_name(self.net_ns_id(), &name)
            .ok_or(FsError::NoDevice)?
            .name;
        if !bonding::is_bond_master(&name) {
            // `dev_siocbond`: no `ndo_siocbond`.
            return if named {
                Err(FsError::OperationNotSupported)
            } else {
                Ok(None)
            };
        }
        if mii {
            let mut data = [0u8; 8];
            data.copy_from_slice(&ifr[16..24]);
            bonding::bond_mii_ioctl(&name, cmd == SIOCGMIIPHY, &mut data);
            ifr[16..24].copy_from_slice(&data);
            // SAFETY: the same fixed-size struct goes back.
            unsafe { crate::handlers::copy_to_user(arg, &ifr) }.map_err(|_| FsError::BadAddress)?;
            return Ok(Some(0));
        }
        if !query {
            if !net_admin {
                return Err(FsError::OperationNotPermitted);
            }
            let slave = name_of(&ifr[16..32], false);
            bonding::bond_change_ioctl(&name, cmd, &slave).map_err(bond_ioctl_error)?;
            return Ok(Some(0));
        }
        // `ifr_data`: a pointer to `struct ifbond` or `struct ifslave`.
        let mut data = [0u8; 8];
        data.copy_from_slice(&ifr[16..24]);
        let data = u64::from_ne_bytes(data);
        if cmd == bonding::SIOCBONDINFOQUERY {
            let info = bonding::bond_info_query(&name).ok_or(FsError::NoDevice)?;
            // SAFETY: a fixed-size struct goes to the pointer the caller gave.
            unsafe { crate::handlers::copy_to_user(data, &info) }
                .map_err(|_| FsError::BadAddress)?;
            return Ok(Some(0));
        }
        let mut info = [0u8; bonding::IFSLAVE_LEN];
        // SAFETY: the fixed-size `struct ifslave` is copied in.
        unsafe { crate::handlers::copy_from_user(&mut info, data) }
            .map_err(|_| FsError::BadAddress)?;
        bonding::bond_slave_info_query(&name, &mut info).map_err(bond_ioctl_error)?;
        // SAFETY: the same fixed-size struct goes back.
        unsafe { crate::handlers::copy_to_user(data, &info) }.map_err(|_| FsError::BadAddress)?;
        Ok(Some(0))
    }

    /// Record the opener's capability verdicts (see `opener_net_admin`,
    /// `opener_init_net_admin` and `opener_init_sys_admin`).
    pub(crate) fn record_opener_net_admin(&self, task: u64) {
        self.opener_net_admin
            .store(self.task_net_admin(task), Ordering::Release);
        self.opener_init_net_admin.store(
            crate::handlers::task_capable(task, crate::handlers::CAP_NET_ADMIN),
            Ordering::Release,
        );
        #[cfg(feature = "container")]
        {
            *self.opener_cred.lock() = crate::handlers::CapCred::of(task);
        }
        self.opener_init_sys_admin.store(
            crate::handlers::task_capable(task, crate::handlers::CAP_SYS_ADMIN),
            Ordering::Release,
        );
    }

    /// `ioctl(fd, SIOCETHTOOL, &ifreq)` — Linux `dev_ioctl` + `dev_ethtool`.
    /// The ifreq names the device (cut at IFNAMSIZ-1 and at an alias `:`);
    /// `ifr_data` points at the command struct, whose first word is the
    /// ETHTOOL_* command. Order is Linux's: copy the ifreq and read the
    /// command (-EFAULT), find the device in this socket's namespace
    /// (-ENODEV), read an ETHTOOL_PERQUEUE sub-command (-EFAULT), require
    /// CAP_NET_ADMIN for everything outside `__dev_ethtool`'s "anyone" list
    /// (-EPERM), then a command the driver lacks is -EOPNOTSUPP. NARF drivers
    /// implement GDRVINFO and GLINK.
    fn ethtool_ioctl(&self, arg: usize) -> Result<u64, FsError> {
        const ETHTOOL_GDRVINFO: u32 = 0x03;
        const ETHTOOL_GLINK: u32 = 0x0a;
        const ETHTOOL_PERQUEUE: u32 = 0x4b;
        // `__dev_ethtool`: the commands anyone may issue, in Linux's order.
        const ANYONE: [u32; 36] = [
            0x01, // ETHTOOL_GSET
            0x03, // ETHTOOL_GDRVINFO
            0x07, // ETHTOOL_GMSGLVL
            0x0a, // ETHTOOL_GLINK
            0x0e, // ETHTOOL_GCOALESCE
            0x10, // ETHTOOL_GRINGPARAM
            0x12, // ETHTOOL_GPAUSEPARAM
            0x14, // ETHTOOL_GRXCSUM
            0x16, // ETHTOOL_GTXCSUM
            0x18, // ETHTOOL_GSG
            0x37, // ETHTOOL_GSSET_INFO
            0x1b, // ETHTOOL_GSTRINGS
            0x1d, // ETHTOOL_GSTATS
            0x4a, // ETHTOOL_GPHYSTATS
            0x1e, // ETHTOOL_GTSO
            0x20, // ETHTOOL_GPERMADDR
            0x21, // ETHTOOL_GUFO
            0x23, // ETHTOOL_GGSO
            0x2b, // ETHTOOL_GGRO
            0x25, // ETHTOOL_GFLAGS
            0x27, // ETHTOOL_GPFLAGS
            0x29, // ETHTOOL_GRXFH
            0x2d, // ETHTOOL_GRXRINGS
            0x2e, // ETHTOOL_GRXCLSRLCNT
            0x2f, // ETHTOOL_GRXCLSRULE
            0x30, // ETHTOOL_GRXCLSRLALL
            0x38, // ETHTOOL_GRXFHINDIR
            0x46, // ETHTOOL_GRSSH
            0x3a, // ETHTOOL_GFEATURES
            0x3c, // ETHTOOL_GCHANNELS
            0x41, // ETHTOOL_GET_TS_INFO
            0x44, // ETHTOOL_GEEE
            0x48, // ETHTOOL_GTUNABLE
            0x4e, // ETHTOOL_PHY_GTUNABLE
            0x4c, // ETHTOOL_GLINKSETTINGS
            0x50, // ETHTOOL_GFECPARAM
        ];
        let mut ifreq = [0u8; 40];
        // SAFETY: a 64-bit `struct ifreq` is 40 bytes; the guarded copy
        // validates the user range.
        if unsafe { crate::handlers::copy_from_user(&mut ifreq, arg as u64) }.is_err() {
            return Err(FsError::BadAddress);
        }
        let data = u64::from_ne_bytes(ifreq[16..24].try_into().unwrap());
        let mut word = [0u8; 4];
        // SAFETY: as above; `ifr_data` is a user pointer to the command.
        if unsafe { crate::handlers::copy_from_user(&mut word, data) }.is_err() {
            return Err(FsError::BadAddress);
        }
        let ethcmd = u32::from_ne_bytes(word);
        // `dev_ioctl`: `ifr_name[IFNAMSIZ-1] = 0`, then an alias suffix
        // (`eth0:1`) is cut at the colon.
        let name_len = ifreq[..15]
            .iter()
            .position(|byte| *byte == 0 || *byte == b':')
            .unwrap_or(15);
        let name = core::str::from_utf8(&ifreq[..name_len]).map_err(|_| FsError::NotFound)?;
        // Every network namespace has its own `lo`.
        let iface = narf_net::iface::dev_get_by_name(self.net_ns_id(), name);
        // From here on `name` is the kernel's own name of the device.
        let name = match &iface {
            Some(dev) => dev.name.as_str(),
            None if name == "lo" => name,
            None => return Err(FsError::NotFound),
        };
        let sub_cmd = if ethcmd == ETHTOOL_PERQUEUE {
            let mut sub = [0u8; 4];
            // SAFETY: as above; the sub-command follows the command word.
            if unsafe { crate::handlers::copy_from_user(&mut sub, data.wrapping_add(4)) }.is_err() {
                return Err(FsError::BadAddress);
            }
            u32::from_ne_bytes(sub)
        } else {
            ethcmd
        };
        if !ANYONE.contains(&sub_cmd) && !self.task_net_admin(crate::handlers::current_task_id()) {
            return Err(FsError::OperationNotPermitted);
        }
        match ethcmd {
            ETHTOOL_GDRVINFO => {
                // struct ethtool_drvinfo: cmd, driver[32], version[32],
                // fw_version[32], bus_info[32], erom_version[32],
                // reserved2[12], then five u32 counts — 196 bytes.
                let (driver, version, bus_info) =
                    narf_net::iface::driver_info(name).ok_or(FsError::Unsupported)?;
                let mut info = [0u8; 196];
                info[0..4].copy_from_slice(&ETHTOOL_GDRVINFO.to_ne_bytes());
                let put = |info: &mut [u8; 196], at: usize, text: &str| {
                    let bytes = text.as_bytes();
                    let n = bytes.len().min(31);
                    info[at..at + n].copy_from_slice(&bytes[..n]);
                };
                put(&mut info, 4, driver);
                put(
                    &mut info,
                    36,
                    version.unwrap_or(crate::handlers::UTS_RELEASE),
                );
                if let Some(fw) = narf_net::iface::driver_fw_version(name) {
                    put(&mut info, 68, &fw);
                }
                put(&mut info, 100, &bus_info);
                let _ = narf_net::nic::with_control(name, |driver| {
                    info[176..180]
                        .copy_from_slice(&(driver.priv_flag_names().len() as u32).to_ne_bytes());
                    if let Ok(stats) = driver.statistics() {
                        info[180..184].copy_from_slice(&(stats.len() as u32).to_ne_bytes());
                    }
                    if let Ok(tests) = driver.diagnostics(false) {
                        info[184..188].copy_from_slice(&(tests.len() as u32).to_ne_bytes());
                    }
                    if let Ok(len) = driver.registers_len() {
                        info[192..196].copy_from_slice(&len.to_ne_bytes());
                    }
                    if let Ok((_, len)) = driver.nvm_info() {
                        info[188..192].copy_from_slice(&len.to_ne_bytes());
                    }
                    Ok(())
                });
                // SAFETY: `data` was readable above; the guarded copy
                // validates the whole struct.
                if unsafe { crate::handlers::copy_to_user(data, &info) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            ETHTOOL_GLINK => {
                // `ethtool_get_link`: netif_running && the driver's carrier;
                // `lo` is always on.
                // `ethtool_op_get_link` tells others of it first.
                let on = |nic: &narf_net::iface::NetIfaceSnapshot| {
                    if nic.link_up {
                        narf_net::iface::linkwatch_sync_dev(&nic.name);
                    }
                    nic.link_up && nic.carrier
                };
                let link = u32::from(name == "lo" || iface.as_ref().is_some_and(on));
                let mut value = [0u8; 8];
                value[0..4].copy_from_slice(&ETHTOOL_GLINK.to_ne_bytes());
                value[4..8].copy_from_slice(&link.to_ne_bytes());
                // SAFETY: as above.
                if unsafe { crate::handlers::copy_to_user(data, &value) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            _ => {
                let mut request = copy_ethtool_request(word, |request| {
                    // SAFETY: guarded user copy; the codec bounds every
                    // variable-length request to 64 KiB.
                    unsafe { crate::handlers::copy_from_user(request, data) }
                        .map_err(|_| FsError::BadAddress)
                })?;
                let result = match narf_net::ethtool::dev_ethtool_ioctl(name, &mut request) {
                    Ok(result) => result,
                    Err((e, copied)) => {
                        // `ethtool_get_rxfh` / `ethtool_get_rxfh_indir`
                        // copy the sizes out before failing; a fault there
                        // is their -EFAULT.
                        if copied != 0 {
                            // SAFETY: the prefix lies in the same bounded user
                            // buffer the request was copied from.
                            let wrote =
                                unsafe { crate::handlers::copy_to_user(data, &request[..copied]) };
                            if wrote.is_err() {
                                return Err(FsError::BadAddress);
                            }
                        }
                        return Err(map_admin_ioctl_error(narf_net::AdminError::DeviceError(e)));
                    }
                };
                // SAFETY: output occupies the same bounded user buffer.
                unsafe { crate::handlers::copy_to_user(data, &request) }
                    .map_err(|_| FsError::BadAddress)?;
                Ok(u64::from(result))
            }
        }
    }

    /// Linux `netlink_net_capable(skb, CAP_NET_ADMIN)`: both the socket's
    /// opener and the sending task are capable in its network namespace.
    fn netlink_net_admin(&self) -> bool {
        self.opener_net_admin.load(Ordering::Acquire)
            && self.task_net_admin(crate::handlers::current_task_id())
    }

    /// Linux `netlink_capable(skb, CAP_NET_ADMIN)`: opener and sender both
    /// hold CAP_NET_ADMIN in the initial user namespace.
    fn netlink_init_net_admin(&self) -> bool {
        self.opener_init_net_admin.load(Ordering::Acquire)
            && crate::handlers::task_capable(
                crate::handlers::current_task_id(),
                crate::handlers::CAP_NET_ADMIN,
            )
    }

    /// `netlink_capable(skb, CAP_SYS_ADMIN)`; see [`Self::netlink_init_net_admin`].
    fn netlink_init_sys_admin(&self) -> bool {
        self.opener_init_sys_admin.load(Ordering::Acquire)
            && crate::handlers::task_capable(
                crate::handlers::current_task_id(),
                crate::handlers::CAP_SYS_ADMIN,
            )
    }

    pub fn delegate_netlink_admin(&self, admin: narf_net::AdminHandle) -> Result<(), SockError> {
        if self.domain != AF_NETLINK || !matches!(self.protocol, NETLINK_ROUTE | NETLINK_GENERIC) {
            return Err(SockError::InvalidArg);
        }
        admin.check_live().map_err(|_| SockError::InvalidArg)?;
        if admin.net_ns_id().map_err(|_| SockError::InvalidArg)? != self.net_ns_id() {
            return Err(SockError::InvalidArg);
        }
        *self.netlink_admin.lock() = Some(admin);
        self.netlink_controls.lock().clear();
        Ok(())
    }

    pub fn delegate_netfilter_admin(
        &self,
        admin: narf_net::netfilter::NetfilterAdminHandle,
    ) -> Result<(), SockError> {
        if self.domain != AF_NETLINK
            || self.protocol != NETLINK_NETFILTER
            || self.net_ns_id() != admin.net_ns_id()
        {
            return Err(SockError::InvalidArg);
        }
        admin
            .check(narf_net::netfilter::NetfilterRights::READ)
            .map_err(|_| SockError::InvalidArg)?;
        *self.netfilter_admin.lock() = Some(admin);
        Ok(())
    }

    #[doc(hidden)]
    pub fn __test_has_netlink_admin(&self) -> bool {
        self.netlink_admin.lock().is_some()
    }

    /// Kernel-originated `NETLINK_ROUTE` multicast (`rtnl_notify` →
    /// `netlink_broadcast`): queue `message` on every route socket that hears
    /// `net_ns_id`, the device's namespace, and is a member of the group
    /// `group_mask` names.
    fn broadcast_netlink_route_kernel(net_ns_id: u64, group_mask: u32, message: &[u8]) {
        Self::broadcast_netlink_route_except(net_ns_id, group_mask, message, 0);
    }

    /// [`Self::broadcast_netlink_route_kernel`], but not to the socket with port
    /// `except` (`do_one_broadcast`), which is 0 for all.
    fn broadcast_netlink_route_except(
        net_ns_id: u64,
        group_mask: u32,
        message: &[u8],
        except: u32,
    ) {
        // The readers are system calls, the publisher may be in any domain.
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        for socket in netlink_port::netlink_sockets() {
            if socket.protocol != NETLINK_ROUTE
                || socket.netlink_groups.load(Ordering::Acquire) & group_mask == 0
                || (except != 0 && socket.netlink_portid.load(Ordering::Acquire) == except)
            {
                continue;
            }
            let group = group_mask.trailing_zeros() + 1;
            if let Some(origin) = socket.hear_namespace(net_ns_id, group) {
                socket.queue_netlink_multicast(origin, message);
            }
        }
        narf_net::readiness::notify(0);
    }

    /// [`Self::broadcast_netlink_route_kernel`] for a group that has a number alone.
    fn broadcast_netlink_route_group(net_ns_id: u64, group: u32, message: &[u8]) {
        for socket in netlink_port::netlink_sockets() {
            if socket.protocol != NETLINK_ROUTE
                || !socket.netlink_memberships.lock().contains(&group)
            {
                continue;
            }
            if let Some(origin) = socket.hear_namespace(net_ns_id, group) {
                socket.queue_netlink_multicast(origin, message);
            }
        }
        narf_net::readiness::notify(0);
    }

    fn netlink_addr(addr: &SockAddr) -> Option<(u32, u32)> {
        if addr.family != AF_NETLINK || addr.body.len() < 10 {
            return None;
        }
        let pid = u32::from_ne_bytes(addr.body[2..6].try_into().ok()?);
        let groups = u32::from_ne_bytes(addr.body[6..10].try_into().ok()?);
        Some((pid, groups))
    }

    fn netlink_sockaddr(portid: u32, groups: u32) -> SockAddr {
        let mut body = alloc::vec![0u8; 10];
        body[2..6].copy_from_slice(&portid.to_ne_bytes());
        body[6..10].copy_from_slice(&groups.to_ne_bytes());
        SockAddr {
            family: AF_NETLINK,
            body,
        }
    }

    /// Stamp each queued unicast netlink reply's `nlmsg_pid` with the
    /// destination socket's own port id. The Linux kernel sets a unicast
    /// reply's `nlmsg_pid` to the recipient's port id (see `netlink_ack` /
    /// `__nlmsg_put(skb, NETLINK_CB(in_skb).portid, ...)`), and sd-netlink's
    /// `parse_message_one` silently drops any non-broadcast message whose
    /// `nlmsg_pid` differs from its bound port. A reply stamped with 0 is
    /// therefore discarded, so a caller waiting on the ack (e.g. systemd's
    /// `loopback_setup`) never sees `n_messages` reach zero and spins in
    /// `ppoll` forever. Broadcast/multicast notifications keep `nlmsg_pid=0`
    /// (kernel origin) and are stamped separately, so only the direct replies
    /// pass through here. A `Vec` may carry more than one concatenated
    /// message; walk them by `nlmsg_len` alignment.
    fn stamp_netlink_reply_portid(messages: &mut [alloc::vec::Vec<u8>], portid: u32) {
        const NLMSG_HDRLEN: usize = 16;
        for msg in messages.iter_mut() {
            let mut off = 0;
            while off + NLMSG_HDRLEN <= msg.len() {
                let len = u32::from_ne_bytes([msg[off], msg[off + 1], msg[off + 2], msg[off + 3]])
                    as usize;
                if len < NLMSG_HDRLEN || off + len > msg.len() {
                    break;
                }
                // nlmsg_pid occupies bytes 12..16 of the nlmsghdr.
                msg[off + 12..off + 16].copy_from_slice(&portid.to_ne_bytes());
                off += (len + 3) & !3;
            }
        }
    }

    /// Whether the calling task may name another socket or a group as the
    /// destination of what it sends: Linux `netlink_allowed(sock,
    /// NL_CFG_F_NONROOT_SEND)`, asked by `netlink_sendmsg` for an address and
    /// by `netlink_connect`. Of all families only NETLINK_USERSOCK registers
    /// with that flag; every other one needs CAP_NET_ADMIN over the socket's
    /// network namespace. Requests to the kernel need nothing here.
    fn netlink_send_allowed(&self) -> bool {
        self.protocol == NETLINK_USERSOCK || self.task_net_admin(crate::handlers::current_task_id())
    }

    /// Whether the calling task may change this socket's multicast groups:
    /// Linux `netlink_allowed(sock, NL_CFG_F_NONROOT_RECV)`, asked by
    /// `netlink_bind` for a non-zero `nl_groups` and by `netlink_setsockopt`
    /// for both membership options. Of the families NARF implements, those
    /// below register with that flag; every other one needs CAP_NET_ADMIN over the socket's network
    /// namespace. Audit has the flag too, and `audit_multicast_bind` then
    /// asks a socket that joins (`join`) for `capable(CAP_AUDIT_READ)`.
    fn netlink_groups_allowed(&self, join: bool) -> bool {
        const CAP_AUDIT_READ: u32 = 37;
        let task = crate::handlers::current_task_id();
        match self.protocol {
            NETLINK_ROUTE | NETLINK_SOCK_DIAG | NETLINK_KOBJECT_UEVENT | NETLINK_GENERIC => true,
            NETLINK_AUDIT => !join || crate::handlers::task_capable(task, CAP_AUDIT_READ),
            _ => self.task_net_admin(task),
        }
    }

    /// Whether this socket is a member of the group that the kernel sends its
    /// uevents to, if it is one of NETLINK_KOBJECT_UEVENT.
    fn subscribe_uevents(&self, on: bool) {
        if self.protocol != NETLINK_KOBJECT_UEVENT {
            return;
        }
        if on {
            let scope = self.uevent_scope();
            if let SocketState::NetlinkUevent { reader } = &mut *self.state.lock() {
                reader.set_scope(scope);
            }
            // Register this monitor's durable cell so a uevent emit wakes it
            // directly (targeted) instead of via the notify(0) herd.
            register_uevent_readiness(&self.uevent_readiness);
        }
        self.netlink_uevent_subscribed.store(on, Ordering::Release);
        self.listen_to_uevents();
    }

    /// The uevents of this socket's network namespace.
    fn uevent_scope(&self) -> narf_filesystem::uevent::UeventScope {
        use narf_filesystem::uevent::UeventScope;
        if self.net_ns_id() == 0 {
            return UeventScope::Initial;
        }
        #[cfg(feature = "container")]
        if self
            .net_namespace
            .lock()
            .as_ref()
            .is_some_and(|ns| ns.owner_user_ns().is_initial())
        {
            return UeventScope::Namespace(self.net_ns_id());
        }
        UeventScope::OwnDevices(self.net_ns_id())
    }

    fn bind_netlink(&self, addr: &SockAddr) -> SocketOpResult {
        let (requested, groups) = match Self::netlink_addr(addr) {
            Some(v) => v,
            None => return SocketOpResult::Err(SockError::InvalidArg),
        };
        if groups != 0 {
            if !self.netlink_groups_allowed(false) {
                return SocketOpResult::Err(SockError::PermDenied);
            }
            self.netlink_realloc_groups();
        }
        // `netlink_bind`: an already-bound socket may bind again only to its
        // own portid (updating its groups); any other nl_pid is EINVAL.
        let current = self.netlink_portid.load(Ordering::Acquire);
        if current != 0 && requested != current {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        // `nlk->netlink_bind`: what the protocol itself asks for a group.
        if groups != 0 && !self.netlink_groups_allowed(true) {
            return SocketOpResult::Err(SockError::PermDenied);
        }
        if requested == 0 {
            self.ensure_netlink_portid();
        } else {
            match self.claim_netlink_portid(requested) {
                Some(portid) if portid == requested => {}
                // Another thread gave the socket a port id just now.
                Some(_) => return SocketOpResult::Err(SockError::Busy),
                None => return SocketOpResult::Err(SockError::AddrInUse),
            }
        }
        self.netlink_groups.store(groups, Ordering::Release);
        // Joining group 1 on NETLINK_KOBJECT_UEVENT is what subscribes this
        // socket to the KERNEL uevent multicast (Linux: `netlink_bind` →
        // `netlink_update_subscriptions`). A groups=0 bind — udev's
        // MONITOR_GROUP_NONE worker monitor — deliberately joins nothing.
        self.subscribe_uevents(groups & 1 != 0);
        {
            let mut memberships = self.netlink_memberships.lock();
            memberships.retain(|group| *group > 32);
            for bit in 0..32 {
                if groups & (1u32 << bit) != 0 {
                    memberships.insert(bit + 1);
                }
            }
        }
        SocketOpResult::Ok(0)
    }

    /// Deliver a send addressed to a userspace netlink port. `None` means the
    /// destination is the kernel endpoint and protocol dispatch should proceed.
    fn send_netlink_user(
        &self,
        buf: &[u8],
        explicit: Option<&SockAddr>,
        explicit_cred: Option<Ucred>,
    ) -> Option<SocketOpResult> {
        let destination = explicit.and_then(Self::netlink_addr).unwrap_or_else(|| {
            (
                self.netlink_peer_portid.load(Ordering::Acquire),
                self.netlink_peer_groups.load(Ordering::Acquire),
            )
        });
        // The peer of a connected socket was checked by `connect_netlink`.
        if explicit.is_some() && destination != (0, 0) && !self.netlink_send_allowed() {
            return Some(SocketOpResult::Err(SockError::PermDenied));
        }
        // Debug-feature only: udev's manager hands each device to a specific
        // worker by netlink UNICAST to that worker's autobound portid
        // (`device_monitor_send(monitor, &worker->address, dev)`). Log EVERY
        // send's resolved destination, including the (0,0) case that falls
        // through to "accept and discard" — a device silently dropped there
        // reaches no worker at all, and a device delivered to the wrong
        // worker makes that worker process an event it was never assigned,
        // which is what `assert(worker->event)` catches.
        #[cfg(feature = "unix-latency-trace")]
        {
            use core::fmt::Write as _;
            static SHOWN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
            if SHOWN.fetch_add(1, Ordering::Relaxed) < 4000 {
                let task = crate::handlers::current_task_id();
                let comm = crate::handlers::proc_comm_of_task(task).unwrap_or_default();
                let _ = writeln!(
                    narf_console::Writer,
                    "  nl-send: tid={} comm={} proto={} to_port={} to_groups={} len={}",
                    task,
                    comm,
                    self.protocol,
                    destination.0,
                    destination.1,
                    buf.len()
                );
            }
        }
        // `netlink_sendmsg`: a datagram has to fit `sk_sndbuf`.
        if buf.len() > (self.options.lock().sndbuf as usize).saturating_sub(32) {
            return Some(SocketOpResult::Err(SockError::MsgSize));
        }
        if destination == (0, 0) {
            return None;
        }
        let sender_cred = explicit_cred.unwrap_or_else(crate::handlers::current_scm_ucred);
        // Multicast: deliver to every socket subscribed to the group.
        //
        // This used to return NotSupported outright, on the reasoning that
        // "userspace multicast requires authority NARF does not grant". That
        // broke udev completely (task #12). After a worker processes a
        // device, udevd broadcasts the result to its libudev listeners on the
        // UDEV_MONITOR_UDEV group; EOPNOTSUPP there is not a slow path, it is
        // fatal:
        //
        //   sd-device-monitor(manager): Failed to send device to netlink
        //       monitor: Operation not supported
        //   Failed to broadcast event (SEQNUM=23) to libudev listeners
        //   Worker [20] exited with return code 1.
        //   Event loop failed: Operation not supported
        //
        // udevd's event loop dies, so /run/udev/data stays empty, no input
        // device ever gets a `seat` tag, libinput enumerates nothing, and the
        // Wayland seat advertises keyboard-only — the dead mouse.
        //
        // Linux does NOT refuse this. `netlink_sendmsg` gates multicast on
        // `netlink_allowed(sock, NL_CFG_F_NONROOT_SEND)` and fails with
        // EPERM, not EOPNOTSUPP — and udevd runs with CAP_NET_ADMIN, so it is
        // allowed (`netlink_send_allowed` above).
        //
        // The group is not the whole destination: the message then goes to the
        // port id too, which is the kernel's if it is 0, and what comes of
        // that is the answer of the call.
        if destination.0 == 0 {
            self.broadcast_netlink_user(buf, destination, sender_cred);
            return None;
        }
        let sender = self.ensure_netlink_portid();
        let last_wake = send_room::SendRoom::last_wake();
        let Some(target) = self.netlink_peer(destination.0) else {
            self.broadcast_netlink_user(buf, destination, sender_cred);
            return Some(SocketOpResult::Err(SockError::ConnectionRefused));
        };
        // `netlink_attachskb`: wait, or -EAGAIN, while the receiver's
        // `SO_RCVBUF` is full.
        if !target.netlink_charge(buf.len()) {
            if let Some(room) = self.send_room.as_ref() {
                target.netlink_send_waiters.lock().add(room);
            }
            // It may have been read since, and nobody woken.
            if !target.netlink_charge(buf.len()) {
                send_room::SendRoom::note_failed_send(last_wake);
                return Some(SocketOpResult::Err(SockError::WouldBlock));
            }
        }
        // Not before there is room: a send that waits comes here once.
        self.broadcast_netlink_user(buf, destination, sender_cred);
        // Copied before the inbox is locked: it is as long as the caller likes.
        let packet = NetlinkUserPacket {
            payload: buf.to_vec(),
            sender_portid: sender,
            sender_cred,
            group: 0,
            group_mask: 0,
            nsid: None,
        };
        target.netlink_user_inbox.lock().push_back(packet);
        // Durable targeted wake: fire BOTH the target's `uevent_readiness` cell
        // (a NetlinkUevent monitor arms this one — the load-bearing logind
        // group-2 sd-device case, whose broadcast lands in this inbox) AND its
        // `netlink_readiness` cell (a non-uevent Route/Generic family arms that
        // one). A socket arms only one, so the other set/notify is a no-op; both
        // fire on every arrival so an EPOLLET consumer cannot miss a same-level
        // delivery. `notify(0)` remains the non-epoll fallback.
        target.uevent_readiness.set(narf_filesystem::POLL_IN, 0);
        target.uevent_readiness.notify(narf_filesystem::POLL_IN);
        target.wake_netlink_readable();
        narf_net::readiness::notify(0);
        Some(SocketOpResult::Ok(buf.len() as u64))
    }

    /// Netlink sendmsg path when userspace supplied an authenticated
    /// `SCM_CREDENTIALS` record. User-to-user delivery retains that identity;
    /// a request addressed to the kernel follows the normal protocol handler.
    pub(crate) fn netlink_sendmsg_with_cred(
        self: &TcbArc<Self>,
        buf: &[u8],
        flags: u32,
        addr: Option<SockAddr>,
        cred: Ucred,
    ) -> SocketOpResult {
        if let Some(result) = self.send_netlink_user(buf, addr.as_ref(), Some(cred)) {
            result
        } else if self.protocol == NETLINK_KOBJECT_UEVENT {
            self.uevent_net_rcv(buf, cred, addr.is_some());
            SocketOpResult::Ok(buf.len() as u64)
        } else {
            // What is left is for the kernel; a group has it already.
            let addr = Some(Self::netlink_sockaddr(0, 0));
            self.dispatch_op(SocketOp::Send { buf, flags, addr })
        }
    }

    /// `sockaddr_nl.nl_groups` multicast send — Linux `netlink_broadcast`.
    /// Nothing without a group in `destination` (port id, group mask).
    ///
    /// The mask is the raw `nl_groups` bitmask the sender supplied. Linux
    /// derives the group NUMBER with `ffs()` (the index of the lowest set
    /// bit, 1-based) and reports it back to receivers re-encoded as a mask
    /// via `netlink_group_mask()`, so that round-trip is preserved here.
    ///
    /// Delivery is best-effort: Linux's `netlink_sendmsg` ignores
    /// `netlink_broadcast`'s return value.
    fn broadcast_netlink_user(&self, buf: &[u8], destination: (u32, u32), sender_cred: Ucred) {
        let (portid, group_mask) = destination;
        if group_mask == 0 {
            return;
        }
        // Linux `ffs(addr->nl_groups)`.
        let group = group_mask.trailing_zeros() + 1;
        let sender = self.ensure_netlink_portid();
        let mut delivered = 0usize;
        for target in netlink_port::netlink_sockets() {
            if target.protocol != self.protocol {
                continue;
            }
            // Never loop a broadcast back to its sender, and leave the socket
            // that gets the message by its port id to that (`exclude_sk` and
            // `portid` in `do_one_broadcast`).
            let target_portid = target.netlink_portid.load(Ordering::Acquire);
            if target_portid == sender || (portid != 0 && target_portid == portid) {
                continue;
            }
            if !target.netlink_memberships.lock().contains(&group) {
                continue;
            }
            let Some(origin) = target.hear_namespace(self.net_ns_id(), group) else {
                continue;
            };
            // `do_one_broadcast`: a member that reads too slowly loses the
            // message and learns of it.
            if !target.netlink_charge(buf.len()) {
                target.netlink_overrun();
                continue;
            }
            let packet = NetlinkUserPacket {
                payload: buf.to_vec(),
                sender_portid: sender,
                sender_cred,
                group,
                group_mask,
                nsid: origin.nsid,
            };
            target.netlink_user_inbox.lock().push_back(packet);
            // Durable, targeted, lost-wake-proof wake on ARRIVAL. Fire BOTH the
            // target's `uevent_readiness` cell — armed by a NetlinkUevent
            // monitor's epoll registration (`Arm::Uevent`); the load-bearing
            // group-2 sd-device case is logind, which re-fires and drains each
            // re-broadcast device — AND its `netlink_readiness` cell, armed by a
            // non-uevent Route/Generic family (`Arm::Netlink`). A socket arms
            // exactly one, so the other set/notify is a no-op. `notify` re-fires
            // on a same-level refill. The `notify(0)` herd below stays only as
            // the fallback for a NON-epoll waiter (a plain `recv`/`ppoll` blocker
            // parks on the generation guard, not a cell).
            target.uevent_readiness.set(narf_filesystem::POLL_IN, 0);
            target.uevent_readiness.notify(narf_filesystem::POLL_IN);
            target.wake_netlink_readable();
            delivered += 1;
        }
        if delivered > 0 {
            // Fallback herd wake for non-epoll waiters + non-uevent families
            // (see the per-target durable wake above).
            narf_net::readiness::notify(0);
        }
    }

    fn recv_netlink_user(&self, buf: &mut [u8], flags: u32) -> Option<SocketOpResult> {
        let packet = {
            let mut inbox = self.netlink_user_inbox.lock();
            if flags & MSG_PEEK != 0 {
                inbox.front().map(|packet| NetlinkUserPacket {
                    payload: packet.payload.clone(),
                    sender_portid: packet.sender_portid,
                    sender_cred: packet.sender_cred,
                    group: packet.group,
                    group_mask: packet.group_mask,
                    nsid: packet.nsid,
                })
            } else {
                inbox.pop_front()
            }
        }?;
        if flags & MSG_PEEK == 0 {
            self.netlink_uncharge(skb_truesize(packet.payload.len(), 0));
        }
        self.fill_from_netlink_dump(buf.len());
        let n = buf.len().min(packet.payload.len());
        buf[..n].copy_from_slice(&packet.payload[..n]);
        // Report the ORIGINATING group, not a hardcoded 0. Linux's
        // `netlink_recvmsg` sets `addr->nl_groups =
        // netlink_group_mask(NETLINK_CB(skb).dst_group)`, and libudev keys
        // its unicast-vs-multicast trust decision on exactly this field: a
        // broadcast that arrives claiming nl_groups==0 is treated as an
        // untrusted unicast and dropped on the floor.
        self.netlink_recv_groups
            .lock()
            .insert(crate::handlers::current_task_id(), packet.group);
        self.record_netlink_nsid(packet.nsid);
        self.netlink_user_recv_creds
            .lock()
            .insert(crate::handlers::current_task_id(), packet.sender_cred);
        let peer = Some(Self::netlink_sockaddr(
            packet.sender_portid,
            packet.group_mask,
        ));
        Some(if n < packet.payload.len() {
            SocketOpResult::ReceivedTruncated {
                copied: n,
                full_len: packet.payload.len(),
                peer,
            }
        } else {
            SocketOpResult::Received { n, peer }
        })
    }

    /// Mark this netlink socket readable and fire its wait-queue: a newly queued
    /// kernel reply or userspace inbox message is a fresh epoll ready-list edge
    /// (the Linux netlink wakeup). `set` latches POLL_IN so a concurrent `arm`
    /// returns Ready; `notify` wakes every armed waiter unconditionally so a
    /// same-level refill (a monitor draining one message between EPOLLET scans,
    /// then another arriving while the mask stays POLL_IN) is still delivered.
    /// A drain needs no counterpart: `poll_readiness` reads the live queue and
    /// `arm_readiness` reconciles the cell. Call OUTSIDE the `state` lock.
    fn wake_netlink_readable(&self) {
        self.netlink_readiness.set(narf_filesystem::POLL_IN, 0);
        self.netlink_readiness.notify(narf_filesystem::POLL_IN);
    }

    fn record_kernel_netlink_group(&self, group: u32) {
        self.netlink_user_recv_creds
            .lock()
            .remove(&crate::handlers::current_task_id());
        self.netlink_recv_groups
            .lock()
            .insert(crate::handlers::current_task_id(), group);
    }

    /// Consume the send-time credential associated with the user netlink
    /// datagram just dequeued by this task. `None` means the datagram came
    /// from a kernel queue and must use the kernel credential.
    pub fn take_netlink_user_recv_cred(&self) -> Option<Ucred> {
        self.netlink_user_recv_creds
            .lock()
            .remove(&crate::handlers::current_task_id())
    }

    /// `nl_pktinfo.group` is a numeric multicast group, while
    /// `sockaddr_nl.nl_groups` is the legacy 32-bit membership mask. Keep the
    /// queued numeric identity for ancillary data and translate it only when
    /// constructing the source address returned by recvmsg.
    fn netlink_group_mask(group: u32) -> u32 {
        group
            .checked_sub(1)
            .filter(|bit| *bit < u32::BITS)
            .map_or(0, |bit| 1u32 << bit)
    }

    pub fn netlink_pktinfo(&self) -> Option<u32> {
        let group = self
            .netlink_recv_groups
            .lock()
            .remove(&crate::handlers::current_task_id());
        (self.domain == AF_NETLINK && self.netlink_pktinfo.load(Ordering::Acquire))
            .then(|| group.unwrap_or(0))
    }

    fn connect_netlink(&self, addr: &SockAddr) -> SocketOpResult {
        // `netlink_connect`: AF_UNSPEC resets the default destination to the
        // kernel and succeeds.
        if addr.family == AF_UNSPEC {
            self.netlink_connected.store(false, Ordering::Release);
            self.netlink_peer_portid.store(0, Ordering::Release);
            self.netlink_peer_groups.store(0, Ordering::Release);
            return SocketOpResult::Ok(0);
        }
        let (portid, groups) = match Self::netlink_addr(addr) {
            Some(v) => v,
            None => return SocketOpResult::Err(SockError::InvalidArg),
        };
        if (portid, groups) != (0, 0) && !self.netlink_send_allowed() {
            return SocketOpResult::Err(SockError::PermDenied);
        }
        self.ensure_netlink_portid();
        self.netlink_peer_portid.store(portid, Ordering::Release);
        self.netlink_peer_groups.store(groups, Ordering::Release);
        self.netlink_connected.store(true, Ordering::Release);
        SocketOpResult::Ok(0)
    }

    /// Stamp this socket end's owning credentials (see `local_cred`).
    /// Called by `sys_socket`/`sys_socketpair` right after creation.
    pub fn set_local_cred(&self, cred: Ucred) {
        *self.local_cred.lock() = cred;
    }

    /// This socket end's owning credentials.
    pub fn local_cred(&self) -> Ucred {
        *self.local_cred.lock()
    }

    pub fn set_local_groups(&self, groups: Vec<u32>) {
        *self.local_groups.lock() = groups;
    }

    pub fn local_groups(&self) -> Vec<u32> {
        narf_lib::sync::vec_snapshot_pre_reserved(&self.local_groups)
    }

    /// The connected peer's credentials (SO_PEERCRED source).
    pub fn peer_cred(&self) -> Ucred {
        *self.peer_cred.lock()
    }

    fn set_peer_cred(&self, cred: Ucred) {
        *self.peer_cred.lock() = cred;
    }

    fn set_peer_groups(&self, groups: Vec<u32>) {
        *self.peer_groups.lock() = groups;
    }

    pub fn peer_groups(&self) -> Vec<u32> {
        narf_lib::sync::vec_snapshot_pre_reserved(&self.peer_groups)
    }

    /// Whether `SO_PASSCRED` is enabled — recvmsg attaches SCM_CREDENTIALS.
    pub fn passcred(&self) -> bool {
        self.passcred.load(Ordering::Acquire)
    }

    /// `SO_OOBINLINE` (`SOCK_URGINLINE`): urgent data is delivered
    /// inline in the normal stream instead of held for
    /// `recv(MSG_OOB)` (Linux `tcp_recv_urg` refuses MSG_OOB with
    /// -EINVAL under it, and `tcp_poll` reports no EPOLLPRI).
    fn oobinline(&self) -> bool {
        self.options.lock().ext.oobinline
    }

    fn set_passcred(&self, enabled: bool) {
        self.passcred.store(enabled, Ordering::Release);
        if let SocketState::UnixConnected { rx, .. } = &*self.state.lock() {
            rx.set_capture_credentials(enabled);
        }
    }

    pub(crate) fn stash_inet6_recv_ancillary(&self, ancillary: Inet6RecvAncillary) {
        self.inet6_recv_ancillary
            .lock()
            .insert(crate::handlers::current_task_id(), ancillary);
    }

    pub(crate) fn take_inet6_recv_ancillary(&self) -> Option<Inet6RecvAncillary> {
        self.inet6_recv_ancillary
            .lock()
            .remove(&crate::handlers::current_task_id())
    }

    /// Record (or, for `None`, forget) the receive info of the datagram the
    /// current task is receiving, for its recvmsg's control messages.
    pub(crate) fn stash_inet4_recv_ancillary(&self, rx: Option<Inet4RxInfo>) {
        let task = crate::handlers::current_task_id();
        let mut map = self.inet4_recv_ancillary.lock();
        match rx {
            Some(rx) => {
                map.insert(task, rx);
            }
            None => {
                map.remove(&task);
            }
        }
    }

    pub(crate) fn take_inet4_recv_ancillary(&self) -> Option<Inet4RxInfo> {
        self.inet4_recv_ancillary
            .lock()
            .remove(&crate::handlers::current_task_id())
    }

    pub(crate) fn inet4_cmsg_options(&self) -> Inet4CmsgOptions {
        let net_ns_id = self.net_ns_id();
        let o = self.options.lock();
        Inet4CmsgOptions {
            pktinfo: o.ip_pktinfo,
            recvttl: o.ip_recvttl,
            recvtos: o.ext.ip_recvtos,
            recvopts: o.ext.ip_recvopts,
            retopts: o.ext.ip_retopts,
            net_ns_id,
            origdstaddr: o.ext.ip_origdstaddr,
            fragsize: o.ext.ip_recvfragsize,
        }
    }

    /// `udp_test_bit(GRO_ENABLED, sk)`: whether recvmsg reports `UDP_GRO`.
    pub(crate) fn udp_gro_enabled(&self) -> bool {
        self.is_udp() && self.options.lock().ext.udp_gro
    }

    pub(crate) fn inet6_cmsg_options(&self) -> Inet6CmsgOptions {
        let options = self.options.lock();
        Inet6CmsgOptions {
            pktinfo: options.ipv6_recvpktinfo,
            hoplimit: options.ipv6_recvhoplimit,
            tclass: options.ext.ipv6_recvtclass,
            origdstaddr: options.ext.ipv6_recvorigdstaddr,
            headers: options.ext.asked_headers(),
            old_pktinfo: options.ext.ipv6_2292pktinfo,
            old_hoplimit: options.ext.ipv6_2292hoplimit,
            fragsize: options.ext.ipv6_recvfragsize,
        }
    }

    /// Credentials to attach to the current recvmsg's `SCM_CREDENTIALS`
    /// ancillary message. Packet and stream sockets report the send-time
    /// identity attached to the record/range just consumed.
    pub fn recvmsg_cred(&self) -> Option<Ucred> {
        if self.kind == SOCK_DGRAM || self.kind == SOCK_SEQPACKET {
            let rx = match &*self.state.lock() {
                SocketState::UnixConnected { rx, .. } => Some(rx.clone()),
                _ => None,
            };
            if let Some(cred) = rx.and_then(|rx| rx.take_delivered_packet_cred()) {
                return cred;
            }
        }
        if self.kind == SOCK_DGRAM {
            if matches!(&*self.state.lock(), SocketState::UnixConnected { .. }) {
                None
            } else {
                // Per-RECORD, keyed by the receiving task. Removing the entry
                // here is what bounds the map; any rights still attached were
                // not asked for and are dropped with it (see the field docs
                // for the required take-fds-first ordering).
                self.dgram_recv_ancillary
                    .lock()
                    .remove(&crate::handlers::current_task_id())
                    .and_then(|a| a.cred)
            }
        } else {
            let state = self.state.lock();
            match &*state {
                SocketState::UnixConnected { rx, .. } => rx.take_delivered_packet_cred().flatten(),
                _ => Some(*self.peer_cred.lock()),
            }
        }
    }

    /// Stamp this socket's network-namespace id (see field docs).
    pub fn set_net_ns_id(&self, id: u64) {
        let retired = {
            let mut source = self.native_source.lock();
            if self.net_ns_id.load(Ordering::Acquire) == id {
                None
            } else {
                let retired = source.retire();
                *source = narf_net::native_emission::ProviderLifetime::new();
                self.net_ns_id.store(id, Ordering::Release);
                Some(retired)
            }
        };
        if let Some(retired) = retired {
            retired.notify();
            self.tstamp.set_net_ns(id);
            // A socket gets its namespace when it is made, before anyone sets an
            // option on it.
            if has_tcp_options(self.domain, self.kind, self.protocol) {
                let sysctls = self.tcp_sysctls();
                self.options.lock().take_tcp_sysctls(&sysctls);
            }
            // The net-layer half of a raw ICMPv6 socket filters by namespace.
            if let SocketState::Inet6Raw {
                icmp6_sock_id: Some(sock),
                ..
            } = &*self.state.lock()
            {
                narf_net::ipv6::icmp6_sock::set_net_ns(*sock, id);
            }
        }
    }

    #[cfg(feature = "container")]
    pub fn set_net_namespace(&self, namespace: Arc<crate::namespaces::NetNamespace>) {
        self.set_net_ns_id(namespace.id());
        *self.net_namespace.lock() = Some(namespace);
    }

    /// `sock_net(sk)->ipv4`: the TCP sysctls of this socket's namespace.
    fn tcp_sysctls(&self) -> narf_lib::sysctl::tcp::Namespace {
        narf_lib::sysctl::tcp::of(self.net_ns_id())
    }

    /// The backlog that listen(2) gives, at most `net.core.somaxconn`.
    fn clamp_backlog(&self, backlog: u32) -> u32 {
        self.tcp_sysctls().clamp_backlog(backlog as usize) as u32
    }

    /// This socket's network-namespace id (0 = host/default).
    pub fn net_ns_id(&self) -> u64 {
        self.net_ns_id.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Create a pre-connected AF_UNIX SOCK_STREAM pair for
    /// `socketpair(2)`. Mints two ring buffers and crosses tx/rx so
    /// each end's `tx` is the other end's `rx` — the same wiring the
    /// `connect()`/`accept()` handshake produces, minus the named
    /// listener lookup. Both ends come back already `UnixConnected`.
    pub fn unix_pair(kind: u32) -> (TcbArc<Self>, TcbArc<Self>) {
        let a = Self::new(AF_UNIX, kind);
        let b = Self::new(AF_UNIX, kind);
        let a_to_b = Arc::new(RingBuf::new());
        let b_to_a = Arc::new(RingBuf::new());
        *a.state.lock() = SocketState::UnixConnected {
            tx: a_to_b.clone(),
            rx: b_to_a.clone(),
            local_addr: None,
        };
        *b.state.lock() = SocketState::UnixConnected {
            tx: b_to_a,
            rx: a_to_b,
            local_addr: None,
        };
        (a, b)
    }

    pub fn unix_stream_pair() -> (TcbArc<Self>, TcbArc<Self>) {
        Self::unix_pair(SOCK_STREAM)
    }

    /// Cross-wire two connected ends' peer credentials. Both ends of a
    /// `socketpair` (and the two halves of a `connect`/`accept`) belong to
    /// the same or cooperating processes; each end's `SO_PEERCRED` should
    /// report the OTHER end's owning identity.
    pub fn cross_peer_creds(a: &TcbArc<Self>, b: &TcbArc<Self>) {
        let ca = a.local_cred();
        let cb = b.local_cred();
        a.set_peer_cred(cb);
        b.set_peer_cred(ca);
        let ga = a.local_groups();
        let gb = b.local_groups();
        a.set_peer_groups(gb);
        b.set_peer_groups(ga);
    }

    /// Toggle the O_NONBLOCK flag (fcntl F_SETFL path).
    /// Whether the socket is still in its initial (never bound / connected)
    /// state — bind(2) uses it to decide whether a pathname node may be
    /// created before the family op runs its already-bound check.
    pub(crate) fn is_fresh(&self) -> bool {
        matches!(&*self.state.lock(), SocketState::Fresh)
    }

    pub fn set_nonblock(&self, on: bool) {
        self.nonblock.store(on, Ordering::Release);
    }

    /// An Internet-family datagram socket.
    pub fn is_inet_dgram(&self) -> bool {
        matches!(self.domain, AF_INET | AF_INET6) && self.kind == SOCK_DGRAM
    }

    /// Whether an EPIPE from a send raises SIGPIPE (absent MSG_NOSIGNAL).
    /// Linux signals only from the byte-stream paths — `sk_stream_error`
    /// (TCP) and `unix_stream_sendmsg`. Datagram and seqpacket EPIPEs come
    /// from `sock_alloc_send_pskb` / `unix_dgram_sendmsg`, which never signal.
    pub fn epipe_raises_sigpipe(&self) -> bool {
        self.kind == SOCK_STREAM
    }

    pub fn is_unix(&self) -> bool {
        self.domain == AF_UNIX
    }

    pub fn is_nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Acquire)
    }

    /// Drain the pending async error. SO_ERROR consumes-and-clears.
    pub fn take_pending_error(&self) -> Option<SockError> {
        self.pending_error.lock().take()
    }

    /// Consume the error that the peer of a connection within the host left:
    /// ECONNRESET by an AF_UNIX stream/seqpacket socket that closed with
    /// unread data (`unix_release_sock`: `if (skb || embrion)
    /// WRITE_ONCE(skpair->sk_err, ECONNRESET)`), and what `tcp_reset` says by
    /// a TCP one that reset the connection. Like `sk_err` it is reported once:
    /// `sock_error` exchanges it for 0.
    pub(crate) fn take_peer_reset(&self) -> Option<SockError> {
        match &*self.state.lock() {
            SocketState::UnixConnected { tx, .. }
            | SocketState::InetConnected { tx, .. }
            | SocketState::Inet6Connected { tx, .. } => tx.take_reset(),
            _ => None,
        }
    }

    /// The reset that a call came upon after it had moved data already is for
    /// the next one.
    pub(crate) fn keep_reset(&self) {
        if let Some((_, tx)) = self.loopback_rings() {
            tx.reset.store(errno::ECONNRESET as i32, Ordering::Release);
            tx.sync_readiness(narf_filesystem::POLL_ERR);
        }
    }

    /// Record an async error so a subsequent getsockopt(SO_ERROR)
    /// can report it. Used by connect/send failure paths.
    pub fn set_pending_error(&self, e: SockError) {
        *self.pending_error.lock() = Some(e);
    }

    /// `do_recvmmsg`: a call that received something ended with `errno`, which
    /// is for the next receive or `SO_ERROR` (`sk_err`).
    pub(crate) fn keep_recvmmsg_error(&self, errno: i64) {
        if errno != errno::EAGAIN {
            self.set_pending_error(SockError::Stack(errno as i32));
        }
    }

    /// Queue an extended error for `MSG_ERRQUEUE` (IP_RECVERR) and wake pollers
    /// (`POLLERR`). Bounded so a flood of ICMP errors can't grow it without
    /// limit.
    pub(crate) fn push_inet_err(&self, e: ExtSockError) {
        self.push_err_entry(ErrQueueEntry::Ext(e));
    }

    /// [`Self::push_inet_err`] for any ICMP or local error. What it quotes is
    /// charged to the receive buffer (`sock_queue_err_skb`).
    pub(crate) fn push_err_entry(&self, entry: ErrQueueEntry) {
        const MAX_ERRQ: usize = 64;
        let rcvbuf = self.options.lock().rcvbuf as usize;
        let charge = entry.charge();
        let mut q = self.inet_err_queue.lock();
        if q.len() < MAX_ERRQ && self.err_rmem.load(Ordering::Acquire) + charge < rcvbuf {
            self.err_rmem.fetch_add(charge, Ordering::AcqRel);
            q.push_back(entry);
        }
    }

    /// `ip_local_error`: queue a locally detected send error for
    /// `MSG_ERRQUEUE` when IP_RECVERR is set (otherwise nothing is queued —
    /// the send's own return value is the only report), and wake pollers
    /// with POLLERR as `sock_queue_err_skb` → `sk_error_report` does.
    /// `daddr` / `port` are the datagram's destination and the socket's
    /// connected port (`inet->inet_dport`, 0 when unconnected).
    pub(crate) fn ip_local_error(&self, errno: u32, daddr: u32, port: u16, info: u32) {
        if !self.options.lock().ext.ip_recverr {
            return;
        }
        self.push_inet_err(ExtSockError {
            errno,
            origin: SO_EE_ORIGIN_LOCAL,
            icmp_type: 0,
            icmp_code: 0,
            info,
            offender_ip: [0; 4],
            name_ip: daddr.to_be_bytes(),
            name_port: port,
            payload: Vec::new(),
            data: [0; 4],
            rx: Default::default(),
        });
        self.dgram_readiness.notify(narf_filesystem::POLL_ERR);
        narf_net::readiness::notify(0);
    }

    /// Whether an extended error is queued (`poll` reports `POLLERR`).
    pub(crate) fn has_inet_err(&self) -> bool {
        !self.inet_err_queue.lock().is_empty()
    }

    /// Take this task's stashed error-queue entry (the `recvmsg` cmsg
    /// builder).
    pub(crate) fn take_inet_err_ancillary(&self) -> Option<ErrQueueEntry> {
        self.inet_err_ancillary
            .lock()
            .remove(&crate::handlers::current_task_id())
    }

    /// Whether the sends of this socket look at control messages at `SOL_IP` and
    /// `SOL_IPV6`: datagram, raw and ping sockets.
    pub(crate) fn takes_ip_cmsg(&self) -> bool {
        matches!(self.domain, AF_INET | AF_INET6) && matches!(self.kind, SOCK_DGRAM | SOCK_RAW)
    }

    /// Stash the `SOL_IP` and `SOL_IPV6` control messages of this task's
    /// in-flight `sendmsg`, consumed by the datagram send path.
    pub(crate) fn stash_send_ip_cmsg(&self, cmsg: SendIpCmsg) {
        self.send_ip_cmsg
            .lock()
            .insert(crate::handlers::current_task_id(), cmsg);
    }

    /// Take what [`Self::stash_send_ip_cmsg`] left (the datagram send path).
    pub(crate) fn take_send_ip_cmsg(&self) -> SendIpCmsg {
        self.send_ip_cmsg
            .lock()
            .remove(&crate::handlers::current_task_id())
            .unwrap_or_default()
    }

    /// Stash this task's in-flight `sendmsg` `SOL_UDP` cmsg outcome for the
    /// UDP send path (`udp_cmsg_send`).
    pub(crate) fn stash_send_udp_gso(&self, gso: Result<u16, i64>) {
        self.send_udp_gso
            .lock()
            .insert(crate::handlers::current_task_id(), gso);
    }

    /// Take this task's stashed `SOL_UDP` cmsg outcome.
    pub(crate) fn take_send_udp_gso(&self) -> Option<Result<u16, i64>> {
        self.send_udp_gso
            .lock()
            .remove(&crate::handlers::current_task_id())
    }

    pub(crate) fn txtime_enabled(&self) -> bool {
        self.options.lock().ext.txtime_enabled
    }

    pub(crate) fn stash_send_txtime(&self, txtime: u64) {
        self.send_txtime
            .lock()
            .insert(crate::handlers::current_task_id(), txtime);
    }

    /// Stash this task's in-flight `sendmsg` `SO_PRIORITY` cmsg.
    pub(crate) fn stash_send_priority(&self, priority: u32) {
        self.send_priority
            .lock()
            .insert(crate::handlers::current_task_id(), priority);
    }

    /// `sockc.priority` for this send: the `SO_PRIORITY` cmsg, else
    /// `sk_priority` (`sockcm_init` / `ipcm_init_sk`).
    pub(crate) fn send_priority(&self) -> u32 {
        self.take_send_priority()
            .unwrap_or_else(|| self.options.lock().ext.priority)
    }

    pub(crate) fn take_send_priority(&self) -> Option<u32> {
        self.send_priority
            .lock()
            .remove(&crate::handlers::current_task_id())
    }

    pub(crate) fn take_send_txtime(&self) -> Option<u64> {
        self.send_txtime
            .lock()
            .remove(&crate::handlers::current_task_id())
    }

    /// This send's `SCM_TXTIME` as a monotonic EDT for the UDP paths
    /// (`__sock_cmsg_send` -> `sockc.transmit_time` ->
    /// `ip_setup_cork`/`ip6_setup_cork` -> `skb->tstamp`, which the
    /// `fq` qdisc honours). The launch time is in the `SO_TXTIME`
    /// clock: CLOCK_MONOTONIC is already the EDT clock,
    /// CLOCK_REALTIME converts by the wall offset and CLOCK_TAI by
    /// wall + TAI offset. A PHC clockid names a hardware launch
    /// clock no qdisc here can convert, and the
    /// `SOF_TXTIME_DEADLINE_MODE`/`REPORT_ERRORS` flags have no
    /// deadline-drop/error-queue plumbing on the UDP path: both are
    /// refused `-EINVAL` rather than accepted and silently ignored
    /// (the packet-socket path still carries them to the driver).
    /// A launch time in the past is due now. 0 = no txtime.
    pub(crate) fn take_send_txtime_edt(&self) -> Result<u64, SockError> {
        let Some(txtime) = self.take_send_txtime() else {
            return Ok(0);
        };
        let (clockid, flags) = {
            let o = self.options.lock();
            (o.ext.txtime_clockid, o.ext.txtime_flags)
        };
        if flags != 0 {
            return Err(SockError::InvalidArg);
        }
        let offset_ns: i128 = match clockid {
            1 => 0, // CLOCK_MONOTONIC
            0 => i128::from(narf_scheduler::narf_time::wall_offset_ns()),
            11 => {
                i128::from(narf_scheduler::narf_time::wall_offset_ns())
                    + i128::from(narf_scheduler::narf_time::hrtimer::tai_offset_secs())
                        * 1_000_000_000
            }
            _ => return Err(SockError::InvalidArg),
        };
        let edt = i128::from(txtime) - offset_ns;
        Ok(edt.clamp(0, i128::from(u64::MAX)) as u64)
    }

    /// The GSO size a UDP send uses: `ipc.gso_size = up->gso_size`, then
    /// overridden by a `UDP_SEGMENT` cmsg; a malformed `SOL_UDP` cmsg is
    /// -EINVAL (`udp_sendmsg` / `udpv6_sendmsg` → `udp_cmsg_send`).
    pub(crate) fn udp_send_gso_size(&self) -> Result<u16, SockError> {
        match self.take_send_udp_gso() {
            Some(Ok(gso)) => Ok(gso),
            Some(Err(_)) => Err(SockError::InvalidArg),
            None => Ok(self.options.lock().ext.udp_gso_size),
        }
    }

    /// The net-layer ICMP-error sink (registered via `install_udp_icmp_hook`).
    /// Finds the AF_INET datagram socket that sent the offending datagram and,
    /// when IP_RECVERR is set, queues the error for `MSG_ERRQUEUE`; it is also
    /// recorded as the socket's pending error so a connected socket observes it
    /// via SO_ERROR / its next operation.
    pub(crate) fn deliver_udp_icmp_error(e: &narf_net::udp_sock::UdpIcmpError) -> bool {
        crate::socket::inet_dgram::deliver_icmp_error(e)
    }

    /// Encode the socket's locally-bound address (if any). Honors
    /// the same shape as `copy_user_addr`'s input.
    pub fn local_addr(&self) -> Option<SockAddr> {
        if self.is_ping() {
            return Some(self.ping_name());
        }
        if self.alt_id().is_some() {
            return self.alt_local_addr();
        }
        let state = self.state.lock();
        match &*state {
            // An unbound AF_INET socket of any type reports 0.0.0.0:0
            // (`inet_getname`, `net/ipv4/af_inet.c:819-823`), and an unbound
            // AF_INET6 one [::]:0 (`inet6_getname`) — never ENOTCONN.
            SocketState::Fresh if self.domain == AF_INET => Some(make_sockaddr_in(0, 0)),
            SocketState::Fresh if self.domain == AF_INET6 => Some(make_sockaddr_in6([0u8; 16], 0)),
            SocketState::InetListener { addr, port, .. } => Some(make_sockaddr_in(*addr, *port)),
            SocketState::InetConnected {
                local_addr,
                local_port,
                ..
            } => Some(make_sockaddr_in(*local_addr, *local_port)),
            // `inet_getname`: `inet_rcv_saddr` / `inet_sport`, which live in
            // the TCB. A connection that is gone reports the unbound name.
            SocketState::InetWired { tcb_id, .. } => Some(
                narf_net::tcp_stack::endpoints(*tcb_id)
                    .map(|(local, port, _, _)| make_sockaddr_in(u32::from_be_bytes(local), port))
                    .unwrap_or_else(|| make_sockaddr_in(0, 0)),
            ),
            SocketState::InetDgram {
                local_addr,
                local_port,
                ..
            } => Some(make_sockaddr_in(*local_addr, *local_port)),
            SocketState::Inet6Dgram {
                local_addr,
                local_port,
                local_scope_id,
                ..
            } => Some(make_sockaddr_in6_scoped(
                *local_addr,
                *local_port,
                *local_scope_id,
            )),
            // `inet_sport` of a raw socket is its protocol (`inet_create`).
            SocketState::InetRaw { local_addr, .. } => {
                Some(make_sockaddr_in(*local_addr, self.protocol as u16))
            }
            SocketState::Inet6Raw { local_addr, .. } => {
                Some(self.stream_sockaddr_in6(*local_addr, self.protocol as u16))
            }
            SocketState::UnixBound { addr } | SocketState::UnixListener { addr, .. } => {
                Some(SockAddr {
                    family: AF_UNIX,
                    body: addr.to_body(),
                })
            }
            SocketState::UnixConnected {
                local_addr: Some(addr),
                ..
            } => Some(SockAddr {
                family: AF_UNIX,
                body: addr.to_body(),
            }),
            SocketState::UnixDgram { addr: Some(a), .. } => Some(SockAddr {
                family: AF_UNIX,
                body: a.to_body(),
            }),
            SocketState::Inet6Listener { addr, port, .. } => {
                Some(self.stream_sockaddr_in6(*addr, *port))
            }
            SocketState::Inet6Connected {
                local_addr,
                local_port,
                ..
            } => Some(self.stream_sockaddr_in6(*local_addr, *local_port)),
            SocketState::Inet6Wired { tcb_id, .. } => narf_net::tcp_stack::endpoints6(*tcb_id)
                .map(|(local, port, _, _)| self.stream_sockaddr_in6(local, port)),
            _ => None,
        }
    }

    /// Encode the socket's connected peer address (if any).
    pub fn peer_addr(&self) -> Option<SockAddr> {
        if self.is_ping() {
            return self.ping_peer_name();
        }
        if self.alt_id().is_some() {
            return self.alt_peer_addr();
        }
        let state = self.state.lock();
        match &*state {
            SocketState::InetConnected {
                peer_addr,
                peer_port,
                ..
            } => Some(make_sockaddr_in(*peer_addr, *peer_port)),
            SocketState::InetWired {
                tcb_id,
                peer_addr,
                peer_port,
            } => narf_net::tcp_stack::has_peer_name(*tcb_id)
                .then(|| make_sockaddr_in(*peer_addr, *peer_port)),
            SocketState::InetDgram {
                peer: Some((a, p)), ..
            } => Some(make_sockaddr_in(*a, *p)),
            SocketState::Inet6Dgram {
                peer: Some((a, p, scope)),
                ..
            } => Some(make_sockaddr_in6_scoped(*a, *p, *scope)),
            SocketState::InetRaw {
                peer: Some((a, p)), ..
            } => Some(make_sockaddr_in(*a, *p)),
            SocketState::Inet6Raw {
                peer: Some((a, p)), ..
            } => Some(make_sockaddr_in6(*a, *p)),
            SocketState::UnixDgram {
                peer: Some((p, _)), ..
            } => Some(SockAddr {
                family: AF_UNIX,
                body: p.to_body(),
            }),
            // Linux reports a connected unnamed AF_UNIX peer (including
            // socketpair endpoints) as a minimal sockaddr_un containing only
            // sa_family; a named peer (the listener a client connected to,
            // or a bound client on the accepted end) reports its address.
            SocketState::UnixConnected { .. } => Some(SockAddr {
                family: AF_UNIX,
                body: self
                    .peer_unix_addr
                    .lock()
                    .as_ref()
                    .map(|a| a.to_body())
                    .unwrap_or_default(),
            }),
            SocketState::Inet6Connected {
                peer_addr,
                peer_port,
                ..
            } => Some(self.stream_sockaddr_in6(*peer_addr, *peer_port)),
            SocketState::Inet6Wired {
                tcb_id,
                peer_addr,
                peer_port,
            } => narf_net::tcp_stack::has_peer_name(*tcb_id)
                .then(|| self.stream_sockaddr_in6(*peer_addr, *peer_port)),
            _ => None,
        }
    }

    /// Whether this socket owns a name in one of the global registries —
    /// i.e. whether [`Self::unregister`] would remove anything.
    ///
    /// Lets `sys_close` keep its expensive cross-process ownership scan off
    /// the hot path: only a bound or listening socket can strand a name, and
    /// those are a vanishing fraction of the sockets a system closes.
    ///
    /// Nothing is given back while a kernel service keeps the socket.
    pub fn has_registration(&self) -> bool {
        if self.keepers.load(Ordering::Acquire) != 0 {
            return false;
        }
        let registered = match &*self.state.lock() {
            SocketState::UnixBound { .. }
            | SocketState::UnixListener { .. }
            | SocketState::UnixConnected {
                local_addr: Some(_),
                ..
            }
            | SocketState::InetListener { .. }
            | SocketState::Inet6Listener { .. }
            | SocketState::UnixDgram { addr: Some(_), .. }
            | SocketState::InetDgram { .. }
            | SocketState::Inet6Dgram { .. }
            | SocketState::InetWired { .. }
            | SocketState::Inet6Wired { .. }
            | SocketState::AltProto { .. } => return true,
            // Nothing in a registry, but its close has to wait.
            SocketState::Can { sock } => return sock.is_isotp_sending(),
            SocketState::InetConnected { .. } | SocketState::Inet6Connected { .. } => true,
            _ => false,
        };
        // A loopback connection registers only the local port its connecting
        // end holds; the accepted end shares the listener's and owns none.
        registered && self.tcp_holds_port()
    }

    /// Tear down listener / dgram-bound registry entries owned by
    /// this socket. Called from sys_close so the path / port is
    /// reusable on the next bind. Idempotent — Fresh and unnamed connected
    /// sockets are no-ops; a loopback TCP connection gives back the local
    /// port it holds.
    pub fn unregister(&self) {
        enum Reg {
            Unix(UnixPathKey),
            AbstractStream((u64, Vec<u8>)),
            Inet(u32, u16),
            Inet6([u8; 16], u16),
            UnixDgram(UnixPathKey),
            AbstractDgram((u64, Vec<u8>)),
            InetDgram(u16),
            Inet6Dgram(u16),
            Alt(u32),
            Tcb(u32),
            None,
        }
        self.finish_can_sending();
        let bound_path = self.bound_unix_path.lock().clone();
        let reg = {
            let state = self.state.lock();
            match &*state {
                SocketState::UnixBound { addr }
                | SocketState::UnixListener { addr, .. }
                | SocketState::UnixConnected {
                    local_addr: Some(addr),
                    ..
                } => match addr {
                    // Registered only under the key that `bind` kept. An
                    // accepted socket carries the listener's address but owns
                    // no name (Linux `unix_release_sock` drops `u->path`, it
                    // never looks the name up again).
                    UnixAddr::Path(_) => match &bound_path {
                        Some(key) => Reg::Unix(key.clone()),
                        None => Reg::None,
                    },
                    UnixAddr::Abstract(n) => Reg::AbstractStream((self.net_ns_id(), n.clone())),
                    UnixAddr::Unnamed => Reg::None,
                },
                SocketState::InetListener {
                    addr,
                    port,
                    listen_id,
                    ..
                } => {
                    // Tear down the kernel-stack listener TCB (if any);
                    // `remove_tcb` resets and reaps its not-yet-accepted
                    // children, while accepted child TCBs are owned by
                    // their own InetWired sockets and torn down separately.
                    if let Some(id) = listen_id {
                        narf_net::tcp_stack::remove_tcb(*id);
                        crate::handlers::clear_tcb_owner(*id);
                    }
                    self.tcp_release_port();
                    Reg::Inet(*addr, *port)
                }
                SocketState::Inet6Listener {
                    addr,
                    port,
                    listen_id,
                    ..
                } => {
                    if let Some(id) = listen_id {
                        narf_net::tcp_stack::remove_tcb(*id);
                        crate::handlers::clear_tcb_owner(*id);
                    }
                    self.tcp_release_port();
                    Reg::Inet6(*addr, *port)
                }
                SocketState::UnixDgram { addr: Some(a), .. } => match a {
                    UnixAddr::Path(_) => match &bound_path {
                        Some(key) => Reg::UnixDgram(key.clone()),
                        None => Reg::None,
                    },
                    UnixAddr::Abstract(n) => Reg::AbstractDgram((self.net_ns_id(), n.clone())),
                    UnixAddr::Unnamed => Reg::None,
                },
                SocketState::InetDgram { local_port, .. } => Reg::InetDgram(*local_port),
                SocketState::Inet6Dgram { local_port, .. } => Reg::Inet6Dgram(*local_port),
                SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                    Reg::Tcb(*tcb_id)
                }
                SocketState::AltProto { id } => Reg::Alt(*id),
                // `tcp_close` → `inet_put_port`: the last descriptor of a
                // loopback connection gives its local port back.
                SocketState::InetConnected { .. } | SocketState::Inet6Connected { .. } => {
                    self.tcp_release_port();
                    Reg::None
                }
                _ => Reg::None,
            }
        };
        match reg {
            // Unix names, like the inet listeners below, are only unpublished
            // when the entry is THIS socket. unlink() may have freed the name,
            // and a release that runs a second time (a later close of a
            // duplicate) must not evict whoever has bound it since.
            Reg::Unix(p) => {
                if let Some(map) = LISTENERS.lock().as_mut() {
                    remove_if_self(map, &p, self);
                }
            }
            Reg::AbstractStream(n) => {
                if let Some(map) = ABSTRACT_STREAM.lock().as_mut() {
                    remove_if_self(map, &n, self);
                }
            }
            Reg::AbstractDgram(n) => {
                if let Some(map) = ABSTRACT_DGRAM.lock().as_mut() {
                    remove_if_self(map, &n, self);
                }
            }
            // Only unpublish the entry if it is THIS socket: a merely-bound
            // (never listening) socket must not evict another's listener.
            Reg::Inet(a, p) => self.leave_listeners(&INET_LISTENERS, a, p),
            Reg::Inet6(a, p) => self.leave_listeners(&INET6_LISTENERS, a, p),
            Reg::UnixDgram(p) => {
                if let Some(map) = UNIX_DGRAM_BOUND.lock().as_mut() {
                    remove_if_self(map, &p, self);
                }
            }
            Reg::InetDgram(port) => {
                self.inet_dgram_unregister(port);
            }
            Reg::Inet6Dgram(port) => {
                self.inet6_dgram_unregister(port);
            }
            Reg::Tcb(id) => {
                // `SO_LINGER {1, 0}` aborts with an RST (Linux `tcp_close` →
                // `tcp_disconnect`).
                let (linger_on, linger_sec) = {
                    let opts = self.options.lock();
                    (opts.linger_on, opts.linger_sec)
                };
                let _ = narf_net::tcp_stack::close_linger_wait(id, linger_on, linger_sec);
                crate::handlers::clear_tcb_owner(id);
            }
            Reg::Alt(id) => alt::close_alt_endpoint(id),
            Reg::None => {}
        }
        // #1995: retiring the listener's state is what closes the
        // ghost-connect window. Unpublishing the name above is not
        // enough: the state stayed `InetListener` / `Inet6Listener`
        // with `listening: true`, so a `connect()` that had already
        // cloned the listener `Arc` from the registry could still
        // enqueue into the dead listener's queue and return success.
        // The state lock serializes this transition against the
        // enqueue-time state check in the `dispatch_inet_stream` /
        // `dispatch_inet6_stream` Connect arms — whichever takes the
        // lock first wins, and a connect that enqueued first raced a
        // live listener. The registry locks are released before this
        // lock is taken, because `state` comes before them. What was
        // not accepted is closed after the lock is released
        // (`inet_csk_listen_stop`). Idempotent: a second
        // release re-runs the self-guarded unpublish above (it cannot
        // evict a new listener that rebound the address since — the
        // port release is likewise idempotent) and re-clears this flag.
        let unaccepted = {
            let mut state = self.state.lock();
            match &mut *state {
                SocketState::InetListener {
                    listening, pending, ..
                }
                | SocketState::Inet6Listener {
                    listening, pending, ..
                } => {
                    *listening = false;
                    // Terminal level for any waiter still armed on the
                    // accept cell (see `inet_stop_listening_locked`).
                    let bits = narf_filesystem::POLL_OUT
                        | narf_filesystem::POLL_WRNORM
                        | narf_filesystem::POLL_HUP;
                    self.set_listener_readiness_mask(bits);
                    self.listener_readiness.notify(bits);
                    Some(pending.take())
                }
                _ => None,
            }
        };
        drop(unaccepted);
        // #1103: retiring the listener's state is what closes the
        // ghost-connect window. Unpublishing the name above is not
        // enough: the state stayed `UnixListener`, so a `connect()`
        // that had already cloned the listener `Arc` from the registry
        // could still enqueue into the dead listener's queue and return
        // success. The state lock serializes this transition against
        // the enqueue-time state check in `dispatch_unix_stream`
        // Connect — whichever takes the lock first wins, and a connect
        // that enqueued first raced a live listener. The registry locks
        // are released before this lock is taken. The pending queue
        // drops with the old state. Idempotent: a second release finds
        // the dead state (the `Reg::None` path above) and skips this.
        let is_listener = matches!(&*self.state.lock(), SocketState::UnixListener { .. });
        if is_listener {
            // What was not accepted is closed after the lock is released.
            let retired =
                core::mem::replace(&mut *self.state.lock(), SocketState::UnixListenerClosed);
            drop(retired);
            // Wake any waiter still armed on the accept cell with the
            // terminal hangup; the closed state itself polls 0 because
            // no fd remains to poll it through.
            self.set_listener_readiness_mask(narf_filesystem::POLL_HUP);
            self.listener_readiness.notify(narf_filesystem::POLL_HUP);
            // peer_wait wake (#4094): parked connects re-execute
            // and see ECONNREFUSED from the closed listener.
            narf_net::readiness::notify(0);
        }
    }
}

impl core::fmt::Debug for SocketFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SocketFile")
            .field("domain", &self.domain)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Deferred control replies stay attached to this exact file, even when
/// its port id is later reused by another netlink socket. A pending native
/// operation never keeps the file alive after its last descriptor closes.
#[derive(Debug)]
struct GenericReplyEndpoint {
    socket: TcbWeak<SocketFile>,
    namespace: u64,
    portid: u32,
    source: narf_net::native_emission::Lifetime,
}

#[path = "socket_control_admin.rs"]
mod control_admin;
#[path = "socket_native_source.rs"]
mod native_source;

#[cfg(feature = "kernel-test")]
#[path = "socket_deferred_tests.rs"]
mod deferred_tests;

impl narf_net::netlink_generic::DeferredReplySink for GenericReplyEndpoint {
    fn native_source(&self) -> Option<narf_net::native_emission::Lifetime> {
        self.native_source_guard()
    }
    fn retain_control_admin(&self, admin: narf_net::AdminHandle) -> Result<(), i32> {
        self.retain_child_admin(admin)
    }
    fn control_admin(&self, name: &str, namespace: u64) -> Option<narf_net::AdminHandle> {
        self.child_admin(name, namespace)
    }
    fn current(&self) -> bool {
        self.source.current()
            && self.socket.upgrade().is_some_and(|socket| {
                socket.protocol == NETLINK_GENERIC
                    && socket.net_ns_id() == self.namespace
                    && socket.netlink_portid.load(Ordering::Acquire) == self.portid
                    && matches!(&*socket.state.lock(), SocketState::NetlinkGeneric { .. })
            })
    }

    fn deliver(&self, mut message: Vec<u8>) -> Result<(), i32> {
        const NLMSG_HDRLEN: usize = 16;
        let socket = self.socket.upgrade().ok_or(111)?;
        if !self.source.current()
            || socket.protocol != NETLINK_GENERIC
            || socket.net_ns_id() != self.namespace
            || socket.netlink_portid.load(Ordering::Acquire) != self.portid
            || message.len() < NLMSG_HDRLEN
        {
            return Err(111);
        }
        message[12..16].copy_from_slice(&self.portid.to_ne_bytes());
        // `genlmsg_unicast`: -EAGAIN when the socket reads too slowly, which
        // its next receive reports as ENOBUFS.
        if !socket.queue_netlink_message(0, &message) {
            return Err(11);
        }
        narf_net::readiness::notify(0);
        Ok(())
    }
}

/// Build a `SockAddr` matching the wire body shape (`copy_user_addr`
/// in handlers.rs): family u16 + body[port_be, ip_be...]. `addr`
/// and `port` are taken in host byte order; the body is encoded BE.
pub fn make_sockaddr_in(addr: u32, port: u16) -> SockAddr {
    // A full `struct sockaddr_in`: port, address, then the 8-byte `sin_zero`
    // that `inet_getname` / `udp_recvmsg` zero, so callers see
    // `addrlen == sizeof(struct sockaddr_in)` (16).
    let mut body = Vec::with_capacity(SOCKADDR_IN_BODY_LEN);
    body.extend_from_slice(&port.to_be_bytes());
    body.extend_from_slice(&addr.to_be_bytes());
    body.resize(SOCKADDR_IN_BODY_LEN, 0);
    SockAddr {
        family: AF_INET,
        body,
    }
}

/// The IPv4 address `ip` and `port` as a socket of `family` names them, an
/// AF_INET6 one v4-mapped.
fn sockaddr_of_inet(family: u16, ip: [u8; 4], port: u16) -> SockAddr {
    let ip = u32::from_be_bytes(ip);
    if family == AF_INET6 {
        make_sockaddr_in6(inet6_dgram::v4_mapped(ip), port)
    } else {
        make_sockaddr_in(ip, port)
    }
}

/// Build an IPv6 sockaddr body: port, flowinfo, address and `sin6_scope_id`,
/// so the reported length is `sizeof(struct sockaddr_in6)` (28), as
/// `inet6_getname` returns.
pub fn make_sockaddr_in6(addr: [u8; 16], port: u16) -> SockAddr {
    make_sockaddr_in6_scoped(addr, port, 0)
}

fn make_sockaddr_in6_scoped(addr: [u8; 16], port: u16, scope_id: u32) -> SockAddr {
    let mut body = Vec::with_capacity(SOCKADDR_IN6_BODY_LEN);
    body.extend_from_slice(&port.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes()); // flowinfo
    body.extend_from_slice(&addr);
    body.extend_from_slice(&scope_id.to_ne_bytes());
    SockAddr {
        family: AF_INET6,
        body,
    }
}

/// Bytes after `sa_family` in a `struct sockaddr_in6` (28 - 2).
const SOCKADDR_IN6_BODY_LEN: usize = 26;
/// `SIN6_LEN_RFC2133` (24) minus `sa_family`: the shortest sockaddr_in6
/// `inet6_bind_sk` / `tcp_v6_connect` accept.
const SOCKADDR_IN6_MIN_BODY_LEN: usize = 22;
/// `CAP_NET_BIND_SERVICE` (include/uapi/linux/capability.h).
const CAP_NET_BIND_SERVICE: u32 = 10;

/// `__inet_bind` / `raw_bind`: `inet_addr_valid_or_nonlocal` — without
/// IP_FREEBIND the address must be INADDR_ANY, local (all of 127/8 is on
/// `lo`), multicast or a broadcast address.
pub(crate) fn inet4_bindable(ns: u64, ip: u32, freebind: bool) -> bool {
    let b = ip.to_be_bytes();
    freebind
        || ip == 0
        || (224..=239).contains(&b[0])
        || narf_net::iface::is_local_addr_in(ns, b)
        || narf_net::iface::is_broadcast_in(ns, b)
}

/// The `int` of an option value; a shorter one is EINVAL.
fn read_u32(value: &[u8]) -> Result<u32, SockError> {
    value
        .first_chunk()
        .map(|int| u32::from_ne_bytes(*int))
        .ok_or(SockError::InvalidArg)
}

/// `ipv6_addr_type(addr) & IPV6_ADDR_LINKLOCAL`: an address that names a host
/// only together with a device.
fn inet6_is_link_local(addr: &[u8; 16]) -> bool {
    narf_net::ipv6::addrs::scope_of(addr) == narf_net::ipv6::addrs::AddrScope::LinkLocal
}

/// `do_ip_setsockopt`'s int decode: a full int when `optlen >= 4`, else the
/// single byte when `optlen >= 1`; `None` for `optlen == 0`.
fn read_ip_int(value: &[u8]) -> Option<i32> {
    if value.len() >= 4 {
        Some(i32::from_ne_bytes([value[0], value[1], value[2], value[3]]))
    } else {
        value.first().map(|b| *b as i32)
    }
}

/// Validate an AF_INET6 sockaddr (`inet6_bind_sk` / `tcp_v6_connect`):
/// shorter than SIN6_LEN_RFC2133 is EINVAL, a foreign family EAFNOSUPPORT.
fn inet6_sockaddr(addr: &SockAddr) -> Result<([u8; 16], u16), SockError> {
    inet6_sockaddr_scoped(addr).map(|(ip, port, _)| (ip, port))
}

fn inet6_sockaddr_scoped(addr: &SockAddr) -> Result<([u8; 16], u16, u32), SockError> {
    if addr.body.len() < SOCKADDR_IN6_MIN_BODY_LEN {
        return Err(SockError::InvalidArg);
    }
    if addr.family != AF_INET6 {
        return Err(SockError::AfNoSupport);
    }
    let port = u16::from_be_bytes([addr.body[0], addr.body[1]]);
    let mut ip = [0u8; 16];
    ip.copy_from_slice(&addr.body[6..22]);
    let scope_id = if addr.body.len() >= SOCKADDR_IN6_BODY_LEN {
        u32::from_ne_bytes([addr.body[22], addr.body[23], addr.body[24], addr.body[25]])
    } else {
        0
    };
    Ok((ip, port, scope_id))
}

/// Parse a `sockaddr_in`-shaped body into (ip, port) in host byte
/// order. Returns `None` if the family isn't AF_INET or the body
/// is too short.
pub fn parse_sockaddr_in(addr: &SockAddr) -> Option<(u32, u16)> {
    if addr.family != AF_INET || addr.body.len() < 6 {
        return None;
    }
    let port = u16::from_be_bytes([addr.body[0], addr.body[1]]);
    let ip = u32::from_be_bytes([addr.body[2], addr.body[3], addr.body[4], addr.body[5]]);
    Some((ip, port))
}

/// A TCP or `AF_UNIX` stream socket in the hands of a kernel service.
impl narf_filesystem::stream_socket::StreamSocket for SocketFile {
    fn recv_now(&self, buf: &mut [u8]) -> Result<usize, FsError> {
        let me = self.self_weak.upgrade().ok_or(FsError::NotConnected)?;
        match me.dispatch_op(SocketOp::Recv { buf, flags: 0 }) {
            SocketOpResult::Received { n, .. } => {
                // The service has no use for descriptors or credentials sent
                // along.
                drop(self.unix_take_recv_fds());
                let _ = self.recvmsg_cred();
                Ok(n)
            }
            SocketOpResult::Err(e) => Err(stream_error(e)),
            _ => Err(FsError::Unsupported),
        }
    }

    fn send_now(&self, buf: &[u8], more: bool) -> Result<usize, FsError> {
        let me = self.self_weak.upgrade().ok_or(FsError::NotConnected)?;
        let flags = MSG_NOSIGNAL | if more { MSG_MORE } else { 0 };
        match me.dispatch_op(SocketOp::Send {
            buf,
            flags,
            addr: None,
        }) {
            SocketOpResult::Ok(n) => Ok(n as usize),
            SocketOpResult::Err(e) => Err(stream_error(e)),
            _ => Err(FsError::Unsupported),
        }
    }

    fn shutdown(&self) {
        if let Some(me) = self.self_weak.upgrade() {
            let _ = me.dispatch_op(SocketOp::Shutdown { how: SHUT_RDWR });
        }
    }

    fn keep(&self) {
        self.keepers.fetch_add(1, Ordering::AcqRel);
    }

    fn let_go(&self, file: &TcbArc<dyn FileOps>) {
        if self.keepers.fetch_sub(1, Ordering::AcqRel) == 1 {
            crate::fd::release_unopened(file);
        }
    }
}

/// What a kernel service has to tell apart.
fn stream_error(e: SockError) -> FsError {
    match e {
        SockError::WouldBlock => FsError::WouldBlock,
        SockError::NotConnected => FsError::NotConnected,
        _ => FsError::BrokenPipe,
    }
}

impl FileOps for SocketFile {
    /// `sk_is_tcp` or `sk_is_stream_unix`.
    fn stream_socket(&self) -> Option<&dyn narf_filesystem::stream_socket::StreamSocket> {
        let tcp =
            matches!(self.domain, AF_INET | AF_INET6) && matches!(self.protocol, 0 | IPPROTO_TCP);
        (self.kind == SOCK_STREAM && (tcp || self.domain == AF_UNIX)).then_some(self)
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn ino(&self) -> u64 {
        self.inode.ino
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.inode.attrs()
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            // POSIX `read` on a socket == `recv` with flags=0.
            if self.kind == SOCK_SEQPACKET || self.kind == SOCK_DGRAM {
                if let Some(rx) = match &*self.state.lock() {
                    SocketState::UnixConnected { rx, .. } => Some(rx.clone()),
                    _ => None,
                } {
                    return match rx.read_packet(buf, false) {
                        Some((n, _)) => {
                            // read() has no ancillary output: discard the
                            // record's rights and credential.
                            drop(rx.take_fds());
                            let _ = rx.take_delivered_packet_cred();
                            Ok(n)
                        }
                        // Closed peer = real EOF; empty-but-open =
                        // would-block. Linux `unix_seqpacket_recvmsg` /
                        // `unix_dgram_recvmsg` return -EAGAIN for the latter.
                        None if rx.is_closed() => Ok(0),
                        None => Err(FsError::WouldBlock),
                    };
                }
            }
            // Route the rest through dispatch_op (same reasoning as `write`
            // below: wire UDP and netlink receives only exist on the
            // per-family dispatch path; streams land back in `do_recv`).
            let Some(me) = self.self_weak.upgrade() else {
                return Err(FsError::Unsupported);
            };
            match me.dispatch_op(SocketOp::Recv { buf, flags: 0 }) {
                SocketOpResult::Received { n, .. } => {
                    // read(2) has no ancillary-data output. If this byte range
                    // crossed an AF_UNIX stream control marker, consume and
                    // discard those rights now so a later recvmsg(2) cannot
                    // receive descriptors attached to already-consumed bytes.
                    drop(self.unix_take_recv_fds());
                    // read(2) reports no credentials either. Consume the
                    // matching per-task entry from a stream ring or datagram
                    // inbox so a later recvmsg cannot inherit it.
                    let _ = self.recvmsg_cred();
                    let _ = self.take_netlink_user_recv_cred();
                    let _ = self.netlink_pktinfo();
                    let _ = self.take_packet_recv_ancillary();
                    Ok(n)
                }
                // A datagram longer than the buffer truncates silently on
                // read(2) (no MSG_TRUNC reporting without recvmsg flags).
                SocketOpResult::ReceivedTruncated { copied, .. } => {
                    drop(self.unix_take_recv_fds());
                    let _ = self.recvmsg_cred();
                    let _ = self.take_netlink_user_recv_cred();
                    let _ = self.netlink_pktinfo();
                    let _ = self.take_packet_recv_ancillary();
                    Ok(copied)
                }
                // The dispatchers distinguish empty-but-open from EOF; pass
                // the explicit would-block result through unchanged.
                SocketOpResult::Err(SockError::WouldBlock) => Err(FsError::WouldBlock),
                SocketOpResult::Err(e) if e.is_reset() => Err(FsError::ConnectionReset),
                SocketOpResult::Err(_) => Err(FsError::Unsupported),
                _ => Err(FsError::Unsupported),
            }
        })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            // POSIX `write` on a socket == `send` with flags=0. Route through
            // dispatch_op: the per-family send backends (wire UDP, netlink,
            // raw) only exist there, while the legacy `do_send` knows TCP and
            // loopback rings alone — so write(2) on a connected UDP or
            // netlink socket EINVALed where send(2) on the same fd worked
            // (glibc's resolver and busybox ip/nslookup use the two
            // interchangeably).
            let Some(me) = self.self_weak.upgrade() else {
                return Err(FsError::Unsupported);
            };
            me.send_from_file(buf, 0)
        })
    }

    /// A readiness transition on a socket fires `readiness::notify` (the
    /// AF_UNIX send/connect paths and the TCP receive path both call it), so a
    /// `poll`/`epoll` waiter parked on a socket is woken promptly. This lets
    /// the blocking-poll fast path PARK an all-socket wait instead of
    /// busy-spinning — without it a Wayland client blocked in `poll(-1)` on its
    /// display fd pins a CPU and starves the cooperative own-stack executor.
    fn readiness_notifies(&self) -> bool {
        true
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: narf_filesystem::FileType::Socket,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    fn validate_mmap(
        &self,
        _offset: u64,
        _len: usize,
        prot: u32,
        flags: u32,
    ) -> Result<u32, FsError> {
        if matches!(&*self.state.lock(), SocketState::Bypass { .. }) {
            let map_type = flags & 0x0f;
            if map_type != 1 && map_type != 3 {
                return Err(FsError::InvalidPath);
            }
        }
        Ok(prot)
    }

    fn mmap_backing(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<narf_filesystem::MmapBacking, FsError> {
        let state = match &*self.state.lock() {
            SocketState::Bypass { state } => Some(state.clone()),
            _ => None,
        };
        match state {
            Some(s) => crate::xdp_socket::mmap_backing(&s, offset, len),
            None => Err(FsError::Unsupported),
        }
    }

    /// `ioctl(fd, SIOCINQ, &int)` — number of bytes immediately readable
    /// (see `inq_bytes` for the per-state count) — and `SIOCOUTQ` (0x5411),
    /// the send-queue byte count (`unix_outq_len` without a kernel TCB).
    /// Anything else is an unknown request → `ENOTTY` (Linux `sock_ioctl`
    /// default). An empty queue reports 0 with success (never ENOENT), which
    /// is what systemd PID 1 expects when it sizes a read of its
    /// `$NOTIFY_SOCKET` AF_UNIX/SOCK_DGRAM socket; SIOCOUTQ must likewise
    /// succeed or dbus-broker treats the ENOTTY as fatal.
    /// Explicit FRAME declaration: socket/net state is touched from every syscall and net domain; shared FRAME core. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        // `sock_ioctl`: SIOCGIFVLAN / SIOCSIFVLAN go to `vlan_ioctl_hook`
        // (8021q's `vlan_ioctl_handler`) whatever the socket's family.
        const SIOCGIFVLAN: u32 = 0x8982;
        const SIOCSIFVLAN: u32 = 0x8983;
        if cmd == SIOCGIFVLAN || cmd == SIOCSIFVLAN {
            let mut args = [0u8; narf_net::vlan::VLAN_IOCTL_ARGS_LEN];
            // SAFETY: the fixed-size `struct vlan_ioctl_args` is copied in.
            unsafe { crate::handlers::copy_from_user(&mut args, arg as u64) }
                .map_err(|_| FsError::BadAddress)?;
            let net_admin = self.task_net_admin(crate::handlers::current_task_id());
            let copy_back =
                narf_net::vlan::vlan_ioctl_handler(self.net_ns_id(), &mut args, net_admin)
                    .map_err(vlan_ioctl_error)?;
            if copy_back {
                // SAFETY: the same validated fixed-size struct goes back.
                unsafe { crate::handlers::copy_to_user(arg as u64, &args) }
                    .map_err(|_| FsError::BadAddress)?;
            }
            return Ok(0);
        }
        if let Some(ret) = self.bond_ioctl(cmd, arg as u64)? {
            return Ok(ret);
        }
        if matches!(cmd, 0x89b0 | 0x89b1) {
            let mut req = [0u8; 40];
            // SAFETY: bounded Linux ifreq user copy.
            unsafe { crate::handlers::copy_from_user(&mut req, arg as u64) }
                .map_err(|_| FsError::BadAddress)?;
            let end = req[..15]
                .iter()
                .position(|b| *b == 0 || *b == b':')
                .unwrap_or(15);
            let name = core::str::from_utf8(&req[..end]).map_err(|_| FsError::InvalidPath)?;
            let dev = narf_net::iface::dev_get_by_name(self.net_ns_id(), name)
                .ok_or(FsError::NoDevice)?;
            // The kernel's own name of the device.
            let name = dev.name.as_str();
            let ptr = u64::from_ne_bytes(req[16..24].try_into().unwrap());
            let config = if cmd == 0x89b0 {
                if !self.task_net_admin(crate::handlers::current_task_id()) {
                    return Err(FsError::OperationNotPermitted);
                }
                let mut c = [0u8; 12];
                // SAFETY: fixed-size hwtstamp_config is copied before validation.
                unsafe { crate::handlers::copy_from_user(&mut c, ptr) }
                    .map_err(|_| FsError::BadAddress)?;
                // `dev_set_hwtstamp`: validation and the driver's coercion
                // live in `narf_net::nic::hwtstamp_set`.
                let request = narf_net::nic::HwTstampConfig {
                    flags: u32::from_ne_bytes(c[..4].try_into().unwrap()),
                    tx_type: u32::from_ne_bytes(c[4..8].try_into().unwrap()),
                    rx_filter: u32::from_ne_bytes(c[8..12].try_into().unwrap()),
                };
                narf_net::nic::hwtstamp_set(name, request)
                    .map_err(|e| map_admin_ioctl_error(narf_net::AdminError::DeviceError(e)))?
            } else {
                narf_net::nic::hwtstamp_get(name)
                    .map_err(|e| map_admin_ioctl_error(narf_net::AdminError::DeviceError(e)))?
            };
            let mut out = [0u8; 12];
            out[0..4].copy_from_slice(&config.flags.to_ne_bytes());
            out[4..8].copy_from_slice(&config.tx_type.to_ne_bytes());
            out[8..12].copy_from_slice(&config.rx_filter.to_ne_bytes());
            // SAFETY: write back the configuration the driver applied.
            unsafe { crate::handlers::copy_to_user(ptr, &out) }.map_err(|_| FsError::BadAddress)?;
            return Ok(0);
        }
        const SIOCETHTOOL: u32 = 0x8946;
        if cmd == SIOCETHTOOL {
            return self.ethtool_ioctl(arg);
        }
        // BNEP (PAN) sessions: `bnep_sock_ioctl` answers every request on a
        // BTPROTO_BNEP socket.
        if self.domain == AF_BLUETOOTH && self.protocol == BTPROTO_BNEP {
            return self.bnep_ioctl(cmd, arg);
        }
        // Legacy HCI ioctls (hciconfig) on an AF_BLUETOOTH socket. DEVUP/DOWN
        // take the dev id by value; GETDEVLIST/GETDEVINFO take a user pointer.
        if self.domain == AF_BLUETOOTH {
            const HCIDEVUP: u32 = 0x4004_48c9;
            const HCIDEVDOWN: u32 = 0x4004_48ca;
            const HCISETLINKMODE: u32 = 0x4004_48e2;
            const HCIGETDEVLIST: u32 = 0x8004_48d2;
            const HCIGETDEVINFO: u32 = 0x8004_48d3;
            match cmd {
                HCIDEVUP | HCIDEVDOWN => {
                    if !crate::handlers::capable(crate::handlers::CAP_NET_ADMIN) {
                        return Err(FsError::OperationNotPermitted);
                    }
                    // The controller is on for the socket that has it.
                    if Self::hci_user_channel_holds(arg as u16) {
                        return Err(if cmd == HCIDEVDOWN {
                            FsError::Busy
                        } else {
                            FsError::AlreadyStarted
                        });
                    }
                    if narf_filesystem::bluetooth::hci_dev_power(arg as u16, cmd == HCIDEVUP) {
                        return Ok(0);
                    }
                    return Err(FsError::NoDevice);
                }
                HCISETLINKMODE => {
                    if !crate::handlers::capable(crate::handlers::CAP_NET_ADMIN) {
                        return Err(FsError::OperationNotPermitted);
                    }
                    // struct hci_dev_req { u16 dev_id; u32 dev_opt; }.
                    let mut req = [0u8; 8];
                    // SAFETY: copy_from_user validates `arg` as a user address;
                    // `req` has the size of the structure.
                    unsafe { crate::handlers::copy_from_user(&mut req, arg as u64) }
                        .map_err(|_| FsError::BadAddress)?;
                    let dev = u16::from_le_bytes([req[0], req[1]]);
                    let mode = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                    if Self::hci_user_channel_holds(dev) {
                        return Err(FsError::Busy);
                    }
                    narf_filesystem::bluetooth::hci_set_link_mode(dev, mode)?;
                    return Ok(0);
                }
                HCIGETDEVLIST => {
                    // struct hci_dev_list_req { u16 dev_num; dev_req[] }; the
                    // caller sets dev_num to the array capacity.
                    let mut cap = [0u8; 2];
                    // SAFETY: copy_from_user validates `arg` as a user address;
                    // we read the 2-byte dev_num capacity field.
                    if unsafe { crate::handlers::copy_from_user(&mut cap, arg as u64) }.is_err() {
                        return Err(FsError::InvalidData);
                    }
                    let capacity = u16::from_le_bytes(cap) as usize;
                    let count = narf_filesystem::bluetooth::hci_dev_count().min(capacity);
                    let mut out = Vec::with_capacity(4 + count * 8);
                    out.extend_from_slice(&(count as u16).to_le_bytes());
                    out.extend_from_slice(&[0u8; 2]); // pad before dev_req[]
                    for i in 0..count {
                        out.extend_from_slice(&(i as u16).to_le_bytes()); // dev_id
                        out.extend_from_slice(&[0u8; 2]); // pad
                        out.extend_from_slice(&0u32.to_le_bytes()); // dev_opt
                    }
                    // SAFETY: copy_to_user validates `arg`; `out` is the
                    // list_req header + `count` dev_req entries we just built.
                    if unsafe { crate::handlers::copy_to_user(arg as u64, &out) }.is_err() {
                        return Err(FsError::InvalidData);
                    }
                    return Ok(0);
                }
                HCIGETDEVINFO => {
                    // struct hci_dev_info with dev_id set on input.
                    let mut id = [0u8; 2];
                    // SAFETY: copy_from_user validates `arg`; we read the
                    // 2-byte dev_id input field.
                    if unsafe { crate::handlers::copy_from_user(&mut id, arg as u64) }.is_err() {
                        return Err(FsError::InvalidData);
                    }
                    let Some(info) =
                        narf_filesystem::bluetooth::hci_dev_info(u16::from_le_bytes(id))
                    else {
                        return Err(FsError::NoDevice);
                    };
                    // SAFETY: copy_to_user validates `arg`; `info` is the
                    // 92-byte hci_dev_info the stack packed.
                    if unsafe { crate::handlers::copy_to_user(arg as u64, &info) }.is_err() {
                        return Err(FsError::InvalidData);
                    }
                    return Ok(0);
                }
                _ => {}
            }
        }
        const SIOCGIFNAME: u32 = 0x8910;
        const SIOCGIFFLAGS: u32 = 0x8913;
        const SIOCSIFFLAGS: u32 = 0x8914;
        const SIOCGIFADDR: u32 = 0x8915;
        const SIOCSIFADDR: u32 = 0x8916;
        const SIOCGIFNETMASK: u32 = 0x891b;
        const SIOCSIFNETMASK: u32 = 0x891c;
        const SIOCGIFMTU: u32 = 0x8921;
        const SIOCSIFMTU: u32 = 0x8922;
        const SIOCSIFNAME: u32 = 0x8923;
        const SIOCSIFHWADDR: u32 = 0x8924;
        const SIOCGIFHWADDR: u32 = 0x8927;
        const SIOCGIFINDEX: u32 = 0x8933;
        const SIOCGIFTXQLEN: u32 = 0x8942;
        if matches!(
            cmd,
            SIOCGIFNAME
                | SIOCGIFFLAGS
                | SIOCSIFFLAGS
                | SIOCGIFADDR
                | SIOCSIFADDR
                | SIOCGIFNETMASK
                | SIOCSIFNETMASK
                | SIOCGIFMTU
                | SIOCSIFMTU
                | SIOCSIFNAME
                | SIOCSIFHWADDR
                | SIOCGIFHWADDR
                | SIOCGIFINDEX
                | SIOCGIFTXQLEN
        ) {
            // AF_INET6 SIOCSIFADDR takes a different, shorter in6_ifreq.
            let set_ipv4 = matches!(cmd, SIOCSIFADDR | SIOCSIFNETMASK);
            if set_ipv4 && self.domain == AF_INET6 {
                return Err(FsError::Unsupported);
            }
            let mut ifreq = [0u8; 40];
            // SAFETY: Linux's 64-bit `struct ifreq` is 40 bytes. The common
            // name field is input and the selected union member is output.
            if unsafe { crate::handlers::copy_from_user(&mut ifreq, arg as u64) }.is_err() {
                return Err(FsError::InvalidData);
            }
            // `dev_ifname`: unlike the other ifreq requests, SIOCGIFNAME
            // takes an ifindex from the union and writes the corresponding
            // name into the common 16-byte field. systemd-resolved uses this
            // through if_indextoname() before accepting DNS learned for a
            // NetworkManager-managed interface.
            if cmd == SIOCGIFNAME {
                let index = i32::from_ne_bytes(ifreq[16..20].try_into().unwrap());
                let iface = u32::try_from(index)
                    .ok()
                    .and_then(|index| narf_net::iface::by_index_in(self.net_ns_id(), index))
                    .ok_or(FsError::NoDevice)?;
                if iface.ifname.len() >= 16 {
                    // `register_netdevice` caps names at IFNAMSIZ - 1, so a
                    // larger registry entry cannot be represented by ifreq.
                    return Err(FsError::InvalidData);
                }
                ifreq[..16].fill(0);
                ifreq[..iface.ifname.len()].copy_from_slice(iface.ifname.as_bytes());
                // SAFETY: the same validated fixed-size ifreq is copied back.
                if unsafe { crate::handlers::copy_to_user(arg as u64, &ifreq) }.is_err() {
                    return Err(FsError::InvalidData);
                }
                return Ok(0);
            }
            let name_len = ifreq[..16].iter().position(|byte| *byte == 0).unwrap_or(16);
            let name = String::from(
                core::str::from_utf8(&ifreq[..name_len]).map_err(|_| FsError::NotFound)?,
            );
            if cmd == SIOCSIFNAME {
                return self.change_ifname(&name, &ifreq[16..32]);
            }
            // The setters need a delegated handle for this very device, or
            // Linux `dev_ioctl`'s `ns_capable(net->user_ns, CAP_NET_ADMIN)`
            // for the caller, which reaches any device of the socket's
            // namespace. Linux checks the capability before it looks the
            // device up, so a refused caller gets -EPERM even for a name
            // that does not exist.
            let rtnl = matches!(
                cmd,
                SIOCGIFADDR | SIOCSIFADDR | SIOCGIFNETMASK | SIOCSIFNETMASK
            )
            .then(narf_net::rtnl::rtnl_lock);
            let iface = narf_net::iface::dev_get_by_name(self.net_ns_id(), &name);
            let delegated = if set_ipv4 || matches!(cmd, SIOCSIFFLAGS | SIOCSIFMTU | SIOCSIFHWADDR)
            {
                let delegated = self.netlink_admin.lock().clone().filter(|admin| {
                    let named =
                        |dev: &narf_net::iface::NetIfaceSnapshot| dev.name == admin.iface_name();
                    iface.as_ref().is_some_and(named)
                        && admin.net_ns_id().ok() == Some(self.net_ns_id())
                });
                if delegated.is_none() && !self.task_net_admin(crate::handlers::current_task_id()) {
                    return Err(FsError::OperationNotPermitted);
                }
                delegated
            } else {
                None
            };
            if set_ipv4 && ifreq[16..18] != AF_INET.to_ne_bytes() {
                return Err(FsError::InvalidPath);
            }
            let iface = iface.ok_or(FsError::NotFound)?;
            // The kernel's own name of the device.
            let name = iface.name.clone();
            match cmd {
                SIOCGIFFLAGS => {
                    // `netif_get_flags`, of which `ifr_flags` has the lower half.
                    let flags = iface.get_flags() | narf_net::bonding::dev_flags(&name, iface.uid);
                    ifreq[16..18].copy_from_slice(&(flags as u16).to_ne_bytes());
                }
                SIOCSIFADDR | SIOCSIFNETMASK => {
                    // Linux devinet_ioctl: sin_addr is in network byte order.
                    // Validate the entire replacement before changing the FIB.
                    let value = ifreq[20..24].try_into().unwrap();
                    let (addr, prefix) = if cmd == SIOCSIFADDR {
                        if value == iface.ipv4 {
                            return Ok(0);
                        }
                        (value, ifreq_default_prefix(value)?)
                    } else {
                        let current = ifreq_prefix(&iface)?;
                        let mask = u32::from_be_bytes(value);
                        let prefix = mask.leading_ones() as u8;
                        if narf_net::ifaddr::prefix_to_mask(prefix) != mask {
                            return Err(FsError::InvalidPath);
                        }
                        if prefix == current {
                            return Ok(0);
                        }
                        (iface.ipv4, prefix)
                    };
                    if self.net_ns_id() != 0 && iface.ifindex == narf_net::iface::LOOPBACK_IFINDEX {
                        use narf_net::iface::LoopbackChange;
                        let change = if addr == [0; 4] {
                            LoopbackChange::DelIpv4(iface.ipv4, ifreq_prefix(&iface)?)
                        } else {
                            LoopbackChange::SetPrimaryIpv4(addr, prefix)
                        };
                        narf_net::iface::change_namespace_loopback(self.net_ns_id(), change)
                            .map_err(|e| {
                                map_admin_ioctl_error(narf_net::AdminError::DeviceError(e))
                            })?;
                    } else {
                        let admin = delegated
                            .or_else(|| narf_net::kernel_admin(&name))
                            .ok_or(FsError::NotFound)?;
                        admin
                            .authorize_interface(&name, self.net_ns_id())
                            .map_err(map_admin_ioctl_error)?;
                        if addr == [0; 4] {
                            admin.clear_primary_ipv4(ifreq_prefix(&iface)?)
                        } else {
                            admin.set_primary_ipv4(addr, prefix)
                        }
                        .map_err(map_admin_ioctl_error)?;
                    }
                    return Ok(0);
                }
                SIOCGIFADDR | SIOCGIFNETMASK => {
                    let prefix = ifreq_prefix(&iface)?;
                    ifreq[16..40].fill(0);
                    ifreq[16..18].copy_from_slice(&AF_INET.to_ne_bytes());
                    let addr = if cmd == SIOCGIFADDR {
                        iface.ipv4
                    } else {
                        narf_net::ifaddr::prefix_to_mask(prefix).to_be_bytes()
                    };
                    ifreq[20..24].copy_from_slice(&addr);
                }
                SIOCGIFMTU => {
                    ifreq[16..20].copy_from_slice(&(iface.mtu as i32).to_ne_bytes());
                }
                SIOCGIFTXQLEN => {
                    // BusyBox ip reads ifr_qlen separately from its link dump.
                    ifreq[16..20].copy_from_slice(&iface.tx_queue_len.to_ne_bytes());
                }
                SIOCGIFHWADDR => {
                    ifreq[16..40].fill(0);
                    ifreq[16..32].copy_from_slice(&iface.mac_address());
                }
                SIOCGIFINDEX => {
                    // The device of the socket's own namespace
                    // (`dev_get_by_name_rcu(net, ...)`): a namespace's `lo`
                    // is its ifindex 1.
                    ifreq[16..20].copy_from_slice(&(iface.ifindex as i32).to_ne_bytes());
                }
                SIOCSIFFLAGS => {
                    // `dev_change_flags`: these flags and no others.
                    let flags = i16::from_ne_bytes(ifreq[16..18].try_into().unwrap());
                    let asked = narf_net::iface::flags::LinkFlags::of_ifreq(flags);
                    let net_ns_id = self.net_ns_id();
                    let own_lo =
                        net_ns_id != 0 && iface.ifindex == narf_net::iface::LOOPBACK_IFINDEX;
                    if own_lo {
                        narf_net::iface::flags::change_loopback(net_ns_id, asked)
                            .map_err(narf_net::AdminError::DeviceError)
                    } else {
                        let admin = delegated
                            .or_else(|| narf_net::kernel_admin(&name))
                            .ok_or(FsError::NotFound)?;
                        narf_net::iface::flags::change(&admin, asked)
                    }
                    .map_err(map_admin_ioctl_error)?;
                    return Ok(0);
                }
                SIOCSIFMTU | SIOCSIFHWADDR
                    if self.net_ns_id() != 0
                        && iface.ifindex == narf_net::iface::LOOPBACK_IFINDEX =>
                {
                    // The namespace's own `lo` (`loopback_net_init`): its
                    // MTU changes in place. A loopback device has
                    // no `ndo_set_mac_address` (-EOPNOTSUPP), and
                    // `dev_validate_mtu` refuses only a negative MTU.
                    let change = match cmd {
                        SIOCSIFMTU => {
                            let mtu = i32::from_ne_bytes(ifreq[16..20].try_into().unwrap());
                            let mtu = u32::try_from(mtu).map_err(|_| FsError::InvalidPath)?;
                            narf_net::iface::LoopbackChange::Mtu(mtu)
                        }
                        _ => return Err(FsError::OperationNotSupported),
                    };
                    narf_net::iface::change_namespace_loopback(self.net_ns_id(), change)
                        .map_err(|e| map_admin_ioctl_error(narf_net::AdminError::DeviceError(e)))?;
                    return Ok(0);
                }
                SIOCSIFMTU | SIOCSIFHWADDR => {
                    let admin = match delegated {
                        Some(admin) => admin,
                        None => narf_net::kernel_admin(&name).ok_or(FsError::NotFound)?,
                    };
                    match cmd {
                        SIOCSIFMTU => {
                            let mtu = i32::from_ne_bytes(ifreq[16..20].try_into().unwrap());
                            let mtu = u32::try_from(mtu).map_err(|_| FsError::InvalidPath)?;
                            admin.set_mtu(mtu).map_err(map_admin_ioctl_error)?;
                        }
                        SIOCSIFHWADDR => {
                            let sa: [u8; 16] = ifreq[16..32].try_into().unwrap();
                            narf_net::iface::set_mac_address(&admin, &iface, &sa)
                                .map_err(map_admin_ioctl_error)?;
                        }
                        _ => unreachable!(),
                    }
                    return Ok(0);
                }
                _ => unreachable!(),
            }
            drop(rtnl);
            // SAFETY: the same validated fixed-size ifreq is copied back.
            if unsafe { crate::handlers::copy_to_user(arg as u64, &ifreq) }.is_err() {
                return Err(FsError::InvalidData);
            }
            return Ok(0);
        }
        // SIOCINQ = bytes immediately readable; SIOCOUTQ = bytes still queued
        // in the send buffer, which without a TCB are what waits at an AF_UNIX
        // receiver. Any other request is unknown → ENOTTY
        // (Linux `sock_ioctl` default). SIOCOUTQ MUST be answered: dbus-broker
        // treats an ENOTTY from it as fatal and tears the whole system bus down.
        // A kernel-TCP socket answers from its TCB (Linux `tcp_ioctl`):
        // queued readable bytes, `write_seq - snd_una` (unacknowledged,
        // sent or not) and `write_seq - snd_nxt` (unsent); EINVAL on a
        // listener.
        const SIOCOUTQNSD: u32 = 0x894B;
        let tcp_listener = matches!(
            &*self.state.lock(),
            SocketState::InetListener {
                listen_id: Some(_),
                ..
            } | SocketState::Inet6Listener {
                listen_id: Some(_),
                ..
            }
        );
        let tcb = match &*self.state.lock() {
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                Some(*tcb_id)
            }
            _ => None,
        };
        let value: i32 = match (cmd, tcb) {
            (SIOCINQ | SIOCOUTQ | SIOCOUTQNSD, _) if tcp_listener => {
                return Err(FsError::InvalidPath);
            }
            (SIOCINQ | SIOCOUTQ | SIOCOUTQNSD, Some(id)) => {
                use narf_net::tcp::core::TcpQueueIoctl as Q;
                let which = match cmd {
                    SIOCINQ => Q::Inq,
                    SIOCOUTQ => Q::Outq,
                    _ => Q::OutqNsd,
                };
                match narf_net::tcp::core::queue_ioctl(id, which) {
                    Ok(v) => v as i32,
                    Err(_) => return Err(FsError::InvalidPath),
                }
            }
            (SIOCINQ, None) => self.inq_bytes() as i32,
            (SIOCOUTQ, None) => self.unix_outq_len() as i32,
            // SIOCATMARK: at the urgent mark when an urgent byte is
            // held and no normal bytes precede it. Wired TCBs carry
            // no urgent pointer yet, so they answer 0 honestly.
            (SIOCATMARK, None) => i32::from(self.at_urgent_mark()),
            (SIOCATMARK, Some(_)) => 0,
            _ => return Err(FsError::Unsupported),
        };
        let bytes = value.to_le_bytes();
        // SAFETY: `copy_to_user` validates `arg` as a user address through
        // the SMAP window; the length is the fixed 4-byte little-endian
        // `int` the SIOCINQ/SIOCOUTQ contract writes back.
        if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
            return Err(FsError::InvalidData);
        }
        Ok(0)
    }

    fn poll_readiness(&self) -> u32 {
        if self.is_ping() {
            return self.ping_poll();
        }
        let error = self.netlink_error_bits();
        if self.domain == AF_NETLINK && !self.netlink_user_inbox.lock().is_empty() {
            return narf_filesystem::POLL_IN | narf_filesystem::POLL_OUT | error;
        }
        if self.domain == AF_BLUETOOTH {
            self.collect_hci_packets();
        }
        self.check_before_poll();
        let bits = self.readiness_bits_for_state(&self.state.lock()) | error;
        self.ktls_poll_adjust(bits)
    }

    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        use core::task::Poll;
        // Publish every waiter even when a cell currently carries a stale ready
        // level. Some socket classes reconcile their cell from external state
        // inside `arm_cells`; persistent registration makes an event racing that
        // sample durable. A Ready result is still one-shot to the caller, so
        // remove all registrations before returning it.
        self.arm_cells(
            interest,
            |cell, bits| cell.arm_persistent(task_id, bits, waker),
            Some(task_id),
        )
        .map(|ready| {
            if ready != 0 {
                Poll::Ready(ready)
            } else {
                Poll::Pending
            }
        })
    }

    fn arm_readiness_exclusive(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let connected_stream = self.domain == AF_UNIX
            && self.kind == SOCK_STREAM
            && matches!(&*self.state.lock(), SocketState::UnixConnected { .. });
        if connected_stream {
            // Retain non-exclusive wake delivery: a selected reader interrupted
            // before consuming data must never strand another blocked reader.
            // Only the blocking syscall's task waker carries CPU-bounded wake
            // preference; ordinary poll/epoll observers retain their own waker.
            let blocking = narf_scheduler::blocking_io_waker(waker, task_id);
            self.arm_readiness(task_id, interest, &blocking)
        } else {
            self.arm_readiness(task_id, interest, waker)
        }
    }

    /// Persistent arm (Linux `eppoll_entry`): register each cell's waiter WITHOUT
    /// consuming it on readiness, so epoll's per-fd ready-list waker stays live
    /// for the fd's whole membership and fires on every future event. Returns the
    /// currently-satisfied bits so the caller can seed an initial ready-list
    /// edge; `None` for unmigrated states (raw/netlink/kernel-TCP-only-out/…).
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.arm_cells(
            interest,
            |cell, bits| cell.arm_persistent(id, bits, waker),
            None,
        )
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.arm_cells(
            interest,
            |cell, bits| cell.arm_persistent_exclusive(id, bits, waker),
            None,
        )
    }

    /// Remove this task's waiter from both rings of a connected pair. Safe to
    /// call even when only one side was armed (a `disarm` on an absent id is a
    /// no-op). Returns `false` for unmigrated states so the caller runs its
    /// legacy disarm path.
    fn disarm_readiness(&self, task_id: u64) -> bool {
        self.disarm_send_room(task_id);
        if self.is_ping() {
            self.ping_socket().readiness().disarm(task_id);
            return true;
        }
        enum D {
            Connected(Arc<RingBuf>, Arc<RingBuf>),
            Wired(u32),
            Dgram,
            Listener,
            Uevent,
            Netlink,
            Packet(narf_lib::tcb_arena::TcbArc<narf_net::raw_sock::PacketSock>),
            Key(Arc<narf_net::key::PfkeySock>),
            Can(Arc<narf_net::can::CanSock>),
            Legacy,
        }
        let d = match &*self.state.lock() {
            SocketState::UnixConnected { rx, tx, .. }
            | SocketState::InetConnected { rx, tx, .. }
            | SocketState::Inet6Connected { rx, tx, .. } => D::Connected(rx.clone(), tx.clone()),
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                D::Wired(*tcb_id)
            }
            SocketState::UnixDgram { .. }
            | SocketState::InetDgram { .. }
            | SocketState::Inet6Dgram { .. }
            | SocketState::InetRaw { .. }
            | SocketState::AltProto { .. }
            | SocketState::Alg(_) => D::Dgram,
            SocketState::Fresh if self.is_unix_dgram() => D::Dgram,
            SocketState::UnixListener { .. }
            | SocketState::UnixListenerClosed
            | SocketState::InetListener { .. }
            | SocketState::Inet6Listener { .. } => D::Listener,
            SocketState::NetlinkUevent { .. } => D::Uevent,
            SocketState::NetlinkRoute { .. }
            | SocketState::NetlinkGeneric { .. }
            | SocketState::NetlinkSockDiag { .. }
            | SocketState::NetlinkNetfilter { .. }
            | SocketState::NetlinkAudit { .. }
            | SocketState::NetlinkCrypto { .. }
            | SocketState::NetlinkXfrm { .. } => D::Netlink,
            SocketState::Packet { sock } => D::Packet(sock.clone()),
            SocketState::Key { sock } => D::Key(sock.clone()),
            SocketState::Can { sock } => D::Can(sock.clone()),
            _ => D::Legacy,
        };
        match d {
            D::Legacy => false,
            D::Connected(rx, tx) => {
                rx.readiness().disarm(task_id);
                tx.readiness().disarm(task_id);
                true
            }
            D::Wired(tcb_id) => {
                crate::handlers::tcb_cell_disarm(tcb_id, task_id);
                true
            }
            D::Dgram => {
                self.dgram_readiness.disarm(task_id);
                true
            }
            D::Listener => {
                self.listener_readiness.disarm(task_id);
                true
            }
            D::Uevent => {
                self.uevent_readiness.disarm(task_id);
                true
            }
            D::Netlink => {
                self.netlink_readiness.disarm(task_id);
                true
            }
            D::Packet(sock) => {
                sock.readiness().disarm(task_id);
                true
            }
            D::Key(sock) => {
                sock.readiness().disarm(task_id);
                true
            }
            D::Can(sock) => {
                sock.readiness().disarm(task_id);
                true
            }
        }
    }
}

impl SocketFile {
    /// Arm the cells of a connected stream, which reads `rx` and writes `tx`, for
    /// `interest`; see [`Self::arm_cells`].
    fn arm_rings<F: FnMut(&narf_lib::readiness::Readiness, u32) -> u32>(
        rx: &RingBuf,
        tx: &RingBuf,
        interest: u32,
        arm_one: &mut F,
        one_shot_id: Option<u64>,
    ) -> u32 {
        use narf_filesystem::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT, POLL_RDNORM, POLL_WRNORM};
        // Each cell is shared with the opposite endpoint, for AF_UNIX
        // and loopback INET alike. EOF/RDHUP is meaningful only on
        // our rx, and a reset only on our tx; HUP is published on
        // our rx once both our directions are closed. The old INET masks dropped
        // EPOLLRDHUP entirely, so an epoll watching a loopback TCP
        // socket for RDHUP (a WebSocket peer's close) never woke
        // from the cell and only a rescan could find it.
        let (rx_mask, tx_mask) = (
            POLL_HUP
                | (interest
                    & (POLL_IN
                        | POLL_RDNORM
                        | narf_filesystem::POLL_PRI
                        | crate::epoll::EPOLLRDHUP)),
            POLL_ERR | (interest & (POLL_OUT | POLL_WRNORM)),
        );
        let mut ready = 0;
        if rx_mask != 0 {
            ready |= arm_one(rx.readiness(), rx_mask);
        }
        if tx_mask != 0 {
            ready |= arm_one(tx.readiness(), tx_mask);
        }
        if ready != 0 {
            if let Some(id) = one_shot_id {
                rx.readiness().disarm(id);
                tx.readiness().disarm(id);
            }
        }
        ready
    }

    /// Arm a persistent waiter that was armed for the connection of the stack before
    /// this one within the host ([`Self::tcp_connect_finished`]).
    fn arm_moved(&self, id: u64, interest: u32, waker: &core::task::Waker, exclusive: bool) {
        let _ = match exclusive {
            true => self.arm_readiness_persistent_exclusive(id, interest, waker),
            false => self.arm_readiness_persistent(id, interest, waker),
        };
    }

    /// Shared arm dispatch for a socket's durable readiness cell(s), used by both
    /// the one-shot [`arm_readiness`](Self::arm_readiness) (poll/blocking) and the
    /// persistent [`arm_readiness_persistent`](Self::arm_readiness_persistent)
    /// (epoll `eppoll_entry`). Classifies the socket under one short state lock,
    /// then invokes `arm_one(cell, interest_bits)` for each cell the caller's
    /// interest touches, ORing the satisfied bits it returns. `arm_one` performs
    /// the actual registration (`arm` vs `arm_persistent`) and returns the bits
    /// that cell reports ready (0 = registered-and-pending).
    ///
    /// On a connected Unix socket, the receive ring supplies readable data,
    /// receive EOF and full hangup. The send ring supplies writability and
    /// reset. ERR and HUP are monitored even for an empty interest mask.
    /// Returns `None` for states with no cell (raw netlink / bypass), so the
    /// caller keeps the legacy full-scan + backstop path.
    fn arm_cells<F: FnMut(&narf_lib::readiness::Readiness, u32) -> u32>(
        &self,
        interest: u32,
        mut arm_one: F,
        one_shot_id: Option<u64>,
    ) -> Option<u32> {
        if let Some(ready) = self.ktls_arm(interest, &mut arm_one, one_shot_id) {
            return Some(ready);
        }
        // RDNORM/WRNORM are the normal-data spellings of IN/OUT
        // (`tcp_poll`/`unix_poll` report them together): an interest in
        // either alone is a real directional wait (#4124).
        let want_in = interest & (narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM) != 0;
        let want_out = interest & (narf_filesystem::POLL_OUT | narf_filesystem::POLL_WRNORM) != 0;
        // An interest naming neither direction can still be a real wait on a
        // connected stream or a listener: EPOLLRDHUP alone, or the
        // EPOLLERR/EPOLLHUP epoll always adds (a listener shutdown is the
        // terminal event such a waiter is parked for). Those states arm
        // their cells below; everything else has nothing durable to wait
        // for and keeps the rescan path.
        if !want_in
            && !want_out
            && !matches!(
                &*self.state.lock(),
                SocketState::UnixConnected { .. }
                    | SocketState::InetConnected { .. }
                    | SocketState::Inet6Connected { .. }
                    | SocketState::InetWired { .. }
                    | SocketState::Inet6Wired { .. }
                    | SocketState::UnixListener { .. }
                    | SocketState::InetListener { .. }
                    | SocketState::Inet6Listener { .. }
            )
        {
            return None;
        }
        // `SocketFile::report_error` tells of an error on these cells too.
        const IN_OUT_OR_ERROR: u32 =
            narf_filesystem::POLL_IN | narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR;
        if self.is_ping() {
            let echo = self.ping_socket();
            let ready = arm_one(echo.readiness(), interest & IN_OUT_OR_ERROR);
            if ready != 0 {
                if let Some(id) = one_shot_id {
                    echo.readiness().disarm(id);
                }
            }
            return Some(ready);
        }
        if let SocketState::Inet6Raw {
            icmp6_sock_id: Some(id),
            ..
        } = &*self.state.lock()
        {
            if let Some(r) = narf_net::ipv6::icmp6_sock::readiness(*id) {
                let ready = arm_one(&r, interest & IN_OUT_OR_ERROR);
                if ready != 0 {
                    if let Some(one_id) = one_shot_id {
                        r.disarm(one_id);
                    }
                }
                return Some(ready);
            }
        }
        // Classify the socket under one short lock, cloning any rings needed.
        enum Arm {
            Connected(Arc<RingBuf>, Arc<RingBuf>),
            Wired(u32),
            Dgram,
            Listener,
            Uevent,
            // Non-uevent netlink (Route/Generic/SockDiag/Netfilter/Audit): the
            // durable cell reconciled to whether the socket is readable (a kernel
            // reply queued OR a userspace unicast/broadcast in the inbox).
            Netlink(bool),
            Packet(narf_lib::tcb_arena::TcbArc<narf_net::raw_sock::PacketSock>),
            Key(Arc<narf_net::key::PfkeySock>),
            Can(Arc<narf_net::can::CanSock>),
            // AF_ALG: the datagram cell, reconciled to what a parked send or
            // receive can make progress on (`AlgState::wake_mask`).
            Alg(u32),
            // AF_VSOCK / SCTP / DCCP / MPTCP: the datagram cell,
            // reconciled to the endpoint's poll level; the alt
            // dispatch wakes the peer cell on send/connect/shutdown.
            Alt(u32),
            Legacy,
        }
        // A userspace message in the inbox makes ANY netlink socket readable
        // regardless of its per-family reply queue (mirrors the top-level check
        // in `poll_readiness`). Sample it before the state lock so the Netlink
        // arm reconciles the cell to the true readable level; never nest the
        // inbox lock under the state lock.
        let nl_inbox_nonempty =
            self.domain == AF_NETLINK && !self.netlink_user_inbox.lock().is_empty();
        let arm = match &*self.state.lock() {
            SocketState::UnixConnected { rx, tx, .. }
            | SocketState::InetConnected { rx, tx, .. }
            | SocketState::Inet6Connected { rx, tx, .. } => Arm::Connected(rx.clone(), tx.clone()),
            // Kernel-TCP-over-NIC (off-box redis/servers): a durable per-TCB
            // cell, fed POLL_IN by the stack's RX wake and reconciled to the
            // live level below. Off the state lock (the cell is keyed by id).
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                Arm::Wired(*tcb_id)
            }
            // `udp_poll`/`datagram_poll` use the socket's own wait queue for
            // every family: an IPv6 datagram socket must arm the same cell its
            // receive path (`enqueue6`, `deliver_wire`) sets and notifies.
            SocketState::UnixDgram { .. }
            | SocketState::InetDgram { .. }
            | SocketState::Inet6Dgram { .. }
            | SocketState::InetRaw { .. }
            | SocketState::Inet6Raw { .. } => Arm::Dgram,
            // `unix_dgram_sendmsg` needs neither a name nor a peer.
            SocketState::Fresh if self.is_unix_dgram() => Arm::Dgram,
            SocketState::UnixListener { .. }
            | SocketState::InetListener { .. }
            | SocketState::Inet6Listener { .. } => Arm::Listener,
            SocketState::NetlinkUevent { .. } => Arm::Uevent,
            SocketState::NetlinkRoute { replies }
            | SocketState::NetlinkGeneric { replies }
            | SocketState::NetlinkSockDiag { replies }
            | SocketState::NetlinkNetfilter { replies }
            | SocketState::NetlinkAudit { replies }
            | SocketState::NetlinkCrypto { replies }
            | SocketState::NetlinkXfrm { replies } => {
                Arm::Netlink(!replies.is_empty() || nl_inbox_nonempty)
            }
            SocketState::Packet { sock } => Arm::Packet(sock.clone()),
            SocketState::Key { sock } => Arm::Key(sock.clone()),
            SocketState::Can { sock } => Arm::Can(sock.clone()),
            SocketState::Alg(alg) => Arm::Alg(alg.wake_mask()),
            SocketState::AltProto { id } => Arm::Alt(*id),
            _ => Arm::Legacy,
        };
        match arm {
            // Unmigrated states (raw / netlink / bypass): the caller keeps the
            // legacy full-scan + backstop path.
            //
            // A send without room parks from here too: an AF_NETLINK protocol
            // needs no kernel side for it.
            Arm::Legacy
                if self.send_room.is_some() && one_shot_id.is_some() && want_out && !want_in =>
            {
                let ready = self.arm_send_room(interest, &mut arm_one, one_shot_id);
                if let Some(id) = one_shot_id.filter(|_| ready != 0) {
                    self.disarm_send_room(id);
                }
                Some(ready)
            }
            Arm::Legacy => None,
            // Connected stream: dual rx/tx ring cells. Arm off the state lock —
            // the cloned Arcs keep the rings alive, and a concurrent close
            // latches POLL_IN|POLL_HUP into the cell, so the arm still observes
            // readiness rather than parking on a dead ring.
            Arm::Connected(rx, tx) => Some(Self::arm_rings(
                &rx,
                &tx,
                interest,
                &mut arm_one,
                one_shot_id,
            )),
            // Kernel-TCP: reconcile both directions to the live level before
            // returning. Publish the waiter first: an RX/ACK racing the sample
            // either appears in `armed`, updates the final level, or wakes the
            // already-registered waiter before a stale clear. RX/close events
            // drive POLL_IN; ACKs that free send-buffer space drive POLL_OUT.
            Arm::Wired(tcb_id) => {
                let cell = crate::handlers::tcb_cell(tcb_id);
                // RDHUP/ERR/HUP ride the same cell as IN/OUT: an interest in
                // RDHUP alone (or epoll's always-on ERR/HUP) must arm and
                // wake from the cell, not fall back to rescanning.
                let directions = narf_filesystem::POLL_IN
                    | narf_filesystem::POLL_RDNORM
                    | narf_filesystem::POLL_OUT
                    | narf_filesystem::POLL_WRNORM
                    | narf_filesystem::POLL_ERR
                    | narf_filesystem::POLL_HUP
                    | narf_filesystem::POLL_PRI
                    | crate::epoll::EPOLLRDHUP;
                let interested = interest & directions;
                let armed = arm_one(&cell, interested);
                // A connection within the host that waited for room may have taken its
                // place, and the waiters it had, just before.
                if let Some((rx, tx)) = self.loopback_rings() {
                    crate::handlers::clear_tcb_owner(tcb_id);
                    let ready = Self::arm_rings(&rx, &tx, interest, &mut arm_one, one_shot_id);
                    return Some(ready);
                }
                let poll = narf_net::tcp_stack::poll_state(tcb_id);
                // `tcp_poll`: readable is IN|RDNORM, writable OUT|WRNORM.
                let live = (if poll.readable {
                    narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM
                } else {
                    0
                }) | (if poll.writable {
                    narf_filesystem::POLL_OUT | narf_filesystem::POLL_WRNORM
                } else {
                    0
                }) | (if poll.err || self.has_inet_err() {
                    narf_filesystem::POLL_ERR
                } else {
                    0
                }) | (if poll.hup {
                    narf_filesystem::POLL_HUP
                } else {
                    0
                }) | (if poll.rdhup {
                    crate::epoll::EPOLLRDHUP
                } else {
                    0
                }) | (if poll.pri && !self.oobinline() {
                    narf_filesystem::POLL_PRI
                } else {
                    0
                });
                cell.set(live, directions & !live);
                let ready = armed | (cell.mask() & interested);
                if ready != 0 {
                    if let Some(id) = one_shot_id {
                        cell.disarm(id);
                    }
                }
                Some(ready)
            }
            // Connectionless datagram: one SocketFile-level cell carrying
            // POLL_OUT always (a dgram is always sendable) + POLL_IN when the
            // inbox is non-empty.
            Arm::Dgram => {
                // ERR/HUP ride along: a queued ICMP error is a
                // `notify(POLL_ERR)` on this cell (`sock_def_error_report`),
                // and epoll always waits for them (`epds.events |=
                // EPOLLERR | EPOLLHUP`). `POLL_OUT` of an AF_UNIX socket is
                // the cell of its send room.
                let mut mask = narf_filesystem::POLL_IN
                    | narf_filesystem::POLL_ERR
                    | narf_filesystem::POLL_HUP;
                if self.send_room.is_none() {
                    mask |= narf_filesystem::POLL_OUT;
                }
                let mut ready = self.arm_send_room(interest, &mut arm_one, one_shot_id);
                ready |= arm_one(&self.dgram_readiness, interest & mask);
                if ready != 0 {
                    if let Some(id) = one_shot_id {
                        self.dgram_readiness.disarm(id);
                        self.disarm_send_room(id);
                    }
                }
                Some(ready)
            }
            // Listener: POLL_IN for a pending connection, plus the terminal
            // bits a bound/stopped/shut-down listener reports (HUP|OUT for
            // TCP_CLOSE, IN|RDNORM|RDHUP for a Unix receive shutdown). Arm
            // ERR/HUP/RDHUP alongside the directions so an epoll parked on
            // the listener wakes when another fd shuts it down, instead of
            // only ever rescanning. Publish the waiter first, then sample
            // and reconcile under the state lock: the connect enqueue and
            // the shutdown/stop transitions publish the cell under that
            // same lock, so no terminal edge can slip between the sample
            // and the reconcile.
            Arm::Listener => {
                // ERR/HUP are always waited for, as epoll does: a blocking
                // accept parked with a bare POLL_IN interest must still
                // wake when the listener is shut down under it.
                let interested = (interest & Self::LISTENER_POLL_MASK)
                    | narf_filesystem::POLL_ERR
                    | narf_filesystem::POLL_HUP;
                let armed = arm_one(&self.listener_readiness, interested);
                let bits = {
                    let state = self.state.lock();
                    let bits = self.listener_poll_bits(&state).unwrap_or(0);
                    self.set_listener_readiness_mask(bits);
                    bits
                };
                let ready = armed | (bits & interested);
                if ready != 0 {
                    if let Some(id) = one_shot_id {
                        self.listener_readiness.disarm(id);
                    }
                }
                Some(ready)
            }
            // uevent monitor: only POLL_IN-ready (a queued event). poll_readiness
            // reconciled the cell against subscribed && reader.has_pending, and
            // the emit path sets its rising edge.
            //
            // A unicast to another socket may wait for room there.
            Arm::Uevent => {
                let mut ready = 0;
                if want_in {
                    // A receive also waits for a pending error, which it
                    // reports (`receiver_wake_function`).
                    let interested = narf_filesystem::POLL_IN | narf_filesystem::POLL_ERR;
                    ready = arm_one(&self.uevent_readiness, interested);
                    ready |= self.netlink_error_bits();
                }
                ready |= self.arm_send_room(interest, &mut arm_one, one_shot_id);
                if ready != 0 {
                    if let Some(id) = one_shot_id {
                        self.uevent_readiness.disarm(id);
                        self.disarm_send_room(id);
                    }
                }
                Some(ready)
            }
            // Non-uevent netlink: publish the waiter before reconciling the
            // durable cell to the sampled queue level. Retain the arm-time mask
            // because an enqueue between the earlier queue sample and this arm
            // may already have latched POLL_IN; an enqueue after the arm wakes
            // the waiter even if this stale sample subsequently clears it. Each
            // enqueue `notify`s POLL_IN so a same-level refill is still an epoll
            // ready-list edge.
            //
            // `POLL_OUT` is the cell of the send room: a unicast to another
            // socket may wait for room there.
            Arm::Netlink(readable) => {
                let mut interested = interest
                    & (narf_filesystem::POLL_IN
                        | narf_filesystem::POLL_ERR
                        | narf_filesystem::POLL_HUP);
                if want_in {
                    interested |= narf_filesystem::POLL_ERR;
                }
                let mut armed = arm_one(&self.netlink_readiness, interested);
                if want_in {
                    // As for uevent. Not for a send, which does not take it.
                    armed |= self.netlink_error_bits();
                }
                armed |= self.arm_send_room(interest, &mut arm_one, one_shot_id);
                self.netlink_readiness.set(
                    if readable {
                        narf_filesystem::POLL_IN
                    } else {
                        0
                    },
                    if readable {
                        0
                    } else {
                        narf_filesystem::POLL_IN
                    },
                );
                let ready = armed | (self.netlink_readiness.mask() & interested);
                if ready != 0 {
                    if let Some(id) = one_shot_id {
                        self.netlink_readiness.disarm(id);
                        self.disarm_send_room(id);
                    }
                }
                Some(ready)
            }
            // AF_ALG: publish the waiter, then reconcile the cell to the
            // sampled mask; a send or receive racing the sample re-sets and
            // notifies the cell itself (`alg_wake`).
            Arm::Alg(mask) => {
                let both = narf_filesystem::POLL_IN | narf_filesystem::POLL_OUT;
                let interested = interest & both;
                let armed = arm_one(&self.dgram_readiness, interested);
                self.dgram_readiness.set(mask & both, both & !mask);
                let ready = armed | (self.dgram_readiness.mask() & interested);
                if ready != 0 {
                    if let Some(id) = one_shot_id {
                        self.dgram_readiness.disarm(id);
                    }
                }
                Some(ready)
            }
            Arm::Alt(id) => {
                let interested = interest & alt::LEVELS;
                self.publish_alt_level(id);
                let armed = arm_one(&self.dgram_readiness, interested);
                // The level again, now that a change wakes whoever was armed.
                let ready = armed | (self.publish_alt_level(id) & interested);
                if ready != 0 {
                    if let Some(id) = one_shot_id {
                        self.dgram_readiness.disarm(id);
                    }
                }
                Some(ready)
            }
            Arm::Packet(sock) => {
                let ready = arm_one(
                    sock.readiness(),
                    interest
                        & (narf_filesystem::POLL_IN
                            | narf_filesystem::POLL_OUT
                            | narf_filesystem::POLL_ERR),
                );
                if ready != 0 {
                    if let Some(id) = one_shot_id {
                        sock.readiness().disarm(id);
                    }
                }
                Some(ready)
            }
            // `datagram_poll` on a PF_KEY socket: the cell holds POLL_IN
            // while a message is queued and POLL_OUT always.
            Arm::Key(sock) => {
                let ready = arm_one(
                    sock.readiness(),
                    interest & (narf_filesystem::POLL_IN | narf_filesystem::POLL_OUT),
                );
                if ready != 0 {
                    if let Some(id) = one_shot_id {
                        sock.readiness().disarm(id);
                    }
                }
                Some(ready)
            }
            // `datagram_poll` on a CAN_RAW socket: POLL_IN
            // while a frame is queued, POLL_OUT always.
            Arm::Can(sock) => {
                let ready = arm_one(
                    sock.readiness(),
                    interest & (narf_filesystem::POLL_IN | narf_filesystem::POLL_OUT),
                );
                if ready != 0 {
                    if let Some(id) = one_shot_id {
                        sock.readiness().disarm(id);
                    }
                }
                Some(ready)
            }
        }
    }

    /// The part of [`Self::arm_cells`] for `POLL_OUT` of a socket that has a
    /// send room. Nothing for others.
    fn arm_send_room(
        &self,
        interest: u32,
        arm_one: &mut impl FnMut(&narf_lib::readiness::Readiness, u32) -> u32,
        one_shot_id: Option<u64>,
    ) -> u32 {
        let interest = interest & send_room::WRITABLE;
        let Some(room) = self.send_room.as_ref().filter(|_| interest != 0) else {
            return 0;
        };
        let level = arm_one(room.cell(), interest);
        // A send that failed goes by the wakes since then: what it waits for
        // may be another thing than the level is about.
        match one_shot_id.and_then(|_| room.failed_send_may_retry()) {
            Some(true) => interest,
            Some(false) => 0,
            None => level,
        }
    }

    fn is_unix_dgram(&self) -> bool {
        self.domain == AF_UNIX && self.kind == SOCK_DGRAM
    }

    fn disarm_send_room(&self, id: u64) {
        if let Some(room) = self.send_room.as_ref() {
            room.cell().disarm(id);
        }
    }

    /// Publish the current accept readiness level while the caller holds the
    /// listener's state lock. Keeping the state sample and the readiness
    /// update in that order prevents a connect that enqueues after an accept
    /// from being overwritten by a stale clear.
    #[inline]
    fn set_listener_readiness(&self, ready: bool) {
        self.listener_readiness.set(
            if ready { narf_filesystem::POLL_IN } else { 0 },
            if ready { 0 } else { narf_filesystem::POLL_IN },
        );
    }

    /// Every bit a listener (or bound/stopped stream socket) can report.
    const LISTENER_POLL_MASK: u32 = narf_filesystem::POLL_IN
        | narf_filesystem::POLL_OUT
        | narf_filesystem::POLL_ERR
        | narf_filesystem::POLL_HUP
        | narf_filesystem::POLL_RDNORM
        | narf_filesystem::POLL_WRNORM
        | narf_filesystem::POLL_WRBAND
        | crate::epoll::EPOLLRDHUP;

    /// Reconcile the listener cell to exactly `bits`. Callers hold the
    /// state lock (see the arm path), so a racing connect/shutdown that
    /// publishes under that lock cannot be overwritten by a stale level.
    #[inline]
    fn set_listener_readiness_mask(&self, bits: u32) {
        self.listener_readiness
            .set(bits, Self::LISTENER_POLL_MASK & !bits);
    }

    /// Poll bits for a socket with no association yet. Linux
    /// `tcp_poll`/`unix_poll` report `EPOLLHUP|EPOLLOUT` for a
    /// stream/seqpacket socket in TCP_CLOSE — fresh or merely bound — so
    /// poll/epoll on an unconnected socket returns at once instead of
    /// parking forever; a fresh Unix datagram socket is writable while it has
    /// room to send (`unix_dgram_poll`). EPOLLWRNORM beside EPOLLOUT is
    /// #4124's slice.
    fn unconnected_poll_bits(&self) -> u32 {
        // `unix_poll` reports WRBAND beside OUT|WRNORM for a writable
        // Unix socket; `tcp_poll` does not (#4193, verified on Linux).
        let wrband = if self.domain == AF_UNIX {
            narf_filesystem::POLL_WRBAND
        } else {
            0
        };
        let mut bits = match (self.domain, self.kind) {
            (AF_INET | AF_INET6, SOCK_STREAM) | (AF_UNIX, SOCK_STREAM | SOCK_SEQPACKET) => {
                // `tcp_poll`/`unix_poll` in TCP_CLOSE: OUT|WRNORM|HUP
                // (WRNORM is the normal-data spelling of OUT, #4193).
                narf_filesystem::POLL_OUT
                    | narf_filesystem::POLL_WRNORM
                    | wrband
                    | narf_filesystem::POLL_HUP
            }
            // `unix_writable`.
            (AF_UNIX, SOCK_DGRAM) if self.send_room.as_ref().is_some_and(|r| !r.writable()) => 0,
            (AF_UNIX, SOCK_DGRAM) => {
                narf_filesystem::POLL_OUT | narf_filesystem::POLL_WRNORM | wrband
            }
            _ => return 0,
        };
        // A recorded receive shutdown is readable EOF even though the
        // socket never connected: fresh/bound TCP shutdown(SHUT_RD)
        // fails ENOTCONN yet polls IN|RDNORM|RDHUP beside the
        // TCP_CLOSE mask (0x2155); fresh Unix datagram polls the same
        // additions without HUP until both directions shut (#4193).
        let shutdown = self.sk_shutdown();
        if shutdown & (RCV_SHUTDOWN as u8) != 0 {
            bits |=
                narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM | crate::epoll::EPOLLRDHUP;
        }
        if self.kind == SOCK_DGRAM && shutdown & (SHUTDOWN_MASK as u8) == (SHUTDOWN_MASK as u8) {
            bits |= narf_filesystem::POLL_HUP;
        }
        // Of a connection that was let go (`tcp_disconnect`).
        if self.kind == SOCK_STREAM && self.pending_error.lock().is_some() {
            bits |= narf_filesystem::POLL_ERR;
        }
        bits
    }

    /// Record `shutdown(how)` in `sk_shutdown` (`(how + 1) &
    /// SHUTDOWN_MASK`, as `inet_shutdown`/`unix_shutdown` do before
    /// their state checks return). Caller validated `how`.
    fn record_shutdown(&self, how: u32) {
        self.sk_shutdown
            .fetch_or(((how + 1) & SHUTDOWN_MASK) as u8, Ordering::AcqRel);
    }

    /// Poll bits for the listener states, or `None` for any other state.
    /// A listening socket is `POLL_IN` while a connection waits to be
    /// accepted (loopback/unix `pending`, or the kernel-stack accept
    /// queue for a wired listen — without that check an epoll-driven
    /// server never sees an incoming off-box connection). A bound or
    /// stopped TCP socket is back in TCP_CLOSE: `HUP|OUT`. A Unix
    /// listener keeps TCP_LISTEN across `shutdown()`: a receive shutdown
    /// adds `IN|RDNORM|RDHUP`, and `HUP` once both directions shut.
    fn listener_poll_bits(&self, state: &SocketState) -> Option<u32> {
        match state {
            SocketState::InetListener {
                pending,
                listen_id,
                listening,
                ..
            }
            | SocketState::Inet6Listener {
                pending,
                listen_id,
                listening,
                ..
            } => Some(if !listening {
                // Bound/stopped TCP_CLOSE, with any recorded receive
                // shutdown folded in (#4193).
                self.unconnected_poll_bits()
            } else if self.sk_shutdown() & (RCV_SHUTDOWN as u8) != 0 {
                // Re-listened after shutdown(SHUT_RD): `listen()`
                // succeeds and polls 0, but RCV_SHUTDOWN persists in
                // `sk_shutdown` across `inet_csk_listen_start`, so no
                // connection is ever accept-ready (#4193).
                0
            } else if !pending.is_empty()
                || listen_id
                    .map(narf_net::tcp_stack::listen_has_pending)
                    .unwrap_or(false)
            {
                // `inet_csk_listen_poll`: IN|RDNORM accept-ready.
                narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM
            } else {
                0
            }),
            SocketState::UnixListener {
                pending, shutdown, ..
            } => {
                let mut bits = if pending.is_empty() {
                    0
                } else {
                    // `unix_poll` listener: IN|RDNORM accept-ready.
                    narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM
                };
                if shutdown & RCV_SHUTDOWN != 0 {
                    bits |= narf_filesystem::POLL_IN
                        | narf_filesystem::POLL_RDNORM
                        | crate::epoll::EPOLLRDHUP;
                }
                if *shutdown == SHUTDOWN_MASK {
                    bits |= narf_filesystem::POLL_HUP;
                }
                Some(bits)
            }
            _ => None,
        }
    }

    /// Whether this datagram socket's connected peer has a full
    /// receive queue (`unix_dgram_poll` writability). If so, this socket is
    /// woken when it has room (`unix_dgram_peer_wake_me`). `try_lock`:
    /// readiness runs under our own state lock, and two connected
    /// peers polling each other must not deadlock; a contended peer
    /// reads as writable and the next poll reconciles.
    fn unix_dgram_peer_recvq_full(&self, state: &SocketState) -> bool {
        let SocketState::UnixDgram {
            peer: Some((_, peer)),
            ..
        } = state
        else {
            return false;
        };
        let Some(peer) = peer.upgrade() else {
            return false;
        };
        let peer_state = peer.state.try_lock();
        match peer_state {
            Some(mut peer_state) => match &mut *peer_state {
                SocketState::UnixDgram {
                    inbox,
                    send_waiters,
                    peer: connected,
                    ..
                } if peer.unix_recvq_full(inbox.len(), connected.as_ref(), self) => {
                    if let Some(room) = self.send_room.as_ref() {
                        send_waiters.add(room);
                        room.close_for_peer();
                    }
                    true
                }
                _ => false,
            },
            None => false,
        }
    }

    /// Per-state readiness bits (with durable-cell reconcile side-effects),
    /// factored out so `poll_readiness` computes the mask under a single `state`
    /// lock.
    fn readiness_bits_for_state(&self, state: &SocketState) -> u32 {
        if self.is_ping() {
            return self.ping_poll();
        }
        match state {
            // A fresh UDP socket is already writable (`datagram_poll`,
            // `net/core/datagram.c:919-921`).
            SocketState::Fresh
                if matches!(self.domain, AF_INET | AF_INET6) && self.kind == SOCK_DGRAM =>
            {
                self.inet_dgram_poll_bits(false)
            }
            // Fresh or merely bound: TCP_CLOSE, which `tcp_poll`/
            // `unix_poll` report as HUP|OUT (see `unconnected_poll_bits`)
            // rather than never-ready.
            SocketState::Fresh | SocketState::UnixBound { .. } => self.unconnected_poll_bits(),
            // AF_VSOCK / SCTP / DCCP / MPTCP endpoint: the registry
            // snapshot's level (`socket/alt.rs`).
            SocketState::AltProto { id } => alt::alt_poll_bits(*id, self.kind) & !alt::SEND_SHUT,
            // A listener whose last descriptor closed is never ready:
            // its queue is gone and no fd can accept from it (#1103).
            SocketState::UnixListenerClosed => 0,
            SocketState::InetListener { .. }
            | SocketState::Inet6Listener { .. }
            | SocketState::UnixListener { .. } => {
                let bits = self.listener_poll_bits(state).unwrap_or(0);
                // Reconcile the durable accept cell against this level so
                // it clears once accept drains the queue (else a re-arm
                // spuriously returns Ready and a timed poll spins) and so
                // a stopped listener's terminal HUP|OUT replaces the
                // accept-ready level. The connect enqueue / shutdown set
                // the rising edge that fired the parked waiter.
                self.set_listener_readiness_mask(bits);
                bits
            }
            SocketState::UnixConnected { rx, tx, .. }
            | SocketState::InetConnected { rx, tx, .. }
            | SocketState::Inet6Connected { rx, tx, .. } => {
                let mut bits = 0;
                // Linux reports POLLIN on a peer-closed stream socket too, so
                // the reader's normal readable path runs, read() returns 0
                // (EOF), and it tears the connection down. Reporting only
                // POLLHUP (no POLLIN) here made dbus-daemon busy-spin on a
                // hung-up client fd — epoll kept returning it ready, but with
                // no POLLIN dbus never entered its read/disconnect path and
                // looped forever, wedging the whole session bus (Plasma stall).
                // A FIN behind bytes that a sockmap verdict still has to judge
                // or deliver is not here yet.
                let rx_closed = rx.is_closed() && !rx.psock.eof_held() || rx.reader_is_done();
                // `tcp_poll` / `unix_poll`: readable once the buffered
                // bytes reach SO_RCVLOWAT, or no more fit; a shut receive
                // side (EOF) is readable at any count so the reader sees
                // the close.
                let full = self.domain != AF_UNIX && !rx.has_space();
                if rx.len() >= self.rcvlowat() || rx_closed || full {
                    bits |= narf_filesystem::POLL_IN;
                    if self.domain == AF_UNIX || self.kind == SOCK_STREAM {
                        bits |= narf_filesystem::POLL_RDNORM;
                    }
                }
                if tx.has_space() || tx.is_closed() {
                    // `unix_poll`/`tcp_poll`: OUT|WRNORM together;
                    // Unix also reports WRBAND (#4193).
                    bits |= narf_filesystem::POLL_OUT | narf_filesystem::POLL_WRNORM;
                    if self.domain == AF_UNIX {
                        bits |= narf_filesystem::POLL_WRBAND;
                    }
                }
                // `unix_poll` and `tcp_poll` agree here: a shut receive side
                // is RDHUP, and HUP waits for both directions. Loopback
                // INET used to report HUP (and no RDHUP) on a peer
                // `shutdown(SHUT_WR)`, so a WebSocket server saw a hangup
                // instead of a half-close it could still answer on.
                if rx_closed {
                    bits |= crate::epoll::EPOLLRDHUP;
                }
                if rx.has_urgent() {
                    if self.oobinline() {
                        // Inline urgent data is ordinary readable
                        // data, not EPOLLPRI (`tcp_poll`).
                        bits |= narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM;
                    } else {
                        bits |= narf_filesystem::POLL_PRI;
                    }
                }
                // The two differ in what the other end's part in it is: a FIN
                // of TCP shuts down one way of this end alone.
                let hung_up = match self.domain {
                    AF_UNIX => tx.is_closed(),
                    _ => rx.reader_is_hung_up(),
                };
                if rx_closed && hung_up {
                    bits |= narf_filesystem::POLL_HUP;
                }
                // `unix_poll`, `tcp_poll`: a pending `sk_err` (the peer
                // closed with unread data, or reset the connection) is
                // EPOLLERR. `tcp_poll`: so is a non-empty error queue
                // (timestamps).
                if tx.reset_pending()
                    || (self.domain != AF_UNIX
                        && (self.has_inet_err() || self.pending_error.lock().is_some()))
                {
                    bits |= narf_filesystem::POLL_ERR;
                }
                bits
            }
            SocketState::InetDgram { inbox, .. } | SocketState::UnixDgram { inbox, .. } => {
                let mut bits = if self.domain == AF_INET {
                    self.inet_dgram_poll_bits(!inbox.is_empty())
                } else if self.send_room.as_ref().is_some_and(|room| !room.writable())
                    || self.unix_dgram_peer_recvq_full(state)
                {
                    // `unix_dgram_poll`: neither is a socket with more
                    // than a quarter of `sk_sndbuf` on its way
                    // (`unix_writable`), nor one whose connected peer
                    // has a full receive queue (#4095 item 1).
                    0
                } else {
                    // `unix_dgram_poll`: OUT|WRNORM|WRBAND when the
                    // peer queue has room (#4193).
                    narf_filesystem::POLL_OUT
                        | narf_filesystem::POLL_WRNORM
                        | narf_filesystem::POLL_WRBAND
                };
                if !inbox.is_empty() {
                    bits |= narf_filesystem::POLL_IN;
                }
                // `unix_poll` on a datagram socket after
                // shutdown(SHUT_RD): IN|RDNORM|RDHUP, plus HUP once
                // both directions are shut (#4095/#4193 masks).
                if self.domain == AF_UNIX {
                    let shutdown = self.sk_shutdown();
                    if shutdown & (RCV_SHUTDOWN as u8) != 0 {
                        bits |= narf_filesystem::POLL_IN
                            | narf_filesystem::POLL_RDNORM
                            | crate::epoll::EPOLLRDHUP;
                    }
                    if shutdown & (SHUTDOWN_MASK as u8) == (SHUTDOWN_MASK as u8) {
                        bits |= narf_filesystem::POLL_HUP;
                    }
                }
                // Reconcile the durable datagram cell's POLL_IN against this
                // level so a recv that drained the inbox stops reporting
                // readable in the cell (POLL_OUT stays — always sendable). The
                // send enqueue set the rising POLL_IN edge that fired the reader.
                self.dgram_readiness.set(
                    bits & narf_filesystem::POLL_IN,
                    narf_filesystem::POLL_IN & !bits,
                );
                bits
            }
            SocketState::Inet6Dgram { inbox, .. } => {
                let bits = self.inet_dgram_poll_bits(!inbox.is_empty());
                self.dgram_readiness.set(
                    bits & narf_filesystem::POLL_IN,
                    narf_filesystem::POLL_IN & !bits,
                );
                bits
            }
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                // Kernel-TCP-over-NIC: POLL_OUT follows actual send-buffer
                // capacity, and POLL_IN follows buffered RX data or closure.
                let poll = narf_net::tcp_stack::poll_state(*tcb_id);
                let mut bits = 0;
                // `tcp_poll`: EPOLLIN once `rcv_nxt - copied_seq` reaches
                // SO_RCVLOWAT or the buffer is full, or at once on receive
                // shutdown / close / error (the reader must observe EOF and
                // the error).
                if poll.readable
                    && (poll.rcv_bytes >= self.rcvlowat()
                        || poll.rcv_full
                        || poll.rdhup
                        || poll.hup
                        || poll.err)
                {
                    bits |= narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM;
                }
                if poll.writable {
                    bits |= narf_filesystem::POLL_OUT | narf_filesystem::POLL_WRNORM;
                }
                if poll.pri && !self.oobinline() {
                    bits |= narf_filesystem::POLL_PRI;
                }
                if narf_net::tcp_stack::take_sigurg(*tcb_id) {
                    crate::handlers::raise_signal_pending(crate::handlers::current_task_id(), 23);
                }
                // `tcp_poll`: EPOLLERR while an error is pending, EPOLLHUP
                // once TCP_CLOSE — how a failed non-blocking connect(2)
                // reports (with IN|OUT, as `tcp_done` shut both ways).
                // EPOLLRDHUP is the receive shutdown alone: a peer FIN
                // (CLOSE-WAIT) reports it without HUP, so the app can still
                // send its close reply before tearing down.
                // A non-empty error queue is EPOLLERR too.
                if poll.err || self.has_inet_err() {
                    bits |= narf_filesystem::POLL_ERR;
                }
                if poll.hup {
                    bits |= narf_filesystem::POLL_HUP;
                }
                if poll.rdhup {
                    bits |= crate::epoll::EPOLLRDHUP;
                }
                // Reconcile the durable cell against this level so a socket the
                // app just drained stops reporting readable in the cell (else a
                // re-arm spuriously returns Ready and a level poll spins); the
                // RX wake set the rising edge. Only touch an existing cell — do
                // not create one here (poll may run on a never-armed fd).
                if let Some(cell) = crate::handlers::tcb_cell_lookup(*tcb_id) {
                    let directions = narf_filesystem::POLL_IN
                        | narf_filesystem::POLL_RDNORM
                        | narf_filesystem::POLL_OUT
                        | narf_filesystem::POLL_WRNORM
                        | narf_filesystem::POLL_ERR
                        | narf_filesystem::POLL_HUP
                        | crate::epoll::EPOLLRDHUP;
                    cell.set(bits & directions, directions & !bits);
                }
                bits
            }
            SocketState::InetRaw { inbox, .. } => {
                let mut bits = narf_filesystem::POLL_OUT | self.poll_error();
                if !inbox.is_empty() {
                    bits |= narf_filesystem::POLL_IN;
                }
                bits
            }
            SocketState::Inet6Raw {
                inbox,
                icmp6_sock_id,
                ..
            } => {
                let mut bits = narf_filesystem::POLL_OUT | self.poll_error();
                let has_kernel = icmp6_sock_id
                    .map(narf_net::ipv6::icmp6_sock::has_msg)
                    .unwrap_or(false);
                if !inbox.is_empty() || has_kernel {
                    bits |= narf_filesystem::POLL_IN;
                }
                bits
            }
            SocketState::Packet { sock } => sock.poll_mask(),
            SocketState::Key { sock } => sock.poll_mask(),
            SocketState::Can { sock } => sock.poll_mask(),
            SocketState::Bypass { state } => {
                // Kernel-bypass path: readiness is managed by the XDP
                // layer directly; drive any queued TX descriptors and report
                // both directions so callers can proceed.
                let _ = crate::xdp_socket::kick_tx(state);
                narf_filesystem::POLL_IN | narf_filesystem::POLL_OUT
            }
            SocketState::NetlinkUevent { reader } => {
                // Readable when an unread uevent is waiting AND this socket
                // joined the kernel uevent group; always writable (the udev
                // monitor is read-only but POLL_OUT is harmless). A
                // non-member must never be reported readable: recv would
                // answer EAGAIN and a level-triggered poller would spin.
                let mut bits = narf_filesystem::POLL_OUT;
                if self.netlink_uevent_subscribed.load(Ordering::Acquire) && reader.has_pending() {
                    bits |= narf_filesystem::POLL_IN;
                }
                // Reconcile the durable cell against this level so a monitor that
                // drained its reader stops reporting POLL_IN in the cell (else a
                // re-arm spuriously returns Ready and a timed poll spins). The
                // emit set the rising edge that fired the parked monitor.
                self.uevent_readiness.set(
                    bits & narf_filesystem::POLL_IN,
                    narf_filesystem::POLL_IN & !bits,
                );
                bits
            }
            SocketState::NetlinkRoute { replies } => {
                // Always writable (a dump request is sendable); readable when
                // a built dump has queued reply messages waiting.
                let mut bits = narf_filesystem::POLL_OUT;
                if !replies.is_empty() {
                    bits |= narf_filesystem::POLL_IN;
                }
                bits
            }
            SocketState::NetlinkGeneric { replies } => {
                let mut bits = narf_filesystem::POLL_OUT;
                if !replies.is_empty() {
                    bits |= narf_filesystem::POLL_IN;
                }
                bits
            }
            SocketState::NetlinkSockDiag { replies } => {
                let mut bits = narf_filesystem::POLL_OUT;
                if !replies.is_empty() {
                    bits |= narf_filesystem::POLL_IN;
                }
                bits
            }
            SocketState::NetlinkNetfilter { replies } => {
                let mut bits = narf_filesystem::POLL_OUT;
                if !replies.is_empty() {
                    bits |= narf_filesystem::POLL_IN;
                }
                bits
            }
            SocketState::NetlinkAudit { replies }
            | SocketState::NetlinkCrypto { replies }
            | SocketState::NetlinkXfrm { replies } => {
                let mut bits = narf_filesystem::POLL_OUT;
                if !replies.is_empty() {
                    bits |= narf_filesystem::POLL_IN;
                }
                bits
            }
            // No-op sink (audit/netfilter/etc.): always writable (sends are
            // accepted + dropped), never readable (nothing is ever queued).
            SocketState::NetlinkSink => narf_filesystem::POLL_OUT,
            // `af_alg_poll` for skcipher/aead operation sockets; every other
            // AF_ALG socket has no poll and is never ready.
            SocketState::Alg(alg) => alg.poll_mask(),
            // AF_BLUETOOTH/HCI: always sendable; readable when a mgmt/HCI
            // reply or event is queued.
            SocketState::Bluetooth { replies, .. } => {
                let mut bits = narf_filesystem::POLL_OUT;
                if !replies.is_empty() {
                    bits |= narf_filesystem::POLL_IN;
                }
                bits
            }
            // `bt_sock_poll`: a listening socket reports only pending
            // connections (`bt_accept_poll`); a channel socket reports
            // POLL_IN when staged data awaits (local queue or pump)
            // and POLL_OUT while its link's transmit queue has room.
            // A connecting socket (#1532)
            // reports POLL_OUT once its open completes (and never
            // POLL_IN — no data can arrive before connect). A
            // listening SCO socket reports POLL_IN while a
            // peer-initiated link awaits accept (#814).
            SocketState::BluetoothConn {
                listen,
                channel,
                connect,
                rx,
                sco,
                sco_link,
                sco_pending,
                bound,
                ..
            } => {
                if sco.listening {
                    let local: Option<[u8; 6]> = bound
                        .as_ref()
                        .and_then(|b| b.get(..6).and_then(|s| s.try_into().ok()));
                    let ready = local
                        .and_then(|l| Self::bt_route_controller(&l))
                        .is_some_and(narf_filesystem::bluetooth::bt_pending_sco);
                    // Reconcile the durable accept cell against this
                    // level so it clears once accept drains the
                    // pending link (else a re-arm spuriously returns
                    // Ready and a timed poll spins).
                    self.set_listener_readiness(ready);
                    if ready {
                        narf_filesystem::POLL_IN
                    } else {
                        0
                    }
                } else if sco_pending.is_some() {
                    // A SCO connect in flight suppresses POLLOUT
                    // (`bt_sock_poll`: BT_CONNECT/CONNECT2/CONFIG →
                    // mask without POLLOUT); the syscall parks on
                    // ERR|HUP and re-runs connect on wake.
                    0
                } else if let Some(link) = sco_link {
                    // An established SCO link is writable, and
                    // readable when a frame is staged (locally or
                    // in the pump).
                    let mut bits = narf_filesystem::POLL_OUT;
                    let staged = !rx.is_empty()
                        || narf_filesystem::bluetooth::bt_sco_rx_pending(link.dev, link.handle);
                    if staged {
                        bits |= narf_filesystem::POLL_IN;
                    }
                    bits
                } else if let Some(l) = listen {
                    let ready = if self.protocol == BTPROTO_RFCOMM {
                        narf_filesystem::bluetooth::bt_pending_rfcomm(l.dev, l.psm as u8)
                    } else {
                        narf_filesystem::bluetooth::bt_pending_channel(l.dev, l.psm, l.le)
                    };
                    // Reconcile the durable accept cell against this
                    // level so it clears once accept drains the
                    // pending channel (else a re-arm spuriously
                    // returns Ready and a timed poll spins).
                    self.set_listener_readiness(ready);
                    if ready {
                        narf_filesystem::POLL_IN
                    } else {
                        0
                    }
                } else if let Some(ch) = channel {
                    let ready = narf_filesystem::bluetooth::bt_channel_ready(
                        ch.dev,
                        ch.handle,
                        ch.local_cid,
                        ch.dlci,
                    );
                    // A channel that has gone is writable, so that the send
                    // can say so.
                    let mut bits = if ready.is_none_or(|r| r.writable) {
                        narf_filesystem::POLL_OUT
                    } else {
                        0
                    };
                    let staged = !rx.is_empty() || ready.is_some_and(|r| r.readable);
                    if staged {
                        bits |= narf_filesystem::POLL_IN;
                    }
                    // `BT_SK_SUSPEND`: the link is being secured.
                    if narf_filesystem::bluetooth::bt_sends_wait(
                        ch.dev,
                        ch.handle,
                        ch.local_cid,
                        ch.dlci,
                    ) {
                        bits &= !narf_filesystem::POLL_OUT;
                    }
                    bits
                } else if let Some(c) = connect {
                    let ready = if self.protocol == BTPROTO_RFCOMM {
                        narf_filesystem::bluetooth::bt_connect_ready(
                            c.dev, c.peer, c.psm, false, true,
                        )
                    } else {
                        narf_filesystem::bluetooth::bt_connect_ready(
                            c.dev, c.peer, c.psm, c.le, false,
                        )
                    };
                    if ready {
                        narf_filesystem::POLL_OUT
                    } else {
                        0
                    }
                } else {
                    narf_filesystem::POLL_OUT
                }
            }
        }
    }

    /// `unix_outq_len`: what an AF_UNIX socket sent and nobody received or
    /// discarded, as charged to it (`sk_wmem_alloc`). 0 for other sockets.
    fn unix_outq_len(&self) -> usize {
        if self.domain != AF_UNIX {
            return 0;
        }
        let named = self.send_room.as_ref().map_or(0, |room| room.charged());
        let tx = match &*self.state.lock() {
            SocketState::UnixConnected { tx, .. } => tx.clone(),
            _ => return named,
        };
        named + tx.charged()
    }

    /// Bytes immediately readable — the value the `SIOCINQ`/`FIONREAD` ioctl
    /// reports. For a datagram socket this is the size of the *next* queued
    /// datagram (0 when the queue is empty); for a connected stream socket
    /// it is the total buffered rx bytes. Every other state (fresh, listener,
    /// off-box kernel-TCP, bypass, uevent) yields 0 — no local byte count is
    /// tracked and a consumer reads 0 as "fall back to recv/MSG_PEEK".
    /// The kernel-TCP connection behind a connected AF_INET/AF_INET6 stream
    /// socket, if it is one.
    pub(crate) fn kernel_tcb_id(&self) -> Option<u32> {
        match &*self.state.lock() {
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                Some(*tcb_id)
            }
            _ => None,
        }
    }

    /// `tcp_at_mark` for the loopback ring: urgent byte held and
    /// the normal stream ahead of it fully drained.
    pub(crate) fn at_urgent_mark(&self) -> bool {
        let state = self.state.lock();
        match &*state {
            SocketState::InetConnected { rx, .. } | SocketState::Inet6Connected { rx, .. } => {
                rx.has_urgent() && rx.len() == 0
            }
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                narf_net::tcp_stack::at_urgent_mark(*tcb_id)
            }
            _ => false,
        }
    }

    pub(crate) fn inq_bytes(&self) -> usize {
        if self.is_ping() {
            return self.ping_socket().next_len().unwrap_or(0);
        }
        if self.is_inet_dgram() {
            if let Some(len) = self.first_packet_length() {
                return len;
            }
        }
        if self.domain == AF_NETLINK {
            if let Some(packet) = self.netlink_user_inbox.lock().front() {
                return packet.payload.len();
            }
        }
        let state = self.state.lock();
        match &*state {
            SocketState::UnixDgram { inbox, .. }
            | SocketState::InetDgram { inbox, .. }
            | SocketState::InetRaw { inbox, .. } => {
                inbox.front().map(|p| p.payload.len()).unwrap_or(0)
            }
            SocketState::Inet6Dgram { inbox, .. } => {
                inbox.front().map(|p| p.payload.len()).unwrap_or(0)
            }
            SocketState::Inet6Raw {
                inbox,
                icmp6_sock_id,
                ..
            } => {
                if let Some(p) = inbox.front() {
                    p.payload.len()
                } else if let Some(id) = icmp6_sock_id {
                    narf_net::ipv6::icmp6_sock::next_msg_len(*id).unwrap_or(0)
                } else {
                    0
                }
            }
            SocketState::UnixConnected { rx, .. }
            | SocketState::InetConnected { rx, .. }
            | SocketState::Inet6Connected { rx, .. } => rx.len(),
            // Kernel-TCP-over-NIC: the TCB's in-order buffered bytes.
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                narf_net::tcp_stack::poll_state(*tcb_id).rcv_bytes
            }
            SocketState::NetlinkRoute { replies }
            | SocketState::NetlinkGeneric { replies }
            | SocketState::NetlinkSockDiag { replies }
            | SocketState::NetlinkNetfilter { replies }
            | SocketState::NetlinkAudit { replies }
            | SocketState::NetlinkCrypto { replies }
            | SocketState::NetlinkXfrm { replies } => replies.front().map(Vec::len).unwrap_or(0),
            SocketState::Packet { sock } => sock.inq(),
            SocketState::Can { sock } => sock.inq(),
            // An accepted L2CAP/RFCOMM channel reports its staged
            // inbound bytes; a listener or unconnected socket has
            // nothing queued.
            SocketState::BluetoothConn { rx, .. } => rx.iter().map(Vec::len).sum(),
            // A non-member of the kernel uevent group has nothing queued to
            // report, so SIOCINQ is 0 — matching the EAGAIN its recv gives.
            SocketState::NetlinkUevent { reader }
                if self.netlink_uevent_subscribed.load(Ordering::Acquire) =>
            {
                reader
                    .peek(1)
                    .into_iter()
                    .next()
                    .map(|event| event.to_netlink_bytes().len())
                    .unwrap_or(0)
            }
            _ => 0,
        }
    }

    /// Whether a blocking stream receive of `buf_len` bytes must keep
    /// waiting for `SO_RCVLOWAT`: some bytes are buffered but fewer than
    /// `min(sk_rcvlowat, buf_len)` (Linux `sock_rcvlowat(sk, waitall,
    /// len)` is the `tcp_recvmsg` target), and the stream is not at EOF
    /// or in error, either of which ends the wait at any count, as a TCP
    /// buffer that takes no more does until it has been read. An empty
    /// queue is the ordinary WouldBlock wait, not this one; datagram
    /// sockets never wait for the mark (`datagram_poll`).
    pub(crate) fn stream_rcv_below_lowat(&self, buf_len: usize) -> bool {
        if self.kind != SOCK_STREAM {
            return false;
        }
        let target = self.rcvlowat().min(buf_len);
        if target <= 1 {
            return false;
        }
        let queued = self.inq_bytes();
        if queued == 0 || queued >= target {
            return false;
        }
        let full = match &*self.state.lock() {
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                narf_net::tcp_stack::poll_state(*tcb_id).rcv_full
            }
            SocketState::InetConnected { rx, .. } | SocketState::Inet6Connected { rx, .. } => {
                !rx.has_space()
            }
            _ => false,
        };
        let bits = self.poll_readiness();
        !full
            && bits
                & (narf_filesystem::POLL_HUP | crate::epoll::EPOLLRDHUP | narf_filesystem::POLL_ERR)
                == 0
    }

    /// Per-op dispatcher. The SocketOp enum carries the operation
    /// shape; the per-family branch executes it. POSIX syscall
    /// shims and ring opcodes both call this.
    pub fn dispatch_op(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        // AF_PACKET supplies its own getname and socket-option operations;
        // route it before the cross-family defaults consume those ops.
        if self.domain == AF_PACKET {
            return self.dispatch_packet(op);
        }
        // AF_KEY: `pfkey_ops`, mostly `sock_no_*`.
        if self.domain == AF_KEY {
            return self.dispatch_pfkey(op);
        }
        // PF_CAN: the CAN_RAW/BCM/ISO-TP/J1939 proto_ops.
        if self.domain == AF_CAN {
            return self.dispatch_can(op);
        }
        // AF_BLUETOOTH owns getsockname/bind/options for its sockaddr_hci, so
        // route it before the cross-family defaults (like AF_PACKET).
        if self.domain == AF_BLUETOOTH {
            return self.dispatch_bluetooth(op);
        }
        // AF_ALG has its own (mostly `sock_no_*`) getname and option ops.
        if self.domain == AF_ALG {
            return self.dispatch_alg(op);
        }
        // AF_VSOCK / SCTP / DCCP / MPTCP endpoints (`socket/alt.rs`)
        // own their sockaddr shapes and getname, like AF_PACKET.
        if self.alt_id().is_some() {
            return self.dispatch_alt(op);
        }
        let op = match op {
            SocketOp::Recv { buf, flags } if self.domain == AF_NETLINK => {
                // `__skb_try_recv_datagram` looks at `sk_err` first.
                if let Some(error) = self.take_pending_error() {
                    return SocketOpResult::Err(error);
                }
                if !self.netlink_user_inbox.lock().is_empty() {
                    return self
                        .recv_netlink_user(buf, flags)
                        .unwrap_or(SocketOpResult::Err(SockError::WouldBlock));
                }
                SocketOp::Recv { buf, flags }
            }
            SocketOp::Recv { buf, flags } if self.is_unix() && self.kind != SOCK_STREAM => {
                // Likewise, for an error that `recvmmsg` left.
                if let Some(error) = self.take_pending_error() {
                    return SocketOpResult::Err(error);
                }
                SocketOp::Recv { buf, flags }
            }
            other => other,
        };
        // An ESP-in-TCP socket's data path (`socket/ulp.rs`).
        let op = match self.ulp_dispatch(op) {
            Ok(r) => return r,
            Err(op) => op,
        };
        // A kernel-TLS socket's data path (`socket/ktls.rs`).
        let op = match self.ktls_dispatch(op) {
            Ok(r) => return r,
            Err(op) => op,
        };
        // A socket in a sockmap: its SK_MSG verdict (`socket/sockmap.rs`).
        let op = match self.sockmap_dispatch(op) {
            Ok(r) => return r,
            Err(op) => op,
        };
        // Cross-family ops handled here directly: getsockname /
        // getpeername / set/getsockopt operate on storage that's
        // common across all family backends.
        match op {
            SocketOp::GetSockName => {
                // AF_NETLINK has no bound local_addr, but systemd/elogind's
                // sd_device_monitor getsockname()s the netlink socket right
                // after bind to learn the kernel-assigned nl_pid — a failure
                // there aborts "create udev watchers" → "Failed to fully start
                // up daemon". Synthesize sockaddr_nl body = nl_pad(2) +
                // nl_pid(4, unique non-zero) + nl_groups(4).
                if self.domain == AF_NETLINK {
                    return SocketOpResult::Addr(Self::netlink_sockaddr(
                        self.netlink_portid.load(Ordering::Acquire),
                        self.netlink_groups.load(Ordering::Acquire),
                    ));
                }
                return match self.local_addr() {
                    Some(a) => SocketOpResult::Addr(a),
                    // An *accepted* AF_UNIX socket has no bound local path, but
                    // libdbus's `_dbus_socket_can_pass_unix_fd()` getsockname()s
                    // the connection and enables SCM_RIGHTS fd-passing only if
                    // `sa_family == AF_UNIX`. Returning an error made dbus-daemon
                    // reply ERROR to NEGOTIATE_UNIX_FD, so a peer (elogind) could
                    // not pass an fd back — e.g. the session-controller fd in the
                    // CreateSession reply → "Not supported" → no logind session.
                    // Report a minimal AF_UNIX sockaddr (family only, empty path).
                    None if self.domain == AF_UNIX => SocketOpResult::Addr(SockAddr {
                        family: AF_UNIX,
                        body: alloc::vec::Vec::new(),
                    }),
                    None => SocketOpResult::Err(SockError::NotConnected),
                };
            }
            SocketOp::GetPeerName => {
                if self.domain == AF_NETLINK {
                    return SocketOpResult::Addr(Self::netlink_sockaddr(
                        self.netlink_peer_portid.load(Ordering::Acquire),
                        self.netlink_peer_groups.load(Ordering::Acquire),
                    ));
                }
                return match self.peer_addr().filter(|_| !self.loopback_is_over()) {
                    Some(a) => SocketOpResult::Addr(self.with_label(a)),
                    None => SocketOpResult::Err(SockError::NotConnected),
                };
            }
            SocketOp::SetSockOpt { level, name, value } => {
                let result = self.handle_setsockopt(level, name, value);
                if level == SOL_SOCKET && self.is_ping() {
                    self.ping_changed();
                } else if level == SOL_SOCKET && (self.domain, self.kind) == (AF_INET6, SOCK_RAW) {
                    self.raw6_moved();
                }
                return result;
            }
            SocketOp::GetSockOpt { level, name, buf } => {
                return self.handle_getsockopt(level, name, buf);
            }
            // `netlink_ops.shutdown = sock_no_shutdown` → EOPNOTSUPP.
            SocketOp::Shutdown { .. } if self.domain == AF_NETLINK => {
                return SocketOpResult::Err(SockError::NotSupported);
            }
            _ => {}
        }
        // A connected AF_UNIX datagram socketpair uses the same crossed-ring
        // state as stream/seqpacket pairs, but retains datagram record
        // semantics in `do_send`/the Unix-connected recv branch. Named
        // datagram sockets still use the address-registry dispatcher.
        if self.domain == AF_UNIX
            && self.kind == SOCK_DGRAM
            && matches!(&*self.state.lock(), SocketState::UnixConnected { .. })
        {
            return self.dispatch_unix_stream(op);
        }
        match (self.domain, self.kind) {
            (AF_UNIX, SOCK_STREAM) | (AF_UNIX, SOCK_SEQPACKET) => self.dispatch_unix_stream(op),
            (AF_INET, SOCK_STREAM) => self.dispatch_inet_stream(op),
            (AF_INET, SOCK_DGRAM) if self.protocol == IPPROTO_ICMP => {
                self.dispatch_inet_icmp_echo(op)
            }
            (AF_INET, SOCK_DGRAM) => self.dispatch_inet_dgram(op),
            (AF_INET, SOCK_RAW) => self.dispatch_inet_raw(op),
            (AF_UNIX, SOCK_DGRAM) => self.dispatch_unix_dgram(op),
            (AF_INET6, SOCK_STREAM) => self.dispatch_inet6_stream(op),
            (AF_INET6, SOCK_DGRAM) if self.protocol == IPPROTO_ICMPV6 => {
                self.dispatch_inet6_ping(op)
            }
            (AF_INET6, SOCK_DGRAM) => self.dispatch_inet6_dgram(op),
            (AF_INET6, SOCK_RAW) => self.dispatch_inet6_raw(op),
            (AF_XDP | AF_BYPASS, SOCK_RAW) => self.dispatch_bypass(op),
            (AF_NETLINK, _) if self.protocol == NETLINK_ROUTE => self.dispatch_netlink_route(op),
            (AF_NETLINK, _) if self.protocol == NETLINK_GENERIC => {
                self.dispatch_netlink_generic(op)
            }
            (AF_NETLINK, _) if self.protocol == NETLINK_SOCK_DIAG => {
                self.dispatch_netlink_sock_diag(op)
            }
            (AF_NETLINK, _) if self.protocol == NETLINK_NETFILTER => {
                self.dispatch_netlink_netfilter(op)
            }
            (AF_NETLINK, _) if self.protocol == NETLINK_AUDIT => self.dispatch_netlink_audit(op),
            (AF_NETLINK, _) if self.protocol == NETLINK_CRYPTO => self.dispatch_netlink_crypto(op),
            (AF_NETLINK, _) if self.protocol == NETLINK_XFRM => self.dispatch_netlink_xfrm(op),
            (AF_NETLINK, _) if self.protocol != NETLINK_KOBJECT_UEVENT => {
                self.dispatch_netlink_sink(op)
            }
            (AF_NETLINK, _) => self.dispatch_netlink(op),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// Build a `sockaddr_hci` (family + `hci_dev` + `hci_channel`, LE) for the
    /// socket's current binding — getsockname on an `AF_BLUETOOTH`/HCI socket.
    fn bluetooth_sockaddr(&self) -> SockAddr {
        let (dev, channel) = match &*self.state.lock() {
            SocketState::Bluetooth { dev, channel, .. } => (*dev, *channel),
            _ => (HCI_DEV_NONE, HCI_CHANNEL_RAW),
        };
        let mut body = Vec::with_capacity(4);
        body.extend_from_slice(&dev.to_le_bytes());
        body.extend_from_slice(&channel.to_le_bytes());
        SockAddr {
            family: AF_BLUETOOTH,
            body,
        }
    }

    /// `bind(sockaddr_hci)` — select the HCI device + channel. Mirrors the
    /// checks in `hci_sock_bind`: a malformed address is -EINVAL and a socket
    /// that is bound to something that is there -EALREADY, an unknown channel
    /// is -EINVAL, then a channel the caller has no capability for is -EPERM.
    /// The controllers belong to the host, so the checks are `capable()`. The
    /// user channel takes the controller for this socket, or says why not.
    fn bind_bluetooth(&self, addr: &SockAddr) -> SocketOpResult {
        if addr.family != AF_BLUETOOTH || addr.body.len() < 4 {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let dev = u16::from_le_bytes([addr.body[0], addr.body[1]]);
        let channel = u16::from_le_bytes([addr.body[2], addr.body[3]]);
        let before = match &*self.state.lock() {
            SocketState::Bluetooth { dev, bound, .. } => bound.then_some(*dev),
            _ => None,
        };
        // A socket may leave a controller that has gone.
        let is_there = |dev: u16| {
            dev == HCI_DEV_NONE || narf_filesystem::bluetooth::hci_dev_info(dev).is_some()
        };
        if before.is_some_and(is_there) {
            return SocketOpResult::Err(SockError::Stack(errno::EALREADY as i32));
        }
        let trusted = crate::handlers::capable(crate::handlers::CAP_NET_ADMIN);
        let permitted = match channel {
            // Any user may bind it; the security filter bounds what it does.
            HCI_CHANNEL_RAW => true,
            // The user channel names the controller it takes over.
            HCI_CHANNEL_USER if dev == HCI_DEV_NONE => {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            HCI_CHANNEL_USER => trusted,
            // Device-independent channels (mgmt/monitor/logging) carry the
            // controller index in-band, so they bind with HCI_DEV_NONE.
            HCI_CHANNEL_CONTROL | HCI_CHANNEL_MONITOR | HCI_CHANNEL_LOGGING => {
                if dev != HCI_DEV_NONE {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                match channel {
                    // Untrusted users get the restricted mgmt interface.
                    HCI_CHANNEL_CONTROL => true,
                    HCI_CHANNEL_MONITOR => crate::handlers::capable(crate::handlers::CAP_NET_RAW),
                    _ => trusted,
                }
            }
            _ => return SocketOpResult::Err(SockError::InvalidArg),
        };
        if !permitted {
            return SocketOpResult::Err(SockError::PermDenied);
        }
        if channel == HCI_CHANNEL_USER {
            let number = self.mgmt_number();
            if let Err(errno) = narf_filesystem::bluetooth::hci_user_channel(dev, number, true) {
                return SocketOpResult::Err(SockError::Stack(errno as i32));
            }
        }
        // Binding the monitor channel replays a NEW_INDEX packet per
        // controller (btmon's initial adapter list).
        let replay = if channel == HCI_CHANNEL_MONITOR {
            narf_filesystem::bluetooth::hci_monitor_replay()
        } else {
            Vec::new()
        };
        let result = {
            let mut state = self.state.lock();
            match &mut *state {
                SocketState::Bluetooth {
                    dev: d,
                    channel: c,
                    bound,
                    trusted: t,
                    replies,
                    ..
                } => {
                    // What is queued was meant for the old binding.
                    if (*d, *c) != (dev, channel) {
                        replies.clear();
                    }
                    *d = dev;
                    *c = channel;
                    *bound = true;
                    *t = trusted;
                    replies.extend(replay);
                    SocketOpResult::Ok(0)
                }
                _ => SocketOpResult::Err(SockError::InvalidArg),
            }
        };
        if matches!(result, SocketOpResult::Ok(_)) && channel == HCI_CHANNEL_MONITOR {
            narf_net::readiness::notify(0);
        }
        result
    }

    /// This socket is closed: a controller that it has for itself is there for
    /// everybody again (Linux `hci_sock_release`).
    fn release_user_channel(&self) {
        let held = match &*self.state.lock() {
            SocketState::Bluetooth {
                dev,
                channel: HCI_CHANNEL_USER,
                ..
            } => Some(*dev),
            _ => None,
        };
        if let Some(dev) = held {
            let _ = narf_filesystem::bluetooth::hci_user_channel(dev, self.mgmt_number(), false);
        }
    }

    /// Whether controller `dev` is there and a socket has taken it over with
    /// the user channel (Linux `HCI_USER_CHANNEL`): the ioctls leave it alone.
    fn hci_user_channel_holds(dev: u16) -> bool {
        if narf_filesystem::bluetooth::hci_dev_info(dev).is_none() {
            return false;
        }
        let sockets: Vec<TcbArc<Self>> = BLUETOOTH_SOCKETS
            .lock()
            .iter()
            .filter_map(TcbWeak::upgrade)
            .collect();
        sockets.iter().any(|socket| {
            matches!(
                &*socket.state.lock(),
                SocketState::Bluetooth { dev: bound, channel: HCI_CHANNEL_USER, .. } if *bound == dev
            )
        })
    }

    /// Fan an asynchronous mgmt event (INDEX_ADDED / NEW_SETTINGS) out to every
    /// open mgmt socket (HCI_CHANNEL_CONTROL) of `audience`; one that is not
    /// trusted gets only the events meant for it. Installed into the filesystem
    /// broker so the native stack can publish without depending on this crate.
    fn broadcast_bluetooth_mgmt(event: &[u8], audience: MgmtAudience) {
        let targets = live_sockets(&BLUETOOTH_SOCKETS);
        let opcode = match event {
            [lo, hi, ..] => u16::from_le_bytes([*lo, *hi]),
            _ => return,
        };
        let untrusted_too = narf_filesystem::bluetooth::mgmt_event_untrusted(opcode);
        let ext_info = narf_filesystem::bluetooth::mgmt_event_for_ext_info(opcode);
        let mut delivered = false;
        for socket in targets {
            let number = socket.mgmt_number();
            // The end of a command goes to whoever has sent it.
            let (addressed, any_trust) = match audience {
                MgmtAudience::AllBut(asker) | MgmtAudience::OobReadersBut(asker) => {
                    (number != asker, untrusted_too)
                }
                MgmtAudience::Only(asker) => (number == asker, true),
            };
            let readers_only = matches!(audience, MgmtAudience::OobReadersBut(_));
            let mut state = socket.state.lock();
            if let SocketState::Bluetooth {
                channel,
                trusted,
                replies,
                reads_oob,
                reads_ext_info,
                ..
            } = &mut *state
            {
                if *channel == HCI_CHANNEL_CONTROL
                    && addressed
                    && (*reads_oob || !readers_only)
                    && ext_info.is_none_or(|readers| readers == *reads_ext_info)
                    && (*trusted || any_trust)
                    && replies.len() < HCI_RX_LIMIT
                {
                    replies.push_back(event.to_vec());
                    delivered = true;
                }
            }
        }
        if delivered {
            narf_net::readiness::notify(0);
        }
    }

    /// What the Bluetooth stack knows this socket by.
    fn mgmt_number(&self) -> MgmtSocket {
        MgmtSocket(self.inode.ino)
    }

    /// Move what the controller of this raw or user socket has queued to the
    /// sockets bound to it, this one included. The mgmt and monitor channels
    /// name no controller.
    fn collect_hci_packets(&self) {
        let dev = match &*self.state.lock() {
            SocketState::Bluetooth { dev, .. } => *dev,
            _ => HCI_DEV_NONE,
        };
        if dev != HCI_DEV_NONE {
            Self::distribute_hci_packets(dev);
        }
    }

    /// Give every raw and user socket of controller `dev` its own copy of the
    /// next packets the controller has queued (`hci_send_to_sock`), a raw
    /// socket only of those its filter takes. A packet that no socket takes is
    /// gone. One caller moves packets at a time, so that each socket gets them
    /// in order; another one finds them in its queue after the wake.
    fn distribute_hci_packets(dev: u16) {
        static MOVING: AtomicBool = AtomicBool::new(false);
        if MOVING.swap(true, Ordering::Acquire) {
            return;
        }
        let packets: Vec<Vec<u8>> =
            core::iter::from_fn(|| narf_filesystem::bluetooth::hci_drain(dev))
                .take(64)
                .collect();
        let mut delivered = false;
        if !packets.is_empty() {
            let targets = live_sockets(&BLUETOOTH_SOCKETS);
            for socket in targets {
                let mut state = socket.state.lock();
                let SocketState::Bluetooth {
                    dev: bound,
                    channel,
                    filter,
                    replies,
                    ..
                } = &mut *state
                else {
                    continue;
                };
                if *bound != dev {
                    continue;
                }
                for packet in &packets {
                    let wanted = match *channel {
                        HCI_CHANNEL_USER => true,
                        HCI_CHANNEL_RAW => Self::hci_filter_passes(filter, packet),
                        _ => false,
                    };
                    if wanted && replies.len() < HCI_RX_LIMIT {
                        replies.push_back(packet.clone());
                        delivered = true;
                    }
                }
            }
        }
        MOVING.store(false, Ordering::Release);
        if delivered {
            narf_net::readiness::notify(0);
        }
    }

    /// `AF_BLUETOOTH` / `BTPROTO_HCI` dispatcher. The bound HCI channel selects
    /// the semantics; the mgmt (CONTROL) command/event flow and raw HCI event
    /// delivery queue into the socket's `replies`, consumed by `recv`.
    fn dispatch_bluetooth(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        // L2CAP/RFCOMM/SCO use their own connection-oriented dispatcher.
        if self.protocol != BTPROTO_HCI {
            return self.dispatch_bluetooth_conn(op);
        }
        match op {
            SocketOp::Bind { addr } => self.bind_bluetooth(&addr),
            SocketOp::GetSockName => SocketOpResult::Addr(self.bluetooth_sockaddr()),
            SocketOp::GetPeerName => SocketOpResult::Err(SockError::NotConnected),
            // SOL_HCI(0) / HCI_FILTER(2): store the struct hci_filter for the
            // raw channel recv path, cut down to the security filter for a
            // caller without CAP_NET_RAW. Other options fall through to the
            // generic handler.
            SocketOp::SetSockOpt { level, name, value } if level == 0 && name == 2 => {
                let net_raw = crate::handlers::capable(crate::handlers::CAP_NET_RAW);
                let mut state = self.state.lock();
                if let SocketState::Bluetooth { filter, .. } = &mut *state {
                    *filter = Self::hci_filter_update(*filter, value, net_raw);
                    SocketOpResult::Ok(0)
                } else {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
            }
            SocketOp::SetSockOpt { level, name, value } => {
                self.handle_setsockopt(level, name, value)
            }
            // `hci_sock_getsockopt`: only a raw socket has a filter to report.
            SocketOp::GetSockOpt { level, name, buf } if level == 0 && name == 2 => {
                match &*self.state.lock() {
                    SocketState::Bluetooth {
                        channel: HCI_CHANNEL_RAW,
                        filter,
                        ..
                    } => {
                        let n = buf.len().min(HCI_FILTER_LEN);
                        buf[..n].copy_from_slice(&filter[..n]);
                        SocketOpResult::OptValue { n }
                    }
                    _ => SocketOpResult::Err(SockError::BadFdState),
                }
            }
            SocketOp::GetSockOpt { level, name, buf } => self.handle_getsockopt(level, name, buf),
            SocketOp::Recv { buf, flags } => {
                // Raw/user: the controller's packets come through the
                // socket's own queue, like mgmt and monitor messages.
                self.collect_hci_packets();
                let message = {
                    let mut state = self.state.lock();
                    match &mut *state {
                        SocketState::Bluetooth { replies, .. } => {
                            if flags & MSG_PEEK != 0 {
                                replies.front().cloned()
                            } else {
                                replies.pop_front()
                            }
                        }
                        _ => return SocketOpResult::Err(SockError::InvalidArg),
                    }
                };
                match message {
                    Some(message) => {
                        let n = buf.len().min(message.len());
                        buf[..n].copy_from_slice(&message[..n]);
                        let peer = Some(self.bluetooth_sockaddr());
                        if n < message.len() {
                            SocketOpResult::ReceivedTruncated {
                                copied: n,
                                full_len: message.len(),
                                peer,
                            }
                        } else {
                            SocketOpResult::Received { n, peer }
                        }
                    }
                    None => SocketOpResult::Err(SockError::WouldBlock),
                }
            }
            SocketOp::Send { buf, .. } => {
                let (channel, dev, trusted) = match &*self.state.lock() {
                    SocketState::Bluetooth {
                        channel,
                        dev,
                        trusted,
                        ..
                    } => (*channel, *dev, *trusted),
                    _ => return SocketOpResult::Err(SockError::InvalidArg),
                };
                if channel == HCI_CHANNEL_CONTROL {
                    // mgmt command. Linux `mgmt_control` rejects a frame shorter
                    // than `struct mgmt_hdr` (6 bytes) with -EINVAL.
                    if buf.len() < 6 {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    }
                    // The native BT stack (narf-bluetooth) installs the mgmt
                    // handler via the filesystem broker at boot; without it the
                    // channel accepts commands but produces no reply.
                    let answered =
                        narf_filesystem::bluetooth::mgmt_handle(buf, trusted, self.mgmt_number());
                    let replies = match answered {
                        Ok(replies) => replies,
                        // `add_device` of a device that is there: the write
                        // fails, and nothing is queued.
                        Err(error) => {
                            let errno = crate::handlers::copy_fs_errno(error);
                            return SocketOpResult::Err(SockError::Stack(errno as i32));
                        }
                    };
                    {
                        let mut state = self.state.lock();
                        if let SocketState::Bluetooth {
                            replies: queue,
                            reads_oob,
                            reads_ext_info,
                            ..
                        } = &mut *state
                        {
                            *reads_oob |= replies.iter().any(|r| has_read_oob(r));
                            *reads_ext_info |= replies.iter().any(|r| has_read_ext_info(r));
                            let room = HCI_RX_LIMIT.saturating_sub(queue.len());
                            queue.extend(replies.into_iter().take(room));
                        }
                    }
                    // Wake any poller parked on this fd; recv drains the queue.
                    narf_net::readiness::notify(0);
                    SocketOpResult::Ok(buf.len() as u64)
                } else {
                    // `hci_sock_sendmsg`: no HCI packet is shorter than 4 bytes.
                    if buf.len() < 4 {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    }
                    // `bind` checked the user channel; a raw socket may send
                    // the commands of the security filter, and anything else
                    // with CAP_NET_RAW.
                    if channel == HCI_CHANNEL_RAW
                        && !Self::hci_sec_command(buf)
                        && !crate::handlers::capable(crate::handlers::CAP_NET_RAW)
                    {
                        return SocketOpResult::Err(SockError::PermDenied);
                    }
                    // Raw/user channel: forward the type-prefixed HCI packet to
                    // the bound controller's transport.
                    let _ = narf_filesystem::bluetooth::hci_send(dev, buf);
                    SocketOpResult::Ok(buf.len() as u64)
                }
            }
            SocketOp::Shutdown { .. } => SocketOpResult::Ok(0),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// Whether `packet` is a command that `hci_sec_filter` lets a raw socket
    /// send without CAP_NET_RAW. The opcode is a 6-bit group and a 10-bit
    /// number in it, of which the filter looks at the low 7 bits.
    fn hci_sec_command(packet: &[u8]) -> bool {
        let &[HCI_COMMAND_PKT, lo, hi, ..] = packet else {
            return false;
        };
        let opcode = u16::from_le_bytes([lo, hi]);
        let (ogf, ocf) = (usize::from(opcode >> 10), usize::from(opcode & 0x7f));
        HCI_SEC_OCF_MASK
            .get(ogf)
            .is_some_and(|mask| mask[ocf >> 5] & (1u32 << (ocf & 31)) != 0)
    }

    /// setsockopt(SOL_HCI, HCI_FILTER): `value` over the filter `old`, of which
    /// a short value replaces only the start. Without CAP_NET_RAW (`net_raw`)
    /// the result takes no more than `hci_sec_filter` does.
    fn hci_filter_update(
        old: [u8; HCI_FILTER_LEN],
        value: &[u8],
        net_raw: bool,
    ) -> [u8; HCI_FILTER_LEN] {
        let mut filter = old;
        let n = value.len().min(HCI_FILTER_LEN);
        filter[..n].copy_from_slice(&value[..n]);
        if !net_raw {
            let (types, events) = Self::hci_filter_masks(&filter);
            filter[..4].copy_from_slice(&(types & HCI_SEC_TYPE_MASK).to_le_bytes());
            filter[4..12].copy_from_slice(&(events & HCI_SEC_EVENT_MASK).to_le_bytes());
        }
        filter
    }

    /// The packet type mask and the event mask of a `struct hci_filter`.
    fn hci_filter_masks(f: &[u8; HCI_FILTER_LEN]) -> (u32, u64) {
        (
            u32::from_le_bytes([f[0], f[1], f[2], f[3]]),
            u64::from_le_bytes([f[4], f[5], f[6], f[7], f[8], f[9], f[10], f[11]]),
        )
    }

    /// Apply a `struct hci_filter` to a type-prefixed HCI packet: pass when the
    /// packet type is set in `type_mask` and (for events) the event code is set
    /// in `event_mask`. Like `is_filtered_packet` in `hci_sock.c`, a type or
    /// code past the end of its mask is looked up by its low bits.
    fn hci_filter_passes(filter: &[u8; HCI_FILTER_LEN], pkt: &[u8]) -> bool {
        let (types, events) = Self::hci_filter_masks(filter);
        let Some(&ptype) = pkt.first() else {
            return false;
        };
        if types & (1u32 << (ptype & 31)) == 0 {
            return false;
        }
        ptype != HCI_EVENT_PKT
            || pkt
                .get(1)
                .is_some_and(|code| events & (1u64 << (code & 63)) != 0)
    }

    /// Connection-oriented AF_BLUETOOTH dispatcher (L2CAP/RFCOMM/SCO). bind
    /// stores the local sockaddr and getsockname returns it; the actual
    /// connect/listen/accept/send/recv path needs a controller + reachable
    /// peer, which is hardware-gated, so those report NotSupported.
    /// `sco_sock_listen`: EBADFD unless bound, EINVAL unless SOCK_SEQPACKET,
    /// EADDRINUSE when another SCO socket already listens on the same local
    /// address. Needs no controller.
    fn sco_listen(self: &TcbArc<Self>) -> SocketOpResult {
        let mut state = self.state.lock();
        let SocketState::BluetoothConn {
            bound: Some(src),
            sco,
            ..
        } = &mut *state
        else {
            return SocketOpResult::Err(SockError::BadFdState);
        };
        if sco.listening {
            return SocketOpResult::Err(SockError::BadFdState);
        }
        if self.kind != SOCK_SEQPACKET {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let bdaddr: [u8; 6] = match src.get(..6).and_then(|b| b.try_into().ok()) {
            Some(b) => b,
            None => return SocketOpResult::Err(SockError::InvalidArg),
        };
        let mut listeners = SCO_LISTENERS.lock();
        listeners.retain(|(_, sock)| sock.strong_count() > 0);
        if listeners.iter().any(|(addr, _)| *addr == bdaddr) {
            return SocketOpResult::Err(SockError::AddrInUse);
        }
        listeners.push((bdaddr, TcbArc::downgrade(self)));
        sco.listening = true;
        SocketOpResult::Ok(0)
    }

    /// `sco_sock_setsockopt`. Like Linux it dispatches on the option name
    /// whatever the (non-SOL_SOCKET) level, and a value shorter than the
    /// option is EINVAL (`copy_safe_from_sockptr`).
    fn sco_setsockopt(&self, name: u32, value: &[u8]) -> SocketOpResult {
        let read_u32 = |v: &[u8]| -> Result<u32, SockError> {
            v.get(..4)
                .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
                .ok_or(SockError::InvalidArg)
        };
        let mut state = self.state.lock();
        let SocketState::BluetoothConn { bound, sco, .. } = &mut *state else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        // Reachable SCO states here: OPEN (unbound), BOUND, LISTEN.
        let open_or_bound = !sco.listening;
        let bound_or_listen = bound.is_some();
        match name {
            BT_DEFER_SETUP => {
                if !bound_or_listen {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                match read_u32(value) {
                    Ok(v) => sco.defer_setup = v != 0,
                    Err(e) => return SocketOpResult::Err(e),
                }
            }
            BT_VOICE => {
                if !open_or_bound {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                // struct bt_voice { u16 setting; } — stored before the
                // controller lookup, exactly as Linux does.
                match value.get(..2) {
                    Some(b) => sco.voice_setting = u16::from_ne_bytes([b[0], b[1]]),
                    None => return SocketOpResult::Err(SockError::InvalidArg),
                }
                // `hci_get_route`: no controller that is up → EBADFD.
                if !bt_controller_up() {
                    return SocketOpResult::Err(SockError::BadFdState);
                }
            }
            BT_PKT_STATUS => match read_u32(value) {
                Ok(v) => sco.pkt_status = v != 0,
                Err(e) => return SocketOpResult::Err(e),
            },
            BT_CODEC => {
                if !open_or_bound {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                if !bt_controller_up() {
                    return SocketOpResult::Err(SockError::BadFdState);
                }
                // LINUX-GAP: no controller here exposes offload codecs
                // (HCI_OFFLOAD_CODECS_ENABLED), which Linux also answers with
                // EOPNOTSUPP.
                return SocketOpResult::Err(SockError::NotSupported);
            }
            _ => return SocketOpResult::Err(SockError::NoProtoOpt),
        }
        SocketOpResult::Ok(0)
    }

    /// `sco_sock_getsockopt` (+ `sco_sock_getsockopt_old` for SOL_SCO).
    fn sco_getsockopt(&self, level: u32, name: u32, buf: &mut [u8]) -> SocketOpResult {
        let write = |buf: &mut [u8], bytes: &[u8]| -> SocketOpResult {
            let n = core::cmp::min(buf.len(), bytes.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            SocketOpResult::OptValue { n }
        };
        let state = self.state.lock();
        let SocketState::BluetoothConn {
            bound,
            sco,
            sco_link,
            ..
        } = &*state
        else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        if level == SOL_SCO {
            return match name {
                // `sco_sock_getsockopt_old`: both need a CONNECTED
                // link (or a deferred CONNECT2 one — out of scope).
                SCO_OPTIONS => {
                    let Some(link) = *sco_link else {
                        return SocketOpResult::Err(SockError::NotConnected);
                    };
                    write(buf, &link.mtu.to_ne_bytes())
                }
                SCO_CONNINFO => {
                    let Some(link) = *sco_link else {
                        return SocketOpResult::Err(SockError::NotConnected);
                    };
                    let mut bytes = alloc::vec![];
                    bytes.extend_from_slice(&link.handle.to_ne_bytes());
                    bytes.extend_from_slice(&link.dev_class);
                    write(buf, &bytes)
                }
                _ => SocketOpResult::Err(SockError::NoProtoOpt),
            };
        }
        match name {
            BT_DEFER_SETUP => {
                if bound.is_none() {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                write(buf, &u32::from(sco.defer_setup).to_ne_bytes())
            }
            BT_VOICE => write(buf, &sco.voice_setting.to_ne_bytes()),
            BT_PKT_STATUS => write(buf, &u32::from(sco.pkt_status).to_ne_bytes()),
            BT_PHY | BT_SNDMTU | BT_RCVMTU => SocketOpResult::Err(SockError::NotConnected),
            BT_CODEC => {
                if !bt_controller_up() {
                    SocketOpResult::Err(SockError::BadFdState)
                } else {
                    SocketOpResult::Err(SockError::NotSupported)
                }
            }
            _ => SocketOpResult::Err(SockError::NoProtoOpt),
        }
    }

    /// `bnep_sock_ioctl` (net/bluetooth/bnep/sock.c): BlueZ's network
    /// plugin hands a connected L2CAP socket to a kernel BNEP session with
    /// `BNEPCONNADD` and manages the sessions with the rest.
    fn bnep_ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        const BNEPCONNADD: u32 = 0x4004_42c8;
        const BNEPCONNDEL: u32 = 0x4004_42c9;
        const BNEPGETCONNLIST: u32 = 0x8004_42d2;
        const BNEPGETCONNINFO: u32 = 0x8004_42d3;
        const BNEPGETSUPPFEAT: u32 = 0x8004_42d4;
        /// `struct bnep_conninfo`: flags, role, state, dst[6], device[16].
        const CONNINFO_LEN: usize = 32;
        fn conninfo_bytes(ci: &narf_filesystem::bluetooth::BnepConnInfo) -> [u8; CONNINFO_LEN] {
            let mut out = [0u8; CONNINFO_LEN];
            out[0..4].copy_from_slice(&ci.flags.to_ne_bytes());
            out[4..6].copy_from_slice(&ci.role.to_ne_bytes());
            out[6..8].copy_from_slice(&ci.state.to_ne_bytes());
            out[8..14].copy_from_slice(&ci.dst);
            let name = ci.device.as_bytes();
            let n = name.len().min(15);
            out[14..14 + n].copy_from_slice(&name[..n]);
            out
        }
        let task = crate::handlers::current_task_id();
        match cmd {
            BNEPCONNADD => {
                if !self.task_net_admin(task) {
                    return Err(FsError::OperationNotPermitted);
                }
                // struct bnep_connadd_req { int sock; u32 flags; u16 role;
                // char device[16]; } — 28 bytes with tail padding.
                let mut req = [0u8; 28];
                // SAFETY: copy_from_user validates `arg` for the fixed-size
                // request.
                unsafe { crate::handlers::copy_from_user(&mut req, arg as u64) }
                    .map_err(|_| FsError::BadAddress)?;
                let sock = i32::from_ne_bytes(req[0..4].try_into().unwrap());
                let flags = u32::from_ne_bytes(req[4..8].try_into().unwrap());
                let role = u16::from_ne_bytes(req[8..10].try_into().unwrap());
                req[25] = 0; // device[15]: Linux terminates the name.
                let name_len = req[10..26].iter().position(|&b| b == 0).unwrap_or(16);
                let device = core::str::from_utf8(&req[10..10 + name_len])
                    .map_err(|_| FsError::InvalidData)?;
                // `sockfd_lookup`: a bad descriptor is EBADF. A descriptor
                // that is not a Bluetooth L2CAP socket is EBADFD below (no
                // FsError carries ENOTSOCK).
                let fd = u32::try_from(sock).map_err(|_| FsError::BadFd)?;
                let ops = crate::fd::lookup(task, fd).ok_or(FsError::BadFd)?.ops;
                let l2cap = ops
                    .as_any()
                    .and_then(|a| a.downcast_ref::<SocketFile>())
                    .ok_or(FsError::BadFileState)?;
                // `sk_state != BT_CONNECTED` / `!l2cap_is_socket` → EBADFD:
                // only a connected classic L2CAP channel carries BNEP.
                if l2cap.domain != AF_BLUETOOTH || l2cap.protocol != BTPROTO_L2CAP {
                    return Err(FsError::BadFileState);
                }
                let (ch, pending) = {
                    let state = l2cap.state.lock();
                    match &*state {
                        SocketState::BluetoothConn {
                            channel: Some(ch),
                            rx,
                            ..
                        } if !ch.le => (*ch, rx.iter().cloned().collect::<Vec<_>>()),
                        _ => return Err(FsError::BadFileState),
                    }
                };
                let mut peer = [0u8; 6];
                peer.copy_from_slice(&ch.peer_addr[1..7]);
                let name = narf_filesystem::bluetooth::bnep_add(
                    narf_filesystem::bluetooth::BnepAddRequest {
                        dev: ch.dev,
                        handle: ch.handle,
                        cid: ch.local_cid,
                        peer,
                        role,
                        flags,
                        device,
                        pending,
                    },
                )
                .map_err(FsError::from_errno)?;
                // The session owns the channel now: closing the socket must
                // not disconnect it, and the socket reads nothing more.
                {
                    let mut state = l2cap.state.lock();
                    if let SocketState::BluetoothConn { channel, rx, .. } = &mut *state {
                        if *channel == Some(ch) {
                            *channel = None;
                            rx.clear();
                        }
                    }
                }
                let n = name.len().min(15);
                req[10..26].fill(0);
                req[10..10 + n].copy_from_slice(&name.as_bytes()[..n]);
                // SAFETY: the same validated fixed-size request goes back
                // with the device name filled in.
                unsafe { crate::handlers::copy_to_user(arg as u64, &req) }
                    .map_err(|_| FsError::BadAddress)?;
                Ok(0)
            }
            BNEPCONNDEL => {
                if !self.task_net_admin(task) {
                    return Err(FsError::OperationNotPermitted);
                }
                // struct bnep_conndel_req { u32 flags; u8 dst[6]; }.
                let mut req = [0u8; 12];
                // SAFETY: copy_from_user validates `arg` for the request.
                unsafe { crate::handlers::copy_from_user(&mut req, arg as u64) }
                    .map_err(|_| FsError::BadAddress)?;
                let flags = u32::from_ne_bytes(req[0..4].try_into().unwrap());
                let dst: [u8; 6] = req[4..10].try_into().unwrap();
                narf_filesystem::bluetooth::bnep_del(flags, dst).map_err(FsError::from_errno)?;
                Ok(0)
            }
            BNEPGETCONNLIST => {
                // struct bnep_connlist_req { u32 cnum; struct bnep_conninfo
                // *ci; } — the pointer sits at offset 8.
                let mut req = [0u8; 16];
                // SAFETY: copy_from_user validates `arg` for the request.
                unsafe { crate::handlers::copy_from_user(&mut req, arg as u64) }
                    .map_err(|_| FsError::BadAddress)?;
                let cnum = u32::from_ne_bytes(req[0..4].try_into().unwrap());
                if cnum == 0 {
                    return Err(FsError::InvalidData);
                }
                let ci = u64::from_ne_bytes(req[8..16].try_into().unwrap());
                let list = narf_filesystem::bluetooth::bnep_list();
                let mut n = 0u32;
                for info in list.iter().take(cnum as usize) {
                    let bytes = conninfo_bytes(info);
                    let dst = ci + u64::from(n) * CONNINFO_LEN as u64;
                    // SAFETY: copy_to_user validates each entry's address.
                    unsafe { crate::handlers::copy_to_user(dst, &bytes) }
                        .map_err(|_| FsError::BadAddress)?;
                    n += 1;
                }
                req[0..4].copy_from_slice(&n.to_ne_bytes());
                // SAFETY: the same validated request goes back with the count.
                unsafe { crate::handlers::copy_to_user(arg as u64, &req) }
                    .map_err(|_| FsError::BadAddress)?;
                Ok(0)
            }
            BNEPGETCONNINFO => {
                let mut req = [0u8; CONNINFO_LEN];
                // SAFETY: copy_from_user validates `arg`; `dst` is the input.
                unsafe { crate::handlers::copy_from_user(&mut req, arg as u64) }
                    .map_err(|_| FsError::BadAddress)?;
                let dst: [u8; 6] = req[8..14].try_into().unwrap();
                let info = narf_filesystem::bluetooth::bnep_info(dst).ok_or(FsError::NotFound)?;
                // SAFETY: the same validated fixed-size struct goes back.
                unsafe { crate::handlers::copy_to_user(arg as u64, &conninfo_bytes(&info)) }
                    .map_err(|_| FsError::BadAddress)?;
                Ok(0)
            }
            BNEPGETSUPPFEAT => {
                // BIT(BNEP_SETUP_RESPONSE): the kernel can answer the peer's
                // Setup Connection Request.
                let feat: u32 = 1;
                // SAFETY: copy_to_user validates the 4-byte destination.
                unsafe { crate::handlers::copy_to_user(arg as u64, &feat.to_ne_bytes()) }
                    .map_err(|_| FsError::BadAddress)?;
                Ok(0)
            }
            _ => Err(FsError::InvalidData),
        }
    }

    fn dispatch_bluetooth_conn(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        // `bnep_sock_ops`: a BNEP socket only carries ioctls.
        if self.protocol == BTPROTO_BNEP {
            return SocketOpResult::Err(SockError::NotSupported);
        }
        // Minimum sockaddr body length (after the 2-byte family) per protocol:
        // L2CAP psm(2)+bdaddr(6)+cid(2)+type(1)=11, RFCOMM bdaddr(6)+chan(1)=7,
        // SCO bdaddr(6)=6.
        let min_body = match self.protocol {
            BTPROTO_L2CAP => 11,
            BTPROTO_RFCOMM => 7,
            _ => 6,
        };
        match op {
            SocketOp::Bind { addr } => {
                if addr.family != AF_BLUETOOTH || addr.body.len() < min_body {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                let mut state = self.state.lock();
                if let SocketState::BluetoothConn { bound, .. } = &mut *state {
                    // `sco_sock_bind`: only an OPEN (unbound) socket binds.
                    if self.protocol == BTPROTO_SCO && bound.is_some() {
                        return SocketOpResult::Err(SockError::BadFdState);
                    }
                    *bound = Some(addr.body.clone());
                    SocketOpResult::Ok(0)
                } else {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
            }
            SocketOp::Listen { .. } if self.protocol == BTPROTO_SCO => self.sco_listen(),
            SocketOp::Listen { backlog } if self.protocol == BTPROTO_L2CAP => {
                self.bt_listen_l2cap(backlog)
            }
            SocketOp::Listen { backlog } if self.protocol == BTPROTO_RFCOMM => {
                self.bt_listen_rfcomm(backlog)
            }
            SocketOp::Accept if self.protocol == BTPROTO_SCO => self.bt_accept_sco(),
            SocketOp::Accept
                if self.protocol == BTPROTO_L2CAP || self.protocol == BTPROTO_RFCOMM =>
            {
                self.bt_accept()
            }
            SocketOp::Connect { addr }
                if self.protocol == BTPROTO_L2CAP || self.protocol == BTPROTO_RFCOMM =>
            {
                self.bt_connect(&addr)
            }
            SocketOp::Connect { addr } if self.protocol == BTPROTO_SCO => {
                self.bt_connect_sco(&addr)
            }
            SocketOp::Send { buf, addr, flags } if self.protocol == BTPROTO_SCO => {
                self.bt_send_sco(buf, addr, flags)
            }
            SocketOp::Recv { buf, flags } if self.protocol == BTPROTO_SCO => {
                self.bt_recv_sco(buf, flags)
            }
            SocketOp::GetPeerName if self.protocol == BTPROTO_SCO => self.bt_sco_getpeername(),
            SocketOp::Shutdown { .. } if self.protocol == BTPROTO_SCO => self.bt_shutdown(),
            SocketOp::Send { buf, addr, .. }
                if self.protocol == BTPROTO_L2CAP || self.protocol == BTPROTO_RFCOMM =>
            {
                self.bt_send(buf, addr)
            }
            SocketOp::Recv { buf, flags }
                if self.protocol == BTPROTO_L2CAP || self.protocol == BTPROTO_RFCOMM =>
            {
                self.bt_recv(buf, flags)
            }
            SocketOp::GetPeerName
                if self.protocol == BTPROTO_L2CAP || self.protocol == BTPROTO_RFCOMM =>
            {
                self.bt_getpeername()
            }
            SocketOp::Shutdown { .. }
                if self.protocol == BTPROTO_L2CAP || self.protocol == BTPROTO_RFCOMM =>
            {
                self.bt_shutdown()
            }
            SocketOp::SetSockOpt { level, name, value }
                if self.protocol == BTPROTO_SCO && level != SOL_SOCKET =>
            {
                self.sco_setsockopt(name, value)
            }
            SocketOp::GetSockOpt { level, name, buf }
                if self.protocol == BTPROTO_SCO && level != SOL_SOCKET =>
            {
                self.sco_getsockopt(level, name, buf)
            }
            SocketOp::SetSockOpt { level, name, value } if self.is_bt_security(level, name) => {
                self.bt_set_security(level, value)
            }
            SocketOp::GetSockOpt { level, name, buf } if self.is_bt_security(level, name) => {
                self.bt_get_security(level, buf)
            }
            SocketOp::GetSockName => {
                let body = match &*self.state.lock() {
                    SocketState::BluetoothConn {
                        bound: Some(body), ..
                    } => body.clone(),
                    _ => alloc::vec![0u8; min_body],
                };
                SocketOpResult::Addr(SockAddr {
                    family: AF_BLUETOOTH,
                    body,
                })
            }
            SocketOp::SetSockOpt { level, name, value } => {
                self.handle_setsockopt(level, name, value)
            }
            SocketOp::GetSockOpt { level, name, buf } => self.handle_getsockopt(level, name, buf),
            SocketOp::Shutdown { .. } => SocketOpResult::Ok(0),
            // connect() for SCO and L2CAP/RFCOMM both have backends
            // now (#814 SCO, #1532 outbound open) and are dispatched
            // above. Anything else this dispatcher does not know
            // is NotSupported.
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// Route a bound local bdaddr to a controller index
    /// (`hci_get_route` + `hci_dev_get`): the controller whose
    /// `hci_dev_info` reports that bdaddr; BDADDR_ANY (all zeros)
    /// routes to the first registered controller. Returns None
    /// when no controller matches (no device — ENODEV). No power
    /// requirement: listening does not need the controller up.
    fn bt_route_controller(bdaddr: &[u8; 6]) -> Option<u16> {
        if *bdaddr == [0u8; 6] {
            return if narf_filesystem::bluetooth::hci_dev_count() > 0 {
                Some(0)
            } else {
                None
            };
        }
        (0..narf_filesystem::bluetooth::hci_dev_count()).find_map(|dev| {
            narf_filesystem::bluetooth::hci_dev_info(dev as u16)
                .and_then(|info| info.get(10..16).map(|a| a == bdaddr.as_slice()))
                .unwrap_or(false)
                .then_some(dev as u16)
        })
    }

    /// Whether (`level`, `name`) is one of the options that set how
    /// secure the link under an L2CAP or RFCOMM socket must be.
    fn is_bt_security(&self, level: u32, name: u32) -> bool {
        match self.protocol {
            BTPROTO_L2CAP => {
                (level, name) == (SOL_BLUETOOTH, BT_SECURITY)
                    || (level, name) == (SOL_L2CAP, BT_LINK_MODE)
            }
            BTPROTO_RFCOMM => {
                (level, name) == (SOL_BLUETOOTH, BT_SECURITY)
                    || (level, name) == (SOL_RFCOMM, BT_LINK_MODE)
            }
            _ => false,
        }
    }

    /// Whether the socket's type has channels `BT_SECURITY` can be about:
    /// not an L2CAP datagram socket, nor any RFCOMM one but a stream.
    fn bt_type_has_security(&self) -> bool {
        if self.protocol == BTPROTO_RFCOMM {
            self.kind == SOCK_STREAM
        } else {
            self.kind != SOCK_DGRAM
        }
    }

    /// `BT_SECURITY` (`struct bt_security { u8 level; u8 key_size; }`),
    /// `L2CAP_LM` and `RFCOMM_LM` in `l2cap_sock_setsockopt` and
    /// `rfcomm_sock_setsockopt`. The level holds for the channels the
    /// socket opens or accepts from here on, and for the one an L2CAP
    /// socket has. `BT_SECURITY` on a connected L2CAP socket has the link
    /// secured again where it gives less, and the socket's sends wait
    /// until it is. While the socket is connecting it is EINVAL, though
    /// the level is kept.
    fn bt_set_security(&self, level: u32, value: &[u8]) -> SocketOpResult {
        use narf_filesystem::bluetooth as bt;
        let rfcomm = self.protocol == BTPROTO_RFCOMM;
        if level == SOL_BLUETOOTH && !self.bt_type_has_security() {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let mut new_mode = None;
        let wanted = if level == SOL_BLUETOOTH {
            let &[wanted, _key_size, ..] = value else {
                return SocketOpResult::Err(SockError::InvalidArg);
            };
            let valid = if rfcomm {
                wanted <= bt::BT_SECURITY_HIGH
            } else {
                (bt::BT_SECURITY_LOW..=bt::BT_SECURITY_FIPS).contains(&wanted)
            };
            if !valid {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            Some(wanted)
        } else {
            let &[a, b, c, d, ..] = value else {
                return SocketOpResult::Err(SockError::InvalidArg);
            };
            let mode = u32::from_ne_bytes([a, b, c, d]);
            if mode & BT_LM_FIPS != 0 {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            let kept = if rfcomm { 0 } else { BT_LM_RELIABLE };
            new_mode = Some(mode & (BT_LM_CENTRAL | kept));
            // The strongest bit counts; without one the level stays.
            if mode & BT_LM_SECURE != 0 {
                Some(bt::BT_SECURITY_HIGH)
            } else if mode & BT_LM_ENCRYPT != 0 {
                Some(bt::BT_SECURITY_MEDIUM)
            } else if mode & BT_LM_AUTH != 0 {
                Some(bt::BT_SECURITY_LOW)
            } else {
                None
            }
        };
        let mut state = self.state.lock();
        let SocketState::BluetoothConn {
            sec_level,
            link_mode,
            listen,
            channel,
            connect,
            ..
        } = &mut *state
        else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        *link_mode = new_mode.unwrap_or(*link_mode);
        *sec_level = wanted.unwrap_or(*sec_level);
        if let Some(l) = listen {
            bt::bt_update_listener(l.dev, l.listener(rfcomm, *sec_level, *link_mode));
        }
        let Some(wanted) = wanted.filter(|_| !rfcomm) else {
            return SocketOpResult::Ok(0);
        };
        let ask = level == SOL_BLUETOOTH;
        let (connected, connecting) = (*channel, connect.is_some());
        // Securing a link talks to its controller, which may sleep.
        drop(state);
        if let Some(ch) = connected {
            bt::bt_secure_channel(ch.dev, ch.handle, ch.local_cid, wanted, ask);
        } else if connecting && ask {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        SocketOpResult::Ok(0)
    }

    /// The reading half of [`Self::bt_set_security`]. A connected L2CAP
    /// socket reports the level its channel has, which is what it asked for
    /// last or what the link was given since, and the link's key length.
    fn bt_get_security(&self, level: u32, buf: &mut [u8]) -> SocketOpResult {
        use narf_filesystem::bluetooth as bt;
        if level == SOL_BLUETOOTH && !self.bt_type_has_security() {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let state = self.state.lock();
        let SocketState::BluetoothConn {
            sec_level,
            link_mode,
            channel,
            ..
        } = &*state
        else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        let (value, len) = if level == SOL_BLUETOOTH {
            let link = channel
                .filter(|_| self.protocol == BTPROTO_L2CAP)
                .and_then(|ch| bt::bt_link_state(ch.dev, ch.handle, ch.local_cid));
            let (level, key_size) = link.map_or((*sec_level, 0), |l| (l.sec_level, l.key_size));
            ([level, key_size, 0, 0], 2)
        } else {
            let mode = match *sec_level {
                bt::BT_SECURITY_LOW => BT_LM_AUTH,
                bt::BT_SECURITY_MEDIUM => BT_LM_AUTH | BT_LM_ENCRYPT,
                bt::BT_SECURITY_HIGH => BT_LM_AUTH | BT_LM_ENCRYPT | BT_LM_SECURE,
                bt::BT_SECURITY_FIPS => BT_LM_AUTH | BT_LM_ENCRYPT | BT_LM_SECURE | BT_LM_FIPS,
                _ => 0,
            };
            ((mode | *link_mode).to_ne_bytes(), 4)
        };
        let n = buf.len().min(len);
        buf[..n].copy_from_slice(&value[..n]);
        SocketOpResult::OptValue { n }
    }

    /// `l2cap_sock_listen` (issue #814): bind the socket's PSM to
    /// the pump's Generic staging server on the routed controller.
    /// SOCK_STREAM or SOCK_SEQPACKET only; the bound PSM must be
    /// non-zero with CID 0; a service PSM (SDP/RFCOMM) or a second
    /// listener on the same PSM reports EADDRINUSE; no matching
    /// controller reports ENODEV.
    fn bt_listen_l2cap(self: &TcbArc<Self>, backlog: u32) -> SocketOpResult {
        if self.kind != SOCK_STREAM && self.kind != SOCK_SEQPACKET {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let mut state = self.state.lock();
        let SocketState::BluetoothConn {
            bound,
            listen,
            sec_level,
            link_mode,
            ..
        } = &mut *state
        else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        let Some(body) = bound.clone() else {
            return SocketOpResult::Err(SockError::BadFdState);
        };
        if body.len() < 11 {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        if listen.is_some() {
            return SocketOpResult::Err(SockError::BadFdState);
        }
        let psm = u16::from_le_bytes([body[0], body[1]]);
        let cid = u16::from_le_bytes([body[8], body[9]]);
        // Address type: 0 BR/EDR, 1 LE public, 2 LE random; anything
        // else is not a real address type.
        let le = match body[10] {
            0 => false,
            1 | 2 => true,
            _ => return SocketOpResult::Err(SockError::InvalidArg),
        };
        if psm == 0 || cid != 0 {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let mut bdaddr = [0u8; 6];
        bdaddr.copy_from_slice(&body[2..8]);
        let Some(dev) = Self::bt_route_controller(&bdaddr) else {
            return SocketOpResult::Err(SockError::NoDevice);
        };
        let l = BtListenState {
            dev,
            psm,
            le,
            backlog: self.clamp_backlog(backlog),
            exact: bdaddr != [0; 6],
        };
        match narf_filesystem::bluetooth::bt_register_psm(
            dev,
            l.listener(false, *sec_level, *link_mode),
        ) {
            narf_filesystem::bluetooth::BtRegisterStatus::Registered => {
                *listen = Some(l);
                SocketOpResult::Ok(0)
            }
            narf_filesystem::bluetooth::BtRegisterStatus::InUse => {
                SocketOpResult::Err(SockError::AddrInUse)
            }
            narf_filesystem::bluetooth::BtRegisterStatus::NoPump => {
                SocketOpResult::Err(SockError::NoDevice)
            }
        }
    }

    /// `rfcomm_sock_listen` (issue #814): register the socket's
    /// server channel (1..=30) on the routed controller. SOCK_STREAM
    /// only. The pump's responder session opens a server channel for a
    /// peer only while a socket listens on it here — a second live
    /// listener on the same (controller, channel) reports EADDRINUSE,
    /// and a controller without a pump ENODEV.
    fn bt_listen_rfcomm(self: &TcbArc<Self>, backlog: u32) -> SocketOpResult {
        if self.kind != SOCK_STREAM {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let mut state = self.state.lock();
        let SocketState::BluetoothConn {
            bound,
            listen,
            sec_level,
            link_mode,
            ..
        } = &mut *state
        else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        let Some(body) = bound.clone() else {
            return SocketOpResult::Err(SockError::BadFdState);
        };
        if body.len() < 7 {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        if listen.is_some() {
            return SocketOpResult::Err(SockError::BadFdState);
        }
        let channel = body[6];
        if !(1..=30).contains(&channel) {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let mut bdaddr = [0u8; 6];
        bdaddr.copy_from_slice(&body[0..6]);
        let Some(dev) = Self::bt_route_controller(&bdaddr) else {
            return SocketOpResult::Err(SockError::NoDevice);
        };
        {
            let mut listeners = RFCOMM_LISTENERS.lock();
            listeners.retain(|(_, _, w)| w.strong_count() != 0);
            if listeners.iter().any(|(d, c, _)| *d == dev && *c == channel) {
                return SocketOpResult::Err(SockError::AddrInUse);
            }
            listeners.push((dev, channel, TcbArc::downgrade(self)));
        }
        let l = BtListenState {
            dev,
            psm: channel as u16,
            le: false,
            backlog: self.clamp_backlog(backlog),
            exact: bdaddr != [0; 6],
        };
        let error = match narf_filesystem::bluetooth::bt_register_psm(
            dev,
            l.listener(true, *sec_level, *link_mode),
        ) {
            narf_filesystem::bluetooth::BtRegisterStatus::Registered => {
                *listen = Some(l);
                return SocketOpResult::Ok(0);
            }
            narf_filesystem::bluetooth::BtRegisterStatus::InUse => SockError::AddrInUse,
            narf_filesystem::bluetooth::BtRegisterStatus::NoPump => SockError::NoDevice,
        };
        self.forget_rfcomm_listener();
        SocketOpResult::Err(error)
    }

    /// Take this socket (and any that are gone) off the listening
    /// RFCOMM sockets.
    fn forget_rfcomm_listener(&self) {
        RFCOMM_LISTENERS
            .lock()
            .retain(|(_, _, w)| w.strong_count() != 0 && !core::ptr::eq(w.as_ptr(), self));
    }

    /// `l2cap_sock_accept` / `rfcomm_sock_accept` (issue #814):
    /// claim the oldest peer-opened channel for this listener's
    /// PSM/server channel and hand back a fresh socket carrying
    /// it. No pending channel → EAGAIN (the caller parks and the
    /// channel-event sink wakes it when one arrives).
    fn bt_accept(self: &TcbArc<Self>) -> SocketOpResult {
        let (dev, psm, le, parent_level, parent_mode) = {
            let state = self.state.lock();
            let SocketState::BluetoothConn {
                listen,
                sec_level,
                link_mode,
                ..
            } = &*state
            else {
                return SocketOpResult::Err(SockError::InvalidArg);
            };
            let Some(l) = *listen else {
                return SocketOpResult::Err(SockError::BadFdState);
            };
            (l.dev, l.psm, l.le, *sec_level, *link_mode)
        };
        let accepted = if self.protocol == BTPROTO_RFCOMM {
            let Some((handle, local_cid, peer_cid, dlci, peer_addr)) =
                narf_filesystem::bluetooth::bt_take_pending_rfcomm(dev, psm as u8)
            else {
                return SocketOpResult::Err(SockError::WouldBlock);
            };
            BtChannelState {
                dev,
                handle,
                local_cid,
                peer_cid,
                psm,
                le: false,
                dlci,
                peer_addr,
            }
        } else {
            let Some((handle, local_cid, peer_cid, peer_addr)) =
                narf_filesystem::bluetooth::bt_take_pending_channel(dev, psm, le)
            else {
                return SocketOpResult::Err(SockError::WouldBlock);
            };
            BtChannelState {
                dev,
                handle,
                local_cid,
                peer_cid,
                psm,
                le,
                dlci: 0,
                peer_addr,
            }
        };
        let child = SocketFile::with_protocol(AF_BLUETOOTH, self.kind, self.protocol);
        let local = self.bt_accepted_sockaddr_body(&accepted);
        {
            let mut state = child.state.lock();
            if let SocketState::BluetoothConn {
                channel,
                bound,
                sec_level,
                link_mode,
                ..
            } = &mut *state
            {
                *channel = Some(accepted);
                *bound = Some(local);
                // `l2cap_sock_init` / `rfcomm_sock_init` with a parent.
                *sec_level = parent_level;
                *link_mode = parent_mode;
            }
        }
        child.bt_buffers_changed();
        // Reconcile the durable accept cell against the post-claim
        // pending state, so it clears once accept drains the last
        // pending channel.
        let _ = self.poll_readiness();
        SocketOpResult::Accepted {
            socket: child,
            peer: Some(self.bt_channel_peer_sockaddr(&accepted)),
        }
    }

    /// `sco_sock_accept` (#814 remainder): claim the oldest
    /// unclaimed peer-initiated SCO link on the routed controller
    /// for this listening socket. Only a listener accepts (EBADFD
    /// otherwise); no pending link is EAGAIN. The child carries the
    /// claimed link (`BtScoState`) and the listener's bound address,
    /// and reports the peer bdaddr as its peer sockaddr — the same
    /// shape `bt_accept` builds for L2CAP/RFCOMM, with the link
    /// claimed through the broker instead of a PSM-keyed pending
    /// channel.
    fn bt_accept_sco(self: &TcbArc<Self>) -> SocketOpResult {
        let (bound_body, listening) = {
            let state = self.state.lock();
            let SocketState::BluetoothConn { bound, sco, .. } = &*state else {
                return SocketOpResult::Err(SockError::InvalidArg);
            };
            (bound.clone(), sco.listening)
        };
        if !listening {
            return SocketOpResult::Err(SockError::BadFdState);
        }
        let Some(bound_body) = bound_body else {
            return SocketOpResult::Err(SockError::BadFdState);
        };
        let local: [u8; 6] = match bound_body.get(..6).and_then(|b| b.try_into().ok()) {
            Some(b) => b,
            None => return SocketOpResult::Err(SockError::InvalidArg),
        };
        let Some(dev) = Self::bt_route_controller(&local) else {
            return SocketOpResult::Err(SockError::WouldBlock);
        };
        let Some((handle, peer, mtu, dev_class)) =
            narf_filesystem::bluetooth::bt_take_pending_sco(dev)
        else {
            return SocketOpResult::Err(SockError::WouldBlock);
        };
        let child = SocketFile::with_protocol(AF_BLUETOOTH, self.kind, self.protocol);
        {
            let mut state = child.state.lock();
            if let SocketState::BluetoothConn {
                sco_link,
                bound: child_bound,
                ..
            } = &mut *state
            {
                *sco_link = Some(BtScoState {
                    dev,
                    handle,
                    peer,
                    mtu,
                    dev_class,
                });
                *child_bound = Some(bound_body);
            }
        }
        // Reconcile the durable accept cell against the post-claim
        // pending state, so it clears once accept drains the last
        // pending link.
        let _ = self.poll_readiness();
        SocketOpResult::Accepted {
            socket: child,
            peer: Some(SockAddr {
                family: AF_BLUETOOTH,
                body: peer.to_vec(),
            }),
        }
    }

    /// `l2cap_sock_connect` / `rfcomm_sock_connect` (issue #1532):
    /// start (or complete) an outbound channel open to the peer in
    /// `addr` via the pump's connect client. The open is
    /// asynchronous — the first call reports EINPROGRESS while the
    /// ACL link and the channel-open exchange run; a later
    /// `connect()` on the same socket (or poll for writability)
    /// completes it into `channel`. A refused open is
    /// ECONNREFUSED; a failed link is ENETUNREACH.
    /// SOCK_STREAM only; an already-connected socket is EISCONN
    /// and a listening socket is EBADFD.
    fn bt_connect(self: &TcbArc<Self>, addr: &SockAddr) -> SocketOpResult {
        if self.kind != SOCK_STREAM {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        if addr.family != AF_BLUETOOTH {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        // Parse the destination: L2CAP psm(2)+bdaddr(6)+cid(2)+
        // type(1) (the CID field is the caller's, not the peer's —
        // ignored); RFCOMM bdaddr(6)+channel(1).
        let (peer, psm, le) = if self.protocol == BTPROTO_RFCOMM {
            if addr.body.len() < 7 {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            let channel = addr.body[6];
            if !(1..=30).contains(&channel) {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            let mut peer = [0u8; 7];
            peer[1..7].copy_from_slice(&addr.body[0..6]);
            (peer, channel as u16, false)
        } else {
            if addr.body.len() < 11 {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            let psm = u16::from_le_bytes([addr.body[0], addr.body[1]]);
            if psm == 0 {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            // Address type: 0 BR/EDR, 1 LE public, 2 LE random;
            // anything else is not a real address type.
            let le = match addr.body[10] {
                0 => false,
                1 | 2 => true,
                _ => return SocketOpResult::Err(SockError::InvalidArg),
            };
            let mut peer = [0u8; 7];
            peer[0] = addr.body[10];
            peer[1..7].copy_from_slice(&addr.body[2..8]);
            (peer, psm, le)
        };
        let rfcomm = self.protocol == BTPROTO_RFCOMM;
        // Route the controller from the bound local address (an
        // unbound socket auto-binds to BDADDR_ANY, i.e. the first
        // controller); a connected or listening socket refuses.
        let (dev, already, sec_level) = {
            let state = self.state.lock();
            let SocketState::BluetoothConn {
                bound,
                listen,
                channel,
                connect,
                sec_level,
                ..
            } = &*state
            else {
                return SocketOpResult::Err(SockError::InvalidArg);
            };
            if channel.is_some() {
                return SocketOpResult::Err(SockError::AlreadyConnected);
            }
            if listen.is_some() {
                return SocketOpResult::Err(SockError::BadFdState);
            }
            // A retry polls the in-flight open recorded by the
            // first call; a connect to a different peer while one
            // is in flight is a new open only once the first
            // finishes (the pump keys by peer, so a mismatched
            // retry would start a second open — refuse it).
            if let Some(pending) = *connect {
                if pending.peer != peer || pending.psm != psm || pending.le != le {
                    return SocketOpResult::Err(SockError::InProgress);
                }
                (pending.dev, true, *sec_level)
            } else {
                let local = match bound {
                    Some(body) if self.protocol == BTPROTO_L2CAP && body.len() >= 8 => {
                        let mut a = [0u8; 6];
                        a.copy_from_slice(&body[2..8]);
                        a
                    }
                    Some(body) if self.protocol == BTPROTO_RFCOMM && body.len() >= 6 => {
                        let mut a = [0u8; 6];
                        a.copy_from_slice(&body[0..6]);
                        a
                    }
                    _ => [0u8; 6],
                };
                match Self::bt_route_controller(&local) {
                    Some(dev) => (dev, false, *sec_level),
                    None => return SocketOpResult::Err(SockError::NoDevice),
                }
            }
        };
        let status = narf_filesystem::bluetooth::bt_connect(dev, peer, psm, le, rfcomm, sec_level);
        use narf_filesystem::bluetooth::BtConnectStatus;
        match status {
            BtConnectStatus::Pending => {
                if !already {
                    let mut state = self.state.lock();
                    if let SocketState::BluetoothConn { connect, .. } = &mut *state {
                        *connect = Some(BtConnectState { dev, peer, psm, le });
                    }
                }
                SocketOpResult::Err(SockError::InProgress)
            }
            BtConnectStatus::Open((handle, local_cid, peer_cid, peer_addr)) => self
                .bt_connect_complete(BtChannelState {
                    dev,
                    handle,
                    local_cid,
                    peer_cid,
                    psm,
                    le,
                    dlci: 0,
                    peer_addr,
                }),
            BtConnectStatus::OpenRfcomm((handle, local_cid, peer_cid, dlci, peer_addr)) => self
                .bt_connect_complete(BtChannelState {
                    dev,
                    handle,
                    local_cid,
                    peer_cid,
                    psm,
                    le: false,
                    dlci,
                    peer_addr,
                }),
            BtConnectStatus::Refused(_) => {
                self.bt_connect_clear();
                SocketOpResult::Err(SockError::ConnectionRefused)
            }
            BtConnectStatus::Failed => {
                self.bt_connect_clear();
                SocketOpResult::Err(SockError::NetUnreach)
            }
            BtConnectStatus::NoPump => {
                self.bt_connect_clear();
                SocketOpResult::Err(SockError::NoDevice)
            }
            BtConnectStatus::Busy => SocketOpResult::Err(SockError::WouldBlock),
            BtConnectStatus::Occupied => {
                self.bt_connect_clear();
                SocketOpResult::Err(SockError::Busy)
            }
        }
    }

    /// Fill `channel` with a completed outbound open and clear the
    /// pending-connect record.
    fn bt_connect_complete(self: &TcbArc<Self>, ch: BtChannelState) -> SocketOpResult {
        {
            let mut state = self.state.lock();
            if let SocketState::BluetoothConn {
                channel, connect, ..
            } = &mut *state
            {
                *channel = Some(ch);
                *connect = None;
            }
        }
        self.bt_buffers_changed();
        SocketOpResult::Ok(0)
    }

    /// Drop the pending-connect record (terminal failure).
    fn bt_connect_clear(&self) {
        let mut state = self.state.lock();
        if let SocketState::BluetoothConn { connect, .. } = &mut *state {
            *connect = None;
        }
    }

    /// Local sockaddr body for an accepted channel: the listener's
    /// bound body with the L2CAP CID field replaced by the local
    /// CID (RFCOMM has no CID field — the body is unchanged).
    fn bt_accepted_sockaddr_body(&self, ch: &BtChannelState) -> Vec<u8> {
        let state = self.state.lock();
        let SocketState::BluetoothConn {
            bound: Some(body), ..
        } = &*state
        else {
            return alloc::vec![0u8; 11];
        };
        let mut body = body.clone();
        if self.protocol == BTPROTO_L2CAP && body.len() >= 10 {
            body[8..10].copy_from_slice(&ch.local_cid.to_le_bytes());
        }
        body
    }

    /// Peer sockaddr for an accepted channel: L2CAP psm + bdaddr +
    /// peer CID + address type; RFCOMM bdaddr + server channel.
    fn bt_channel_peer_sockaddr(&self, ch: &BtChannelState) -> SockAddr {
        let mut body = alloc::vec![];
        if self.protocol == BTPROTO_RFCOMM {
            body.extend_from_slice(&ch.peer_addr[1..7]);
            body.push(ch.psm as u8);
        } else {
            body.extend_from_slice(&ch.psm.to_le_bytes());
            body.extend_from_slice(&ch.peer_addr[1..7]);
            body.extend_from_slice(&ch.peer_cid.to_le_bytes());
            body.push(ch.peer_addr[0]);
        }
        SockAddr {
            family: AF_BLUETOOTH,
            body,
        }
    }

    /// Send on an accepted L2CAP/RFCOMM channel (issue #814). A
    /// destination address is rejected (connected socket); no
    /// channel is ENOTCONN; a transiently-busy pump, a full transmit
    /// queue or an exhausted LE CoC credit budget is EAGAIN; an oversize LE CoC SDU is
    /// EMSGSIZE. Returns the bytes accepted by the pump.
    fn bt_send(self: &TcbArc<Self>, buf: &[u8], addr: Option<SockAddr>) -> SocketOpResult {
        if addr.is_some() {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let ch = {
            let state = self.state.lock();
            let SocketState::BluetoothConn { channel, .. } = &*state else {
                return SocketOpResult::Err(SockError::InvalidArg);
            };
            let Some(ch) = *channel else {
                return SocketOpResult::Err(SockError::NotConnected);
            };
            ch
        };
        let result = if self.protocol == BTPROTO_RFCOMM {
            narf_filesystem::bluetooth::bt_send_rfcomm(
                ch.dev,
                ch.handle,
                ch.local_cid,
                ch.dlci,
                buf,
            )
        } else {
            narf_filesystem::bluetooth::bt_send_channel(ch.dev, ch.handle, ch.local_cid, buf)
        };
        match result {
            Ok(n) => SocketOpResult::Ok(n as u64),
            Err(narf_filesystem::bluetooth::BtSendError::NoPump)
            | Err(narf_filesystem::bluetooth::BtSendError::NoChannel) => {
                SocketOpResult::Err(SockError::NotConnected)
            }
            Err(narf_filesystem::bluetooth::BtSendError::Busy)
            | Err(narf_filesystem::bluetooth::BtSendError::NoCredits) => {
                SocketOpResult::Err(SockError::WouldBlock)
            }
            Err(narf_filesystem::bluetooth::BtSendError::TooBig) => {
                SocketOpResult::Err(SockError::MsgSize)
            }
            Err(narf_filesystem::bluetooth::BtSendError::Unsupported) => {
                SocketOpResult::Err(SockError::NotSupported)
            }
            Err(narf_filesystem::bluetooth::BtSendError::WrongService) => {
                SocketOpResult::Err(SockError::InvalidArg)
            }
        }
    }

    /// Recv on an accepted L2CAP/RFCOMM channel (issue #814).
    /// Takes the next frame from the pump once the local queue is empty
    /// — what nobody reads stays in the pump, which holds the peer to a
    /// limit — then returns one SDU (SEQPACKET/DGRAM) or a STREAM prefix — a partial STREAM
    /// read leaves the remainder staged at the front. MSG_PEEK does
    /// not consume. Empty → EAGAIN; no channel → ENOTCONN.
    fn bt_recv(self: &TcbArc<Self>, buf: &mut [u8], flags: u32) -> SocketOpResult {
        let mut state = self.state.lock();
        let SocketState::BluetoothConn { channel, rx, .. } = &mut *state else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        let Some(ch) = *channel else {
            return SocketOpResult::Err(SockError::NotConnected);
        };
        if rx.is_empty() {
            let drained = if self.protocol == BTPROTO_RFCOMM {
                narf_filesystem::bluetooth::bt_drain_rfcomm(
                    ch.dev,
                    ch.handle,
                    ch.local_cid,
                    ch.dlci,
                )
            } else {
                narf_filesystem::bluetooth::bt_drain_channel(ch.dev, ch.handle, ch.local_cid)
            };
            rx.extend(drained.unwrap_or_default());
        }
        let Some(sdu) = rx.front().cloned() else {
            return SocketOpResult::Err(SockError::WouldBlock);
        };
        let take = buf.len().min(sdu.len());
        buf[..take].copy_from_slice(&sdu[..take]);
        if flags & MSG_PEEK == 0 {
            if self.kind == SOCK_STREAM && take < sdu.len() {
                let rest = sdu[take..].to_vec();
                rx[0] = rest;
            } else {
                rx.pop_front();
            }
        }
        let peer = Some(self.bt_channel_peer_sockaddr(&ch));
        if take < sdu.len() {
            SocketOpResult::ReceivedTruncated {
                copied: take,
                full_len: sdu.len(),
                peer,
            }
        } else {
            SocketOpResult::Received { n: take, peer }
        }
    }

    /// `getpeername` on an accepted L2CAP/RFCOMM channel (issue
    /// #814). No channel → ENOTCONN.
    fn bt_getpeername(self: &TcbArc<Self>) -> SocketOpResult {
        let state = self.state.lock();
        let SocketState::BluetoothConn { channel, .. } = &*state else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        let Some(ch) = *channel else {
            return SocketOpResult::Err(SockError::NotConnected);
        };
        SocketOpResult::Addr(self.bt_channel_peer_sockaddr(&ch))
    }

    /// `shutdown` on an L2CAP/RFCOMM socket (issue #814): drop the
    /// accepted channel (peer gets a Disconnection Request / DISC)
    /// and/or the listen registration, then report success.
    fn bt_shutdown(self: &TcbArc<Self>) -> SocketOpResult {
        self.bt_teardown();
        SocketOpResult::Ok(0)
    }

    /// Release the L2CAP/RFCOMM channel and/or listen registration
    /// (issue #814), plus the SCO link, pending SCO setup and/or
    /// SCO listener registration (issue #814). Idempotent: bridge
    /// calls are no-ops when the pump no longer knows the channel
    /// or link, and the RFCOMM/SCO registry entries are pruned
    /// (dead entries included — during Drop our own Weak no longer
    /// upgrades). Called from shutdown and Drop.
    fn bt_teardown(&self) {
        let (listen, channel, connect, sco_link, sco_pending, sco_listening, sec_level) = {
            let mut state = self.state.lock();
            let SocketState::BluetoothConn {
                listen,
                channel,
                connect,
                sco,
                sco_link,
                sco_pending,
                sec_level,
                ..
            } = &mut *state
            else {
                return;
            };
            let sco_listening = core::mem::replace(&mut sco.listening, false);
            (
                listen.take(),
                channel.take(),
                connect.take(),
                sco_link.take(),
                sco_pending.take(),
                sco_listening,
                *sec_level,
            )
        };
        // An in-flight outbound open dies with the socket (#1532):
        // cancel it so no half-open channel survives.
        if let Some(c) = connect {
            narf_filesystem::bluetooth::bt_cancel_connect(
                c.dev,
                c.peer,
                c.psm,
                c.le,
                self.protocol == BTPROTO_RFCOMM,
            );
        }
        if let Some(ch) = channel {
            if self.protocol == BTPROTO_RFCOMM {
                narf_filesystem::bluetooth::bt_close_rfcomm(
                    ch.dev,
                    ch.handle,
                    ch.local_cid,
                    ch.dlci,
                );
            } else {
                narf_filesystem::bluetooth::bt_disconnect_channel(ch.dev, ch.handle, ch.local_cid);
            }
        }
        if let Some(l) = listen {
            let rfcomm = self.protocol == BTPROTO_RFCOMM;
            if rfcomm {
                self.forget_rfcomm_listener();
            }
            narf_filesystem::bluetooth::bt_unregister_psm(l.dev, l.listener(rfcomm, sec_level, 0));
        }
        if let Some((dev, peer)) = sco_pending {
            narf_filesystem::bluetooth::bt_sco_cancel_connect(dev, peer);
        }
        if let Some(link) = sco_link {
            narf_filesystem::bluetooth::bt_disconnect_sco(link.dev, link.handle);
        }
        if sco_listening {
            let mut listeners = SCO_LISTENERS.lock();
            listeners.retain(|(_, w)| w.strong_count() != 0 && !core::ptr::eq(w.as_ptr(), self));
        }
    }

    // ── SCO socket backend (issue #814) ──────────────────────────

    /// `sco_sock_connect`: two-phase outbound SCO setup onto the
    /// #817 transport. The first dispatch initiates via the broker
    /// and returns EINPROGRESS; the syscall layer parks on
    /// POLLOUT|ERR|HUP and re-executes this dispatch, which polls
    /// the broker status. A non-park (kernel-test) re-run polls
    /// once and reports EINPROGRESS again while pending.
    ///
    /// NARF divergences from Linux (sco.c), documented not hidden:
    /// the peer must be discovered (no blind paging — NARF never
    /// guesses PSRM/clock offset); re-entering connect() while a
    /// setup is in flight polls it (Linux: EBADFD).
    fn bt_connect_sco(self: &TcbArc<Self>, addr: &SockAddr) -> SocketOpResult {
        if self.kind != SOCK_SEQPACKET {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        if addr.family != AF_BLUETOOTH || addr.body.len() < 6 {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let mut peer = [0u8; 6];
        peer.copy_from_slice(&addr.body[..6]);
        let (bound_local, voice_setting) = {
            let state = self.state.lock();
            let SocketState::BluetoothConn {
                bound,
                sco,
                sco_link,
                sco_pending,
                ..
            } = &*state
            else {
                return SocketOpResult::Err(SockError::InvalidArg);
            };
            if sco_link.is_some() || sco.listening {
                return SocketOpResult::Err(SockError::BadFdState);
            }
            if let Some((dev, pending_peer)) = *sco_pending {
                if pending_peer != peer {
                    return SocketOpResult::Err(SockError::BadFdState);
                }
                // Re-entering connect() while a setup is in flight
                // polls it — the park/re-execute loop needs the
                // outcome, not a fresh refusal. The poll records its
                // outcome under the state lock, so release it first:
                // holding it here spun this CPU on its own lock, with
                // interrupts off, as soon as the setup had resolved.
                drop(state);
                return self.bt_sco_poll_pending(dev, peer);
            }
            (bound.clone(), sco.voice_setting)
        };
        // Route: the bound local bdaddr, else BDADDR_ANY → the
        // first registered controller (`hci_get_route`).
        let local: [u8; 6] = match bound_local {
            Some(body) => match body.get(..6).and_then(|b| b.try_into().ok()) {
                Some(b) => b,
                None => return SocketOpResult::Err(SockError::InvalidArg),
            },
            None => [0u8; 6],
        };
        let Some(dev) = Self::bt_route_controller(&local) else {
            return SocketOpResult::Err(SockError::NoDevice);
        };
        match narf_filesystem::bluetooth::bt_sco_connect(dev, peer, voice_setting) {
            narf_filesystem::bluetooth::BtScoConnectResult::Pending => {
                let mut state = self.state.lock();
                if let SocketState::BluetoothConn {
                    bound, sco_pending, ..
                } = &mut *state
                {
                    // Record the routed local bdaddr when the
                    // socket was unbound (Linux binds the routed
                    // device on connect).
                    if bound.is_none() {
                        *bound = Some(local.to_vec());
                    }
                    *sco_pending = Some((dev, peer));
                }
                SocketOpResult::Err(SockError::InProgress)
            }
            narf_filesystem::bluetooth::BtScoConnectResult::Connected {
                handle,
                mtu,
                dev_class,
            } => {
                // An unclaimed link for this peer already existed
                // (cancel race) — no setup was needed.
                let mut state = self.state.lock();
                if let SocketState::BluetoothConn {
                    bound, sco_link, ..
                } = &mut *state
                {
                    if bound.is_none() {
                        *bound = Some(local.to_vec());
                    }
                    *sco_link = Some(BtScoState {
                        dev,
                        handle,
                        peer,
                        mtu,
                        dev_class,
                    });
                }
                drop(state);
                self.bt_buffers_changed();
                SocketOpResult::Ok(0)
            }
            narf_filesystem::bluetooth::BtScoConnectResult::NoPump
            | narf_filesystem::bluetooth::BtScoConnectResult::Transport => {
                SocketOpResult::Err(SockError::NoDevice)
            }
            narf_filesystem::bluetooth::BtScoConnectResult::Busy => {
                SocketOpResult::Err(SockError::WouldBlock)
            }
            narf_filesystem::bluetooth::BtScoConnectResult::AlreadyConnected => {
                SocketOpResult::Err(SockError::BadFdState)
            }
            narf_filesystem::bluetooth::BtScoConnectResult::Refused(status) => {
                SocketOpResult::Err(bt_sco_refused_errno(status))
            }
            narf_filesystem::bluetooth::BtScoConnectResult::Aborted => {
                SocketOpResult::Err(SockError::ConnectionRefused)
            }
        }
    }

    /// Poll an in-flight SCO setup started by [`Self::bt_connect_sco`].
    /// Connected → store the link, clear pending, Ok(0). A terminal
    /// refusal clears pending and reports the mapped errno. Still
    /// pending (or pump-busy) → EINPROGRESS again, so the syscall
    /// layer re-parks.
    fn bt_sco_poll_pending(self: &TcbArc<Self>, dev: u16, peer: [u8; 6]) -> SocketOpResult {
        match narf_filesystem::bluetooth::bt_sco_connect_status(dev, peer) {
            narf_filesystem::bluetooth::BtScoConnectResult::Connected {
                handle,
                mtu,
                dev_class,
            } => {
                let mut state = self.state.lock();
                if let SocketState::BluetoothConn {
                    sco_link,
                    sco_pending,
                    ..
                } = &mut *state
                {
                    *sco_pending = None;
                    *sco_link = Some(BtScoState {
                        dev,
                        handle,
                        peer,
                        mtu,
                        dev_class,
                    });
                }
                drop(state);
                self.bt_buffers_changed();
                SocketOpResult::Ok(0)
            }
            narf_filesystem::bluetooth::BtScoConnectResult::Pending
            | narf_filesystem::bluetooth::BtScoConnectResult::Busy => {
                SocketOpResult::Err(SockError::InProgress)
            }
            narf_filesystem::bluetooth::BtScoConnectResult::NoPump
            | narf_filesystem::bluetooth::BtScoConnectResult::Transport => {
                self.bt_sco_clear_pending();
                SocketOpResult::Err(SockError::NoDevice)
            }
            narf_filesystem::bluetooth::BtScoConnectResult::AlreadyConnected => {
                self.bt_sco_clear_pending();
                SocketOpResult::Err(SockError::BadFdState)
            }
            narf_filesystem::bluetooth::BtScoConnectResult::Refused(status) => {
                self.bt_sco_clear_pending();
                SocketOpResult::Err(bt_sco_refused_errno(status))
            }
            narf_filesystem::bluetooth::BtScoConnectResult::Aborted => {
                self.bt_sco_clear_pending();
                SocketOpResult::Err(SockError::ConnectionRefused)
            }
        }
    }

    /// Clear the in-flight SCO setup marker (terminal outcome).
    fn bt_sco_clear_pending(&self) {
        let mut state = self.state.lock();
        if let SocketState::BluetoothConn { sco_pending, .. } = &mut *state {
            *sco_pending = None;
        }
    }

    /// Whether this SCO socket has an outbound setup in flight —
    /// the `sys_socket_connect` park condition.
    pub(crate) fn bt_sco_connect_pending(&self) -> bool {
        matches!(
            &*self.state.lock(),
            SocketState::BluetoothConn {
                sco_pending: Some(_),
                ..
            }
        )
    }

    /// Poll an in-flight SCO setup once, without parking — the
    /// non-park branch of `sys_socket_connect` re-execution.
    pub(crate) fn bt_sco_connect_progress(self: &TcbArc<Self>) -> SocketOpResult {
        let pending = match &*self.state.lock() {
            SocketState::BluetoothConn {
                sco_pending: Some(p),
                ..
            } => *p,
            _ => return SocketOpResult::Err(SockError::InvalidArg),
        };
        self.bt_sco_poll_pending(pending.0, pending.1)
    }

    /// Send one SCO frame (issue #814). MSG_OOB → EOPNOTSUPP;
    /// oversize → EINVAL (the link MTU, not EMSGSIZE — Linux
    /// `sco_send_frame`); no isoch transport → EOPNOTSUPP; pump
    /// busy → EAGAIN; no link / no pump → ENOTCONN.
    fn bt_send_sco(
        self: &TcbArc<Self>,
        buf: &[u8],
        addr: Option<SockAddr>,
        flags: u32,
    ) -> SocketOpResult {
        if flags & MSG_OOB != 0 {
            return SocketOpResult::Err(SockError::NotSupported);
        }
        if addr.is_some() {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let link = {
            let state = self.state.lock();
            let SocketState::BluetoothConn { sco_link, .. } = &*state else {
                return SocketOpResult::Err(SockError::InvalidArg);
            };
            let Some(link) = *sco_link else {
                return SocketOpResult::Err(SockError::NotConnected);
            };
            link
        };
        match narf_filesystem::bluetooth::bt_send_sco(link.dev, link.handle, buf) {
            Ok(n) => SocketOpResult::Ok(n as u64),
            Err(narf_filesystem::bluetooth::BtSendError::TooBig) => {
                SocketOpResult::Err(SockError::InvalidArg)
            }
            Err(narf_filesystem::bluetooth::BtSendError::Unsupported) => {
                SocketOpResult::Err(SockError::NotSupported)
            }
            Err(narf_filesystem::bluetooth::BtSendError::Busy)
            | Err(narf_filesystem::bluetooth::BtSendError::NoCredits) => {
                SocketOpResult::Err(SockError::WouldBlock)
            }
            Err(narf_filesystem::bluetooth::BtSendError::NoPump)
            | Err(narf_filesystem::bluetooth::BtSendError::NoChannel) => {
                SocketOpResult::Err(SockError::NotConnected)
            }
            Err(narf_filesystem::bluetooth::BtSendError::WrongService) => {
                SocketOpResult::Err(SockError::InvalidArg)
            }
        }
    }

    /// Recv one SCO frame (issue #814). SEQPACKET: one frame per
    /// recv; a short buffer truncates with ReceivedTruncated.
    /// MSG_PEEK does not consume. Empty → EAGAIN; no link →
    /// ENOTCONN. The peer is the connected peer (Linux reports no
    /// peer on SCO recv — NARF divergence, documented).
    fn bt_recv_sco(self: &TcbArc<Self>, buf: &mut [u8], flags: u32) -> SocketOpResult {
        let mut state = self.state.lock();
        let SocketState::BluetoothConn { sco_link, rx, .. } = &mut *state else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        let Some(link) = *sco_link else {
            return SocketOpResult::Err(SockError::NotConnected);
        };
        // Take the next once the local queue is empty, as `bt_recv` does (the
        // drain does no transport I/O, so holding the state lock across
        // it is fine).
        if rx.is_empty() {
            let Some(frames) = narf_filesystem::bluetooth::bt_drain_sco(link.dev, link.handle)
            else {
                // The pump dropped the link (its ACL died) without the
                // socket knowing — the socket-side link is stale.
                *sco_link = None;
                return SocketOpResult::Err(SockError::NotConnected);
            };
            rx.extend(frames);
        }
        let Some(frame) = rx.front().cloned() else {
            return SocketOpResult::Err(SockError::WouldBlock);
        };
        let take = buf.len().min(frame.len());
        buf[..take].copy_from_slice(&frame[..take]);
        if flags & MSG_PEEK == 0 {
            rx.pop_front();
        }
        let peer = Some(SockAddr {
            family: AF_BLUETOOTH,
            body: link.peer.to_vec(),
        });
        if take < frame.len() {
            SocketOpResult::ReceivedTruncated {
                copied: take,
                full_len: frame.len(),
                peer,
            }
        } else {
            SocketOpResult::Received { n: take, peer }
        }
    }

    /// `getpeername` on a connected SCO socket (issue #814). No
    /// link → ENOTCONN.
    fn bt_sco_getpeername(self: &TcbArc<Self>) -> SocketOpResult {
        let state = self.state.lock();
        let SocketState::BluetoothConn { sco_link, .. } = &*state else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        let Some(link) = *sco_link else {
            return SocketOpResult::Err(SockError::NotConnected);
        };
        SocketOpResult::Addr(SockAddr {
            family: AF_BLUETOOTH,
            body: link.peer.to_vec(),
        })
    }

    /// Channel-event wake sink (issue #814). The pump publishes
    /// whenever a peer opens a socket-claimable channel or stages
    /// data on one; this bare readiness-generation bump wakes
    /// parked poll/accept waiters, which re-run their readiness
    /// scan (peeking the pump) on wake. Installed once per
    /// AF_BLUETOOTH socket creation.
    fn wake_bt_channel_event() {
        narf_net::readiness::notify(0);
    }

    /// `AF_NETLINK` / `NETLINK_ROUTE` (rtnetlink) dispatcher. A `send` of an
    /// RTM_GET* dump request begins with the listing
    /// (`narf_net::netlink_route::dump_of`), which goes on as it is read, any
    /// other queues its replies, and readiness tells a caller parked in poll/epoll.
    /// `recv` dequeues one queued datagram per call with a kernel `sockaddr_nl`
    /// peer (pid 0); an empty queue → WouldBlock (EAGAIN). Callers that
    /// send-then-recv on the same fd (sd-netlink, libnl) get their dump back.
    fn dispatch_netlink_route(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            // bind(sockaddr_nl{family=16, pid, groups}).
            SocketOp::Bind { addr } => self.bind_netlink(&addr),
            SocketOp::Connect { addr } => self.connect_netlink(&addr),
            SocketOp::Send { buf, addr, .. } => {
                if let Some(result) = self.send_netlink_user(buf, addr.as_ref(), None) {
                    return result;
                }
                let dest_portid = self.ensure_netlink_portid();
                let sent = buf.len() as u64;
                // `IFLA_XDP_FD` names a program fd of this task.
                narf_net::bypass::xdp_dev::install_prog_fd_resolver(
                    crate::handlers::xdp_prog_fd_resolver,
                );
                let admin = self.netlink_admin.lock().clone();
                let task = netlink_queue::CurrentTask::new(self);
                for (request, answer) in netlink_queue::requests(buf, dest_portid, false) {
                    let options = narf_net::netlink_route::ReplyOptions {
                        ext_ack: self.netlink_ext_ack.load(Ordering::Acquire),
                        cap_ack: self.netlink_cap_ack.load(Ordering::Acquire),
                        strict_check: self.netlink_strict_check.load(Ordering::Acquire),
                        net_admin: self.netlink_net_admin(),
                        nets: Some(&**self),
                        portid: dest_portid,
                        room: Some(self.options.lock().rcvbuf as usize),
                    };
                    if answer.is_none() {
                        let ns = self.net_ns_id();
                        if let Some(dump) = narf_net::netlink_route::dump_of(ns, request, options) {
                            self.start_netlink_dump(request, dump, &task);
                            continue;
                        }
                    }
                    // Replies and the multicasts of the mutations that
                    // succeeded, link messages built from the devices
                    // themselves.
                    let (mut msgs, notifications) = match answer {
                        Some(answer) => (answer, Vec::new()),
                        None => narf_net::netlink_route::build_replies_and_notifications_in(
                            self.net_ns_id(),
                            request,
                            admin.as_ref(),
                            options,
                        )
                        .unwrap_or_default(),
                    };
                    Self::stamp_netlink_reply_portid(&mut msgs, dest_portid);
                    if let Err(error) = self.queue_netlink_replies(&msgs) {
                        return SocketOpResult::Err(error);
                    }
                    for (group, message) in notifications {
                        // It is among the replies already.
                        let is_echoed =
                            narf_net::netlink_route::is_echoed(request, &message, dest_portid);
                        let except = if is_echoed { dest_portid } else { 0 };
                        let ns = self.net_ns_id();
                        Self::broadcast_netlink_route_except(ns, group, &message, except);
                    }
                }
                narf_net::readiness::notify(0);
                SocketOpResult::Ok(sent)
            }
            SocketOp::Recv { buf, flags } => self.recv_netlink_kernel(buf, flags),
            SocketOp::Shutdown { how: _ } => SocketOpResult::Ok(0),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    fn broadcast_netlink_generic(net_ns_id: u64, group: u32, message: &[u8]) {
        // The readers are system calls, the publisher may be in any domain.
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        let targets = live_sockets(&NETLINK_SOCKETS);
        for socket in targets {
            if socket.protocol != NETLINK_GENERIC
                || !socket.netlink_memberships.lock().contains(&group)
            {
                continue;
            }
            if let Some(origin) = socket.hear_namespace(net_ns_id, group) {
                socket.queue_netlink_multicast(origin, message);
            }
        }
        narf_net::readiness::notify(0);
    }

    /// `netlink_unicast` of a kernel generic-netlink message to the socket
    /// bound to `portid` in `net_ns_id` (`nlmsg_pid` 0: kernel origin; no
    /// group). `false` when no such socket exists or its queue is full
    /// (`netlink_unicast` → -ECONNREFUSED / the dropped skb).
    fn unicast_netlink_generic(net_ns_id: u64, portid: u32, message: &[u8]) -> bool {
        // The readers are system calls, the publisher may be in any domain.
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        let target = netlink_port::netlink_sockets().into_iter().find(|socket| {
            socket.protocol == NETLINK_GENERIC
                && socket.net_ns_id() == net_ns_id
                && socket.netlink_portid.load(Ordering::Acquire) == portid
        });
        let Some(socket) = target else {
            return false;
        };
        let queued = socket.queue_netlink_message(0, message);
        if queued {
            narf_net::readiness::notify(0);
        }
        queued
    }

    fn dispatch_netlink_generic(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => self.bind_netlink(&addr),
            SocketOp::Connect { addr } => self.connect_netlink(&addr),
            SocketOp::Send { buf, addr, .. } => {
                if let Some(result) = self.send_netlink_user(buf, addr.as_ref(), None) {
                    return result;
                }
                let dest_portid = self.ensure_netlink_portid();
                narf_net::netlink_generic::install_event_sink(Self::broadcast_netlink_generic);
                narf_net::netlink_generic::install_unicast_sink(Self::unicast_netlink_generic);
                let admin = self.netlink_admin.lock().clone();
                let endpoint: Arc<dyn narf_net::netlink_generic::DeferredReplySink> =
                    Arc::new(GenericReplyEndpoint::capture(self, dest_portid));
                let task = netlink_queue::CurrentTask::new(self);
                for (request, answer) in netlink_queue::requests(buf, dest_portid, false) {
                    let answer = match answer {
                        Some(answer) => narf_net::netlink_dump::Answer::Messages(answer),
                        None => narf_net::netlink_generic::answer(
                            request,
                            narf_net::netlink_generic::ReplyOptions {
                                ext_ack: self.netlink_ext_ack.load(Ordering::Acquire),
                                cap_ack: self.netlink_cap_ack.load(Ordering::Acquire),
                            },
                            narf_net::netlink_generic::RequestContext {
                                net_ns_id: self.net_ns_id(),
                                admin: admin.as_ref(),
                                init_net_admin: self.netlink_init_net_admin(),
                                net_admin: self.netlink_net_admin(),
                                init_sys_admin: self.netlink_init_sys_admin(),
                                // Derived per op by the generic-netlink layer.
                                capable: false,
                                portid: dest_portid,
                                ack_cookie: None,
                            },
                            &endpoint,
                        )
                        .unwrap_or(narf_net::netlink_dump::Answer::Messages(Vec::new())),
                    };
                    if let Err(error) = self.queue_netlink_answer(request, answer, &task) {
                        return SocketOpResult::Err(error);
                    }
                }
                narf_net::readiness::notify(0);
                SocketOpResult::Ok(buf.len() as u64)
            }
            SocketOp::Recv { buf, flags } => self.recv_netlink_kernel(buf, flags),
            SocketOp::Shutdown { how: _ } => SocketOpResult::Ok(0),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    fn dispatch_netlink_sock_diag(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        use narf_net::netlink_dump::Answer;
        match op {
            SocketOp::Bind { addr } => self.bind_netlink(&addr),
            SocketOp::Connect { addr } => self.connect_netlink(&addr),
            SocketOp::Send { buf, addr, .. } => {
                if let Some(result) = self.send_netlink_user(buf, addr.as_ref(), None) {
                    return result;
                }
                let dest_portid = self.ensure_netlink_portid();
                // `tcp_diag_get_aux` reports ULP info to `net_admin` only.
                let net_admin = self.opener_net_admin.load(Ordering::Acquire);
                let user = narf_net::netlink_diag::UserSockets {
                    udp: udp_diag::sockets_from,
                    tcp: tcp_diag::sockets_from,
                    tcp_traits: tcp_diag::traits,
                    tcp_identity: crate::handlers::tcb_socket,
                    tcp_ulp_info: if net_admin {
                        ktls::diag_ulp_info
                    } else {
                        |_| None
                    },
                    describe: diag_attributes::describe,
                    net_admin,
                };
                let task = netlink_queue::CurrentTask::new(self);
                for (request, answer) in netlink_queue::requests(buf, dest_portid, false) {
                    let answer = answer.map_or_else(
                        || {
                            narf_net::netlink_diag::answer(self.net_ns_id(), request, user)
                                .unwrap_or(Answer::Messages(Vec::new()))
                        },
                        Answer::Messages,
                    );
                    if let Err(error) = self.queue_netlink_answer(request, answer, &task) {
                        return SocketOpResult::Err(error);
                    }
                }
                narf_net::readiness::notify(0);
                SocketOpResult::Ok(buf.len() as u64)
            }
            SocketOp::Recv { buf, flags } => self.recv_netlink_kernel(buf, flags),
            SocketOp::Shutdown { how: _ } => SocketOpResult::Ok(0),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    fn dispatch_netlink_netfilter(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        use narf_net::netlink_netfilter::{self, Answer, Sender};
        match op {
            SocketOp::Bind { addr } => self.bind_netlink(&addr),
            SocketOp::Connect { addr } => self.connect_netlink(&addr),
            SocketOp::Send { buf, addr, .. } => {
                if let Some(result) = self.send_netlink_user(buf, addr.as_ref(), None) {
                    return result;
                }
                let dest_portid = self.ensure_netlink_portid();
                // `nfnetlink_rcv`: listings too need CAP_NET_ADMIN over the
                // socket's network namespace, of its opener and of the
                // sender.
                let ns = self.net_ns_id();
                let delegated = self.netfilter_admin.lock().clone();
                let admin = delegated.or_else(|| {
                    self.netlink_net_admin()
                        .then(|| narf_net::netfilter::NetfilterAdminHandle::for_request(ns))
                });
                let task = netlink_queue::CurrentTask::new(self);
                // It looks at every message itself, since that comes first.
                for (request, _) in netlink_queue::requests(buf, dest_portid, true) {
                    if task.rest() {
                        break;
                    }
                    let answer = netlink_netfilter::answer(ns, request, admin.as_ref(), &task);
                    let (mut replies, refused) = match answer {
                        Answer::Messages(replies) => (replies, false),
                        Answer::Refused(replies) => (replies, true),
                        Answer::Dump(dump) => {
                            self.start_netlink_dump(request, dump, &task);
                            continue;
                        }
                    };
                    if self.netlink_cap_ack.load(Ordering::Acquire) {
                        netlink_queue::cap_errors(&mut replies);
                    }
                    Self::stamp_netlink_reply_portid(&mut replies, dest_portid);
                    if let Err(error) = self.queue_netlink_replies(&replies) {
                        return SocketOpResult::Err(error);
                    }
                    if refused {
                        break;
                    }
                }
                narf_net::readiness::notify(0);
                SocketOpResult::Ok(buf.len() as u64)
            }
            SocketOp::Recv { buf, flags } => self.recv_netlink_kernel(buf, flags),
            SocketOp::Shutdown { how: _ } => SocketOpResult::Ok(0),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    fn dispatch_netlink_audit(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => self.bind_netlink(&addr),
            SocketOp::Connect { addr } => self.connect_netlink(&addr),
            SocketOp::Send { buf, addr, .. } => {
                if let Some(result) = self.send_netlink_user(buf, addr.as_ref(), None) {
                    return result;
                }
                let dest_portid = self.ensure_netlink_portid();
                // `audit_receive` looks at every message itself.
                for (request, _) in netlink_queue::requests(buf, dest_portid, false) {
                    let mut replies =
                        narf_net::netlink_audit::build_replies(request).unwrap_or_default();
                    Self::stamp_netlink_reply_portid(&mut replies, dest_portid);
                    if let Err(error) = self.queue_netlink_replies(&replies) {
                        return SocketOpResult::Err(error);
                    }
                }
                narf_net::readiness::notify(0);
                SocketOpResult::Ok(buf.len() as u64)
            }
            SocketOp::Recv { buf, flags } => self.recv_netlink_kernel(buf, flags),
            SocketOp::Shutdown { how: _ } => SocketOpResult::Ok(0),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// `AF_NETLINK` / `NETLINK_CRYPTO` dispatcher: each datagram is handed
    /// to `narf_net::netlink_crypto`, which reads and changes the crypto
    /// registry; the replies queue here, one message per datagram, but for a
    /// dump.
    fn dispatch_netlink_crypto(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        use narf_net::netlink_dump::Answer;
        match op {
            SocketOp::Bind { addr } => self.bind_netlink(&addr),
            SocketOp::Connect { addr } => self.connect_netlink(&addr),
            SocketOp::Send { buf, addr, .. } => {
                if let Some(result) = self.send_netlink_user(buf, addr.as_ref(), None) {
                    return result;
                }
                let dest_portid = self.ensure_netlink_portid();
                let ctx = narf_net::netlink_crypto::RequestContext {
                    admin: self.netlink_init_net_admin(),
                    cap_ack: self.netlink_cap_ack.load(Ordering::Acquire),
                };
                // Registry work (self-tests on a template instantiation
                // included) runs before the state lock is taken.
                let task = netlink_queue::CurrentTask::new(self);
                for (request, answer) in netlink_queue::requests(buf, dest_portid, false) {
                    let answer = answer.map_or_else(
                        || narf_net::netlink_crypto::answer(request, ctx),
                        Answer::Messages,
                    );
                    if let Err(error) = self.queue_netlink_answer(request, answer, &task) {
                        return SocketOpResult::Err(error);
                    }
                }
                narf_net::readiness::notify(0);
                SocketOpResult::Ok(buf.len() as u64)
            }
            SocketOp::Recv { buf, flags } => self.recv_netlink_kernel(buf, flags),
            SocketOp::Shutdown { how: _ } => SocketOpResult::Ok(0),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// `AF_NETLINK` / `NETLINK_KOBJECT_UEVENT` dispatcher. What a program sends
    /// goes to the listeners of its namespace; `recv` drains one
    /// uevent message from the ring per call (libudev reads one message per
    /// recv/recvmsg). Empty ring → WouldBlock so the caller blocks or gets
    /// EAGAIN, exactly like a quiet hardware monitor.
    fn dispatch_netlink(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            // bind(sockaddr_nl{family=16, pid, groups}).
            SocketOp::Bind { addr } => self.bind_netlink(&addr),
            SocketOp::Connect { addr } => self.connect_netlink(&addr),
            SocketOp::Send { buf, addr, .. } => {
                if let Some(result) = self.send_netlink_user(buf, addr.as_ref(), None) {
                    return result;
                }
                let cred = crate::handlers::current_scm_ucred();
                self.uevent_net_rcv(buf, cred, addr.is_some());
                SocketOpResult::Ok(buf.len() as u64)
            }
            SocketOp::Recv { buf, flags } => {
                // Kernel multicast reaches group-1 members only. A socket
                // that never bound, or bound with nl_groups=0 (udev's
                // MONITOR_GROUP_NONE worker monitor), is not on `mc_list`
                // and sees an empty queue — EAGAIN, not somebody else's
                // coldplug replay.
                if !self.netlink_uevent_subscribed.load(Ordering::Acquire) {
                    return SocketOpResult::Err(SockError::WouldBlock);
                }
                // `netlink_overrun` (net/netlink/af_netlink.c:350) reports the
                // drop BEFORE any further data: the error is socket state, not
                // a queue entry, and Linux's recvmsg consumes `sk_err` ahead of
                // dequeuing. Report it here for the same reason — a reader that
                // received events first would treat the batch as contiguous and
                // never re-enumerate.
                //
                // Taken even when the socket opted out, so the latch cannot
                // accumulate and fire at some unrelated later recv; Linux
                // likewise never sets the bit for such a socket.
                let overrun = {
                    let mut g = self.state.lock();
                    match &mut *g {
                        SocketState::NetlinkUevent { reader } => reader.take_overrun(),
                        _ => return SocketOpResult::Err(SockError::InvalidArg),
                    }
                };
                if overrun && !self.netlink_no_enobufs.load(Ordering::Acquire) {
                    return SocketOpResult::Err(SockError::NoBufs);
                }
                let ev = {
                    let mut g = self.state.lock();
                    match &mut *g {
                        SocketState::NetlinkUevent { reader } => {
                            if flags & MSG_PEEK != 0 {
                                reader.peek_heard(1).into_iter().next()
                            } else {
                                reader.drain_heard(1).into_iter().next()
                            }
                        }
                        _ => return SocketOpResult::Err(SockError::InvalidArg),
                    }
                };
                match ev {
                    Some((env, nsid)) => {
                        // Boot-bringup diagnostic: WHO consumes each coldplug
                        // uevent. "udevd was never handed the DRM add" and
                        // "udevd read it and wrote no database" are the two
                        // halves of the udev seat failure and are otherwise
                        // indistinguishable — udevd's own log is unavailable
                        // when journald has not started. Bounded by a hard
                        // line budget so it can never become the stall it is
                        // meant to explain.
                        #[cfg(feature = "unix-latency-trace")]
                        {
                            use core::fmt::Write as _;
                            static SHOWN: core::sync::atomic::AtomicU32 =
                                core::sync::atomic::AtomicU32::new(0);
                            // Generous: a 64-line budget was spent almost
                            // entirely by PID 1's own monitor before udevd
                            // started, which made udevd look like it read two
                            // events and stopped. A capped probe going quiet
                            // is indistinguishable from the thing it watches
                            // going quiet.
                            const BUDGET: u32 = 4000;
                            if SHOWN.fetch_add(1, Ordering::Relaxed) < BUDGET {
                                let task = crate::handlers::current_task_id();
                                let comm = crate::handlers::proc_comm_of_task(task)
                                    .unwrap_or_else(|| alloc::string::String::from("?"));
                                let _ = writeln!(
                                    narf_console::Writer,
                                    "  uevent-rx: sock={:x} tid={} comm={} seq={} {}@{}",
                                    Arc::as_ptr(self) as *const () as usize & 0xffffff,
                                    task,
                                    comm,
                                    env.seqnum,
                                    env.action.as_str(),
                                    env.devpath
                                );
                            }
                        }
                        self.record_kernel_netlink_group(1);
                        self.record_uevent_sender(&env);
                        self.record_netlink_nsid(nsid);
                        // Kernel netlink uevent wire format (NUL-separated,
                        // `action@devpath` header) so libudev/udevd parse it.
                        let bytes = env.to_netlink_bytes();
                        let n = core::cmp::min(buf.len(), bytes.len());
                        buf[..n].copy_from_slice(&bytes[..n]);
                        // Sender is the kernel: sockaddr_nl{family=AF_NETLINK,
                        // pid=0, groups=1}. libudev rejects monitor messages
                        // whose source pid != 0, so we must report it.
                        let peer = SockAddr {
                            family: AF_NETLINK,
                            body: kernel_nl_sockaddr_body(),
                        };
                        if n < bytes.len() {
                            SocketOpResult::ReceivedTruncated {
                                copied: n,
                                full_len: bytes.len(),
                                peer: Some(peer),
                            }
                        } else {
                            SocketOpResult::Received {
                                n,
                                peer: Some(peer),
                            }
                        }
                    }
                    None => SocketOpResult::Err(SockError::WouldBlock),
                }
            }
            SocketOp::Shutdown { how: _ } => SocketOpResult::Ok(0),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// User-to-user transport for an AF_NETLINK protocol with no registered
    /// kernel endpoint. Binding and port-ID delivery remain available, while
    /// a request addressed to port ID zero reports `ECONNREFUSED` instead of
    /// silently discarding control-plane data.
    fn dispatch_netlink_sink(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => self.bind_netlink(&addr),
            SocketOp::Connect { addr } => self.connect_netlink(&addr),
            SocketOp::Send { buf, addr, .. } => {
                if let Some(result) = self.send_netlink_user(buf, addr.as_ref(), None) {
                    return result;
                }
                self.ensure_netlink_portid();
                SocketOpResult::Err(SockError::ConnectionRefused)
            }
            SocketOp::Recv { .. } => SocketOpResult::Err(SockError::WouldBlock),
            SocketOp::Shutdown { how: _ } => SocketOpResult::Ok(0),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// AF_BYPASS / AF_XDP-equivalent dispatcher. Routes the small
    /// BSD-shaped surface (bind / recv / shutdown) into
    /// `crate::xdp_socket`; the bulk of the API is exposed via
    /// `setsockopt(SOL_XDP, …)` which `handle_setsockopt` routes.
    fn dispatch_bypass(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        let state_arc = {
            let g = self.state.lock();
            match &*g {
                SocketState::Bypass { state } => state.clone(),
                _ => return SocketOpResult::Err(SockError::InvalidArg),
            }
        };
        match op {
            SocketOp::Bind { addr } => {
                if addr.family != AF_BYPASS && addr.family != AF_XDP {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                let net_ns_id = self.net_ns_id();
                let parsed = match crate::xdp_socket::parse_sockaddr_xdp(net_ns_id, &addr.body) {
                    Ok(p) => p,
                    Err(crate::xdp_socket::XdpOpError::NoDevice) => {
                        return SocketOpResult::Err(SockError::NoDevice)
                    }
                    Err(_) => return SocketOpResult::Err(SockError::InvalidArg),
                };
                if parsed.flags & 4 != 0 && !self.task_net_admin(crate::handlers::current_task_id())
                {
                    return SocketOpResult::Err(SockError::PermDenied);
                }
                match crate::xdp_socket::handle_bind(&state_arc, net_ns_id, &parsed) {
                    Ok(()) => SocketOpResult::Ok(0),
                    Err(crate::xdp_socket::XdpOpError::NoDevice) => {
                        SocketOpResult::Err(SockError::NoDevice)
                    }
                    Err(_) => SocketOpResult::Err(SockError::InvalidArg),
                }
            }
            SocketOp::Send { .. } => match crate::xdp_socket::kick_tx(&state_arc) {
                Ok(()) => SocketOpResult::Ok(0),
                Err(_) => SocketOpResult::Err(SockError::InvalidArg),
            },
            SocketOp::Recv { buf, flags: _ } => match crate::xdp_socket::try_recv(&state_arc) {
                Ok(Some((_slot, bytes))) => {
                    let n = core::cmp::min(buf.len(), bytes.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
                    SocketOpResult::Received { n, peer: None }
                }
                Ok(None) => SocketOpResult::Err(SockError::WouldBlock),
                Err(_) => SocketOpResult::Err(SockError::InvalidArg),
            },
            SocketOp::Shutdown { how: _ } => {
                crate::xdp_socket::close(&state_arc);
                SocketOpResult::Ok(0)
            }
            // Listen/accept/connect via BSD shape intentionally
            // don't apply to AF_BYPASS / AF_XDP.
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// `setsockopt` dispatcher. `value` is the in-kernel
    /// representation: 4-byte native-endian int for integer
    /// options, raw bytes for string options.
    fn handle_setsockopt(&self, level: u32, name: u32, value: &[u8]) -> SocketOpResult {
        if level == crate::xdp_socket::SOL_XDP {
            let state = match &*self.state.lock() {
                SocketState::Bypass { state } => state.clone(),
                _ => return SocketOpResult::Err(SockError::NoProtoOpt),
            };
            let owner = self
                .self_weak
                .upgrade()
                .map(|s| s as TcbArc<dyn narf_filesystem::FileOps>);
            let result = match name {
                crate::xdp_socket::XDP_UMEM_REG => crate::xdp_socket::parse_xdp_umem_reg(value)
                    .ok_or(crate::xdp_socket::XdpOpError::InvalidArg)
                    .and_then(|r| crate::xdp_socket::handle_umem_reg_with_owner(&state, &r, owner)),
                crate::xdp_socket::XDP_RX_RING
                | crate::xdp_socket::XDP_TX_RING
                | crate::xdp_socket::XDP_UMEM_FILL_RING
                | crate::xdp_socket::XDP_UMEM_COMPLETION_RING => {
                    if value.len() != 4 {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    }
                    let entries = u32::from_ne_bytes(value.try_into().unwrap());
                    if entries == 0
                        || entries > narf_net::bypass::xdp::XDP_RING_N as u32
                        || !entries.is_power_of_two()
                    {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    }
                    crate::xdp_socket::handle_ring_setup_named(&state, name, entries)
                }
                _ => return SocketOpResult::Err(SockError::NoProtoOpt),
            };
            return match result {
                Ok(()) => SocketOpResult::Ok(0),
                Err(crate::xdp_socket::XdpOpError::Fault) => {
                    SocketOpResult::Err(SockError::Stack(errno::EFAULT as i32))
                }
                Err(crate::xdp_socket::XdpOpError::NoMemory) => {
                    SocketOpResult::Err(SockError::NoMemory)
                }
                Err(crate::xdp_socket::XdpOpError::LockLimit) => {
                    SocketOpResult::Err(SockError::NoBufs)
                }
                Err(_) => SocketOpResult::Err(SockError::InvalidArg),
            };
        }
        // Linux `do_sock_setsockopt`: a non-SOL_SOCKET level on a family whose
        // proto_ops has no `setsockopt` (AF_UNIX) is -EOPNOTSUPP.
        if self.domain == AF_UNIX && level != SOL_SOCKET {
            return SocketOpResult::Err(SockError::NotSupported);
        }
        // `netlink_setsockopt`: `if (level != SOL_NETLINK) return -ENOPROTOOPT;`
        if self.domain == AF_NETLINK && level != SOL_SOCKET && level != SOL_NETLINK {
            return SocketOpResult::Err(SockError::NoProtoOpt);
        }
        // `inet_setsockopt`: only a TCP socket dispatches IPPROTO_TCP to
        // `do_tcp_setsockopt`; UDP/raw pass the foreign level to IP, whose
        // default is ENOPROTOOPT.
        if level == IPPROTO_TCP && self.kind != SOCK_STREAM {
            return SocketOpResult::Err(SockError::NoProtoOpt);
        }
        // `TCP_ULP "espintcp"` (`socket/ulp.rs`).
        if let Some(r) = self.ulp_setsockopt(level, name, value) {
            return r;
        }
        // `TCP_ULP "tls"` and the `SOL_TLS` options (kernel TLS).
        if let Some(r) = self.ktls_setsockopt(level, name, value) {
            return r;
        }
        if level == IPPROTO_TCP && name == TCP_ULP {
            return SocketOpResult::Err(SockError::NoEntry);
        }
        if level == SOL_TLS {
            return SocketOpResult::Err(SockError::NoProtoOpt);
        }
        // `sk_setsockopt`: every SOL_SOCKET option but SO_BINDTODEVICE (whose
        // zero-length form unbinds) starts with
        // `if (optlen < sizeof(int)) return -EINVAL;`.
        if level == SOL_SOCKET && name != SO_BINDTODEVICE && value.len() < 4 {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        if let Some(r) = self.sockopt_set_ext(level, name, value) {
            if matches!(r, SocketOpResult::Ok(_)) {
                self.ip_option_was_set(level);
            }
            return r;
        }
        // Only `netlink_setsockopt` knows this level (`ip_setsockopt`: -ENOPROTOOPT).
        if level == SOL_NETLINK && self.domain != AF_NETLINK {
            return SocketOpResult::Err(SockError::NoProtoOpt);
        }
        if level == SOL_NETLINK {
            // `netlink_setsockopt` reads the int only when
            // `optlen >= sizeof(int)`; a shorter value is treated as 0.
            let value = read_u32(value).unwrap_or(0);
            let flag = value != 0;
            match name {
                NETLINK_ADD_MEMBERSHIP | NETLINK_DROP_MEMBERSHIP => {
                    if !self.netlink_groups_allowed(false) {
                        return SocketOpResult::Err(SockError::PermDenied);
                    }
                    // "if (!val || val - 1 >= nlk->ngroups) return -EINVAL;"
                    if value == 0 || value > self.netlink_realloc_groups() {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    }
                    // `nlk->netlink_bind`: what the protocol itself asks.
                    if name == NETLINK_ADD_MEMBERSHIP && !self.netlink_groups_allowed(true) {
                        return SocketOpResult::Err(SockError::PermDenied);
                    }
                    if name == NETLINK_ADD_MEMBERSHIP {
                        self.netlink_memberships.lock().insert(value);
                    } else {
                        self.netlink_memberships.lock().remove(&value);
                    }
                    if value == 1 {
                        self.subscribe_uevents(name == NETLINK_ADD_MEMBERSHIP);
                    }
                    if value <= 32 {
                        let bit = 1u32 << (value - 1);
                        if name == NETLINK_ADD_MEMBERSHIP {
                            self.netlink_groups.fetch_or(bit, Ordering::AcqRel);
                        } else {
                            self.netlink_groups.fetch_and(!bit, Ordering::AcqRel);
                        }
                    }
                }
                NETLINK_PKTINFO => self.netlink_pktinfo.store(flag, Ordering::Release),
                NETLINK_BROADCAST_ERROR => {
                    self.netlink_broadcast_error.store(flag, Ordering::Release)
                }
                NETLINK_NO_ENOBUFS => self.netlink_no_enobufs.store(flag, Ordering::Release),
                NETLINK_LISTEN_ALL_NSID => {
                    if !self.set_listen_all_nsid(flag) {
                        return SocketOpResult::Err(SockError::PermDenied);
                    }
                }
                NETLINK_CAP_ACK => self.netlink_cap_ack.store(flag, Ordering::Release),
                NETLINK_EXT_ACK => self.netlink_ext_ack.store(flag, Ordering::Release),
                NETLINK_GET_STRICT_CHK => self.netlink_strict_check.store(flag, Ordering::Release),
                // `netlink_setsockopt` default: -ENOPROTOOPT.
                _ => return SocketOpResult::Err(SockError::NoProtoOpt),
            }
            return SocketOpResult::Ok(0);
        }
        let result = self.store_sockopt(level, name, value);
        if !matches!(result, SocketOpResult::Ok(_)) {
            return result;
        }
        // Kernel TCB pushdown: when the socket is bound to a real
        // narf_net::tcp_stack TCB, forward TCP-layer options through
        // the kernel API so the negotiation actually takes effect on
        // the wire. This comes after the value is stored: see
        // `update_tcb`.
        if level == IPPROTO_TCP {
            self.update_tcb(|id, opts| {
                if name == TCP_CONGESTION {
                    let _ = narf_net::tcp_stack::setsockopt_str(
                        id,
                        narf_net::tcp_stack::TCP_CONGESTION,
                        &opts.tcp_congestion,
                    );
                } else {
                    let kid: Option<i32> = match name {
                        TCP_NODELAY => Some(narf_net::tcp_stack::TCP_NODELAY),
                        TCP_KEEPIDLE => Some(narf_net::tcp_stack::TCP_KEEPIDLE),
                        TCP_KEEPINTVL => Some(narf_net::tcp_stack::TCP_KEEPINTVL),
                        TCP_KEEPCNT => Some(narf_net::tcp_stack::TCP_KEEPCNT),
                        TCP_USER_TIMEOUT => Some(narf_net::tcp_stack::TCP_USER_TIMEOUT),
                        TCP_LINGER2 => Some(narf_net::tcp_stack::TCP_LINGER2),
                        TCP_MAXSEG => Some(narf_net::tcp_stack::TCP_MAXSEG),
                        TCP_CORK => Some(narf_net::tcp_stack::TCP_CORK),
                        TCP_QUICKACK => Some(narf_net::tcp_stack::TCP_QUICKACK),
                        TCP_SYNCNT => Some(narf_net::tcp_stack::TCP_SYNCNT),
                        TCP_RTO_MAX_MS => Some(narf_net::tcp_stack::TCP_RTO_MAX_MS),
                        TCP_RTO_MIN_US => Some(narf_net::tcp_stack::TCP_RTO_MIN_US),
                        TCP_DEFER_ACCEPT => Some(narf_net::tcp_stack::TCP_DEFER_ACCEPT),
                        TCP_WINDOW_CLAMP => Some(narf_net::tcp_stack::TCP_WINDOW_CLAMP),
                        TCP_THIN_LINEAR_TIMEOUTS => {
                            Some(narf_net::tcp_stack::TCP_THIN_LINEAR_TIMEOUTS)
                        }
                        TCP_THIN_DUPACK => Some(narf_net::tcp_stack::TCP_THIN_DUPACK),
                        TCP_NOTSENT_LOWAT => Some(narf_net::tcp_stack::TCP_NOTSENT_LOWAT),
                        _ => None,
                    };
                    if let Some(opt) = kid {
                        let stored = tcb_int_options(opts)
                            .into_iter()
                            .find_map(|(o, v)| (o == opt).then_some(v));
                        // One that `options` does not keep goes as it came.
                        let value = stored.or_else(|| read_u32(value).ok().map(|v| v as i32));
                        if let Some(value) = value {
                            let _ = narf_net::tcp_stack::setsockopt_int(id, opt, value);
                        }
                    }
                }
            });
        }
        if level == IPPROTO_TCP && matches!(name, TCP_NODELAY | TCP_CORK) {
            // `__tcp_sock_set_nodelay`, `__tcp_sock_set_cork`: what waited goes now.
            if let Some(id) = self.kernel_tcb_id() {
                narf_net::tcp_stack::push_pending(id);
            }
        }
        self.ip_option_was_set(level);
        if level == SOL_SOCKET && name == SO_KEEPALIVE {
            self.update_tcb(|id, opts| {
                let _ = narf_net::tcp_stack::setsockopt_int(
                    id,
                    narf_net::tcp_stack::TCP_KEEPALIVE,
                    i32::from(opts.keepalive),
                );
            });
        }
        result
    }

    /// Check an option of the levels that [`Self::handle_setsockopt`] leaves,
    /// and store it in `options`.
    fn store_sockopt(&self, level: u32, name: u32, value: &[u8]) -> SocketOpResult {
        if level == SOL_SOCKET && name == SO_ATTACH_FILTER {
            let program = match self.classic_program(value) {
                Ok(program) => program,
                Err(e) => return SocketOpResult::Err(e),
            };
            // `__sk_attach_prog`: a locked filter cannot be replaced.
            let mut o = self.options.lock();
            if o.ext.filter_locked {
                return SocketOpResult::Err(SockError::PermDenied);
            }
            if !self.optmem_has_room(&o, optmem::filter_size(program.insns().len())) {
                return SocketOpResult::Err(SockError::NoMemory);
            }
            o.classic_filter = Some(Arc::new(program));
            o.bpf_filter = None;
            return SocketOpResult::Ok(0);
        }
        if level == SOL_SOCKET && name == SO_ATTACH_BPF {
            // `sk_setsockopt`: an option value shorter than an int is
            // -EINVAL, and `SO_ATTACH_BPF` takes exactly a u32 fd.
            if value.len() != 4 {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            // `sk_attach_bpf` → `__get_bpf`: a locked filter is -EPERM
            // before the fd is looked at.
            if self.options.lock().ext.filter_locked {
                return SocketOpResult::Err(SockError::PermDenied);
            }
            let fd = u32::from_ne_bytes([value[0], value[1], value[2], value[3]]);
            let prog = match bpf_prog_get_type(fd, narf_bpf::prog::BPF_PROG_TYPE_SOCKET_FILTER) {
                Ok(prog) => prog,
                Err(e) => return SocketOpResult::Err(SockError::Stack(e)),
            };
            // `__sk_attach_prog`: the new filter replaces the old one, once
            // there is option memory for both (`sk_filter_charge`).
            let mut o = self.options.lock();
            if !self.optmem_has_room(&o, optmem::filter_size(prog.len())) {
                return SocketOpResult::Err(SockError::NoMemory);
            }
            o.bpf_filter = Some(prog);
            o.classic_filter = None;
            return SocketOpResult::Ok(0);
        }
        if level == IPPROTO_IPV6 && name == IPV6_V6ONLY && self.domain == AF_INET6 {
            return match read_u32(value) {
                Ok(v) => self.set_ipv6_v6only(v != 0),
                Err(e) => SocketOpResult::Err(e),
            };
        }
        let mut opts = self.options.lock();
        match (level, name) {
            (SOL_SOCKET, SO_REUSEADDR) => match read_u32(value) {
                Ok(v) => {
                    opts.reuseaddr = v != 0;
                    drop(opts);
                    self.update_bind();
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (SOL_SOCKET, SO_KEEPALIVE) => match read_u32(value) {
                Ok(v) => {
                    opts.keepalive = v != 0;
                    drop(opts);
                    self.keepalive_within_host();
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (SOL_SOCKET, SO_BROADCAST) => match read_u32(value) {
                Ok(v) => {
                    opts.broadcast = v != 0;
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (
                SOL_SOCKET,
                name @ (SO_TIMESTAMP_OLD | SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_OLD
                | SO_TIMESTAMPNS_NEW),
            ) => match read_u32(value) {
                Ok(v) => {
                    opts.timestamp_enabled = v != 0;
                    self.note_rx_tstamp_interest(v != 0);
                    opts.timestamp_ns =
                        v != 0 && matches!(name, SO_TIMESTAMPNS_OLD | SO_TIMESTAMPNS_NEW);
                    if v != 0 {
                        // `SOCK_TSTAMP_NEW`, which `SO_TIMESTAMPING_*` shares.
                        self.tstamp
                            .set_tstamp_new(matches!(name, SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_NEW));
                    }
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (SOL_SOCKET, SO_LINGER) => {
                if value.len() < 8 {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                let onoff = u32::from_ne_bytes([value[0], value[1], value[2], value[3]]);
                let linger = u32::from_ne_bytes([value[4], value[5], value[6], value[7]]);
                opts.linger_on = onoff != 0;
                opts.linger_sec = linger;
                SocketOpResult::Ok(0)
            }
            (SOL_SOCKET, SO_BINDTODEVICE) => {
                // `sock_setbindtodevice` (`net/core/sock.c:685`): the name
                // is truncated to IFNAMSIZ-1, an empty name (or zero
                // length) UNBINDS, and anything else must name a live
                // interface or the answer is -ENODEV. Linux never validates
                // the bytes as UTF-8 — a name that is not a device simply
                // fails the lookup — so a non-UTF-8 name is ENODEV here
                // too, not EINVAL.
                const IFNAMSIZ: usize = 16;
                let raw = &value[..value.len().min(IFNAMSIZ - 1)];
                let raw = &raw[..raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len())];
                let name = match core::str::from_utf8(raw) {
                    Ok(name) => name,
                    Err(_) => return SocketOpResult::Err(SockError::NoDevice),
                };

                // `sock_bindtoindex_locked` (`net/core/sock.c:648`):
                //
                //     ret = -EPERM;
                //     if (sk->sk_bound_dev_if &&
                //         !ns_capable(net->user_ns, CAP_NET_RAW))
                //             goto out;
                //
                // Note what that tests: the socket being ALREADY bound. The
                // first bind is unprivileged; re-binding or unbinding one
                // that is already pinned to a device is what needs
                // CAP_NET_RAW, so a sandboxed process cannot move a socket
                // off the interface it was handed.
                if opts.bindtodevice_index != 0
                    && !crate::handlers::task_capable(
                        crate::handlers::current_task_id(),
                        crate::handlers::CAP_NET_RAW,
                    )
                {
                    return SocketOpResult::Err(SockError::PermDenied);
                }

                if name.is_empty() {
                    opts.bindtodevice_index = 0;
                } else {
                    let Some(idx) = sockopt::ifindex_by_ifname(self.net_ns_id(), name) else {
                        return SocketOpResult::Err(SockError::NoDevice);
                    };
                    opts.bindtodevice_index = idx;
                }
                drop(opts);
                self.update_bound_device();
                SocketOpResult::Ok(0)
            }
            (SOL_SOCKET, SO_TYPE)
            | (SOL_SOCKET, SO_DOMAIN)
            | (SOL_SOCKET, SO_PROTOCOL)
            | (SOL_SOCKET, SO_ERROR) => SocketOpResult::Err(SockError::NoProtoOpt),
            (IPPROTO_TCP, TCP_NODELAY) => match read_u32(value) {
                Ok(v) => {
                    opts.tcp_nodelay = v != 0;
                    drop(opts);
                    if let Some(end) = self.end_within_host() {
                        end.set_nodelay(v != 0);
                    }
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            // `tcp_sock_set_keepidle_locked`: 1..=MAX_TCP_KEEPIDLE (32767).
            (IPPROTO_TCP, TCP_KEEPIDLE) => match read_u32(value) {
                Ok(v) if !(1..=32_767).contains(&(v as i32)) => {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
                Ok(v) => {
                    opts.tcp_keepidle = v;
                    drop(opts);
                    self.keepalive_within_host();
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            // `tcp_sock_set_keepintvl`: 1..=MAX_TCP_KEEPINTVL (32767).
            (IPPROTO_TCP, TCP_KEEPINTVL) => match read_u32(value) {
                Ok(v) if !(1..=32_767).contains(&(v as i32)) => {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
                Ok(v) => {
                    opts.tcp_keepintvl = v;
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            // `tcp_sock_set_keepcnt`: 1..=MAX_TCP_KEEPCNT (127).
            (IPPROTO_TCP, TCP_KEEPCNT) => match read_u32(value) {
                Ok(v) if !(1..=127).contains(&(v as i32)) => {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
                Ok(v) => {
                    opts.tcp_keepcnt = v;
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            // Linux `tcp_sock_set_syncnt`: 1..=MAX_TCP_SYNCNT (127).
            (IPPROTO_TCP, TCP_SYNCNT) => match read_u32(value) {
                Ok(v) if !(1..=127).contains(&(v as i32)) => {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
                Ok(v) => {
                    opts.tcp_syncnt = v;
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            // `do_tcp_setsockopt`: one second to `TCP_RTO_MAX_SEC`.
            (IPPROTO_TCP, TCP_RTO_MAX_MS) => match read_u32(value) {
                Ok(v) if !(1_000..=120_000).contains(&(v as i32)) => {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
                Ok(v) => {
                    opts.tcp_rto_max_ms = v;
                    drop(opts);
                    self.rto_max_within_host();
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            // `TCP_TIMEOUT_MIN` (two jiffies) to `TCP_RTO_MIN`.
            (IPPROTO_TCP, TCP_RTO_MIN_US) => match read_u32(value) {
                Ok(v) if !(2_000..=200_000).contains(&(v as i32)) => {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
                Ok(v) => {
                    opts.tcp_rto_min_us = v;
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            // Negative disables linger2; Linux clamps positive values above
            // TCP_FIN_TIMEOUT_MAX/HZ (120 seconds on the reference kernel).
            (IPPROTO_TCP, TCP_LINGER2) => match read_u32(value) {
                Ok(v) => {
                    let v = v as i32;
                    opts.tcp_linger2 = if v < 0 { -1 } else { v.min(120) };
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (IPPROTO_TCP, TCP_DEFER_ACCEPT) => match read_u32(value) {
                Ok(v) => {
                    // An `int`: a negative one switches it off.
                    let seconds = narf_net::tcp::defer::stored_seconds(v as i32);
                    opts.tcp_defer_accept = seconds as u32;
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (IPPROTO_TCP, TCP_WINDOW_CLAMP) => match read_u32(value) {
                Ok(0) => {
                    // `state` before `options`, and held until the value is
                    // stored.
                    drop(opts);
                    let state = self.state.lock();
                    let is_close = matches!(
                        &*state,
                        SocketState::Fresh
                            | SocketState::InetListener {
                                listening: false,
                                ..
                            }
                            | SocketState::Inet6Listener {
                                listening: false,
                                ..
                            }
                    );
                    if !is_close {
                        SocketOpResult::Err(SockError::InvalidArg)
                    } else {
                        self.options.lock().tcp_window_clamp = 0;
                        SocketOpResult::Ok(0)
                    }
                }
                Ok(v) => {
                    // Linux uses max(SOCK_MIN_RCVBUF / 2, val). Its standard
                    // 64-bit skb layout yields the user-visible floor 1152.
                    opts.tcp_window_clamp = v.max(1152);
                    drop(opts);
                    self.window_within_host(false);
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (IPPROTO_TCP, TCP_THIN_LINEAR_TIMEOUTS) => match read_u32(value) {
                Ok(v) if v <= 1 => {
                    opts.tcp_thin_linear_timeouts = v != 0;
                    SocketOpResult::Ok(0)
                }
                Ok(_) => SocketOpResult::Err(SockError::InvalidArg),
                Err(e) => SocketOpResult::Err(e),
            },
            (IPPROTO_TCP, TCP_THIN_DUPACK) => match read_u32(value) {
                Ok(v) if v <= 1 => SocketOpResult::Ok(0),
                Ok(_) => SocketOpResult::Err(SockError::InvalidArg),
                Err(e) => SocketOpResult::Err(e),
            },
            // `tcp_sock_set_user_timeout`: negative → EINVAL.
            (IPPROTO_TCP, TCP_USER_TIMEOUT) => match read_u32(value) {
                Ok(v) if (v as i32) < 0 => SocketOpResult::Err(SockError::InvalidArg),
                Ok(v) => {
                    opts.tcp_user_timeout = v;
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            // `tcp_sock_set_maxseg`: `val && (val < TCP_MIN_MSS (88) ||
            // val > MAX_TCP_WINDOW (32767))` → EINVAL; 0 restores the default.
            (IPPROTO_TCP, TCP_MAXSEG) => match read_u32(value) {
                Ok(v) => {
                    let v = v as i32;
                    if v != 0 && !(88..=32_767).contains(&v) {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    }
                    opts.tcp_maxseg = v as u32;
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (IPPROTO_TCP, TCP_CORK) => match read_u32(value) {
                Ok(v) => {
                    opts.tcp_cork = v != 0;
                    drop(opts);
                    if let Some(end) = self.end_within_host() {
                        end.set_cork(v != 0);
                    }
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (IPPROTO_TCP, TCP_QUICKACK) => match read_u32(value) {
                Ok(v) => {
                    opts.tcp_quickack = v != 0;
                    drop(opts);
                    if let Some((rx, tx)) = self.loopback_rings() {
                        if let Some(end) = &tx.writer {
                            end.set_quickack(v != 0, !rx.has_data());
                        }
                    }
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (IPPROTO_TCP, TCP_FASTOPEN_NO_COOKIE) => match read_u32(value) {
                Ok(v) if v <= 1 => {
                    drop(opts);
                    let state = self.state.lock();
                    let valid_state = matches!(
                        &*state,
                        SocketState::Fresh
                            | SocketState::InetListener { .. }
                            | SocketState::Inet6Listener { .. }
                    );
                    if !valid_state {
                        SocketOpResult::Err(SockError::InvalidArg)
                    } else {
                        self.options.lock().tcp_fastopen_no_cookie = v != 0;
                        SocketOpResult::Ok(0)
                    }
                }
                Ok(_) => SocketOpResult::Err(SockError::InvalidArg),
                Err(e) => SocketOpResult::Err(e),
            },
            (IPPROTO_TCP, TCP_NOTSENT_LOWAT) => match read_u32(value) {
                Ok(v) => {
                    opts.tcp_notsent_lowat = v;
                    SocketOpResult::Ok(0)
                }
                Err(e) => SocketOpResult::Err(e),
            },
            (IPPROTO_TCP, TCP_INQ) => match read_u32(value) {
                Ok(v) if v <= 1 => {
                    opts.tcp_inq = v != 0;
                    SocketOpResult::Ok(0)
                }
                Ok(_) => SocketOpResult::Err(SockError::InvalidArg),
                Err(e) => SocketOpResult::Err(e),
            },
            (IPPROTO_TCP, TCP_TX_DELAY) => match read_u32(value) {
                Ok(v) if v < (1 << 28) => {
                    opts.tcp_tx_delay = v;
                    SocketOpResult::Ok(0)
                }
                Ok(_) => SocketOpResult::Err(SockError::InvalidArg),
                Err(e) => SocketOpResult::Err(e),
            },
            // `tcp_set_congestion_control`: an algorithm that is not
            // registered (`tcp_ca_find_autoload` → NULL) is ENOENT.
            (IPPROTO_TCP, TCP_CONGESTION) => {
                let n = core::str::from_utf8(value)
                    .unwrap_or("")
                    .split('\0')
                    .next()
                    .unwrap_or("");
                drop(opts);
                let locked = self
                    .kernel_tcb_id()
                    .is_some_and(narf_net::tcp::dst::congestion_control_locked);
                if locked {
                    return SocketOpResult::Err(SockError::PermDenied);
                }
                if self.options.lock().tcp_congestion == n {
                    return SocketOpResult::Ok(0);
                }
                // Only registered algorithms: accepting a name the stack cannot
                // install would silently run another one.
                let Some(algorithm) = narf_lib::sysctl::tcp::congestion_control_by_name(n) else {
                    return SocketOpResult::Err(SockError::NoEntry);
                };
                if !narf_lib::sysctl::tcp::is_unrestricted(algorithm)
                    && !self.task_net_admin(crate::handlers::current_task_id())
                {
                    return SocketOpResult::Err(SockError::PermDenied);
                }
                self.options.lock().tcp_congestion = String::from(n);
                if let Some(end) = self.end_within_host() {
                    end.set_congestion_control(n);
                }
                SocketOpResult::Ok(0)
            }
            // `do_ip_setsockopt` IP_TTL: optlen < 1 → EINVAL; -1 restores
            // the default; otherwise 1..=255. Int options accept a 1-byte
            // optval (`optlen >= sizeof(char)`).
            (IPPROTO_IP, IP_TTL) => match read_ip_int(value) {
                Some(-1) => {
                    opts.ip_ttl = None;
                    SocketOpResult::Ok(0)
                }
                Some(v) if (1..=255).contains(&v) => {
                    opts.ip_ttl = Some(v as u8);
                    SocketOpResult::Ok(0)
                }
                _ => SocketOpResult::Err(SockError::InvalidArg),
            },
            // `ip_sock_set_tos`: no range check — `inet->tos` is a u8, and a
            // stream socket keeps its own ECN bits.
            (IPPROTO_IP, IP_TOS) => match read_ip_int(value) {
                Some(v) => {
                    let mut tos = (v as u32) & 0xFF;
                    if self.kind == SOCK_STREAM {
                        tos = (tos & !0x3) | (opts.ip_tos & 0x3);
                    }
                    // `__ip_sock_set_tos`: a changed TOS also sets
                    // `sk->sk_priority = rt_tos2priority(tos)`.
                    if opts.ip_tos != tos {
                        opts.ip_tos = tos;
                        opts.ext.priority = narf_net::txq::rt_tos2priority(tos as u8);
                        drop(opts);
                        self.update_tcb(|id, opts| {
                            let _ = narf_net::tcp::core::set_priority(id, opts.ext.priority);
                            let _ = narf_net::tcp::core::set_route_by(id, self.route_by(opts));
                        });
                    }
                    SocketOpResult::Ok(0)
                }
                None => {
                    opts.ip_tos = 0;
                    SocketOpResult::Ok(0)
                }
            },
            // `do_ip_setsockopt` IP_MULTICAST_TTL: SOCK_STREAM → EINVAL;
            // optlen < 1 → EINVAL; -1 means 1; otherwise 0..=255.
            (IPPROTO_IP, IP_MULTICAST_TTL) => {
                if self.kind == SOCK_STREAM {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                match read_ip_int(value) {
                    Some(-1) => {
                        opts.ip_multicast_ttl = 1;
                        SocketOpResult::Ok(0)
                    }
                    Some(v) if (0..=255).contains(&v) => {
                        opts.ip_multicast_ttl = v as u32;
                        SocketOpResult::Ok(0)
                    }
                    _ => SocketOpResult::Err(SockError::InvalidArg),
                }
            }
            // Linux's protocol option handlers return ENOPROTOOPT from their
            // default arm. Never claim an unknown feature was enabled: doing
            // so is especially dangerous for transport/security offloads.
            _ => SocketOpResult::Err(SockError::NoProtoOpt),
        }
    }

    /// `getsockopt` dispatcher. Writes the value into `buf` and
    /// returns the byte count via `OptValue`. Integers are
    /// native-endian 4 bytes per Linux ABI.
    fn handle_getsockopt(&self, level: u32, name: u32, buf: &mut [u8]) -> SocketOpResult {
        if let Some(r) = self.ulp_getsockopt(level, name, buf) {
            return r;
        }
        if let Some(r) = self.ktls_getsockopt(level, name, buf) {
            return r;
        }
        if level == crate::xdp_socket::SOL_XDP {
            let state = match &*self.state.lock() {
                SocketState::Bypass { state } => state.clone(),
                _ => return SocketOpResult::Err(SockError::NoProtoOpt),
            };
            match name {
                crate::xdp_socket::XDP_MMAP_OFFSETS => {
                    return match crate::xdp_socket::write_mmap_offsets(&state, buf) {
                        Ok(n) => SocketOpResult::OptValue { n },
                        Err(_) => SocketOpResult::Err(SockError::InvalidArg),
                    };
                }
                crate::xdp_socket::XDP_STATISTICS => {
                    return match crate::xdp_socket::write_statistics(&state, buf) {
                        Ok(n) => SocketOpResult::OptValue { n },
                        Err(_) => SocketOpResult::Err(SockError::InvalidArg),
                    };
                }
                crate::xdp_socket::XDP_OPTIONS => {
                    if buf.len() < 4 {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    }
                    let native =
                        state.bound.load(Ordering::Acquire) && state.claim_seq.lock().is_none();
                    let bytes = u32::from(native).to_ne_bytes();
                    buf[..4].copy_from_slice(&bytes);
                    return SocketOpResult::OptValue { n: 4 };
                }
                _ => return SocketOpResult::Err(SockError::NotSupported),
            }
        }
        // Linux `sk_getsockopt` / `do_tcp_getsockopt` / `ip_getsockopt` clamp
        // `len = min(len, sizeof(int))` and copy that many bytes rather than
        // rejecting a short buffer (a 1-byte `unsigned char` read of IP_TTL is
        // the classic case); the clamped length is written back to optlen.
        let write_u32 = |buf: &mut [u8], v: u32| -> SocketOpResult {
            let n = core::cmp::min(buf.len(), 4);
            buf[..n].copy_from_slice(&v.to_ne_bytes()[..n]);
            SocketOpResult::OptValue { n }
        };
        let write_bool = |buf: &mut [u8], v: bool| write_u32(buf, v as u32);
        // `do_ip_getsockopt` copyval: a short buffer gets one byte when the
        // value fits in a u8, else `min(len, sizeof(int))` bytes.
        let write_ip = |buf: &mut [u8], v: u32| -> SocketOpResult {
            if buf.len() < 4 && !buf.is_empty() && v <= 255 {
                buf[0] = v as u8;
                return SocketOpResult::OptValue { n: 1 };
            }
            write_u32(buf, v)
        };
        // Linux `do_sock_getsockopt`: AF_UNIX has no proto `getsockopt`, so any
        // level but SOL_SOCKET is -EOPNOTSUPP; `netlink_getsockopt` rejects a
        // foreign level with -ENOPROTOOPT.
        if self.domain == AF_UNIX && level != SOL_SOCKET {
            return SocketOpResult::Err(SockError::NotSupported);
        }
        if self.domain == AF_NETLINK && level != SOL_SOCKET && level != SOL_NETLINK {
            return SocketOpResult::Err(SockError::NoProtoOpt);
        }
        // INET: a level that is neither the transport's own (`tcp_getsockopt`
        // / `udp_getsockopt` pass it on) nor SOL_IP reaches
        // `do_ip_getsockopt`: `if (level != SOL_IP) return -EOPNOTSUPP;`.
        if self.domain == AF_INET
            && level != SOL_SOCKET
            && level != IPPROTO_IP
            && !(level == IPPROTO_TCP && self.kind == SOCK_STREAM)
            && !(level == IPPROTO_UDP && self.is_udp())
        {
            return SocketOpResult::Err(SockError::NotSupported);
        }
        // AF_INET6: `ipv6_getsockopt` hands SOL_IP to the IPv4 handler
        // (except on SOCK_RAW) and answers every other foreign level with
        // `if (level != SOL_IPV6) return -ENOPROTOOPT;`.
        if self.domain == AF_INET6
            && level != SOL_SOCKET
            && level != IPPROTO_IPV6
            && !(level == IPPROTO_IP && self.kind != SOCK_RAW)
            && !(level == IPPROTO_TCP && self.kind == SOCK_STREAM)
            && !(level == IPPROTO_UDP && self.is_udp())
            && !(level == IPPROTO_ICMPV6 && self.kind == SOCK_RAW)
        {
            return SocketOpResult::Err(SockError::NoProtoOpt);
        }
        // Only `netlink_getsockopt` knows this level.
        if level == SOL_NETLINK && self.domain != AF_NETLINK {
            return SocketOpResult::Err(SockError::NoProtoOpt);
        }
        if level == SOL_SOCKET && name == SO_ERROR {
            // Linux `sk_getsockopt`: `-sock_error(sk)`, else the soft error,
            // each cleared once read. A kernel-TCP socket's errors live on its
            // TCB (`take_sock_error` applies the same order there).
            let mut val = self.take_pending_error().map_or(0, |e| e.errno());
            if val == 0 {
                val = self.take_peer_reset().map_or(0, |e| e.errno());
            }
            if val == 0 {
                let tcb = match &*self.state.lock() {
                    SocketState::InetWired { tcb_id, .. }
                    | SocketState::Inet6Wired { tcb_id, .. } => Some(*tcb_id),
                    _ => None,
                };
                if let Some(id) = tcb {
                    val = narf_net::tcp_stack::take_sock_error(id);
                }
            }
            return write_u32(buf, val as u32);
        }
        // SO_ACCEPTCONN: 1 if the socket is `listen()`ing, else 0. Handled
        // before the `options` lock so we never nest state under options.
        // systemd's is_socket_internal() (behind sd_is_socket, which gates
        // sd-bus SCM_RIGHTS fd-passing) getsockopt()s this whenever the
        // `listening` arg is >= 0 — including sd_bus's
        // sd_is_socket(fd, AF_UNIX, 0, 0). An error here made accept_fd false
        // → no NEGOTIATE_UNIX_FD → elogind CreateSession "Not supported".
        if level == SOL_SOCKET && name == SO_ACCEPTCONN {
            // `sk_getsockopt`: `sk_state == TCP_LISTEN` — a merely-bound
            // INET socket reports 0.
            let alt_listening = self
                .alt_id()
                .and_then(narf_net::alt_proto::alt_info)
                .is_some_and(|i| i.listening);
            let listening = alt_listening
                || matches!(
                    &*self.state.lock(),
                    SocketState::UnixListener { .. }
                        | SocketState::InetListener {
                            listening: true,
                            ..
                        }
                        | SocketState::Inet6Listener {
                            listening: true,
                            ..
                        }
                );
            return write_bool(buf, listening);
        }
        if let Some(r) = self.sockopt_get_ext(level, name, buf) {
            return r;
        }
        let opts = self.options.lock();
        match (level, name) {
            (SOL_SOCKET, SO_REUSEADDR) => write_bool(buf, opts.reuseaddr),
            (SOL_SOCKET, SO_REUSEPORT) => write_bool(buf, opts.reuseport),
            (SOL_SOCKET, SO_KEEPALIVE) => write_bool(buf, opts.keepalive),
            (SOL_SOCKET, SO_BROADCAST) => write_bool(buf, opts.broadcast),
            (SOL_SOCKET, SO_LINGER) => {
                // `sk_getsockopt` copies `min(len, sizeof(struct linger))`.
                let mut linger = [0u8; 8];
                linger[..4].copy_from_slice(&(opts.linger_on as u32).to_ne_bytes());
                linger[4..8].copy_from_slice(&opts.linger_sec.to_ne_bytes());
                let n = core::cmp::min(buf.len(), linger.len());
                buf[..n].copy_from_slice(&linger[..n]);
                SocketOpResult::OptValue { n }
            }
            (SOL_SOCKET, SO_RCVBUF) => write_u32(buf, opts.rcvbuf),
            (SOL_SOCKET, SO_SNDBUF) => write_u32(buf, opts.sndbuf),
            (SOL_SOCKET, SO_BINDTODEVICE) => {
                if opts.bindtodevice_index == 0 {
                    return SocketOpResult::OptValue { n: 0 };
                }
                const IFNAMSIZ: usize = 16;
                if buf.len() < IFNAMSIZ {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                // `netdev_get_name`: what the device is called now.
                let index = opts.bindtodevice_index;
                let Some(name) = sockopt::ifindex_ifname(self.net_ns_id(), index) else {
                    return SocketOpResult::Err(SockError::NoDevice);
                };
                let bytes = name.as_bytes();
                // `sock_getbindtodevice`: a name in an array of IFNAMSIZ.
                let bytes = &bytes[..bytes.len().min(IFNAMSIZ - 1)];
                buf[..bytes.len()].copy_from_slice(bytes);
                buf[bytes.len()] = 0;
                SocketOpResult::OptValue { n: bytes.len() + 1 }
            }
            (SOL_SOCKET, SO_TYPE) => write_u32(buf, self.kind),
            (SOL_SOCKET, SO_TIMESTAMP_OLD) => write_bool(
                buf,
                opts.timestamp_enabled && !self.tstamp.tstamp_new() && !opts.timestamp_ns,
            ),
            (SOL_SOCKET, SO_TIMESTAMPNS_OLD) => write_bool(
                buf,
                opts.timestamp_enabled && !self.tstamp.tstamp_new() && opts.timestamp_ns,
            ),
            (SOL_SOCKET, SO_TIMESTAMP_NEW) => {
                write_bool(buf, opts.timestamp_enabled && self.tstamp.tstamp_new())
            }
            (SOL_SOCKET, SO_TIMESTAMPNS_NEW) => write_bool(
                buf,
                opts.timestamp_enabled && self.tstamp.tstamp_new() && opts.timestamp_ns,
            ),
            // SO_PEERCRED → struct ucred { pid_t pid; uid_t uid; gid_t gid; }
            // (12 bytes). Reports the connected peer's real credentials,
            // captured at connect()/accept()/socketpair() time. systemd's
            // Varlink / D-Bus / logind identify peers via SO_PEERCRED.
            (SOL_SOCKET, SO_PEERCRED) => {
                // `sk_getsockopt` copies `min(len, sizeof(struct ucred))`. The
                // syscall layer hands in at least 12 bytes so it can translate
                // the pid before truncating.
                let c = self.peer_cred();
                let mut ucred = [0u8; 12];
                ucred[0..4].copy_from_slice(&c.pid.to_ne_bytes());
                ucred[4..8].copy_from_slice(&c.uid.to_ne_bytes());
                ucred[8..12].copy_from_slice(&c.gid.to_ne_bytes());
                let n = core::cmp::min(buf.len(), ucred.len());
                buf[..n].copy_from_slice(&ucred[..n]);
                SocketOpResult::OptValue { n }
            }
            (SOL_SOCKET, SO_PEERGROUPS) => {
                let groups = self.peer_groups();
                let needed = groups.len().saturating_mul(4);
                if buf.len() < needed {
                    return SocketOpResult::Err(SockError::Range);
                }
                for (slot, gid) in buf.chunks_exact_mut(4).zip(groups) {
                    slot.copy_from_slice(&gid.to_ne_bytes());
                }
                SocketOpResult::OptValue { n: needed }
            }
            (SOL_SOCKET, SO_DOMAIN) => write_u32(buf, u32::from(self.domain)),
            (SOL_SOCKET, SO_PROTOCOL) => write_u32(buf, self.protocol),
            (IPPROTO_TCP, TCP_NODELAY) => write_bool(buf, opts.tcp_nodelay),
            // `keepalive_time_when`, `icsk_syn_retries ? : sysctl_tcp_syn_retries` and
            // the like: what the socket did not set is what its namespace says.
            (
                IPPROTO_TCP,
                TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT | TCP_SYNCNT | TCP_RTO_MAX_MS
                | TCP_RTO_MIN_US | TCP_LINGER2,
            ) => {
                let sysctls = self.tcp_sysctls();
                let (own, default) = match name {
                    TCP_KEEPIDLE => (opts.tcp_keepidle, &sysctls.keepalive_time),
                    TCP_KEEPINTVL => (opts.tcp_keepintvl, &sysctls.keepalive_intvl),
                    TCP_KEEPCNT => (opts.tcp_keepcnt, &sysctls.keepalive_probes),
                    TCP_SYNCNT => (opts.tcp_syncnt, &sysctls.syn_retries),
                    TCP_RTO_MAX_MS => (opts.tcp_rto_max_ms, &sysctls.rto_max_ms),
                    TCP_RTO_MIN_US => (opts.tcp_rto_min_us, &sysctls.rto_min_us),
                    _ => (opts.tcp_linger2 as u32, &sysctls.fin_timeout),
                };
                let value = match own {
                    0 => default.unsigned(),
                    own => own,
                };
                write_u32(buf, value)
            }
            (IPPROTO_TCP, TCP_DEFER_ACCEPT) => write_u32(buf, opts.tcp_defer_accept),
            (IPPROTO_TCP, TCP_WINDOW_CLAMP) => {
                let own = opts.tcp_window_clamp;
                drop(opts);
                // A connection has one of its own, at most the buffer
                // (`tcp_init_buffer_space`).
                let of_tcb = self.tcb_int_option(narf_net::tcp_stack::TCP_WINDOW_CLAMP);
                write_u32(buf, of_tcb.map_or(own, |clamp| clamp as u32))
            }
            (IPPROTO_TCP, TCP_INFO) => {
                // `state` is not taken under `options`.
                drop(opts);
                // Linux UAPI `struct tcp_info`; retain the current full size so
                // newer callers can probe it, while unknown metrics stay zero.
                let mut info = [0u8; 288];
                let put32 = |dst: &mut [u8; 288], off: usize, value: u32| {
                    dst[off..off + 4].copy_from_slice(&value.to_ne_bytes());
                };
                self.tcp_info_at_start(&mut info);
                let mut within = None;
                let wired = match &*self.state.lock() {
                    SocketState::InetWired { tcb_id, .. }
                    | SocketState::Inet6Wired { tcb_id, .. } => {
                        narf_net::tcp_stack::tcp_info(*tcb_id)
                    }
                    SocketState::InetListener {
                        listening: true,
                        pending,
                        backlog,
                        ..
                    }
                    | SocketState::Inet6Listener {
                        listening: true,
                        pending,
                        backlog,
                        ..
                    } => {
                        let ready = pending.waiting().established as u32;
                        Self::tcp_info_of_listener(&mut info, ready, *backlog);
                        None
                    }
                    SocketState::InetConnected { rx, tx, .. }
                    | SocketState::Inet6Connected { rx, tx, .. } => {
                        within = Some((rx.clone(), tx.clone()));
                        None
                    }
                    _ => None,
                };
                let within =
                    within.and_then(|(rx, tx)| self.tcp_info_within_host(&rx, &tx, &mut info));
                if let Some(id) = wired.and_then(|_| self.kernel_tcb_id()) {
                    Self::tcp_info_of_traffic(id, &mut info);
                }
                if let Some(t) = wired.or(within) {
                    info[0] = t.state;
                    info[1] = t.ca_state;
                    info[2] = t.retransmits;
                    info[3] = t.probes;
                    info[4] = t.backoff;
                    info[5] = t.options;
                    info[6] = (t.snd_wscale & 0x0f) | ((t.rcv_wscale & 0x0f) << 4);
                    put32(&mut info, 8, t.rto_us);
                    put32(&mut info, 12, t.ato_us);
                    put32(&mut info, 16, t.snd_mss);
                    put32(&mut info, 20, t.rcv_mss);
                    put32(&mut info, 24, t.unacked);
                    put32(&mut info, 60, t.pmtu);
                    put32(&mut info, 64, t.rcv_ssthresh);
                    put32(&mut info, 68, t.rtt_us);
                    put32(&mut info, 72, t.rttvar_us);
                    put32(&mut info, 76, t.snd_ssthresh);
                    put32(&mut info, 80, t.snd_cwnd);
                    put32(&mut info, 84, t.advmss);
                    put32(&mut info, 88, t.reordering);
                    put32(&mut info, 96, t.rcv_space);
                    put32(&mut info, 100, t.total_retrans);
                    put32(&mut info, 144, t.notsent_bytes);
                    put32(&mut info, 228, t.snd_wnd);
                    put32(&mut info, 232, t.rcv_wnd);
                }
                let n = core::cmp::min(buf.len(), info.len());
                buf[..n].copy_from_slice(&info[..n]);
                SocketOpResult::OptValue { n }
            }
            (IPPROTO_TCP, TCP_THIN_LINEAR_TIMEOUTS) => {
                write_bool(buf, opts.tcp_thin_linear_timeouts)
            }
            (IPPROTO_TCP, TCP_THIN_DUPACK) => write_u32(buf, 0),
            (IPPROTO_TCP, TCP_USER_TIMEOUT) => write_u32(buf, opts.tcp_user_timeout),
            (IPPROTO_TCP, TCP_MAXSEG) => {
                let own = opts.tcp_maxseg;
                drop(opts);
                write_u32(buf, self.tcp_mss(own))
            }
            (IPPROTO_TCP, TCP_CORK) => write_bool(buf, opts.tcp_cork),
            (IPPROTO_TCP, TCP_QUICKACK) => {
                let own = i32::from(opts.tcp_quickack);
                drop(opts);
                // A connection leaves ping-pong mode, and enters it, by itself.
                let of_tcb = self.tcb_int_option(narf_net::tcp_stack::TCP_QUICKACK);
                write_u32(buf, of_tcb.unwrap_or(own) as u32)
            }
            (IPPROTO_TCP, TCP_FASTOPEN_NO_COOKIE) => write_bool(buf, opts.tcp_fastopen_no_cookie),
            (IPPROTO_TCP, TCP_NOTSENT_LOWAT) => write_u32(buf, opts.tcp_notsent_lowat),
            (IPPROTO_TCP, TCP_INQ) => write_bool(buf, opts.tcp_inq),
            (IPPROTO_TCP, TCP_TX_DELAY) => write_u32(buf, opts.tcp_tx_delay),
            (IPPROTO_TCP, TCP_IS_MPTCP) => write_u32(buf, 0),
            (IPPROTO_TCP, TCP_CONGESTION) => {
                let bytes = opts.tcp_congestion.as_bytes();
                let n = core::cmp::min(buf.len(), bytes.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                SocketOpResult::OptValue { n }
            }
            (IPPROTO_IP, IP_TTL) => write_ip(buf, u32::from(opts.ttl(self.net_ns_id()))),
            (IPPROTO_IP, IP_TOS) => write_ip(buf, opts.ip_tos),
            // `do_ip_getsockopt` IP_MTU: no cached route (unconnected) →
            // ENOTCONN.
            (IPPROTO_IP, IP_MTU) => {
                drop(opts);
                match self.dst_mtu() {
                    Ok(mtu) => write_ip(buf, mtu),
                    Err(e) => SocketOpResult::Err(e),
                }
            }
            (IPPROTO_IP, IP_MULTICAST_TTL) => write_ip(buf, opts.ip_multicast_ttl),
            (IPPROTO_IPV6, IPV6_V6ONLY) if self.domain == AF_INET6 => {
                write_bool(buf, opts.ipv6_v6only)
            }
            (IPPROTO_IPV6, IPV6_MTU) if self.domain == AF_INET6 => {
                drop(opts);
                match self.dst_mtu() {
                    Ok(mtu) => write_u32(buf, mtu),
                    Err(e) => SocketOpResult::Err(e),
                }
            }
            (SOL_NETLINK, NETLINK_PKTINFO) => {
                write_bool(buf, self.netlink_pktinfo.load(Ordering::Acquire))
            }
            (SOL_NETLINK, NETLINK_BROADCAST_ERROR) => {
                write_bool(buf, self.netlink_broadcast_error.load(Ordering::Acquire))
            }
            (SOL_NETLINK, NETLINK_NO_ENOBUFS) => {
                write_bool(buf, self.netlink_no_enobufs.load(Ordering::Acquire))
            }
            (SOL_NETLINK, NETLINK_CAP_ACK) => {
                write_bool(buf, self.netlink_cap_ack.load(Ordering::Acquire))
            }
            (SOL_NETLINK, NETLINK_EXT_ACK) => {
                write_bool(buf, self.netlink_ext_ack.load(Ordering::Acquire))
            }
            (SOL_NETLINK, NETLINK_GET_STRICT_CHK) => {
                write_bool(buf, self.netlink_strict_check.load(Ordering::Acquire))
            }
            (SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS) => {
                // Linux reports the FULL required byte length in optlen (so a
                // NULL/short-buffer probe can size its allocation) while only
                // filling as many bytes of the bitmap as the caller's buffer
                // holds. `OptValue { n }` therefore carries the required
                // length, not the bytes written; the syscall handler copies
                // `min(n, in_len)` bytes back and writes `n` into optlen.
                let required = self.netlink_list_memberships_len();
                let fill = core::cmp::min(buf.len() / 4 * 4, required);
                let memberships = self.netlink_memberships.lock();
                buf[..fill].fill(0);
                for group in memberships.iter().copied() {
                    let word = (group as usize - 1) / 32;
                    let offset = word * 4;
                    if offset >= fill {
                        continue;
                    }
                    let mut value =
                        u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap_or([0; 4]));
                    value |= 1u32 << ((group - 1) % 32);
                    buf[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
                }
                SocketOpResult::OptValue { n: required }
            }
            // Unknown option: `sk_getsockopt`, `ip_getsockopt`,
            // `do_tcp_getsockopt` and `netlink_getsockopt` all return
            // -ENOPROTOOPT.
            _ => SocketOpResult::Err(SockError::NoProtoOpt),
        }
    }

    /// Linux `ping.c`'s unprivileged `AF_INET` `SOCK_DGRAM` / `IPPROTO_ICMP`
    /// endpoint. The net layer owns the real L2/L3/ICMP packet path; this
    /// adapter owns POSIX sockaddr parsing, open-file socket state and the
    /// userspace ICMP echo datagram shape. What both families have in common
    /// is in `socket/ping.rs`.
    fn dispatch_inet_icmp_echo(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => match self.ping_bind(&addr) {
                Ok(()) => SocketOpResult::Ok(0),
                Err(error) => SocketOpResult::Err(error),
            },
            SocketOp::Connect { addr } => match self.ping_connect(&addr) {
                Ok(()) => SocketOpResult::Ok(0),
                Err(error) => SocketOpResult::Err(error),
            },
            SocketOp::Send { buf, flags, addr } => {
                // `ping_sendmsg` accepts an ICMP Echo Request including its
                // eight-byte header. The kernel owns the checksum and echo
                // identifier; userspace supplies the sequence and payload.
                let cmsg = self.take_send_ip_cmsg().with_flags(flags);
                // `ping_supported`: an extended one (RFC 8335) too.
                let probe = buf.first() == Some(&narf_net::icmp_probe::REQUEST);
                let echo = probe || buf.first() == Some(&narf_net::pkt::ICMP_ECHO_REQUEST);
                if buf.len() < 8 || !echo || buf[1] != 0 {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                if flags & MSG_OOB != 0 {
                    return SocketOpResult::Err(SockError::NotSupported);
                }
                let explicit = match addr {
                    Some(a) if a.body.len() < SOCKADDR_IN_BODY_LEN => {
                        return SocketOpResult::Err(SockError::InvalidArg)
                    }
                    Some(a) if a.family != AF_INET && a.family != AF_UNSPEC => {
                        return SocketOpResult::Err(SockError::AfNoSupport)
                    }
                    Some(a) => parse_sockaddr_in(&a).map(|(ip, _port)| ip),
                    None => None,
                };
                let (own, peer) = self.ping_ends4();
                let target = match explicit.or(peer) {
                    Some(target) => target,
                    None => return SocketOpResult::Err(SockError::DestAddrReq),
                };
                let ipc = match self.ip_cmsg_send(&cmsg) {
                    Ok(ipc) => ipc,
                    Err(e) => return SocketOpResult::Err(e),
                };
                let (target, ip_options) = match ipc.route_to(target) {
                    Ok(route) => route,
                    Err(e) => return SocketOpResult::Err(e),
                };
                if target == u32::MAX && !self.options.lock().broadcast {
                    return SocketOpResult::Err(SockError::Access);
                }
                let opts = self.raw_send_opts(&ipc, own, target, ip_options);
                let way = {
                    let sent = inet_raw::flow_of(&opts, narf_net::pkt::IP_PROTO_ICMP);
                    let out = (opts.oif, opts.onlink);
                    move || self.confirm4(ipc.way, target, out, &sent)
                };
                if ipc.way.probe {
                    return confirm::probed(way(), buf.len());
                }
                if let Some(error) = self.take_pending_error() {
                    return SocketOpResult::Err(error);
                }
                if self.sk_shutdown() & 0b10 != 0 {
                    return SocketOpResult::Err(SockError::Pipe);
                }
                let sequence = u16::from_be_bytes([buf[6], buf[7]]);
                // `inet_send_prepare` → `inet_autobind`: likewise.
                let echo = match self.ping_autobind() {
                    Ok(echo) => echo,
                    Err(e) => return SocketOpResult::Err(e),
                };
                let pmtudisc = self.options.lock().ext.ip_pmtudisc;
                // A connected ping socket numbers its datagrams from
                // `inet_id` (`ip_select_ident_segs` keys on `inet_daddr`).
                let connected = peer.is_some();
                // `ip_setup_cork` → `sock_tx_timestamp` with the send's
                // `sockc`, and the key `__ip_append_data` takes.
                let sockc = self.send_sockc();
                let tstamp = narf_net::sock_tstamp::TxReq::ip_append(&self.tstamp, &sockc);
                let opts = narf_net::icmp_sock::EchoSendOpts { probe, ..opts };
                let sent = narf_net::icmp_sock::icmp_echo_send_tstamped(
                    &echo,
                    target.to_be_bytes(),
                    sequence,
                    &buf[8..],
                    pmtudisc,
                    connected.then_some(&self.inet_id),
                    opts,
                    tstamp.clone(),
                );
                if ipc.way.confirm && sent.is_ok() {
                    let _ = way();
                }
                // A request refused before `__ip_append_data` queued it gives
                // its key back.
                if let (Err(_), Some(req)) = (&sent, tstamp) {
                    req.abort(&sockc);
                }
                match sent {
                    Ok(()) => SocketOpResult::Ok(buf.len() as u64),
                    Err(narf_net::icmp_sock::IcmpError2::InvalidHeader) => {
                        SocketOpResult::Err(SockError::InvalidArg)
                    }
                    Err(narf_net::icmp_sock::IcmpError2::NotPermitted) => {
                        SocketOpResult::Err(SockError::PermDenied)
                    }
                    Err(narf_net::icmp_sock::IcmpError2::MsgTooLong)
                    | Err(narf_net::icmp_sock::IcmpError2::BufferTooSmall) => {
                        SocketOpResult::Err(SockError::MsgSize)
                    }
                    // `__ip_append_data` → `ip_local_error(sk, EMSGSIZE,
                    // daddr, inet_dport, mtu)`. A ping socket's `inet_dport`
                    // is 0: `ping_v4_sendmsg` routes with dport 0 and NARF's
                    // connect keeps no port.
                    Err(narf_net::icmp_sock::IcmpError2::LocalMsgSize { info }) => {
                        self.ip_local_error(errno::EMSGSIZE as u32, target, 0, info);
                        SocketOpResult::Err(SockError::MsgSize)
                    }
                    Err(narf_net::icmp_sock::IcmpError2::Route(errno)) => {
                        SocketOpResult::Err(SockError::from_stack(errno))
                    }
                    Err(narf_net::icmp_sock::IcmpError2::NoInterface)
                    | Err(narf_net::icmp_sock::IcmpError2::NetworkUnreachable) => {
                        SocketOpResult::Err(SockError::NetUnreach)
                    }
                }
            }
            SocketOp::Recv { buf, flags } => self.ping_recvmsg(buf, flags),
            SocketOp::Shutdown { how } => self.ping_shutdown(how),
            SocketOp::Listen { .. } | SocketOp::Accept => {
                SocketOpResult::Err(SockError::NotSupported)
            }
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    fn dispatch_inet_raw(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => {
                // `raw_bind`: a connected socket or addrlen < sizeof(sockaddr_in)
                // is EINVAL (no family check), then a non-local address is
                // EADDRNOTAVAIL. Raw sockets have no port, so no EACCES.
                if addr.body.len() < SOCKADDR_IN_BODY_LEN
                    || matches!(
                        &*self.state.lock(),
                        SocketState::InetRaw { peer: Some(_), .. }
                    )
                {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                let ip =
                    u32::from_be_bytes([addr.body[2], addr.body[3], addr.body[4], addr.body[5]]);
                if let Err(e) = self.inet4_bind_precheck(ip, None) {
                    return SocketOpResult::Err(e);
                }
                let mut state = self.state.lock();
                if let SocketState::InetRaw { local_addr, .. } = &mut *state {
                    *local_addr = ip;
                    SocketOpResult::Ok(0)
                } else {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
            }
            SocketOp::Connect { addr } => {
                // `inet_dgram_connect`: AF_UNSPEC disconnects.
                if addr.family == AF_UNSPEC {
                    if let SocketState::InetRaw { peer, .. } = &mut *self.state.lock() {
                        *peer = None;
                    }
                    return SocketOpResult::Ok(0);
                }
                // `ip4_datagram_connect`: EINVAL (short) → EAFNOSUPPORT.
                if addr.body.len() < SOCKADDR_IN_BODY_LEN {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                if addr.family != AF_INET {
                    return SocketOpResult::Err(SockError::AfNoSupport);
                }
                let (ip, port) = parse_sockaddr_in(&addr).unwrap_or((0, 0));
                if ip == 0xFFFF_FFFF && !self.options.lock().broadcast {
                    return SocketOpResult::Err(SockError::Access);
                }
                let mut state = self.state.lock();
                if let SocketState::InetRaw { peer, .. } = &mut *state {
                    *peer = Some((ip, port));
                    SocketOpResult::Ok(0)
                } else {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
            }
            SocketOp::Send { buf, flags, addr } => {
                // `raw_sendmsg` order: len > 0xFFFF (EMSGSIZE) → MSG_OOB
                // (EOPNOTSUPP) → short msg_name (EINVAL) → a non-zero foreign
                // family (EAFNOSUPPORT) → no name, not connected
                // (EDESTADDRREQ).
                if buf.len() > 0xFFFF {
                    return SocketOpResult::Err(SockError::MsgSize);
                }
                if flags & MSG_OOB != 0 {
                    return SocketOpResult::Err(SockError::NotSupported);
                }
                let explicit = match addr {
                    Some(a) if a.body.len() < SOCKADDR_IN_BODY_LEN => {
                        return SocketOpResult::Err(SockError::InvalidArg)
                    }
                    // A non-zero foreign family; AF_UNSPEC (0) is tolerated.
                    Some(a) if a.family != AF_INET && a.family != AF_UNSPEC => {
                        return SocketOpResult::Err(SockError::AfNoSupport)
                    }
                    Some(a) => Some((
                        u32::from_be_bytes([a.body[2], a.body[3], a.body[4], a.body[5]]),
                        u16::from_be_bytes([a.body[0], a.body[1]]),
                    )),
                    None => None,
                };
                let state = self.state.lock();
                let (protocol, dest, src, connected) = match &*state {
                    SocketState::InetRaw {
                        protocol,
                        peer,
                        local_addr,
                        ..
                    } => {
                        let dest = if let Some(d) = explicit {
                            d
                        } else if let Some(d) = peer {
                            *d
                        } else {
                            return SocketOpResult::Err(SockError::DestAddrReq);
                        };
                        (*protocol, dest, *local_addr, peer.is_some())
                    }
                    _ => return SocketOpResult::Err(SockError::InvalidArg),
                };
                drop(state);
                if dest.0 == 0xFFFF_FFFF && !self.options.lock().broadcast {
                    return SocketOpResult::Err(SockError::Access);
                }
                match narf_net::icmp_sock::raw::Protocol::from_number(protocol) {
                    Some(protocol) => {
                        self.send_raw_ipv4(protocol, buf, flags, dest.0, src, connected)
                    }
                    // No IPv4 header has room for it.
                    None => SocketOpResult::Err(SockError::InvalidArg),
                }
            }
            SocketOp::Recv { buf, flags } => {
                // `raw_recvmsg`: MSG_OOB → EOPNOTSUPP.
                if flags & MSG_OOB != 0 {
                    return SocketOpResult::Err(SockError::NotSupported);
                }
                if flags & MSG_ERRQUEUE != 0 {
                    return self.inet_recv_error(buf);
                }
                if let Some(error) = self.take_pending_error() {
                    return SocketOpResult::Err(error);
                }
                let mut state = self.state.lock();
                let SocketState::InetRaw {
                    inbox, rx_bytes, ..
                } = &mut *state
                else {
                    return SocketOpResult::Err(SockError::NotConnected);
                };
                let Some(pkt) = inbox.front() else {
                    return SocketOpResult::Err(SockError::WouldBlock);
                };
                let full_len = pkt.payload.len();
                let copied = buf.len().min(full_len);
                buf[..copied].copy_from_slice(&pkt.payload[..copied]);
                let peer = Some(make_sockaddr_in(pkt.peer_addr, 0));
                let rx = pkt.inet4_rx;
                if flags & MSG_PEEK == 0 {
                    inbox.pop_front();
                    *rx_bytes -= full_len + narf_net::raw_sock::SKB_TRUESIZE_OVERHEAD;
                    if inbox.is_empty() {
                        self.dgram_readiness.set(0, narf_filesystem::POLL_IN);
                    }
                }
                drop(state);
                self.stash_inet4_recv_ancillary(rx);
                if copied < full_len {
                    SocketOpResult::ReceivedTruncated {
                        copied,
                        full_len,
                        peer,
                    }
                } else {
                    SocketOpResult::Received { n: copied, peer }
                }
            }
            // `inet_shutdown`: bad `how` → EINVAL; unconnected (TCP_CLOSE) →
            // ENOTCONN; connected → 0.
            SocketOp::Shutdown { how } => {
                if how > SHUT_RDWR {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                match &*self.state.lock() {
                    SocketState::InetRaw { peer: Some(_), .. } => SocketOpResult::Ok(0),
                    _ => SocketOpResult::Err(SockError::NotConnected),
                }
            }
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// AF_INET6 SOCK_RAW dispatcher.
    fn dispatch_inet6_raw(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => {
                if addr.body.len() < SOCKADDR_IN6_BODY_LEN {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                match self.rawv6_bind(&addr) {
                    Ok(()) => SocketOpResult::Ok(0),
                    Err(error) => SocketOpResult::Err(error),
                }
            }
            SocketOp::Connect { addr } => match self.rawv6_connect(&addr) {
                Ok(()) => SocketOpResult::Ok(0),
                Err(error) => SocketOpResult::Err(error),
            },
            SocketOp::Send { buf, flags, addr } => {
                let cmsg = self.take_send_ip_cmsg().with_flags(flags);
                let flowinfo = self.flowinfo_to(addr.as_ref());
                if buf.len() > 0xFFFF {
                    return SocketOpResult::Err(SockError::MsgSize);
                }
                if flags & MSG_OOB != 0 {
                    return SocketOpResult::Err(SockError::NotSupported);
                }
                let explicit = match addr {
                    Some(a) if a.body.len() < SOCKADDR_IN6_BODY_LEN => {
                        return SocketOpResult::Err(SockError::InvalidArg)
                    }
                    Some(mut a) if a.family == AF_UNSPEC => {
                        a.family = AF_INET6;
                        match inet6_sockaddr_scoped(&a) {
                            Ok(parsed) => Some(parsed),
                            Err(e) => return SocketOpResult::Err(e),
                        }
                    }
                    Some(a) if a.family != AF_INET6 => {
                        return SocketOpResult::Err(SockError::AfNoSupport)
                    }
                    Some(a) => match inet6_sockaddr_scoped(&a) {
                        Ok(parsed) => Some(parsed),
                        Err(e) => return SocketOpResult::Err(e),
                    },
                    None => None,
                };
                let (protocol, local_addr, dest) = {
                    let state = self.state.lock();
                    match &*state {
                        SocketState::Inet6Raw {
                            protocol,
                            local_addr,
                            peer,
                            ..
                        } => {
                            let dest = if let Some(d) = explicit {
                                d
                            } else if let Some(p) = peer {
                                (p.0, p.1, 0)
                            } else {
                                return SocketOpResult::Err(SockError::DestAddrReq);
                            };
                            // The port of the address is the protocol, 0 for the socket's.
                            let named = match explicit {
                                Some((_, port, _)) if port != 0 => u32::from(port),
                                _ => *protocol,
                            };
                            let another = named != *protocol && *protocol != IPPROTO_RAW;
                            if another || named > 255 {
                                return SocketOpResult::Err(SockError::InvalidArg);
                            }
                            (named, *local_addr, dest)
                        }
                        _ => return SocketOpResult::Err(SockError::InvalidArg),
                    }
                };
                let dest = inet6_raw::or_loopback(dest);
                let oif = self.oif6(dest.2);
                let ipc = flowinfo.and_then(|info| self.ip6_datagram_send_ctl(&cmsg, oif, info));
                let ipc = match ipc {
                    Ok(ipc) => ipc,
                    Err(e) => return SocketOpResult::Err(e),
                };
                let probes = ipc.way.probe;
                if self.raw6_includes_header() && !probes {
                    // `sock_alloc_send_pskb`.
                    return match self.take_pending_error() {
                        Some(error) => SocketOpResult::Err(error),
                        None => self.rawv6_send_hdrinc(buf, dest, local_addr, &ipc),
                    };
                }
                if protocol == IPPROTO_ICMPV6 && buf.len() < 2 {
                    // `rawv6_probe_proto_opt` reads the type and the code.
                    return SocketOpResult::Err(SockError::Stack(errno::EFAULT as i32));
                }
                // `sock_alloc_send_pskb`.
                if let Some(error) = (!probes).then(|| self.take_pending_error()).flatten() {
                    return SocketOpResult::Err(error);
                }
                let mut options = self.options.lock().clone();
                ipc.apply(&mut options);
                // `rawv6_push_pending_frames`.
                let checksum = self.raw6_checksum(&options);
                if !probes && checksum.is_some_and(|at| at + 1 >= buf.len()) {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                let local_addr = ipc.source.unwrap_or(local_addr);
                let first_hop = ipc.headers.first_hop(&dest.0);
                let multicast = sockopt::is_multicast_v6(&first_hop);
                let last_oif = if multicast {
                    options.ext.ipv6_mcast_oif
                } else {
                    options.ext.ipv6_ucast_oif
                };
                let out = [ipc.oif, last_oif].into_iter().find(|dev| *dev != 0);
                // `rawv6_sendmsg`.
                let flow = narf_net::ipv6::route::Flow6 {
                    by: self.route_by6(&options),
                    src: local_addr,
                    proto: protocol as u8,
                    prefs: options.ext.ipv6_srcprefs,
                    ..Default::default()
                };
                if probes {
                    let way = self.confirm6(ipc.way, &first_hop, out, &flow);
                    return confirm::probed(way, buf.len());
                }
                const LOOPBACK_V6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
                if first_hop == LOOPBACK_V6 && first_hop != dest.0 {
                    // `ipv6_rthdr_rcv`: this host does not send on what came
                    // through `lo`.
                    return SocketOpResult::Ok(buf.len() as u64);
                }
                if protocol == IPPROTO_ICMPV6 && first_hop == dest.0 {
                    let within = self.rawv6_within_host(buf, dest, local_addr, &options, &ipc);
                    match within {
                        Some(Ok(())) => return SocketOpResult::Ok(buf.len() as u64),
                        Some(Err(error)) => return SocketOpResult::Err(error),
                        None => {}
                    }
                }
                let Ok(next_header) = u8::try_from(protocol) else {
                    // No IPv6 header has room for it.
                    return SocketOpResult::Err(SockError::InvalidArg);
                };
                let summed = |source: [u8; 16], body: &[u8]| {
                    checksum.map(|at| {
                        let ends = (source, dest.0);
                        raw6_options::with_checksum(ends, next_header, at, body)
                    })
                };
                let is_local = dest.0 == LOOPBACK_V6
                    || (first_hop == dest.0
                        && narf_net::ipv6::addrs::is_local_in(self.net_ns_id(), &dest.0));
                if is_local {
                    let hop_limit = u8::try_from(options.ipv6_unicast_hops).unwrap_or_else(|_| {
                        narf_lib::sysctl::ipv6::hop_limit(self.net_ns_id(), "lo")
                    });
                    let fields = (hop_limit, options.ext.ipv6_tclass as u8);
                    let source = match local_addr == [0; 16] {
                        true => dest.0,
                        false => local_addr,
                    };
                    let whole = summed(source, buf);
                    let body = whole.as_deref().unwrap_or(buf);
                    let received = match narf_net::ipv6_stack::raw_passes_loopback(
                        self.net_ns_id(),
                        dest.0,
                        next_header,
                        fields,
                        &ipc.headers,
                        body,
                    ) {
                        Ok(received) => received,
                        Err(narf_net::ipv6_stack::Icmp6SendError::MessageTooLong) => {
                            return SocketOpResult::Err(SockError::MsgSize);
                        }
                        Err(_) => return SocketOpResult::Err(SockError::PermDenied),
                    };
                    self.rawv6_stamp_on_lo(next_header, fields, &ipc.headers, body);
                    if !received {
                        // Dropped on its way in, which the sender does not see.
                        return SocketOpResult::Ok(buf.len() as u64);
                    }
                    let _ = inet6_raw::deliver(&narf_net::ipv6::raw::Received {
                        net_ns_id: self.net_ns_id(),
                        iface: "lo",
                        source,
                        destination: dest.0,
                        protocol: next_header,
                        hop_limit: fields.0,
                        traffic_class: fields.1,
                        body,
                    });
                    return SocketOpResult::Ok(buf.len() as u64);
                }
                let net_ns_id = self.net_ns_id();
                let way = match inet6_raw::way_to(net_ns_id, &first_hop, out, &flow) {
                    Ok(way) => way,
                    Err(e) => return SocketOpResult::Err(e),
                };
                let source = way.source;
                let hop_limit = if let Some(named) = ipc.hop_limit {
                    named
                } else if protocol == IPPROTO_ICMPV6
                    && buf.first().is_some_and(|kind| (133..=137).contains(kind))
                {
                    255
                } else {
                    // `ip6_sk_dst_hoplimit`.
                    let own = if multicast {
                        options.ext.ipv6_mcast_hops
                    } else {
                        options.ipv6_unicast_hops
                    };
                    u8::try_from(own).unwrap_or_else(|_| {
                        let to = &first_hop;
                        narf_net::ipv6::route::hop_limit_in(net_ns_id, to, &way.iface, &flow)
                    })
                };
                let sockc = self.send_sockc();
                let tstamp = narf_net::sock_tstamp::TxReq::ip_append(&self.tstamp, &sockc);
                let whole = summed(source, buf);
                let body = whole.as_deref().unwrap_or(buf);
                let sent = narf_net::ipv6_stack::send_icmp6_headers_in(
                    net_ns_id,
                    &way.iface,
                    source,
                    dest.0,
                    body,
                    hop_limit,
                    self.send_priority(),
                    narf_net::ipv6_stack::Icmp6TxOpts {
                        protocol: Some(next_header),
                        ..narf_net::ipv6_stack::Icmp6TxOpts::of_socket(
                            options.ipv6_dontfrag,
                            options.ipv6_mtu_discover,
                            options.ipv6_mtu_set.then_some(options.ipv6_mtu),
                            flow.by,
                            Some(way.nexthop),
                            options.ext.ipv6_autoflowlabel.into(),
                        )
                    },
                    &ipc.headers,
                    tstamp.clone(),
                );
                if ipc.way.confirm && sent.is_ok() {
                    narf_net::ipv6::ndp::neigh_confirm(net_ns_id, &way.iface, &way.nexthop);
                }
                match sent {
                    Ok(()) | Err(narf_net::ipv6_stack::Icmp6SendError::NeighborPending) => {
                        SocketOpResult::Ok(buf.len() as u64)
                    }
                    Err(narf_net::ipv6_stack::Icmp6SendError::MessageTooLong) => {
                        // It takes no key.
                        if let Some(req) = tstamp {
                            req.abort(&sockc);
                        }
                        let to = (dest.0, 0);
                        let error = self.ip6_too_long(to, ipc.oif, &ipc.headers, &options);
                        SocketOpResult::Err(error)
                    }
                    Err(narf_net::ipv6_stack::Icmp6SendError::NetworkUnreachable) => {
                        SocketOpResult::Err(SockError::NetUnreach)
                    }
                    Err(narf_net::ipv6_stack::Icmp6SendError::NotPermitted) => {
                        SocketOpResult::Err(SockError::PermDenied)
                    }
                    Err(_) => SocketOpResult::Ok(buf.len() as u64),
                }
            }
            SocketOp::Recv { buf, flags } => {
                if flags & MSG_OOB != 0 {
                    return SocketOpResult::Err(SockError::NotSupported);
                }
                // `ipv6_recv_error`, `ipv6_recv_rxpmtu`.
                if flags & MSG_ERRQUEUE != 0 {
                    return self.inet_recv_error(buf);
                }
                if let Some(told) = self.recv_rxpmtu() {
                    return told;
                }
                if let Some(error) = self.take_pending_error() {
                    return SocketOpResult::Err(error);
                }
                self.rawv6_receive(buf, flags & MSG_PEEK != 0)
            }
            SocketOp::Shutdown { how } => {
                if how > SHUT_RDWR {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                match &*self.state.lock() {
                    SocketState::Inet6Raw { peer: Some(_), .. } => SocketOpResult::Ok(0),
                    _ => SocketOpResult::Err(SockError::NotConnected),
                }
            }
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// Test-only staging seam for the #1103 (unix) and #1995 (inet) ghost-connect windows
    /// (kernel-test builds only; compiled out of production kernels).
    /// A `connect()` holds a cloned listener `Arc` between the registry
    /// lookup and the enqueue-time state check, and no single-threaded
    /// seam existed there to stage the close racing in between — so the
    /// window could only be observed, never pinned. An armed hook runs
    /// at exactly that point, after the lookup and before any state is
    /// touched, with the cloned listener. The regression test arms it
    /// with [`__test_unregister_listener`] (unix) or
    /// [`__test_unregister_inet_listener`] (inet/inet6), which runs the
    /// listener's last-close teardown (`unregister()`) mid-connect.
    /// The hook is copied out of the lock before it is called, so it
    /// never runs while the seam lock is held. The AF_INET6 half is
    /// identical in shape (same `listening` flag, same enqueue guard).
    /// (The unix and inet seams are parallel one-liners under
    /// family-specific names so the two lanes do not collide; the two
    /// can be unified once both have landed.)
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_unregister_inet_listener(listener: &SocketFile) {
        listener.unregister();
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_arm_inet_connect_pre_enqueue_hook(hook: fn(&SocketFile)) {
        *INET_CONNECT_PRE_ENQUEUE_HOOK.lock() = Some(hook);
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_disarm_inet_connect_pre_enqueue_hook() {
        *INET_CONNECT_PRE_ENQUEUE_HOOK.lock() = None;
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_arm_inet6_connect_pre_enqueue_hook(hook: fn(&SocketFile)) {
        *INET6_CONNECT_PRE_ENQUEUE_HOOK.lock() = Some(hook);
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_disarm_inet6_connect_pre_enqueue_hook() {
        *INET6_CONNECT_PRE_ENQUEUE_HOOK.lock() = None;
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_arm_unix_connect_pre_enqueue_hook(hook: fn(&SocketFile)) {
        *UNIX_CONNECT_PRE_ENQUEUE_HOOK.lock() = Some(hook);
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_disarm_unix_connect_pre_enqueue_hook() {
        *UNIX_CONNECT_PRE_ENQUEUE_HOOK.lock() = None;
    }

    /// Canonical seam hook for the #1103 regression: run the listener's
    /// last-close teardown on the listener a `connect()` just cloned.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_unregister_listener(listener: &SocketFile) {
        listener.unregister();
    }

    /// [`SocketOp::Bind`] of an AF_UNIX socket to a pathname, whose node was
    /// made. It has the key `key`, which `hold` keeps for it.
    pub(crate) fn bind_unix_node(
        self: &TcbArc<Self>,
        addr: &SockAddr,
        key: crate::handlers::UnixNodeKey,
        hold: Option<InodeHold>,
    ) -> SocketOpResult {
        let key = Some(UnixPathKey::from_parts(Some(key), ""));
        let bound = if self.kind == SOCK_DGRAM {
            self.bind_unix_dgram(addr, key)
        } else {
            self.bind_unix_stream(addr, key)
        };
        if matches!(bound, SocketOpResult::Ok(_)) {
            // A socket is bound once, so there was no other to drop here.
            *self.bound_unix_node.lock() = hold;
        }
        bound
    }

    /// `made` is the key of the node of a pathname, if the caller has it.
    fn bind_unix_stream(
        self: &TcbArc<Self>,
        addr: &SockAddr,
        made: Option<UnixPathKey>,
    ) -> SocketOpResult {
        if addr.family != AF_UNIX {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        // Autobind (`Unnamed`) mints a fresh abstract name; a leading
        // NUL selects the abstract namespace; otherwise it's a path.
        let uaddr = match UnixAddr::parse(&addr.body) {
            Some(UnixAddr::Unnamed) => UnixAddr::Abstract(autobind_name()),
            Some(a) => a,
            None => return SocketOpResult::Err(SockError::InvalidArg),
        };
        // The path walk can sleep, so it comes before any lock.
        let key = match &uaddr {
            UnixAddr::Path(p) => Some(made.unwrap_or_else(|| UnixPathKey::for_current_path(p))),
            _ => None,
        };
        let mut state = self.state.lock();
        if !matches!(&*state, SocketState::Fresh) {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        // Linux has ONE unix table: a name in use is EADDRINUSE
        // whatever type holds it, so each bind checks the other
        // type's registry too. The check and (for abstract) the
        // insert run under both registry locks — dropping the lock
        // between them let two binds of one name both pass, the
        // second overwriting the first's registration. Lock order
        // is ABSTRACT_STREAM -> ABSTRACT_DGRAM and LISTENERS ->
        // UNIX_DGRAM_BOUND everywhere both are taken.
        match (&uaddr, key) {
            (UnixAddr::Abstract(n), _) => {
                let name = (self.net_ns_id(), n.clone());
                let mut stream_reg = ABSTRACT_STREAM.lock();
                let dgram_reg = ABSTRACT_DGRAM.lock();
                let in_use = stream_reg.as_ref().is_some_and(|m| m.contains_key(&name))
                    || dgram_reg.as_ref().is_some_and(|m| m.contains_key(&name));
                if in_use {
                    return SocketOpResult::Err(SockError::AddrInUse);
                }
                // Abstract binds are complete at bind() (no separate
                // listen insert needed): register the socket now.
                stream_reg
                    .get_or_insert_with(BTreeMap::new)
                    .insert(name, self.clone());
            }
            (UnixAddr::Path(_), Some(key)) => {
                // The name is this socket's from here on. A connect before
                // listen() finds a socket that does not listen: ECONNREFUSED.
                if !insert_bound_unix_path(&key, self) {
                    return SocketOpResult::Err(SockError::AddrInUse);
                }
                *self.bound_unix_path.lock() = Some(key);
            }
            _ => return SocketOpResult::Err(SockError::InvalidArg),
        }
        *state = SocketState::UnixBound { addr: uaddr };
        SocketOpResult::Ok(0)
    }

    /// See [`Self::bind_unix_stream`].
    fn bind_unix_dgram(
        self: &TcbArc<Self>,
        addr: &SockAddr,
        made: Option<UnixPathKey>,
    ) -> SocketOpResult {
        if addr.family != AF_UNIX {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let uaddr = match UnixAddr::parse(&addr.body) {
            Some(UnixAddr::Unnamed) => UnixAddr::Abstract(autobind_name()),
            Some(a) => a,
            None => return SocketOpResult::Err(SockError::InvalidArg),
        };
        // The path walk can sleep, so it comes before any lock.
        let key = match &uaddr {
            UnixAddr::Path(p) => Some(made.unwrap_or_else(|| UnixPathKey::for_current_path(p))),
            _ => None,
        };
        let mut state = self.state.lock();
        if !matches!(&*state, SocketState::Fresh) {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        // One unix table in Linux: check the stream registry as
        // well as the datagram one, under both locks (order
        // LISTENERS -> UNIX_DGRAM_BOUND, ABSTRACT_STREAM ->
        // ABSTRACT_DGRAM, as in the stream bind).
        match (&uaddr, key) {
            (UnixAddr::Path(_), Some(key)) => {
                if !insert_bound_unix_path(&key, self) {
                    return SocketOpResult::Err(SockError::AddrInUse);
                }
                *self.bound_unix_path.lock() = Some(key);
            }
            (UnixAddr::Abstract(n), _) => {
                let stream_reg = ABSTRACT_STREAM.lock();
                let mut bound = ABSTRACT_DGRAM.lock();
                let key = (self.net_ns_id(), n.clone());
                let in_use = stream_reg.as_ref().is_some_and(|m| m.contains_key(&key))
                    || bound.as_ref().is_some_and(|m| m.contains_key(&key));
                if in_use {
                    return SocketOpResult::Err(SockError::AddrInUse);
                }
                bound
                    .get_or_insert_with(BTreeMap::new)
                    .insert(key, self.clone());
            }
            _ => return SocketOpResult::Err(SockError::InvalidArg),
        }
        *state = SocketState::UnixDgram {
            addr: Some(uaddr),
            inbox: TcbQueue::new(),
            peer: None,
            send_waiters: send_room::SendWaiters::default(),
        };
        SocketOpResult::Ok(0)
    }

    fn dispatch_unix_stream(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => self.bind_unix_stream(&addr, None),
            SocketOp::Listen { backlog } => {
                // SO_PEERCRED on clients of a listening Unix socket reflects
                // the credentials in effect when listen() established the
                // endpoint (important for systemd socket activation).
                self.set_local_cred(crate::handlers::current_ucred());
                self.set_local_groups(crate::handlers::current_groups());
                let mut state = self.state.lock();
                let addr = match &mut *state {
                    SocketState::UnixBound { addr } => addr.clone(),
                    // `unix_listen` accepts TCP_LISTEN as well as TCP_CLOSE: a
                    // repeat listen() only updates the backlog (#4094).
                    // Socket-activated daemons re-listen on inherited fds,
                    // so this must not be -EINVAL.
                    SocketState::UnixListener { backlog: b, .. } => {
                        *b = self.clamp_backlog(backlog);
                        drop(state);
                        // peer_wait wake (#4094): a grown backlog may
                        // admit a parked blocking connect.
                        narf_net::readiness::notify(0);
                        return SocketOpResult::Ok(0);
                    }
                    _ => return SocketOpResult::Err(SockError::InvalidArg),
                };
                *state = SocketState::UnixListener {
                    addr: addr.clone(),
                    pending: TcbQueue::new(),
                    backlog: self.clamp_backlog(backlog),
                    shutdown: 0,
                };
                // A fresh listener is not ready; drop any level a prior
                // state left on the accept cell.
                self.set_listener_readiness_mask(0);
                #[cfg(feature = "unix-latency-trace")]
                self.listen_owner_tid
                    .store(narf_scheduler::current_task_id().raw(), Ordering::Relaxed);
                // `unix_listen` looks at this socket alone: its name was made
                // its own in bind(). A pathname that went when the last
                // descriptor was closed with the socket in flight in an
                // SCM_RIGHTS message is taken again, unless somebody has it by
                // now.
                if matches!(addr, UnixAddr::Path(_)) {
                    drop(state);
                    let bound = self.bound_unix_path.lock().clone();
                    if let Some(key) = bound {
                        LISTENERS
                            .lock()
                            .get_or_insert_with(BTreeMap::new)
                            .entry(key)
                            .or_insert_with(|| self.clone());
                    }
                }
                SocketOpResult::Ok(0)
            }
            SocketOp::Accept => {
                // Pop from the pending queue and reconcile the durable level
                // before releasing `state`: a subsequent blocking accept must
                // park, rather than treating the drained queue as still ready.
                let mut state = self.state.lock();
                match &mut *state {
                    SocketState::UnixListener { pending, .. } => {
                        if let Some(s) = pending.pop_front() {
                            s.pending_accept.store(false, Ordering::Release);
                            self.set_listener_readiness(!pending.is_empty());
                            // peer_wait wake (#4094): accept drained
                            // a slot for a parked blocking connect.
                            narf_net::readiness::notify(0);
                            SocketOpResult::Accepted {
                                socket: s,
                                peer: None,
                            }
                        } else {
                            SocketOpResult::Err(SockError::WouldBlock)
                        }
                    }
                    _ => SocketOpResult::Err(SockError::InvalidArg),
                }
            }
            SocketOp::Connect { addr } => {
                if addr.family != AF_UNIX {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                let uaddr = match UnixAddr::parse(&addr.body) {
                    Some(a @ (UnixAddr::Path(_) | UnixAddr::Abstract(_))) => a,
                    _ => return SocketOpResult::Err(SockError::InvalidArg),
                };
                let mut path_key = None;
                let listener = match &uaddr {
                    UnixAddr::Path(p) => {
                        let (key, inode) = match UnixPathKey::find(p) {
                            Ok(found) => found,
                            Err(error) => return SocketOpResult::Err(error),
                        };
                        let found = LISTENERS.lock().as_ref().and_then(|m| m.get(&key).cloned());
                        if found.as_ref().is_some_and(|found| found.kind != self.kind) {
                            return SocketOpResult::Err(SockError::ProtoType);
                        }
                        if let Some(Err(error)) = found
                            .as_ref()
                            .map(|found| found.unix_found(p, &key, inode.as_ref()))
                        {
                            return SocketOpResult::Err(error);
                        }
                        path_key = Some(key);
                        found
                    }
                    // `unix_abstract_hash`: the name of another type is another.
                    UnixAddr::Abstract(n) => ABSTRACT_STREAM
                        .lock()
                        .as_ref()
                        .and_then(|m| m.get(&(self.net_ns_id(), n.clone())).cloned())
                        .filter(|found| found.kind == self.kind),
                    UnixAddr::Unnamed => None,
                };
                let listener = match listener {
                    Some(l) => l,
                    // Linux `unix_find_bsd` (net/unix/af_unix.c): a connect to a
                    // PATHNAME that does not exist is -ENOENT (kern_path failure);
                    // a path bound by a socket of the WRONG type is -EPROTOTYPE
                    // (`sk->sk_type != type` — a datagram socket occupies the path
                    // this stream connect targeted); any other resolvable path with
                    // no live stream listener is -ECONNREFUSED. Abstract names have
                    // no filesystem node, so a miss is always -ECONNREFUSED.
                    None => {
                        return match &path_key {
                            Some(key) if !key.is_of_node() => {
                                SocketOpResult::Err(SockError::NoEntry)
                            }
                            Some(key) if unix_dgram_bound_at(key) => {
                                SocketOpResult::Err(SockError::ProtoType)
                            }
                            _ => SocketOpResult::Err(SockError::ConnectionRefused),
                        };
                    }
                };
                // #1103 staging seam (kernel-test only): an armed hook runs
                // here, after the registry lookup cloned the listener `Arc`
                // and before the enqueue-time state check — the exact point
                // where a racing last-close can interleave. The hook is
                // copied out of the lock before it is called, so it never
                // runs while the seam lock is held.
                #[cfg(feature = "kernel-test")]
                {
                    let hook = *UNIX_CONNECT_PRE_ENQUEUE_HOOK.lock();
                    if let Some(hook) = hook {
                        hook(&listener);
                    }
                }
                // Reject an already-connected (or otherwise non-connectable) fd
                // BEFORE minting/queuing any server endpoint. The old order
                // pushed server_end onto the listener's pending queue and only
                // THEN validated the client's state, so a second connect(2) on
                // the same fd (Linux returns EISCONN) — or any connect on a
                // non-Fresh socket — left a GHOST pending connection whose
                // client half was never wired: its rx ring had no writer, so
                // accept() returned a permanently POLLIN-silent fd. That is the
                // dbus-broker system-bus strand — an accepted connection that
                // never becomes readable, so the daemon never reads the client's
                // AUTH and the client blocks forever. Peek the client state now;
                // the commit happens after the server end is safely queued (so a
                // listener torn down mid-connect leaves the client fd usable,
                // not half-connected).
                // `unix_stream_connect` switch (after the peer lookup):
                // TCP_CLOSE proceeds, TCP_ESTABLISHED is EISCONN, anything
                // else (a listener) is EINVAL.
                let local_addr = match &*self.state.lock() {
                    SocketState::Fresh => None,
                    SocketState::UnixBound { addr } => Some(addr.clone()),
                    SocketState::UnixConnected { .. } => {
                        return SocketOpResult::Err(SockError::AlreadyConnected)
                    }
                    _ => return SocketOpResult::Err(SockError::InvalidArg),
                };
                // `security_unix_stream_connect`.
                if matches!(uaddr, UnixAddr::Abstract(_)) {
                    if let Err(error) = listener.landlock_reach_abstract() {
                        return SocketOpResult::Err(error);
                    }
                }
                // `unix_create1` for the other end.
                let Some(memory) = SocketFile::memory() else {
                    return SocketOpResult::Err(SockError::NoMemory);
                };
                // Mint two ring buffers; one direction each.
                let a_to_b = Arc::new(RingBuf::new());
                let b_to_a = Arc::new(RingBuf::new());
                // Give the new accepted endpoint to the listener's
                // pending queue; configure our local state with
                // the matching pair.
                let server_end = SocketFile::with_protocol_in(
                    AF_UNIX,
                    self.kind,
                    0,
                    self.net_ns_id(),
                    true,
                    None,
                );
                server_end.set_memory(memory);
                {
                    let mut srv_state = server_end.state.lock();
                    *srv_state = SocketState::UnixConnected {
                        tx: b_to_a.clone(),
                        rx: a_to_b.clone(),
                        local_addr: None,
                    };
                }
                // `sk_clone_lock` copies the listener's receive flags to the
                // accepted socket. This also marks the accepted endpoint's rx
                // ring so its peer captures automatic credentials at send time.
                server_end.set_passcred(listener.passcred());
                // Credentials: the accepted server end owns the listener's
                // identity, and each end's SO_PEERCRED reports the other's.
                // (The listener process typically inherits/re-owns the
                // accepted fd, so the server end's local_cred = listener's.)
                let listener_cred = listener.local_cred();
                let listener_groups = listener.local_groups();
                // Linux snapshots the connector's effective credentials at
                // connect time. A process may legitimately setuid between
                // socket() and connect(); creation-time credentials would
                // grant D-Bus policy under the wrong identity.
                let client_cred = crate::handlers::current_ucred();
                let client_groups = crate::handlers::current_groups();
                self.set_local_cred(client_cred);
                self.set_local_groups(client_groups.clone());
                server_end.set_local_cred(listener_cred);
                server_end.set_local_groups(listener_groups.clone());
                server_end.set_peer_cred(client_cred);
                server_end.set_peer_groups(client_groups);
                // The accepted end's peer name is the client's bound address
                // (unnamed when it never bound); the client's peer name is
                // the listener address it connected to, set at commit below.
                *server_end.peer_unix_addr.lock() = local_addr.clone();
                {
                    let mut lst = listener.state.lock();
                    // A listener whose receive side was shut down refuses
                    // new connects (`unix_stream_connect` on a
                    // RCV_SHUTDOWN listener is ECONNREFUSED), while
                    // connections queued before the shutdown stay
                    // acceptable.
                    if let SocketState::UnixListener {
                        pending,
                        addr,
                        backlog,
                        shutdown,
                    } = &mut *lst
                    {
                        if *shutdown & RCV_SHUTDOWN != 0 {
                            return SocketOpResult::Err(SockError::ConnectionRefused);
                        }
                        // `unix_recvq_full` (#4094): queue length past
                        // `sk_max_ack_backlog` refuses the connect
                        // with EAGAIN; the client stays Fresh/Bound,
                        // so a blocking caller parks and re-executes
                        // (handler) and a nonblocking one sees EAGAIN,
                        // exactly as `unix_stream_connect`.
                        if pending.len() > *backlog as usize {
                            return SocketOpResult::Err(SockError::WouldBlock);
                        }
                        if let SocketState::UnixConnected { local_addr, .. } =
                            &mut *server_end.state.lock_nested(1)
                        {
                            *local_addr = Some(addr.clone());
                        }
                        // Publish only after the queued endpoint has its state
                        // and local name. A refused connect never gets a row.
                        proc_sockets::track(&server_end);
                        pending.push_back(server_end);
                        // Durable per-fd wake: fire the acceptor armed on the
                        // listener's cell directly. poll_readiness clears it when
                        // accept drains the queue.
                        listener.listener_readiness.set(narf_filesystem::POLL_IN, 0);
                        // Linux wait-queue: fire on every event even at the same level.
                        listener.listener_readiness.notify(narf_filesystem::POLL_IN);
                    } else {
                        return SocketOpResult::Err(SockError::ConnectionRefused);
                    }
                }
                // [VERIFY-PROBE] Unconditional: a SUCCESSFUL connect to a
                // per-user session bus (/run/user/<uid>/bus) means user@<uid>'s
                // systemd --user is up serving its bus — i.e. the D-Bus reset
                // that was stopping user@957 is gone. Before the AF_UNIX
                // targeted-wake fix the greeter only ever reached the SYSTEM bus.
                // This prints in a CLEAN fast boot even while the console is
                // otherwise quiet, giving a yes/no on the desktop path.
                if let UnixAddr::Path(p) = &uaddr {
                    if p.contains("/run/user/") && p.ends_with("/bus") {
                        use core::fmt::Write as _;
                        let _ = writeln!(
                            narf_console::Writer,
                            "SESSIONBUS-CONNECT path={} by={}",
                            p,
                            crate::handlers::proc_comm_of_task(crate::handlers::current_task_id())
                                .unwrap_or_default()
                        );
                    }
                }
                // Wayland/dbus connect-latency diagnostic: stamp WHO connected
                // to WHICH listener path and WHEN, so a slow accept()or is
                // measurable from the serial log (pairs with UNIXACC below).
                //
                // Also available under `unix-latency-trace` alone: the full
                // syscall firehose writes every syscall to the SYNCHRONOUS
                // serial console, which inflates the very gap these two lines
                // measure. Measuring it needs a quiet boot.
                #[cfg(any(feature = "syscall-trace", feature = "unix-latency-trace"))]
                {
                    use core::fmt::Write as _;
                    let comm =
                        crate::handlers::proc_comm_of_task(crate::handlers::current_task_id())
                            .unwrap_or_default();
                    if crate::syscall::unix_latency_line_wanted(&comm) {
                        let path = match &uaddr {
                            UnixAddr::Path(p) => p.as_str(),
                            UnixAddr::Abstract(_) => "<abstract>",
                            UnixAddr::Unnamed => "<unnamed>",
                        };
                        let _ = writeln!(
                            narf_console::ConsoleOnlyWriter,
                            "UNIXENQ ms={} from={} path={}",
                            narf_scheduler::narf_time::monotonic_ns() / 1_000_000,
                            comm,
                            path,
                        );
                    }
                }
                // Wake a server parked in poll/accept on the listener so it
                // accepts the new connection immediately (not on a fallback
                // timer). notify(0) wakes AND bumps the readiness generation, so
                // a server blocked in accept/epoll_wait with an INFINITE timeout
                // (deadline never passes) actually breaks out of its re-park to
                // re-run the accept check — a bare wake would just re-park it
                // forever (the connection sits unaccepted; observed as weston
                // never serving an external client). See the send path above.
                narf_net::readiness::notify(0);
                // Commit the client end. Its state was validated (Fresh|Bound)
                // BEFORE server_end was queued, so an already-connected fd was
                // rejected up front and no ghost was ever created; `local_addr`
                // was captured at that check.
                *self.state.lock() = SocketState::UnixConnected {
                    tx: a_to_b,
                    rx: b_to_a,
                    local_addr,
                };
                // SO_PASSCRED may have been enabled before connect(). Publish
                // it to the newly installed receive ring.
                self.set_passcred(self.passcred());
                self.set_peer_cred(listener_cred);
                self.set_peer_groups(listener_groups);
                *self.peer_unix_addr.lock() = Some(uaddr.clone());
                SocketOpResult::Ok(0)
            }
            // `unix_stream_sendmsg`: a destination address on a stream socket
            // is EISCONN when connected and EOPNOTSUPP otherwise (MSG_OOB is
            // checked first, in `do_send`'s leading test).
            SocketOp::Send {
                flags,
                addr: Some(_),
                ..
            } if self.kind == SOCK_STREAM && flags & MSG_OOB == 0 => {
                if matches!(&*self.state.lock(), SocketState::UnixConnected { .. }) {
                    SocketOpResult::Err(SockError::AlreadyConnected)
                } else {
                    SocketOpResult::Err(SockError::NotSupported)
                }
            }
            SocketOp::Send {
                buf,
                flags,
                addr: _,
            } => match self.do_send(buf, flags, None) {
                Ok(n) => SocketOpResult::Ok(n as u64),
                Err(e) => SocketOpResult::Err(e),
            },
            SocketOp::Recv { buf, flags }
                if self.kind == SOCK_SEQPACKET || self.kind == SOCK_DGRAM =>
            {
                // `unix_dgram_recvmsg` (seqpacket shares it): MSG_OOB is
                // -EOPNOTSUPP without CONFIG_AF_UNIX_OOB, before any dequeue.
                if flags & MSG_OOB != 0 {
                    return SocketOpResult::Err(SockError::NotSupported);
                }
                let state = self.state.lock();
                let rx = match &*state {
                    SocketState::UnixConnected { rx, .. } => rx.clone(),
                    _ => return SocketOpResult::Err(SockError::NotConnected),
                };
                drop(state);
                match rx.read_packet(buf, flags & MSG_PEEK != 0) {
                    Some((copied, full_len)) if copied < full_len => {
                        SocketOpResult::ReceivedTruncated {
                            copied,
                            full_len,
                            peer: None,
                        }
                    }
                    Some((n, _)) => SocketOpResult::Received { n, peer: None },
                    None if rx.is_closed() => SocketOpResult::Received { n: 0, peer: None },
                    None => SocketOpResult::Err(SockError::WouldBlock),
                }
            }
            SocketOp::Recv { buf, flags } => match self.do_recv(buf, flags) {
                Ok((n, peer)) => SocketOpResult::Received { n, peer },
                Err(e) => SocketOpResult::Err(e),
            },
            SocketOp::Shutdown { how } => {
                // Linux `unix_shutdown` (net/unix/af_unix.c) rejects an
                // out-of-range mode BEFORE anything else: `if (mode < SHUT_RD ||
                // mode > SHUT_RDWR) return -EINVAL`. `how` arrives as u32, so a
                // negative int (mode < SHUT_RD) presents as a large value caught
                // by `how > SHUT_RDWR`.
                if how > SHUT_RDWR {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                // `unix_shutdown` records the bits even on an
                // unconnected socket, where it still returns 0 and
                // poll gains IN|RDNORM|RDHUP (#4193).
                self.record_shutdown(how);
                let mut state = self.state.lock();
                match &mut *state {
                    SocketState::UnixConnected { tx, rx, .. } => {
                        let (rx, tx) = (rx.clone(), tx.clone());
                        drop(state);
                        RingBuf::shutdown_unix(&rx, &tx, how);
                        // Explicit shutdown must wake an infinite-timeout
                        // poll/epoll waiter just like final descriptor close.
                        narf_net::readiness::notify(0);
                        SocketOpResult::Ok(0)
                    }
                    // A listening socket records the shutdown bits and
                    // stays in TCP_LISTEN: a receive shutdown refuses new
                    // connects and polls IN|RDNORM|RDHUP (HUP once both
                    // directions shut), queued connections stay
                    // acceptable, and a write shutdown alone changes
                    // nothing observable. Publish and fire the new level
                    // under the state lock so a waiter armed on the
                    // listener wakes with the terminal bits.
                    SocketState::UnixListener { shutdown, .. } => {
                        *shutdown |= match how {
                            SHUT_RD => RCV_SHUTDOWN,
                            SHUT_WR => SEND_SHUTDOWN,
                            _ => SHUTDOWN_MASK,
                        };
                        let bits = self.listener_poll_bits(&state).unwrap_or(0);
                        self.set_listener_readiness_mask(bits);
                        if bits != 0 {
                            self.listener_readiness.notify(bits);
                        }
                        drop(state);
                        narf_net::readiness::notify(0);
                        SocketOpResult::Ok(0)
                    }
                    // Linux `unix_shutdown` ALWAYS returns 0, even on an
                    // unconnected AF_UNIX socket. INET/INET6 keep ENOTCONN (TCP
                    // `inet_shutdown` on an unconnected socket → -ENOTCONN).
                    _ => {
                        drop(state);
                        if self.domain == AF_UNIX {
                            SocketOpResult::Ok(0)
                        } else {
                            SocketOpResult::Err(SockError::NotConnected)
                        }
                    }
                }
            }
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// AF_INET SOCK_STREAM dispatcher. Loopback only — connect to
    /// 127.0.0.1 finds the listener in INET_LISTENERS and pairs
    /// up two ring buffers. Non-loopback addresses fail with
    /// ConnectionRefused; that path lights up when the NIC TX
    /// path + TCP state machine land.
    fn dispatch_inet_stream(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => {
                // `inet_bind_sk` + `__inet_bind` check order: short addrlen
                // (EINVAL) → foreign family (EAFNOSUPPORT; AF_UNSPEC only
                // with INADDR_ANY) → non-local address (EADDRNOTAVAIL) →
                // privileged port (EACCES) → already bound (EINVAL) → port
                // conflict (EADDRINUSE, `inet_csk_get_port`).
                if addr.body.len() < SOCKADDR_IN_BODY_LEN {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                let any = addr.body[2..6] == [0, 0, 0, 0];
                if addr.family != AF_INET && !(addr.family == 0 /* AF_UNSPEC */ && any) {
                    return SocketOpResult::Err(SockError::AfNoSupport);
                }
                // sockaddr_in body: port (u16 BE) + ip (u32 BE).
                let port = u16::from_be_bytes([addr.body[0], addr.body[1]]);
                let ip =
                    u32::from_be_bytes([addr.body[2], addr.body[3], addr.body[4], addr.body[5]]);
                if let Err(e) = self.inet4_bind_precheck(ip, Some(port)) {
                    return SocketOpResult::Err(e);
                }
                let mut state = self.state.lock();
                if Self::inet_portless(&state).is_none() {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                match self.tcp_bind_port(TcpAddr::V4(ip), port) {
                    Ok(port) => {
                        *state = SocketState::InetListener {
                            addr: ip,
                            port,
                            backlog: 0,
                            pending: AcceptQueue::default(),
                            listen_id: None,
                            listening: false,
                        };
                        SocketOpResult::Ok(0)
                    }
                    Err(e) => SocketOpResult::Err(e),
                }
            }
            SocketOp::Listen { backlog } => {
                let mut state = self.state.lock();
                // `__inet_listen_sk` → `inet_csk_listen_start` → `get_port(sk,
                // 0)`: listen(2) on a TCP socket without a port autobinds it to
                // an ephemeral one, on INADDR_ANY if it was never bound, rather
                // than failing.
                if let Some(addr) = Self::inet_portless(&state) {
                    let TcpAddr::V4(addr) = addr.unwrap_or(TcpAddr::V4(0)) else {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    };
                    match self.tcp_claim_port(TcpAddr::V4(addr), 0, None) {
                        Ok(port) => {
                            *state = SocketState::InetListener {
                                addr,
                                port,
                                backlog: 0,
                                pending: AcceptQueue::default(),
                                listen_id: None,
                                listening: false,
                            };
                        }
                        Err(e) => return SocketOpResult::Err(e),
                    }
                }
                match &mut *state {
                    SocketState::InetListener {
                        addr,
                        port,
                        backlog: b,
                        pending,
                        listen_id,
                        listening,
                    } => {
                        if !*listening {
                            if let Err(e) = self.start_listening(&INET_LISTENERS, *addr, *port) {
                                return SocketOpResult::Err(e);
                            }
                        }
                        *b = self.clamp_backlog(backlog);
                        pending.set_backlog(*b);
                        *listening = true;
                        // Leaving TCP_CLOSE: drop the bound/stopped
                        // terminal HUP|OUT level from the accept cell.
                        self.set_listener_readiness_mask(if pending.is_empty() {
                            0
                        } else {
                            narf_filesystem::POLL_IN
                        });
                        let addr = *addr;
                        let port = *port;
                        if let Some(id) = *listen_id {
                            narf_net::tcp::core::set_backlog(id, backlog as usize);
                        }
                        // Non-loopback (0.0.0.0 / wired IP) binds also open a
                        // kernel-stack listener so off-box clients reach us.
                        // 127.x stays loopback-only (the INET_LISTENERS map).
                        if (addr >> 24) != 127
                            && listen_id.is_none()
                            && self.sk_shutdown() & (RCV_SHUTDOWN as u8) == 0
                        {
                            let a = addr.to_be_bytes();
                            let oif = self.options.lock().bindtodevice_index;
                            if let Ok(id) = narf_net::tcp_stack::listen_on_in(
                                self.net_ns_id(),
                                a,
                                port,
                                backlog as usize,
                                oif,
                            ) {
                                self.apply_tcp_options_to_tcb(id);
                                self.tell_choice(id, &self.options.lock());
                                *listen_id = Some(id);
                                pending.share(id);
                                // The TCP stack publishes accept-ready events
                                // by listener TCB id. Bridge that key directly
                                // to this fd's durable accept cell before
                                // publishing the owner, so an incoming SYN/ACK
                                // cannot be lost between those registrations.
                                crate::handlers::register_tcb_readiness(
                                    id,
                                    self.listener_readiness.clone(),
                                );
                                // This task owns the listener — targeted
                                // accept-ready wakes go only to it.
                                crate::handlers::set_tcb_owner(
                                    id,
                                    crate::handlers::current_task_id(),
                                );
                            }
                        }
                        SocketOpResult::Ok(0)
                    }
                    // `__inet_listen_sk`: any state but CLOSE/LISTEN → EINVAL.
                    _ => SocketOpResult::Err(SockError::InvalidArg),
                }
            }
            SocketOp::Accept => {
                // `inet_csk_accept`: `sk_state != TCP_LISTEN` → EINVAL. A
                // bound-but-not-listening socket is NOT an empty listener.
                let kernel_listen_id = {
                    let state = self.state.lock();
                    match &*state {
                        SocketState::InetListener {
                            listening: true,
                            listen_id,
                            ..
                        } => *listen_id,
                        _ => return SocketOpResult::Err(SockError::InvalidArg),
                    }
                };
                // Kernel-stack listener first: pop a completed off-box
                // connection from the accept-queue (its SYN/handshake was
                // driven by tcp_stack::rx_handler) and wrap the child TCB
                // as an InetWired endpoint whose send/recv forward to the
                // stack.
                if let Some(lid) = kernel_listen_id {
                    if let Ok(Some(child_id)) = narf_net::tcp_stack::accept(lid) {
                        let child = SocketFile::new(AF_INET, SOCK_STREAM);
                        child.set_net_ns_id(self.net_ns_id());
                        let options = self.options.lock().of_accepted();
                        *child.options.lock() = options;
                        // `inet_csk_clone_lock` clears what is about the queue.
                        child.options.lock().tcp_defer_accept = 0;
                        // The listener may be bound to another device since.
                        child.set_device_option(narf_net::tcp::core::bound_device(child_id));
                        child.take_from_syn(child_id);
                        child.inherit_tstamp(self);
                        child.inherit_cgroup(self);
                        child.charge_accepted();
                        child.apply_tcp_options_to_tcb(child_id);
                        #[cfg(feature = "container")]
                        let namespace = self.net_namespace.lock().clone();
                        #[cfg(feature = "container")]
                        if let Some(namespace) = namespace {
                            child.set_net_namespace(namespace);
                        }
                        // `inet_csk_accept` hands back the child sock whose
                        // `inet_daddr` / `inet_dport` the handshake filled in
                        // from the SYN; `inet_getname(peer)` and accept(2)'s
                        // address report them.
                        let (peer_addr, peer_port) = narf_net::tcp_stack::endpoints(child_id)
                            .map(|(_, _, remote, port)| (u32::from_be_bytes(remote), port))
                            .unwrap_or((0, 0));
                        {
                            let mut cs = child.state.lock();
                            *cs = SocketState::InetWired {
                                tcb_id: child_id,
                                peer_addr,
                                peer_port,
                            };
                        }
                        // The accepting task owns this connection — targeted
                        // data-ready wakes go only to it.
                        crate::handlers::set_tcb_owner(
                            child_id,
                            crate::handlers::current_task_id(),
                        );
                        let state = self.state.lock();
                        if let SocketState::InetListener {
                            listening: true,
                            pending,
                            listen_id,
                            ..
                        } = &*state
                        {
                            pending.fill();
                            let ready = !pending.is_empty()
                                || listen_id
                                    .map(narf_net::tcp_stack::listen_has_pending)
                                    .unwrap_or(false);
                            self.set_listener_readiness(ready);
                        }
                        return SocketOpResult::Accepted {
                            socket: child,
                            peer: None,
                        };
                    }
                }
                // Loopback pending queue.
                let mut state = self.state.lock();
                match &mut *state {
                    SocketState::InetListener {
                        listening: true,
                        pending,
                        listen_id,
                        ..
                    } => {
                        if let Some(s) = pending.pop_front() {
                            let ready = !pending.is_empty()
                                || listen_id
                                    .map(narf_net::tcp_stack::listen_has_pending)
                                    .unwrap_or(false);
                            self.set_listener_readiness(ready);
                            drop(state);
                            s.accepted_by_current();
                            SocketOpResult::Accepted {
                                socket: s,
                                peer: None,
                            }
                        } else {
                            SocketOpResult::Err(SockError::WouldBlock)
                        }
                    }
                    _ => SocketOpResult::Err(SockError::InvalidArg),
                }
            }
            SocketOp::Connect { addr } => {
                // `__inet_stream_connect`: AF_UNSPEC dissolves the association
                // (`tcp_disconnect`) and succeeds.
                if addr.family == AF_UNSPEC {
                    self.inet_stream_disconnect();
                    return SocketOpResult::Ok(0);
                }
                // The socket-state switch runs BEFORE `tcp_v4_connect` looks at
                // the address: SS_CONNECTING reports the handshake, a
                // connected socket is EISCONN, and so is a listener
                // (`sk_state != TCP_CLOSE`). Checking state first also keeps a
                // doomed connect from enqueueing a ghost server end on the
                // target listener.
                if let Some(r) = self.inet_connect_progress() {
                    return r;
                }
                if !Self::inet_stream_connectable(&self.state.lock()) {
                    return SocketOpResult::Err(SockError::AlreadyConnected);
                }
                // `tcp_v4_connect`: addrlen < sizeof(sockaddr_in) → EINVAL,
                // then a foreign family → EAFNOSUPPORT.
                if addr.body.len() < SOCKADDR_IN_BODY_LEN {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                if addr.family != AF_INET {
                    return SocketOpResult::Err(SockError::AfNoSupport);
                }
                let port = u16::from_be_bytes([addr.body[0], addr.body[1]]);
                let ip =
                    u32::from_be_bytes([addr.body[2], addr.body[3], addr.body[4], addr.body[5]]);
                self.tcp_connect4(ip, port)
            }
            SocketOp::Send {
                buf,
                flags,
                addr: _,
            } => match self.do_send(buf, flags, None) {
                Ok(n) => SocketOpResult::Ok(n as u64),
                Err(e) => SocketOpResult::Err(e),
            },
            SocketOp::Recv { buf, flags } => {
                // `tcp_recvmsg`: MSG_ERRQUEUE → `inet_recv_error`, before
                // anything else.
                if flags & MSG_ERRQUEUE != 0 {
                    return self.inet_recv_error(buf);
                }
                if flags & MSG_OOB != 0 {
                    // `tcp_recv_urg`: a queued urgent byte is the
                    // answer; none queued is EINVAL (listener
                    // ENOTCONN), as before (#4124).
                    return self.recv_urgent(buf, flags);
                }
                match self.do_recv(buf, flags) {
                    Ok((n, peer)) => SocketOpResult::Received { n, peer },
                    Err(e) => SocketOpResult::Err(e),
                }
            }
            SocketOp::Shutdown { how } => {
                // `inet_shutdown`: a `how` outside SHUT_RD..=SHUT_RDWR is
                // EINVAL before the socket state is consulted.
                if how > SHUT_RDWR {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                // `inet_shutdown` sets `sk_shutdown` before the
                // TCP_CLOSE ENOTCONN, and the bits survive a later
                // `listen()` (#4193).
                self.record_shutdown(how);
                let mut state = self.state.lock();
                match &mut *state {
                    SocketState::InetConnected { tx, rx, .. } => {
                        let (rx, tx) = (rx.clone(), tx.clone());
                        drop(state);
                        // Half-close, as `tcp_shutdown`: only the named
                        // direction closes, so the peer sees RDHUP and can
                        // still send. `close()` on the ring also latched
                        // HUP, reporting a hangup for a mere SHUT_WR.
                        RingBuf::shutdown_tcp(&rx, &tx, how);
                        if how != SHUT_RD {
                            if let Some(end) = &tx.writer {
                                end.finish(self.left_within_host());
                            }
                            Self::psock_loopback_fin(&rx, &tx, false);
                        }
                        narf_net::readiness::notify(0);
                        SocketOpResult::Ok(0)
                    }
                    SocketState::InetWired { tcb_id, .. } => {
                        // SHUT_WR / SHUT_RDWR queue a FIN after the pending
                        // data; SHUT_RD makes drained reads return 0.
                        // ENOTCONN once the connection is gone (TCP_CLOSE).
                        let how = match how {
                            SHUT_RD => narf_net::tcp_stack::Shutdown::Read,
                            SHUT_WR => narf_net::tcp_stack::Shutdown::Write,
                            _ => narf_net::tcp_stack::Shutdown::Both,
                        };
                        let id = *tcb_id;
                        drop(state);
                        match narf_net::tcp_stack::shutdown_errno(id, how) {
                            Ok(()) => SocketOpResult::Ok(0),
                            Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
                        }
                    }
                    // `inet_shutdown` TCP_LISTEN arm: not an error; a shutdown
                    // that includes the receive side stops the listener
                    // (`tcp_disconnect`).
                    SocketState::InetListener {
                        listening: true, ..
                    } => {
                        if how != SHUT_WR {
                            let pending = self.inet_stop_listening_locked(&mut state);
                            drop(state);
                            drop(pending);
                            self.psock_unhash();
                        }
                        SocketOpResult::Ok(0)
                    }
                    // TCP_CLOSE (fresh or merely bound) → ENOTCONN.
                    _ => SocketOpResult::Err(SockError::NotConnected),
                }
            }
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// `__inet_stream_connect`'s SS_CONNECTING case, for a kernel-TCP connect
    /// already under way; `None` when the socket is not connecting. Still in
    /// the handshake: EALREADY (a blocking caller then waits on it, see
    /// `sys_socket_connect`). Established: SS_CONNECTED and 0 — the next
    /// connect is EISCONN. TCP_CLOSE: `sock_error()` (or ECONNABORTED), and
    /// the socket is unconnected again, free to connect anew.
    pub(crate) fn inet_connect_progress(&self) -> Option<SocketOpResult> {
        if !self.inet_connecting.load(Ordering::Acquire) {
            return None;
        }
        let Some(id) = self.kernel_tcb_id() else {
            return self.connected_within_host();
        };
        use narf_net::tcp_stack::ConnectStatus;
        Some(match narf_net::tcp_stack::connect_status(id) {
            ConnectStatus::InProgress => {
                SocketOpResult::Err(SockError::Stack(errno::EALREADY as i32))
            }
            ConnectStatus::Connected => {
                self.inet_connecting.store(false, Ordering::Release);
                SocketOpResult::Ok(0)
            }
            ConnectStatus::Failed(e) => {
                self.inet_connecting.store(false, Ordering::Release);
                self.keep_mss(narf_net::tcp::dst::mss_cache(id));
                {
                    let mut state = self.state.lock();
                    if matches!(
                        &*state,
                        SocketState::InetWired { tcb_id, .. }
                            | SocketState::Inet6Wired { tcb_id, .. } if *tcb_id == id
                    ) {
                        *state = self.tcp_closed_state();
                    }
                }
                // `sk->sk_prot->disconnect`: nothing of the dead attempt stays.
                narf_net::tcp_stack::remove_tcb(id);
                narf_net::tcp_stack::release(id);
                SocketOpResult::Err(SockError::from_stack(e))
            }
        })
    }

    /// SS_CONNECTING (see [`Self::inet_connect_progress`]).
    pub(crate) fn inet_connect_pending(&self) -> bool {
        self.inet_connecting.load(Ordering::Acquire)
    }

    /// See the `connect_timeo_errno` field.
    pub(crate) fn connect_timeo_errno(&self) -> &core::sync::atomic::AtomicI32 {
        &self.connect_timeo_errno
    }

    /// TCP_SYNCNT as set on this socket, 0 if it is not.
    pub(crate) fn tcp_syncnt(&self) -> u8 {
        self.options.lock().tcp_syncnt as u8
    }

    /// Record a kernel-TCP connect that `connect_start_in` began: the socket
    /// is SS_CONNECTING with its TCB, and this connect returns EINPROGRESS (a
    /// blocking caller then waits). A socket that stopped being connectable
    /// meanwhile keeps its state; the new TCB is aborted and it is EISCONN.
    ///
    /// `state` is locked before the options are copied and until the TCB can be
    /// found by it, so an option that is set meanwhile is not lost (see
    /// [`Self::update_tcb`]).
    fn inet_connect_begun(&self, tcb_id: u32, wired: SocketState) -> SocketOpResult {
        let mut state = self.state.lock();
        if !Self::inet_stream_connectable(&state) {
            drop(state);
            let _ = narf_net::tcp_stack::close_linger(tcb_id, true);
            return SocketOpResult::Err(SockError::AlreadyConnected);
        }
        self.apply_tcp_options_to_tcb(tcb_id);
        *state = wired;
        self.inet_connecting.store(true, Ordering::Release);
        drop(state);
        // Record the connecting task as the TCB's owner, as listen and accept
        // already do. Without an owner every segment of an actively opened
        // connection fell through `wake_io_waiters` to the wake-ALL fallback,
        // re-running every parked non-durable poller in the system; with one,
        // the stack's notify reaches this socket's cell and its owner only.
        crate::handlers::set_tcb_owner(tcb_id, crate::handlers::current_task_id());
        SocketOpResult::Err(SockError::InProgress)
    }

    /// A connect of this host to itself, whose two ends are joined without
    /// segments: the netfilter hooks see its handshake as it would pass `lo`, and
    /// IP_MINTTL counts for it. `None` when they let it through. One that they drop is a handshake that
    /// nobody hears: the socket is SS_CONNECTING with a TCB, and ends with
    /// ETIMEDOUT.
    fn inet_connect_hooks(
        &self,
        from: core::net::SocketAddr,
        to: core::net::SocketAddr,
        listener: Option<&Self>,
    ) -> Option<SocketOpResult> {
        let ns = self.net_ns_id();
        let passes = self
            .tcp_handshake_fields(to, listener)
            .is_some_and(|(ours, theirs)| {
                let theirs = theirs.as_ref();
                narf_net::tcp_stack::loopback_handshake_passes(ns, from, to, &ours, theirs)
            });
        if passes {
            return None;
        }
        let options = narf_net::tcp_stack::ConnectOptions {
            refused: listener.is_none(),
            ..self.tcp_unheard_options()
        };
        Some(
            match narf_net::tcp_stack::connect_unheard_in(ns, from, to, options) {
                Ok(tcb_id) => self.inet_connect_begun(tcb_id, self.wired_to(tcb_id, to)),
                Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
            },
        )
    }

    /// What the headers of this socket and of `listener` say in a handshake within the
    /// host with `to`. `None` when one of them takes no packet with the TTL that the
    /// SYN or its answer leaves with, and so arrives with (`tcp_v4_rcv`,
    /// `tcp_v6_rcv`).
    fn tcp_handshake_fields(
        &self,
        to: core::net::SocketAddr,
        listener: Option<&Self>,
    ) -> Option<(OwnHeaders, Option<OwnHeaders>)> {
        let (ns, v6) = (self.net_ns_id(), to.is_ipv6());
        let ours = self.options.lock().own_headers();
        let theirs = listener.map(|listener| listener.options.lock().own_headers());
        let taken = theirs.as_ref().is_none_or(|theirs| {
            theirs.ip.takes_from(ns, v6, &ours.ip) && ours.ip.takes_from(ns, v6, &theirs.ip)
        });
        taken.then_some((ours, theirs))
    }

    /// What a connect of this host to itself has that nobody has answered yet.
    fn tcp_unheard_options(&self) -> narf_net::tcp_stack::ConnectOptions {
        let o = self.options.lock();
        narf_net::tcp_stack::ConnectOptions {
            syn_retries: o.tcp_syncnt as u8,
            priority: o.ext.priority,
            ip: o.ip_fields(),
            v6only: o.ipv6_v6only,
            inet6: self.domain == AF_INET6,
            ..Default::default()
        }
    }

    /// `__inet_stream_connect`'s SS_UNCONNECTED + TCP_CLOSE case: a fresh or
    /// merely-bound socket may connect; anything else is EISCONN.
    fn inet_stream_connectable(state: &SocketState) -> bool {
        matches!(
            state,
            SocketState::Fresh
                | SocketState::InetListener {
                    listening: false,
                    ..
                }
                | SocketState::Inet6Listener {
                    listening: false,
                    ..
                }
        )
    }

    /// `tcp_recvmsg_locked` with MSG_OOB: a listener is ENOTCONN; otherwise
    /// `tcp_recv_urg` that finds no urgent byte is EINVAL.
    /// `recv(MSG_OOB)` on an INET stream: consume the ring's urgent
    /// byte (peek with MSG_PEEK), or the no-urgent-byte error.
    fn recv_urgent(&self, buf: &mut [u8], flags: u32) -> SocketOpResult {
        if let SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } =
            &*self.state.lock()
        {
            let id = *tcb_id;
            if buf.is_empty() {
                return SocketOpResult::Received { n: 0, peer: None };
            }
            if self.oobinline() {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            return match narf_net::tcp_stack::recv_oob_errno(id, flags & MSG_PEEK != 0) {
                Ok(byte) => {
                    buf[0] = byte;
                    SocketOpResult::Received { n: 1, peer: None }
                }
                Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
            };
        }
        // The error looks at the state again, so the guard of this look, which
        // lives as long as the `match`, has to be gone before it is made.
        let rx = match &*self.state.lock() {
            SocketState::InetConnected { rx, .. } | SocketState::Inet6Connected { rx, .. } => {
                Some(rx.clone())
            }
            _ => None,
        };
        let Some(rx) = rx else {
            return SocketOpResult::Err(self.inet_stream_oob_recv_error());
        };
        if buf.is_empty() {
            return SocketOpResult::Received { n: 0, peer: None };
        }
        // `tcp_recv_urg`: under SO_OOBINLINE the urgent byte is in
        // the normal stream, so recv(MSG_OOB) is -EINVAL and does
        // not consume it.
        if self.oobinline() {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        match rx.take_urgent(flags & MSG_PEEK != 0) {
            Some(byte) => {
                buf[0] = byte;
                SocketOpResult::Received { n: 1, peer: None }
            }
            None => SocketOpResult::Err(self.inet_stream_oob_recv_error()),
        }
    }

    fn inet_stream_oob_recv_error(&self) -> SockError {
        if matches!(
            &*self.state.lock(),
            SocketState::InetListener {
                listening: true,
                ..
            } | SocketState::Inet6Listener {
                listening: true,
                ..
            }
        ) {
            SockError::NotConnected
        } else {
            SockError::InvalidArg
        }
    }

    /// connect(AF_UNSPEC) on a stream socket — `tcp_disconnect`: drop an
    /// established association or stop listening, keeping any bound port.
    fn inet_stream_disconnect(self: &TcbArc<Self>) {
        self.inet_connecting.store(false, Ordering::Release);
        // `tcp_set_state(sk, TCP_CLOSE)` unhashes, a listener too.
        self.psock_unhash();
        let mut state = self.state.lock();
        match &*state {
            SocketState::InetConnected { tx, rx, .. }
            | SocketState::Inet6Connected { tx, rx, .. } => {
                // `tcp_need_reset`.
                if !(tx.psock.fin() && rx.psock.fin()) {
                    self.set_pending_error(SockError::Stack(errno::ECONNRESET as i32));
                }
                RingBuf::reset_peer(rx, tx);
                tx.close();
                rx.close();
                let (rx, tx) = (rx.clone(), tx.clone());
                *state = self.tcp_closed_state();
                drop(state);
                // The peer gets the RST.
                if let Some(end) = &tx.writer {
                    self.keep_mss(Some(end.mss()));
                    end.close(true, None, 0);
                }
                Self::psock_loopback_fin(&rx, &tx, true);
                narf_net::readiness::notify(0);
            }
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                let id = *tcb_id;
                *state = self.tcp_closed_state();
                drop(state);
                self.keep_mss(narf_net::tcp::dst::mss_cache(id));
                if narf_net::tcp::core::disconnect_is_an_error(id) {
                    self.set_pending_error(SockError::Stack(errno::ECONNRESET as i32));
                }
                // `connect(AF_UNSPEC)` is `tcp_disconnect`: an abort (RST).
                let _ = narf_net::tcp_stack::close_linger(id, true);
                crate::handlers::clear_tcb_owner(id);
            }
            SocketState::InetListener {
                listening: true, ..
            }
            | SocketState::Inet6Listener {
                listening: true, ..
            } => {
                let pending = self.inet_stop_listening_locked(&mut state);
                drop(state);
                drop(pending);
            }
            _ => {}
        }
    }

    /// Take a listening INET socket back to bound-but-closed
    /// (`inet_csk_listen_stop`): unpublish it, drop its kernel-stack listener
    /// and its not-yet-accepted connections. Caller holds `self.state`, and
    /// drops what this returns with it unlocked: each of those connections is a
    /// socket, whose own state is taken as it closes.
    #[must_use]
    fn inet_stop_listening_locked(self: &TcbArc<Self>, state: &mut SocketState) -> AcceptQueue {
        let mut stopped = AcceptQueue::default();
        match state {
            SocketState::InetListener {
                addr,
                port,
                pending,
                listen_id,
                listening,
                ..
            } => {
                if let Some(id) = listen_id.take() {
                    narf_net::tcp_stack::remove_tcb(id);
                    crate::handlers::clear_tcb_owner(id);
                }
                stopped = pending.take();
                *listening = false;
                self.leave_listeners(&INET_LISTENERS, *addr, *port);
            }
            SocketState::Inet6Listener {
                addr,
                port,
                pending,
                listen_id,
                listening,
                ..
            } => {
                if let Some(id) = listen_id.take() {
                    narf_net::tcp_stack::remove_tcb(id);
                    crate::handlers::clear_tcb_owner(id);
                }
                stopped = pending.take();
                *listening = false;
                self.leave_listeners(&INET6_LISTENERS, *addr, *port);
            }
            _ => {}
        }
        self.tcp_stop_listening();
        // Back in TCP_CLOSE: publish the terminal HUP|OUT level and fire
        // it, so an epoll/poll waiter armed on the listener before the
        // shutdown/disconnect wakes with the hangup instead of parking
        // on a listener that will never accept again. Caller holds the
        // state lock, as the arm path's reconcile expects.
        if matches!(
            state,
            SocketState::InetListener { .. } | SocketState::Inet6Listener { .. }
        ) {
            let bits = self.unconnected_poll_bits();
            self.set_listener_readiness_mask(bits);
            self.listener_readiness.notify(bits);
        }
        stopped
    }

    /// The address-dependent part of `__inet_bind` / `raw_bind` that
    /// precedes the socket-state check: EADDRNOTAVAIL for an address no local
    /// interface owns (unless IP_FREEBIND / IP_TRANSPARENT), then — when
    /// `port` is `Some` — EACCES for a port below
    /// `ip_unprivileged_port_start` without CAP_NET_BIND_SERVICE.
    fn inet4_bind_precheck(&self, ip: u32, port: Option<u16>) -> Result<(), SockError> {
        let freebind = {
            let o = self.options.lock();
            o.ip_freebind || o.ext.ip_transparent
        };
        if !inet4_bindable(self.net_ns_id(), ip, freebind) {
            return Err(SockError::AddrNotAvail);
        }
        if port.is_some_and(|port| self.port_denied(port)) {
            return Err(SockError::Access);
        }
        Ok(())
    }

    /// The address of a stream socket that has no port yet, `None` inside when
    /// it was never bound. `None` for any other socket.
    fn inet_portless(state: &SocketState) -> Option<Option<TcpAddr>> {
        match state {
            SocketState::Fresh => Some(None),
            SocketState::InetListener { addr, port: 0, .. } => Some(Some(TcpAddr::V4(*addr))),
            SocketState::Inet6Listener { addr, port: 0, .. } => Some(Some(TcpAddr::V6(*addr))),
            _ => None,
        }
    }

    /// AF_INET SOCK_DGRAM (UDP). The per-operation Linux semantics live in
    /// `socket/inet_dgram.rs`.
    fn dispatch_inet_dgram(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => self.inet_dgram_bind(&addr),
            SocketOp::Connect { addr } => self.inet_dgram_connect(&addr),
            SocketOp::Send { buf, flags, addr } => self.inet_dgram_send(buf, flags, addr.as_ref()),
            SocketOp::Recv { buf, flags } => self.inet_dgram_recv(buf, flags),
            // `inet_dgram_ops` wires listen/accept to `sock_no_listen` /
            // `sock_no_accept`, both EOPNOTSUPP (`net/core/sock.c:3339-3362`).
            SocketOp::Listen { .. } | SocketOp::Accept => {
                SocketOpResult::Err(SockError::NotSupported)
            }
            SocketOp::Shutdown { how } => self.inet_dgram_shutdown(how),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// AF_UNIX SOCK_DGRAM. Same shape as InetDgram but keyed by unix
    /// address (pathname or abstract name — sd_notify's $NOTIFY_SOCKET
    /// is an abstract datagram socket).
    fn autobind_unix_dgram_for_passcred(self: &TcbArc<Self>) {
        if !self.passcred() {
            return;
        }
        loop {
            let name = autobind_name();
            // Keep the same state -> registry lock order as bind(2). Holding
            // state across the registry insertion also makes a concurrent
            // explicit bind and this implicit bind mutually exclusive.
            let mut state = self.state.lock();
            if !matches!(
                &*state,
                SocketState::Fresh | SocketState::UnixDgram { addr: None, .. }
            ) {
                return;
            }
            // ABSTRACT_STREAM -> ABSTRACT_DGRAM, as in bind(2): an explicit
            // stream bind may have taken this autobind name since it was
            // minted, and the name is one namespace across types.
            let stream_registry = ABSTRACT_STREAM.lock();
            let mut registry = ABSTRACT_DGRAM.lock();
            let key = (self.net_ns_id(), name.clone());
            let taken = stream_registry
                .as_ref()
                .is_some_and(|m| m.contains_key(&key))
                || registry.as_ref().is_some_and(|m| m.contains_key(&key));
            if taken {
                drop(registry);
                drop(stream_registry);
                drop(state);
                continue;
            }
            let map = registry.get_or_insert_with(BTreeMap::new);
            let installed = match &mut *state {
                SocketState::Fresh => {
                    *state = SocketState::UnixDgram {
                        addr: Some(UnixAddr::Abstract(name)),
                        inbox: TcbQueue::new(),
                        peer: None,
                        send_waiters: send_room::SendWaiters::default(),
                    };
                    true
                }
                SocketState::UnixDgram { addr, .. } if addr.is_none() => {
                    *addr = Some(UnixAddr::Abstract(name));
                    true
                }
                _ => false,
            };
            if installed {
                map.insert(key, self.clone());
            }
            return;
        }
    }

    fn dispatch_unix_dgram(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        self.dispatch_unix_dgram_with_fds(op, scm::QueuedRights::default(), None)
    }

    /// Sends of this socket that wait look again, after it got another peer
    /// (`unix_dgram_peer_wake_disconnect_wakeup`) or was shut down.
    fn wake_waiting_sends(&self) {
        if let Some(room) = self.send_room.as_ref() {
            room.wake();
        }
    }

    /// Mirror unix_dgram_connect's old-peer state transition after releasing
    /// the sender's state lock. An endpoint with its own peer stays connected.
    fn unix_dgram_disconnect_old(
        old: Option<(UnixAddr, TcbWeak<Self>)>,
        new: Option<&TcbArc<Self>>,
    ) {
        let Some(old) = old.and_then(|(_, socket)| socket.upgrade()) else {
            return;
        };
        if new.is_some_and(|new| TcbArc::ptr_eq(new, &old)) {
            return;
        }
        let state = old.state.lock();
        if matches!(&*state, SocketState::UnixDgram { peer: None, .. }) {
            old.unix_dgram_established.store(false, Ordering::Release);
        }
    }

    /// Linux `unix_may_send` (net/unix/af_unix.c): a datagram socket
    /// connected to a peer accepts datagrams (and new connects) only
    /// from that peer; anyone else gets -EPERM. An unconnected
    /// (bound) socket accepts from anyone, which is what keeps
    /// sd_notify/journal-style servers reachable.
    fn unix_may_send(self: &TcbArc<Self>, dest: &TcbArc<Self>) -> bool {
        let state = dest.state.lock();
        match &*state {
            SocketState::UnixDgram {
                peer: Some((_, peer)),
                ..
            } => peer
                .upgrade()
                .is_none_or(|peer| TcbArc::ptr_eq(&peer, self)),
            _ => true,
        }
    }

    /// `security_unix_find`: may the calling task reach this socket, which it
    /// found under `key` at the pathname `path`?
    ///
    /// It is of the caller's type, so its `inode` was accessed.
    fn unix_found(
        &self,
        path: &str,
        key: &UnixPathKey,
        inode: Option<&crate::handlers::UnixInode>,
    ) -> Result<(), SockError> {
        if let Some(inode) = inode {
            inode.accessed();
        }
        let task = crate::handlers::current_task_id();
        crate::landlock::unix_find(task, self.landlock.as_ref(), || {
            // The path may lead elsewhere by now, and the rules have to be about
            // the place where this socket was found.
            let (resolved, node, found) = crate::handlers::unix_socket_node(path)?;
            let is_there = if key.is_of_node() || found.is_some() {
                UnixPathKey::from_parts(found, path) == *key
            } else {
                UnixPathKey::for_connect_path(path) == *key
            };
            is_there.then_some((resolved, node))
        })
        .map_err(|_| SockError::Access)
    }

    /// Whether the calling task may reach this socket by its abstract address.
    fn landlock_reach_abstract(&self) -> Result<(), SockError> {
        let task = crate::handlers::current_task_id();
        crate::landlock::abstract_unix(task, self.landlock.as_ref())
            .map_err(|_| SockError::PermDenied)
    }

    /// `security_unix_may_send` to the socket `dest` with the address `addr`.
    fn landlock_may_send(&self, dest: &TcbArc<Self>, addr: &UnixAddr) -> Result<(), SockError> {
        if !matches!(addr, UnixAddr::Abstract(_)) {
            return Ok(());
        }
        let Err(refused) = dest.landlock_reach_abstract() else {
            return Ok(());
        };
        // Being connected to it already was allowed once, maybe before the
        // task restricted itself.
        let peer = match &*self.state.lock() {
            SocketState::UnixDgram { peer, .. } => peer.as_ref().map(|(_, peer)| peer.clone()),
            _ => None,
        };
        if peer.is_some_and(|peer| core::ptr::eq(peer.as_ptr(), TcbArc::as_ptr(dest))) {
            return Ok(());
        }
        Err(refused)
    }

    fn dispatch_unix_dgram_with_fds(
        self: &TcbArc<Self>,
        op: SocketOp<'_>,
        fds: scm::QueuedRights,
        explicit_cred: Option<Ucred>,
    ) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => self.bind_unix_dgram(&addr, None),
            SocketOp::Connect { addr } => {
                // `unix_dgram_connect`: AF_UNSPEC breaks the association
                // ("1003.1g breaking connected state with AF_UNSPEC") and
                // succeeds; any other non-AF_UNIX family fails
                // `unix_validate_addr` with EINVAL.
                if addr.family == AF_UNSPEC {
                    let mut state = self.state.lock();
                    let old = match &mut *state {
                        SocketState::UnixDgram { peer, .. } => peer.take(),
                        _ => None,
                    };
                    if old.is_some() {
                        *self.connected_unix_path.lock() = None;
                        self.unix_dgram_established.store(false, Ordering::Release);
                    }
                    drop(state);
                    self.wake_waiting_sends();
                    Self::unix_dgram_disconnect_old(old, None);
                    return SocketOpResult::Ok(0);
                }
                if addr.family != AF_UNIX {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                let uaddr = match UnixAddr::parse(&addr.body) {
                    Some(a @ (UnixAddr::Path(_) | UnixAddr::Abstract(_))) => a,
                    _ => return SocketOpResult::Err(SockError::InvalidArg),
                };
                // Linux `unix_dgram_connect` resolves the target via
                // `unix_find_other` and fails AT CONNECT (not deferred to the
                // first send): missing pathname → -ENOENT, a stream socket at the
                // path → -EPROTOTYPE, otherwise no bound datagram receiver →
                // -ECONNREFUSED. Abstract names resolve only in ABSTRACT_DGRAM.
                let (target, path) = match &uaddr {
                    UnixAddr::Path(p) => {
                        let (key, inode) = match UnixPathKey::find(p) {
                            Ok(found) => found,
                            Err(error) => return SocketOpResult::Err(error),
                        };
                        let target = UNIX_DGRAM_BOUND
                            .lock()
                            .as_ref()
                            .and_then(|m| m.get(&key).cloned());
                        if target.is_none() {
                            if !key.is_of_node() {
                                return SocketOpResult::Err(SockError::NoEntry);
                            }
                            if unix_stream_listener_at(&key) {
                                return SocketOpResult::Err(SockError::ProtoType);
                            }
                        }
                        if let Some(Err(error)) = target
                            .as_ref()
                            .map(|target| target.unix_found(p, &key, inode.as_ref()))
                        {
                            return SocketOpResult::Err(error);
                        }
                        (target, Some(key))
                    }
                    UnixAddr::Abstract(n) => {
                        let target = ABSTRACT_DGRAM
                            .lock()
                            .as_ref()
                            .and_then(|m| m.get(&(self.net_ns_id(), n.clone())).cloned());
                        (target, None)
                    }
                    UnixAddr::Unnamed => return SocketOpResult::Err(SockError::InvalidArg),
                };
                let Some(target) = target else {
                    return SocketOpResult::Err(SockError::ConnectionRefused);
                };
                // `unix_dgram_connect` -> `unix_may_send`: connecting
                // to a socket already connected to a different peer
                // is -EPERM.
                if !self.unix_may_send(&target) {
                    return SocketOpResult::Err(SockError::PermDenied);
                }
                if let Err(error) = self.landlock_may_send(&target, &uaddr) {
                    return SocketOpResult::Err(error);
                }
                let mut state = self.state.lock();
                if matches!(&*state, SocketState::Fresh) {
                    *state = SocketState::UnixDgram {
                        addr: None,
                        inbox: TcbQueue::new(),
                        peer: None,
                        send_waiters: send_room::SendWaiters::default(),
                    };
                }
                let SocketState::UnixDgram { peer, .. } = &mut *state else {
                    return SocketOpResult::Err(SockError::InvalidArg);
                };
                let old = peer.replace((uaddr, TcbArc::downgrade(&target)));
                *self.connected_unix_path.lock() = path;
                self.unix_dgram_established.store(true, Ordering::Release);
                target.unix_dgram_established.store(true, Ordering::Release);
                drop(state);
                self.wake_waiting_sends();
                Self::unix_dgram_disconnect_old(old, Some(&target));
                SocketOpResult::Ok(0)
            }
            SocketOp::Send { buf, flags, addr } => {
                // Linux `unix_dgram_sendmsg`: MSG_OOB → -EOPNOTSUPP (checked
                // first), then a datagram larger than the send buffer →
                // -EMSGSIZE (`len > sk_sndbuf - 32`).
                if flags & MSG_OOB != 0 {
                    return SocketOpResult::Err(SockError::NotSupported);
                }
                // Before anything is looked at that a wake may be about.
                let last_wake = send_room::SendRoom::last_wake();
                let no_room = || {
                    send_room::SendRoom::note_failed_send(last_wake);
                    SocketOpResult::Err(SockError::WouldBlock)
                };
                let sndbuf = self.options.lock().sndbuf as usize;
                if buf.len() > sndbuf.saturating_sub(32) {
                    return SocketOpResult::Err(SockError::MsgSize);
                }
                // Linux autobinds an unbound AF_UNIX datagram sender when it
                // enabled SO_PASSCRED, before resolving the destination.
                self.autobind_unix_dgram_for_passcred();
                let explicit_dest = addr.is_some();
                let state = self.state.lock();
                let (local_addr, dest_addr, connected_path, connected) = match &*state {
                    SocketState::UnixDgram { addr: la, peer, .. } => {
                        let dest = if let Some(a) = addr {
                            // `unix_validate_addr`: sun_family != AF_UNIX → EINVAL.
                            if a.family != AF_UNIX {
                                return SocketOpResult::Err(SockError::InvalidArg);
                            }
                            match UnixAddr::parse(&a.body) {
                                Some(d @ (UnixAddr::Path(_) | UnixAddr::Abstract(_))) => d,
                                _ => return SocketOpResult::Err(SockError::InvalidArg),
                            }
                        } else if let Some((p, _)) = peer {
                            p.clone()
                        } else {
                            // No destination address and no connected peer. Linux
                            // `unix_dgram_sendmsg` (net/unix/af_unix.c): namelen==0
                            // → `other = unix_peer_get(sk)`; `if (!other) err =
                            // -ENOTCONN`. (A malformed dest addr above is EINVAL.)
                            return SocketOpResult::Err(SockError::NotConnected);
                        };
                        let connected = peer.as_ref().map(|(_, peer)| peer.clone());
                        let connected_path = self.connected_unix_path.lock().clone();
                        (la.clone(), dest, connected_path, connected)
                    }
                    // Unbound datagram sendto: Linux auto-binds an unnamed
                    // local address and delivers to the explicit destination.
                    // (We're inside dispatch_unix_dgram, so Fresh here is a
                    // SOCK_DGRAM socket — sd_notify sends from such a socket.)
                    SocketState::Fresh => {
                        let dest = match addr {
                            Some(a) if a.family != AF_UNIX => {
                                return SocketOpResult::Err(SockError::InvalidArg)
                            }
                            Some(a) => match UnixAddr::parse(&a.body) {
                                Some(d @ (UnixAddr::Path(_) | UnixAddr::Abstract(_))) => d,
                                _ => return SocketOpResult::Err(SockError::InvalidArg),
                            },
                            // Unbound (never connected) datagram socket with no
                            // destination. Linux `unix_dgram_sendmsg`: no peer →
                            // -ENOTCONN (net/unix/af_unix.c), not -EINVAL.
                            None => return SocketOpResult::Err(SockError::NotConnected),
                        };
                        (None, dest, None, None)
                    }
                    _ => return SocketOpResult::Err(SockError::NotConnected),
                };
                drop(state);
                // `sock_alloc_send_pskb`: -EPIPE after shutdown(SHUT_WR), and
                // a wait, or -EAGAIN, while `sk_sndbuf` is charged with what
                // this socket sent and nobody has received.
                if self.sk_shutdown() & (SEND_SHUTDOWN as u8) != 0 {
                    return SocketOpResult::Err(SockError::Pipe);
                }
                if self.send_room.as_ref().is_some_and(|room| !room.has_room()) {
                    return no_room();
                }
                let mut payload = Vec::new();
                if payload.try_reserve_exact(buf.len()).is_err() {
                    return SocketOpResult::Err(SockError::NoBufs);
                }
                payload.extend_from_slice(buf);
                let truesize = send_room::dgram_truesize(buf.len());
                let Some(memory) = KernelCharge::current(truesize as u64) else {
                    return SocketOpResult::Err(SockError::NoBufs);
                };
                let mut path_key = None;
                let dest_sock = match &dest_addr {
                    // `unix_peer_get`: without an address nothing is looked up,
                    // and the datagram is for the connected peer alone, whoever
                    // has its name now. A closed one is not registered.
                    _ if !explicit_dest => {
                        let found = match &dest_addr {
                            UnixAddr::Path(_) => connected_path.and_then(|key| {
                                UNIX_DGRAM_BOUND
                                    .lock()
                                    .as_ref()
                                    .and_then(|m| m.get(&key).cloned())
                            }),
                            UnixAddr::Abstract(n) => ABSTRACT_DGRAM
                                .lock()
                                .as_ref()
                                .and_then(|m| m.get(&(self.net_ns_id(), n.clone())).cloned()),
                            UnixAddr::Unnamed => None,
                        };
                        let peer = found.filter(|found| {
                            connected.as_ref().is_some_and(|peer| {
                                core::ptr::eq(peer.as_ptr(), TcbArc::as_ptr(found))
                            })
                        });
                        if peer.is_none() {
                            return SocketOpResult::Err(SockError::ConnectionRefused);
                        }
                        peer
                    }
                    UnixAddr::Path(p) => {
                        // A datagram destination follows a final symlink, same
                        // as a stream connect: /dev/log is a symlink to
                        // /run/systemd/journal/dev-log, so keying the sendto by
                        // the /dev/log symlink inode found no bound receiver and
                        // dropped every syslog/pam_syslog message (ECONNREFUSED).
                        let (key, inode) = match UnixPathKey::find(p) {
                            Ok(found) => found,
                            Err(error) => return SocketOpResult::Err(error),
                        };
                        let found = UNIX_DGRAM_BOUND
                            .lock()
                            .as_ref()
                            .and_then(|m| m.get(&key).cloned());
                        if let Some(Err(error)) = found
                            .as_ref()
                            .map(|found| found.unix_found(p, &key, inode.as_ref()))
                        {
                            return SocketOpResult::Err(error);
                        }
                        path_key = Some(key);
                        found
                    }
                    UnixAddr::Abstract(n) => ABSTRACT_DGRAM
                        .lock()
                        .as_ref()
                        .and_then(|m| m.get(&(self.net_ns_id(), n.clone())).cloned()),
                    UnixAddr::Unnamed => None,
                };
                let dest_sock = match dest_sock {
                    Some(s) => s,
                    // Linux `unix_dgram_sendmsg`→`unix_find_other`: a datagram to
                    // a PATHNAME that does not exist is -ENOENT (kern_path
                    // failure); a resolvable path with no bound receiver is
                    // -ECONNREFUSED. Abstract names have no filesystem node → a
                    // miss is always -ECONNREFUSED.
                    None => {
                        return match &path_key {
                            Some(key) if !key.is_of_node() => {
                                SocketOpResult::Err(SockError::NoEntry)
                            }
                            // A STREAM listener occupies the path a datagram send
                            // targeted → wrong type → -EPROTOTYPE (unix_find_bsd).
                            Some(key) if unix_stream_listener_at(key) => {
                                SocketOpResult::Err(SockError::ProtoType)
                            }
                            _ => SocketOpResult::Err(SockError::ConnectionRefused),
                        };
                    }
                };
                // `unix_dgram_sendmsg` -> `unix_may_send`: -EPERM when
                // the destination is connected to a different peer.
                if !self.unix_may_send(&dest_sock) {
                    return SocketOpResult::Err(SockError::PermDenied);
                }
                if let Err(error) = self.landlock_may_send(&dest_sock, &dest_addr) {
                    return SocketOpResult::Err(error);
                }
                let sender_cred = explicit_cred.or_else(|| {
                    (self.passcred() || dest_sock.passcred())
                        .then(crate::handlers::current_scm_ucred)
                });
                let mut ds = dest_sock.state.lock();
                // Under the lock with which shutdown(SHUT_RD) discards the
                // queue: nothing is queued after that.
                if dest_sock.sk_shutdown() & (RCV_SHUTDOWN as u8) != 0 {
                    return SocketOpResult::Err(SockError::Pipe);
                }
                // `unix_dgram_sendmsg`: a full peer receive queue
                // (`unix_recvq_full`) parks a blocking sender and
                // answers -EAGAIN to a nonblocking one — both are
                // WouldBlock here; the syscall layer parks/re-executes
                // blocking sends. The sender is noted under the dest
                // lock, so the receive that makes room wakes it.
                if let SocketState::UnixDgram {
                    inbox,
                    send_waiters,
                    peer,
                    ..
                } = &mut *ds
                {
                    if dest_sock.unix_recvq_full(inbox.len(), peer.as_ref(), self) {
                        if let Some(room) = self.send_room.as_ref() {
                            send_waiters.add(room);
                        }
                        return no_room();
                    }
                }
                // The last thing that can fail, so that a charge is always for
                // a message that is on its way.
                let wmem = match self.send_room.as_ref() {
                    Some(room) => match room.charge(truesize, memory) {
                        Some(charge) => Some(charge),
                        None => return no_room(),
                    },
                    None => None,
                };
                let pkt = DgramPacket {
                    peer_unix: local_addr,
                    sender_cred,
                    peer_addr: 0,
                    peer_port: 0,
                    payload,
                    fds,
                    _wmem: wmem,
                    inet4_rx: None,
                    sum: Default::default(),
                };
                if let SocketState::UnixDgram { inbox, .. } = &mut *ds {
                    inbox.push_back(pkt);
                    // Durable per-fd wake: fire the reader armed on the dest's
                    // datagram cell directly (state->cell lock order; the cell
                    // has its own lock). poll_readiness clears it on consume.
                    dest_sock.dgram_readiness.set(narf_filesystem::POLL_IN, 0);
                    // Linux wait-queue: fire on every event even at the same level.
                    dest_sock.dgram_readiness.notify(narf_filesystem::POLL_IN);
                }
                drop(ds);
                // Wake a receiver parked in recv/recvmsg/poll on the dest —
                // sd_notify sends one datagram and PID 1 blocks reading it.
                narf_net::readiness::notify(0);
                SocketOpResult::Ok(buf.len() as u64)
            }
            SocketOp::Recv { buf, flags } => {
                // `unix_dgram_recvmsg`: MSG_OOB is -EOPNOTSUPP without
                // CONFIG_AF_UNIX_OOB, before any dequeue.
                if flags & MSG_OOB != 0 {
                    return SocketOpResult::Err(SockError::NotSupported);
                }
                // MSG_PEEK must LOOK without consuming: Linux's
                // `unix_dgram_recvmsg` takes a reference to the skb and leaves
                // it queued. Ignoring the flag and popping destroys the very
                // datagram the caller asked to inspect — and every size-probe
                // consumer peeks first. systemd's `next_datagram_size_fd()` is
                // exactly `recv(fd, NULL, 0, MSG_PEEK|MSG_TRUNC)`, which
                // `sd-device-monitor` calls before every real receive.
                let peek = flags & MSG_PEEK != 0;
                // Those who wait for room wake as this is dropped, after the
                // state, which is declared after it, is unlocked.
                let mut wake_senders = send_room::SendWaiters::default();
                let mut state = self.state.lock();
                if let SocketState::UnixDgram {
                    inbox,
                    send_waiters,
                    ..
                } = &mut *state
                {
                    let Some(front) = inbox.front() else {
                        // After shutdown(SHUT_RD) an empty queue is EOF,
                        // not EAGAIN (`unix_dgram_recvmsg`).
                        if self.sk_shutdown() & (RCV_SHUTDOWN as u8) != 0 {
                            return SocketOpResult::Received { n: 0, peer: None };
                        }
                        return SocketOpResult::Err(SockError::WouldBlock);
                    };
                    let full_len = front.payload.len();
                    let n = core::cmp::min(buf.len(), full_len);
                    buf[..n].copy_from_slice(&front.payload[..n]);
                    let body = front
                        .peer_unix
                        .clone()
                        .map(|a| a.to_body())
                        .unwrap_or_default();
                    let sender_cred = front.sender_cred;
                    let receiver = crate::handlers::current_task_id();
                    // The udev-manager dispatch sequence, in dequeue order.
                    // `assert(worker->event)` fires while HANDLING a datagram
                    // and aborts before udevd can log which one; the last
                    // line printed here before the abort IS the killer
                    // datagram, with its sender named in both pid spaces.
                    #[cfg(feature = "unix-latency-trace")]
                    if !peek
                        && crate::handlers::proc_comm_of_task_matches(receiver, "systemd-udevd$")
                    {
                        use core::fmt::Write as _;
                        static SHOWN: core::sync::atomic::AtomicU32 =
                            core::sync::atomic::AtomicU32::new(0);
                        if SHOWN.fetch_add(1, Ordering::Relaxed) < 4000 {
                            let outer = front.sender_cred.map_or(0, |cred| cred.pid);
                            let inner = crate::handlers::report_pid_to(receiver, outer as u64);
                            let mut txt = alloc::string::String::new();
                            for &b in front.payload.iter().take(40) {
                                txt.push(if b == b'\n' {
                                    '.'
                                } else if b.is_ascii_graphic() || b == b' ' {
                                    b as char
                                } else {
                                    '?'
                                });
                            }
                            let _ = writeln!(
                                narf_console::Writer,
                                "  udevm-rx: outer={outer} inner={inner} payload={txt}"
                            );
                        }
                    }
                    if peek {
                        // Linux `unix_peek_fds`: a peek DUPLICATES the queued
                        // SCM_RIGHTS references — each peek installs its own
                        // descriptors and the real receive still gets the
                        // original batch. (The stream/seqpacket ring peeks
                        // already clone theirs.) Omitting them here made a
                        // peeking receiver silently lose the descriptors
                        // Linux would have handed it.
                        self.dgram_recv_ancillary.lock().insert(
                            receiver,
                            DgramRecvAncillary {
                                cred: sender_cred,
                                fds: front.fds.peek(),
                            },
                        );
                    } else if let Some(pkt) = inbox.pop_front() {
                        // The queue just emptied: drop POLL_IN under the same
                        // state lock the sender raises it under, so a blocking
                        // receiver that arms next parks instead of reading a
                        // stale "readable" and re-executing into EAGAIN.
                        if inbox.is_empty() {
                            self.dgram_readiness.set(0, narf_filesystem::POLL_IN);
                        }
                        // `unix_dgram_recvmsg` wakes `u->peer_wait`.
                        if inbox.len() <= self.dgram_backlog as usize {
                            core::mem::swap(&mut wake_senders, send_waiters);
                        }
                        // Stash this record's ancillary data against the
                        // RECEIVING TASK so a concurrent receiver's dequeue
                        // cannot overwrite it (see `dgram_recv_ancillary`).
                        self.dgram_recv_ancillary.lock().insert(
                            receiver,
                            DgramRecvAncillary {
                                cred: pkt.sender_cred,
                                fds: pkt.fds.detach(),
                            },
                        );
                    }
                    let peer = Some(SockAddr {
                        family: AF_UNIX,
                        body,
                    });
                    // Report the DATAGRAM's real length when it did not fit, so
                    // MSG_TRUNC answers a size probe instead of the truncated
                    // copy length (0 for the zero-byte probe shape).
                    if n < full_len {
                        return SocketOpResult::ReceivedTruncated {
                            copied: n,
                            full_len,
                            peer,
                        };
                    }
                    return SocketOpResult::Received { n, peer };
                }
                // `unix_dgram_recvmsg` needs neither a name nor a peer: an
                // unbound socket just has an empty queue (EAGAIN / block), or
                // EOF as above.
                if self.sk_shutdown() & (RCV_SHUTDOWN as u8) != 0 {
                    return SocketOpResult::Received { n: 0, peer: None };
                }
                SocketOpResult::Err(SockError::WouldBlock)
            }
            SocketOp::Listen { .. } | SocketOp::Accept => {
                SocketOpResult::Err(SockError::NotSupported)
            }
            // `unix_shutdown`: `mode` outside SHUT_RD..=SHUT_RDWR → EINVAL;
            // no ENOTCONN for an unconnected AF_UNIX socket.
            SocketOp::Shutdown { how } if how > SHUT_RDWR => {
                SocketOpResult::Err(SockError::InvalidArg)
            }
            SocketOp::Shutdown { how } => {
                // Linux `unix_shutdown` records `sk_shutdown` on
                // datagram sockets too: SHUT_RD purges the receive
                // queue and later recvs report EOF, SHUT_WR makes
                // later sends -EPIPE, and poll reports RDHUP (plus
                // HUP once both directions are shut).
                let mask = ((how + 1) & SHUTDOWN_MASK) as u8;
                self.sk_shutdown.fetch_or(mask, Ordering::AcqRel);
                if mask & (SEND_SHUTDOWN as u8) != 0 {
                    self.wake_waiting_sends();
                }
                if mask & (RCV_SHUTDOWN as u8) != 0 {
                    let mut discarded = TcbQueue::new();
                    let mut wake_senders = send_room::SendWaiters::default();
                    let mut state = self.state.lock();
                    if let SocketState::UnixDgram {
                        inbox,
                        send_waiters,
                        ..
                    } = &mut *state
                    {
                        discarded = core::mem::take(inbox);
                        wake_senders = core::mem::take(send_waiters);
                    }
                    drop(state);
                    // They find the shutdown.
                    drop(wake_senders);
                    // Closes the files in it, so not under the lock.
                    drop(discarded);
                    self.dgram_readiness.set(narf_filesystem::POLL_IN, 0);
                    self.dgram_readiness.notify(narf_filesystem::POLL_IN);
                }
                narf_net::readiness::notify(0);
                SocketOpResult::Ok(0)
            }
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// AF_INET6 SOCK_STREAM. Same shape as AF_INET, addressed by
    /// 16-byte IPv6 instead of 4-byte IPv4.
    fn dispatch_inet6_stream(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => {
                // `inet6_bind_sk`: addrlen < SIN6_LEN_RFC2133 → EINVAL, then
                // `__inet6_bind`: a foreign family → EAFNOSUPPORT, then the
                // privileged-port check (EACCES), double bind (EINVAL) and the
                // port conflict (EADDRINUSE).
                let (ip, port, scope_id) = match inet6_sockaddr_scoped(&addr) {
                    Ok(v) => v,
                    Err(e) => return SocketOpResult::Err(e),
                };
                if sockopt::is_multicast_v6(&ip) {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                if self.port_denied(port) {
                    return SocketOpResult::Err(SockError::Access);
                }
                if Self::inet_portless(&self.state.lock()).is_none() {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                if let Err(e) = self.inet6_bind_address(ip, scope_id) {
                    return SocketOpResult::Err(e);
                }
                let mut state = self.state.lock();
                if Self::inet_portless(&state).is_some() {
                    // Once there is a port, IPV6_V6ONLY cannot change.
                    if inet6_dgram::mapped_v4(&ip).is_some() && self.options.lock().ipv6_v6only {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    }
                    let port = match self.tcp_bind_port(TcpAddr::V6(ip), port) {
                        Ok(p) => p,
                        Err(e) => return SocketOpResult::Err(e),
                    };
                    if inet6_dgram::ipv6_only_address(&ip) {
                        self.options.lock().ipv6_v6only = true;
                    }
                    *state = SocketState::Inet6Listener {
                        addr: ip,
                        port,
                        backlog: 0,
                        pending: AcceptQueue::default(),
                        listen_id: None,
                        listening: false,
                    };
                    return SocketOpResult::Ok(0);
                }
                SocketOpResult::Err(SockError::InvalidArg)
            }
            SocketOp::Listen { backlog } => {
                let mut state = self.state.lock();
                // `inet_csk_listen_start` autobinds a socket without a port to
                // an ephemeral one, on the unspecified address if it was never
                // bound.
                if let Some(addr) = Self::inet_portless(&state) {
                    let TcpAddr::V6(addr) = addr.unwrap_or(TcpAddr::V6([0u8; 16])) else {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    };
                    let port = match self.tcp_claim_port(TcpAddr::V6(addr), 0, None) {
                        Ok(p) => p,
                        Err(e) => return SocketOpResult::Err(e),
                    };
                    *state = SocketState::Inet6Listener {
                        addr,
                        port,
                        backlog: 0,
                        pending: AcceptQueue::default(),
                        listen_id: None,
                        listening: false,
                    };
                }
                if let SocketState::Inet6Listener {
                    addr,
                    port,
                    backlog: b,
                    pending,
                    listen_id,
                    listening,
                } = &mut *state
                {
                    if !*listening {
                        if let Err(e) = self.start_listening(&INET6_LISTENERS, *addr, *port) {
                            return SocketOpResult::Err(e);
                        }
                    }
                    *b = self.clamp_backlog(backlog);
                    pending.set_backlog(*b);
                    *listening = true;
                    // Leaving TCP_CLOSE: drop the bound/stopped terminal
                    // HUP|OUT level from the accept cell.
                    self.set_listener_readiness_mask(if pending.is_empty() {
                        0
                    } else {
                        narf_filesystem::POLL_IN
                    });
                    if let Some(id) = *listen_id {
                        narf_net::tcp::core::set_backlog(id, backlog as usize);
                    }
                    // One on ::ffff:127.x stays loopback-only, as for AF_INET.
                    let loopback4 = inet6_dgram::mapped_v4(addr).is_some_and(|ip| ip[0] == 127);
                    if !loopback4
                        && listen_id.is_none()
                        && self.sk_shutdown() & (RCV_SHUTDOWN as u8) == 0
                    {
                        let (oif, v6only) = {
                            let o = self.options.lock();
                            (o.bindtodevice_index, o.ipv6_v6only)
                        };
                        if let Ok(id) = narf_net::tcp::core::listen_inet6_in(
                            self.net_ns_id(),
                            *addr,
                            *port,
                            backlog as usize,
                            oif,
                            v6only,
                        ) {
                            self.apply_tcp_options_to_tcb(id);
                            self.tell_choice(id, &self.options.lock());
                            *listen_id = Some(id);
                            pending.share(id);
                            // See the IPv4 listen path: wire the TCP
                            // listener-id wake directly to this fd's durable
                            // accept cell before publishing its owner.
                            crate::handlers::register_tcb_readiness(
                                id,
                                self.listener_readiness.clone(),
                            );
                            crate::handlers::set_tcb_owner(id, crate::handlers::current_task_id());
                        }
                    }
                    SocketOpResult::Ok(0)
                } else {
                    // `__inet_listen_sk`: not CLOSE/LISTEN → EINVAL.
                    SocketOpResult::Err(SockError::InvalidArg)
                }
            }
            SocketOp::Accept => {
                let listen_id = match &*self.state.lock() {
                    SocketState::Inet6Listener {
                        listening: true,
                        listen_id,
                        ..
                    } => *listen_id,
                    _ => return SocketOpResult::Err(SockError::InvalidArg),
                };
                if let Some(listen_id) = listen_id {
                    if let Ok(Some(child_id)) = narf_net::tcp_stack::accept(listen_id) {
                        let child = SocketFile::new(AF_INET6, SOCK_STREAM);
                        child.set_net_ns_id(self.net_ns_id());
                        let options = self.options.lock().of_accepted();
                        *child.options.lock() = options;
                        // `inet_csk_clone_lock` clears what is about the queue.
                        child.options.lock().tcp_defer_accept = 0;
                        // `tcp_v6_syn_recv_sock`: bound to `ir_iif`, which
                        // for a link-local peer is where its SYN arrived.
                        child.set_device_option(narf_net::tcp::core::bound_device(child_id));
                        child.take_from_syn(child_id);
                        child.inherit_tstamp(self);
                        child.inherit_cgroup(self);
                        child.charge_accepted();
                        child.apply_tcp_options_to_tcb(child_id);
                        #[cfg(feature = "container")]
                        let namespace = self.net_namespace.lock().clone();
                        #[cfg(feature = "container")]
                        if let Some(namespace) = namespace {
                            child.set_net_namespace(namespace);
                        }
                        // v4-mapped for an IPv4 connection.
                        let (_, _, peer_addr, peer_port) =
                            narf_net::tcp_stack::endpoints6(child_id)
                                .unwrap_or(([0; 16], 0, [0; 16], 0));
                        *child.state.lock() = SocketState::Inet6Wired {
                            tcb_id: child_id,
                            peer_addr,
                            peer_port,
                        };
                        crate::handlers::set_tcb_owner(
                            child_id,
                            crate::handlers::current_task_id(),
                        );
                        let state = self.state.lock();
                        if let SocketState::Inet6Listener {
                            listening: true,
                            pending,
                            listen_id,
                            ..
                        } = &*state
                        {
                            pending.fill();
                            let ready = !pending.is_empty()
                                || listen_id
                                    .map(narf_net::tcp_stack::listen_has_pending)
                                    .unwrap_or(false);
                            self.set_listener_readiness(ready);
                        }
                        return SocketOpResult::Accepted {
                            socket: child,
                            peer: None,
                        };
                    }
                }
                let mut state = self.state.lock();
                // `inet_csk_accept`: not TCP_LISTEN → EINVAL.
                if let SocketState::Inet6Listener {
                    listening: true,
                    pending,
                    listen_id,
                    ..
                } = &mut *state
                {
                    if let Some(s) = pending.pop_front() {
                        let ready = !pending.is_empty()
                            || listen_id
                                .map(narf_net::tcp_stack::listen_has_pending)
                                .unwrap_or(false);
                        self.set_listener_readiness(ready);
                        drop(state);
                        s.accepted_by_current();
                        SocketOpResult::Accepted {
                            socket: s,
                            peer: None,
                        }
                    } else {
                        SocketOpResult::Err(SockError::WouldBlock)
                    }
                } else {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
            }
            SocketOp::Connect { addr } => {
                // `__inet_stream_connect`: AF_UNSPEC disconnects; the state
                // switch (EISCONN) precedes `tcp_v6_connect`'s address checks
                // (EINVAL short, EAFNOSUPPORT foreign family).
                if addr.family == AF_UNSPEC {
                    self.inet_stream_disconnect();
                    return SocketOpResult::Ok(0);
                }
                if let Some(r) = self.inet_connect_progress() {
                    return r;
                }
                if !Self::inet_stream_connectable(&self.state.lock()) {
                    return SocketOpResult::Err(SockError::AlreadyConnected);
                }
                let (ip, port, scope_id) = match inet6_sockaddr_scoped(&addr) {
                    Ok(v) => v,
                    Err(e) => return SocketOpResult::Err(e),
                };
                if let Err(e) = self.connect_with_label_of(&addr) {
                    return SocketOpResult::Err(e);
                }
                self.tcp_connect6(ip, port, scope_id)
            }
            SocketOp::Send {
                buf,
                flags,
                addr: _,
            } => match self.do_send(buf, flags, None) {
                Ok(n) => SocketOpResult::Ok(n as u64),
                Err(e) => SocketOpResult::Err(e),
            },
            SocketOp::Recv { buf, flags } => {
                // `tcp_recvmsg`: MSG_ERRQUEUE → `inet_recv_error`, before
                // anything else.
                if flags & MSG_ERRQUEUE != 0 {
                    return self.inet_recv_error(buf);
                }
                if flags & MSG_OOB != 0 {
                    // `tcp_recv_urg`: a queued urgent byte is the
                    // answer; none queued is EINVAL (listener
                    // ENOTCONN), as before (#4124).
                    return self.recv_urgent(buf, flags);
                }
                match self.do_recv(buf, flags) {
                    Ok((n, peer)) => SocketOpResult::Received { n, peer },
                    Err(e) => SocketOpResult::Err(e),
                }
            }
            SocketOp::Shutdown { how } => {
                // `inet_shutdown` (shared by AF_INET6): bad `how` → EINVAL,
                // TCP_CLOSE → ENOTCONN, TCP_LISTEN → 0.
                if how > SHUT_RDWR {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                // As the AF_INET arm: bits recorded before ENOTCONN,
                // surviving a later `listen()` (#4193).
                self.record_shutdown(how);
                let mut state = self.state.lock();
                match &mut *state {
                    SocketState::Inet6Connected { tx, rx, .. } => {
                        let (rx, tx) = (rx.clone(), tx.clone());
                        drop(state);
                        // Half-close only the named direction (see the
                        // AF_INET arm): RDHUP for the peer, no HUP until
                        // both directions are closed.
                        RingBuf::shutdown_tcp(&rx, &tx, how);
                        if how != SHUT_RD {
                            if let Some(end) = &tx.writer {
                                end.finish(self.left_within_host());
                            }
                            Self::psock_loopback_fin(&rx, &tx, false);
                        }
                        narf_net::readiness::notify(0);
                        SocketOpResult::Ok(0)
                    }
                    SocketState::Inet6Wired { tcb_id, .. } => {
                        let id = *tcb_id;
                        let how = match how {
                            SHUT_RD => narf_net::tcp_stack::Shutdown::Read,
                            SHUT_WR => narf_net::tcp_stack::Shutdown::Write,
                            _ => narf_net::tcp_stack::Shutdown::Both,
                        };
                        drop(state);
                        match narf_net::tcp_stack::shutdown_errno(id, how) {
                            Ok(()) => SocketOpResult::Ok(0),
                            Err(errno) => SocketOpResult::Err(SockError::from_stack(errno)),
                        }
                    }
                    SocketState::Inet6Listener {
                        listening: true, ..
                    } => {
                        if how != SHUT_WR {
                            let pending = self.inet_stop_listening_locked(&mut state);
                            drop(state);
                            drop(pending);
                            self.psock_unhash();
                        }
                        SocketOpResult::Ok(0)
                    }
                    _ => SocketOpResult::Err(SockError::NotConnected),
                }
            }
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// The address part of `__inet6_bind` for a stream socket. A link-local
    /// address needs a device: the one `sin6_scope_id` names, which the
    /// socket is then bound to, or the one it is bound to already (EINVAL
    /// without either). Any address but the unspecified one has to be this
    /// host's and not tentative (EADDRNOTAVAIL, `ipv6_chk_addr`), a link-local
    /// one or `::1` on that device.
    fn inet6_bind_address(&self, ip: [u8; 16], scope_id: u32) -> Result<(), SockError> {
        let ns = self.net_ns_id();
        let (v6only, freebind, mut device) = {
            let o = self.options.lock();
            (
                o.ipv6_v6only,
                o.ip_freebind || o.ext.ip_transparent,
                o.bindtodevice_index,
            )
        };
        if let Some(v4) = inet6_dgram::mapped_v4(&ip) {
            if v6only {
                return Err(SockError::InvalidArg);
            }
            return if inet4_bindable(ns, u32::from_be_bytes(v4), freebind) {
                Ok(())
            } else {
                Err(SockError::AddrNotAvail)
            };
        }
        if ip == [0u8; 16] {
            return Ok(());
        }
        let link_local = inet6_is_link_local(&ip);
        if link_local && scope_id != 0 {
            device = scope_id;
        }
        if link_local && device == 0 {
            return Err(SockError::InvalidArg);
        }
        if device != 0 && sockopt::ifindex_name(ns, device).is_none() {
            return Err(SockError::NoDevice);
        }
        let has = if ip == IN6ADDR_LOOPBACK {
            self.inet6_local_device(&ip, device).is_some()
        } else {
            narf_net::ipv6::addrs::snapshot_in(ns).iter().any(|a| {
                a.addr == ip
                    && a.ifindex != 0
                    && u32::from(a.flags) & narf_net::netlink_route::IFA_F_TENTATIVE == 0
                    && (!link_local || a.ifindex == device)
            })
        };
        if !has && !self.can_bind_nonlocal_v6() {
            return Err(SockError::AddrNotAvail);
        }
        if link_local && scope_id != 0 {
            self.set_device_option(scope_id);
        }
        Ok(())
    }

    /// `ipv6_can_nonlocal_bind`: whether the socket may be bound to an IPv6 address that
    /// this host has not (`net.ipv6.ip_nonlocal_bind`, IP_FREEBIND, IP_TRANSPARENT).
    fn can_bind_nonlocal_v6(&self) -> bool {
        use narf_lib::sysctl::ipv6_net::{is_on, NetKey};
        let own = {
            let o = self.options.lock();
            o.ip_freebind || o.ext.ip_transparent
        };
        own || is_on(self.net_ns_id(), NetKey::IpNonlocalBind)
    }

    /// The address checks of `tcp_v6_connect`, and the device the connection
    /// is bound to, 0 for none. A link-local peer binds the socket to the
    /// device `sin6_scope_id` names.
    fn inet6_connect_device(&self, ip: &[u8; 16], scope_id: u32) -> Result<u32, SockError> {
        if sockopt::is_multicast_v6(ip) {
            return Err(SockError::NetUnreach);
        }
        let (bound, v6only) = {
            let o = self.options.lock();
            (o.bindtodevice_index, o.ipv6_v6only)
        };
        if v6only && inet6_dgram::mapped_v4(ip).is_some() {
            return Err(SockError::NetUnreach);
        }
        if !inet6_is_link_local(ip) {
            return Ok(bound);
        }
        match (bound, scope_id) {
            (0, 0) => Err(SockError::InvalidArg),
            (0, _) => {
                self.set_device_option(scope_id);
                self.update_bound_device();
                Ok(scope_id)
            }
            (_, 0) => Ok(bound),
            _ if bound == scope_id => Ok(bound),
            _ => Err(SockError::InvalidArg),
        }
    }

    /// The device a packet from this host to `ip` arrives on, when `ip` is an
    /// address of this host: `lo` for `::1`, and for any other the device
    /// that has it (`ip6_rcv_core`: `IP6CB(skb)->iif`). `None` is an address
    /// elsewhere, or for a socket bound to the device `oif` one that is not
    /// on that device: no local route leads there (`rt6_score_route`).
    fn inet6_local_device(&self, ip: &[u8; 16], oif: u32) -> Option<u32> {
        if *ip == IN6ADDR_LOOPBACK {
            let on_lo = oif == 0 || oif == sockopt::LOOPBACK_IFINDEX;
            return (on_lo && narf_net::ipv6::addrs::is_loopback_in(self.net_ns_id(), ip))
                .then_some(sockopt::LOOPBACK_IFINDEX);
        }
        narf_net::ipv6::addrs::snapshot_in(self.net_ns_id())
            .into_iter()
            .filter(|a| a.addr == *ip && a.ifindex != 0)
            .map(|a| a.ifindex)
            .find(|dev| oif == 0 || *dev == oif)
    }

    fn do_send(&self, buf: &[u8], flags: u32, addr: Option<SockAddr>) -> Result<usize, SockError> {
        self.do_send_at(buf, flags, addr, 0)
    }

    /// [`Self::do_send`] at sockmap redirect depth `depth`: a psock sending
    /// out of this socket (`socket/sockmap.rs`) passes how many redirects
    /// deep it is, which bounds the receiving psock's work.
    fn do_send_at(
        &self,
        buf: &[u8],
        flags: u32,
        _addr: Option<SockAddr>,
        depth: u32,
    ) -> Result<usize, SockError> {
        // Linux `unix_stream_sendmsg`: without CONFIG_AF_UNIX_OOB (NARF's case) a
        // send with MSG_OOB is -EOPNOTSUPP. Scoped to AF_UNIX — INET keeps TCP
        // urgent-data support.
        if self.domain == AF_UNIX && flags & MSG_OOB != 0 {
            return Err(SockError::NotSupported);
        }
        let (sndbuf, (tclass, tos), extension) = {
            let options = self.options.lock();
            let classes = (options.ext.ipv6_tclass as u8, options.ip_tos as u8);
            (
                options.sndbuf as usize,
                classes,
                options.sticky_headers_len(),
            )
        };
        let state = self.state.lock();
        // InetWired sockets route through the kernel TCP-over-NIC stack.
        if let SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } =
            &*state
        {
            let id = *tcb_id;
            drop(state);
            // EAGAIN when the send buffer is full (was Ok(0), which a
            // caller reads as "sent nothing, no error"); the pending
            // ECONNRESET/ETIMEDOUT/... once, then EPIPE, after the
            // connection died (Linux `tcp_sendmsg_locked`). The send's
            // `sockc` keys its timestamp request (`tcp_tx_timestamp`).
            let sockc = self.send_sockc();
            let tstamp = (sockc.tsflags != 0).then_some((&self.tstamp, &sockc));
            if flags & MSG_OOB != 0 {
                return narf_net::tcp_stack::send_oob_errno(id, buf).map_err(SockError::from_stack);
            }
            let more = flags & MSG_MORE != 0;
            return narf_net::tcp_stack::send_errno_sockc(id, buf, more, tstamp)
                .map_err(SockError::from_stack);
        }
        let tx = match &*state {
            SocketState::UnixConnected { tx, .. }
            | SocketState::InetConnected { tx, .. }
            | SocketState::Inet6Connected { tx, .. } => tx.clone(),
            // `tcp_sendmsg_locked` → `sk_stream_wait_connect`: any TCP state
            // but SYN_SENT/SYN_RECV (never-connected, listening, closed) is
            // -EPIPE, which `sk_stream_error` turns into SIGPIPE. AF_UNIX
            // stream/seqpacket report -ENOTCONN (`unix_stream_sendmsg`).
            _ if self.kind == SOCK_STREAM
                && (self.domain == AF_INET || self.domain == AF_INET6) =>
            {
                // `sk_stream_wait_connect`: `sk_err` first.
                return Err(self.take_pending_error().unwrap_or(SockError::Pipe));
            }
            _ => return Err(SockError::NotConnected),
        };
        if tx.is_closed() {
            if let Some(sent) = Self::send_after_fin(&state, buf.len().min(sndbuf)) {
                drop(state);
                if sent != 0 {
                    if let Some(end) = &tx.writer {
                        end.sent_to_shut(sent);
                    }
                    self.loopback_was_reset();
                }
                return Ok(sent);
            }
            // `sk_stream_error`: a pending `sk_err` instead, if there is one.
            let error = (self.domain != AF_UNIX)
                .then(|| tx.take_reset().or_else(|| self.take_pending_error()))
                .flatten();
            return Err(error.unwrap_or(SockError::Pipe));
        }
        let automatic_cred = (self.domain == AF_UNIX
            && (self.passcred() || tx.captures_credentials()))
        .then(crate::handlers::current_scm_ucred);
        let loopback = match &*state {
            SocketState::InetConnected {
                peer_addr,
                peer_port,
                local_addr,
                local_port,
                ..
            } => Some(tstamp::LoopbackFlow::V4 {
                src: *local_addr,
                sport: *local_port,
                dst: *peer_addr,
                dport: *peer_port,
            }),
            SocketState::Inet6Connected {
                peer_addr,
                peer_port,
                local_addr,
                local_port,
                ..
            } => Some(tstamp::LoopbackFlow::V6 {
                src: *local_addr,
                sport: *local_port,
                dst: *peer_addr,
                dport: *peer_port,
            }),
            _ => None,
        };
        Self::packet_within(&state);
        // As in `unix_sendmsg`: the ring is written, and its reader woken,
        // without this socket's state lock.
        drop(state);
        // TCP urgent data on a loopback ring (#4124): every byte but
        // the last is normal stream data; the last is the urgent byte,
        // held for the peer's `recv(MSG_OOB)` and reported as
        // POLL_PRI. (The wired TCB path above does not model the URG
        // pointer yet — disclosed remainder on #4124.)
        if flags & MSG_OOB != 0 && self.domain != AF_UNIX && !buf.is_empty() {
            let normal = tx.write(&buf[..buf.len() - 1], false)?;
            if normal < buf.len() - 1 {
                if normal > 0 {
                    tx.wake_reader();
                }
                return Ok(normal);
            }
            if let Some(end) = &tx.writer {
                end.sent_urgent(normal);
            }
            tx.set_urgent(buf[buf.len() - 1]);
            tx.wake_reader();
            return Ok(buf.len());
        }
        let n = if self.kind == SOCK_SEQPACKET || self.kind == SOCK_DGRAM {
            tx.set_sndbuf(sndbuf);
            tx.write_packet(buf, automatic_cred)
        } else if self.domain == AF_UNIX {
            tx.set_sndbuf(sndbuf);
            tx.write_stream(buf, automatic_cred)
        } else if let Some(r) = self.psock_peer_rx(&tx, buf, depth) {
            // The reading end runs a sockmap receive verdict.
            if let (Some(end), Ok(n)) = (&tx.writer, &r) {
                end.sent(*n, flags & MSG_MORE != 0);
                end.was_read(true);
            }
            r
        } else {
            tx.write(buf, flags & MSG_MORE != 0)
        }?;
        // A loopback TCP stream's `tcp_tx_timestamp`, and the stamps `lo`
        // gives it at once.
        if let Some(flow) = loopback {
            if n > 0 {
                self.loopback_stream_tstamps(flow, &buf[..n], tx.writer.clone());
                let ns = self.net_ns_id();
                let dst4 = match flow {
                    tstamp::LoopbackFlow::V4 { dst, .. } => Some(dst.to_be_bytes()),
                    tstamp::LoopbackFlow::V6 { dst, .. } => {
                        let mapped = inet6_dgram::mapped_v4(&dst);
                        if mapped.is_none() {
                            use narf_net::ipv6::mib::stream_within_host;
                            stream_within_host(ns, &dst, tclass, n, extension);
                        }
                        mapped
                    }
                };
                if let Some(dst) = dst4 {
                    narf_net::ip_mib::stream_within_host(ns, dst, tos, n);
                }
            }
        }
        // Wake any peer parked in poll/epoll/recv on the other end of this
        // ring. AF_UNIX (and loopback INET) sockets carry no kernel TCB, so
        // they use the untracked (key=0) wake-all fallback — without this a
        // blocked reader only re-checked on a coarse timer (~2 s/frame for a
        // Wayland client), instead of waking the instant data lands.
        //
        // Go through `readiness::notify` (not a bare `wake_io_waiters`) so the
        // notify GENERATION is bumped too: a task parked in epoll_wait(-1) /
        // poll with an INFINITE timeout (deadline = u64::MAX never passes — e.g.
        // weston's main loop) only breaks out of its re-park when the lost-wake
        // guard sees `readiness::generation()` advance. A bare wake just re-polls
        // the task, which re-parks without re-running collect_ready, so the data
        // is never collected and the peer is never served (a finite-timeout
        // dispatcher like wl_2proc's `dispatch(50)` masked this via its deadline
        // re-execute). `wake_reader` bumps the gen too — but wakes ONLY the
        // peer that reads this ring (its recorded owner), instead of `notify(0)`
        // waking every parked poller. AF_UNIX is point-to-point, so the blanket
        // wake was a thundering herd (SMP cross-core IPI storm) on ALL Unix /
        // D-Bus traffic. Unknown owner (loopback INET, or a UNIX ring not yet
        // read) falls back to wake-all, so correctness is preserved.
        if n > 0 {
            tx.wake_reader();
        }
        if n == 0 && !buf.is_empty() {
            Err(SockError::WouldBlock)
        } else {
            Ok(n)
        }
    }

    fn do_recv(&self, buf: &mut [u8], flags: u32) -> Result<(usize, Option<SockAddr>), SockError> {
        let state = self.state.lock();
        if let SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } =
            &*state
        {
            let id = *tcb_id;
            drop(state);
            // A socket in a sockmap (`tcp_bpf_recvmsg`).
            if let Some(r) = self.psock_tcp_recv(id, buf, flags) {
                return r.map(|n| (n, None));
            }
            // Ok(0) is EOF (peer FIN, or a shut-down / torn-down socket);
            // EAGAIN only when the connection is live with nothing queued.
            // Previously every empty read was EAGAIN, so a reader never saw
            // EOF, and a reset read as ENOTCONN instead of ECONNRESET.
            // MSG_PEEK copies without consuming (Linux `tcp_recvmsg_locked`).
            // The stamps of the last segment copied feed
            // `tcp_recv_timestamp`.
            if !self.rx_tstamp_wanted.load(Ordering::Acquire) {
                let n = if flags & MSG_PEEK != 0 {
                    narf_net::tcp_stack::recv_peek_errno(id, buf)
                } else {
                    narf_net::tcp_stack::recv_errno(id, buf)
                }
                .map_err(SockError::from_stack)?;
                return Ok((n, None));
            }
            let (n, stamp) = narf_net::tcp_stack::recv_errno_tstamp(id, buf, flags & MSG_PEEK != 0)
                .map_err(SockError::from_stack)?;
            if let Some((sw, hw)) = stamp {
                self.stash_tcp_recv_tstamp(sw, hw);
            }
            return Ok((n, None));
        }
        let (rx, tx) = match &*state {
            SocketState::UnixConnected { rx, tx, .. }
            | SocketState::InetConnected { rx, tx, .. }
            | SocketState::Inet6Connected { rx, tx, .. } => (rx.clone(), tx.clone()),
            // Linux `unix_stream_read_generic` (net/unix/af_unix.c): a recv on a
            // never-connected AF_UNIX stream socket (`sk_state != TCP_ESTABLISHED`)
            // returns -EINVAL, NOT -ENOTCONN. INET/INET6 keep ENOTCONN (TCP
            // recvmsg on TCP_CLOSE → -ENOTCONN), so scope EINVAL to AF_UNIX.
            _ => {
                return Err(if self.domain == AF_UNIX {
                    SockError::InvalidArg
                } else {
                    // `tcp_recvmsg_locked`: `sk_err` first.
                    self.take_pending_error().unwrap_or(SockError::NotConnected)
                });
            }
        };
        // `unix_stream_read_generic`: the state check above (-EINVAL)
        // precedes MSG_OOB, which is -EOPNOTSUPP without CONFIG_AF_UNIX_OOB
        // — it must not return (and consume) ordinary stream data.
        if self.domain == AF_UNIX && flags & MSG_OOB != 0 {
            return Err(SockError::NotSupported);
        }
        // The ring is read, and a writer waiting for room woken, without this
        // socket's state lock: Linux `unix_write_space` runs from the skb
        // destructor, outside `unix_state_lock`.
        drop(state);
        // Claim this ring for the current reader (even on a WouldBlock read, so
        // a reader that parks BEFORE data arrives is still recorded), so the
        // peer's next send targets ONLY this task instead of waking the herd.
        rx.set_owner(crate::handlers::current_task_id());
        let preserve_cred_boundary = self.domain == AF_UNIX && self.passcred();
        let inet = self.domain != AF_UNIX;
        if inet {
            // Sockmap: judged bytes waiting for room in this ring first.
            self.psock_pump_rx(&rx);
        }
        let mut n = if flags & MSG_PEEK != 0 {
            rx.peek(buf, preserve_cred_boundary)
        } else {
            rx.read(buf, preserve_cred_boundary)
        };
        // SO_OOBINLINE: once the normal bytes ahead of the urgent
        // mark are drained, the urgent byte follows inline in the
        // same stream (peek leaves it queued). Ordering caveat: a
        // normal send that lands after the urgent byte but before
        // this read is read first — the ring holds the urgent byte
        // out of band, so exact stream position is the #4124
        // remainder.
        if inet && self.oobinline() && n < buf.len() {
            if let Some(byte) = rx.take_urgent(flags & MSG_PEEK != 0) {
                buf[n] = byte;
                n += 1;
            }
        }
        if inet && n > 0 {
            // The read made room: let what waits for it move.
            self.psock_pump_rx(&rx);
        }
        if n > 0 || buf.is_empty() {
            return Ok((n, None));
        }
        // The end of the stream comes after what the socket's psock still
        // has for this reader, and after what it put in the ring since.
        // For one that has shut its side down it ends with what is queued.
        let ended = if rx.reader_is_done() {
            !rx.has_data()
        } else {
            rx.is_closed() && !(inet && (rx.psock.eof_held() || rx.has_data()))
        };
        // What was queued has been read, so a pending `sk_err` is reported by
        // `sock_error`, once, instead of EOF/EAGAIN.
        let error = if !inet {
            // `unix_stream_read_generic`: the peer closed with our data
            // unread. MSG_PEEK does not consume the error.
            (flags & MSG_PEEK == 0).then(|| tx.take_reset()).flatten()
        } else if ended {
            // `tcp_recvmsg_locked`: a reset, unless the stream had ended
            // before it (SOCK_DONE).
            (!tx.reset_after_fin()).then(|| tx.take_reset()).flatten()
        } else {
            // A redirect out of this socket that broke, instead of waiting.
            self.take_pending_error()
        };
        match error {
            Some(error) => Err(error),
            None if ended => Ok((0, None)),
            None => Err(SockError::WouldBlock),
        }
    }

    /// Push a new SO_SNDBUF to what an AF_UNIX socket sends through, the ring
    /// of a connection or its send room, so that flow control and POLL_OUT
    /// follow the option immediately.
    pub(crate) fn unix_sndbuf_changed(&self, sndbuf: usize) {
        if self.domain != AF_UNIX {
            return;
        }
        if let Some(room) = self.send_room.as_ref() {
            room.set_sndbuf(sndbuf);
        }
        let tx = match &*self.state.lock() {
            SocketState::UnixConnected { tx, .. } => tx.clone(),
            _ => return,
        };
        tx.set_sndbuf(sndbuf);
    }

    /// Hold the channel or SCO link of a connected Bluetooth socket to its
    /// SO_SNDBUF and SO_RCVBUF.
    pub(crate) fn bt_buffers_changed(&self) {
        if self.domain != AF_BLUETOOTH {
            return;
        }
        let (dev, handle, cid, dlci) = match &*self.state.lock() {
            SocketState::BluetoothConn {
                channel: Some(ch), ..
            } => (ch.dev, ch.handle, ch.local_cid, ch.dlci),
            SocketState::BluetoothConn {
                sco_link: Some(link),
                ..
            } => (link.dev, link.handle, 0, 0),
            _ => return,
        };
        let buffers = {
            let options = self.options.lock();
            narf_filesystem::bluetooth::BtBuffers {
                snd: options.sndbuf as usize,
                rcv: options.rcvbuf as usize,
            }
        };
        narf_filesystem::bluetooth::bt_set_buffers(dev, handle, cid, dlci, buffers);
    }

    /// The ring a blocking read (`POLL_IN`) or write (`POLL_OUT`) of this
    /// connected AF_UNIX stream sleeps on — Linux `sk_sleep(sk)` of the
    /// socket whose queue the caller waits for. `None` for every other
    /// socket, and for an interest naming both directions or neither.
    pub(crate) fn unix_stream_wait_ring(&self, interest: u32) -> Option<Arc<RingBuf>> {
        if self.domain != AF_UNIX || self.kind != SOCK_STREAM {
            return None;
        }
        let want_in = interest & narf_filesystem::POLL_IN != 0;
        let want_out = interest & narf_filesystem::POLL_OUT != 0;
        if want_in == want_out {
            return None;
        }
        match &*self.state.lock() {
            SocketState::UnixConnected { rx, tx, .. } => {
                Some(if want_in { rx.clone() } else { tx.clone() })
            }
            _ => None,
        }
    }

    /// Hand a wake on to the next blocked reader or writer of this stream.
    ///
    /// Blocked stream callers are exclusive waiters: an event wakes one of
    /// them. The one it woke calls this when it is done — after it took what
    /// it wanted, or when it leaves without taking anything (signal,
    /// timeout) — so that data or room still there reaches the next sleeper.
    /// Linux needs no such step for sockets because `u->iolock` lets only
    /// one reader sleep on the queue; pipes, whose readers are exclusive as
    /// here, do the same with `wake_next_reader` (fs/pipe.c).
    pub(crate) fn unix_stream_relay(&self, interest: u32) {
        if let Some(ring) = self.unix_stream_wait_ring(interest) {
            ring.relay(interest & (narf_filesystem::POLL_IN | narf_filesystem::POLL_OUT));
        }
    }

    /// AF_UNIX `sendmsg` with an SCM_RIGHTS fd batch: writes `buf` to the
    /// stream and queues `fds` for the peer's next `recvmsg`. Only valid on
    /// a connected AF_UNIX stream socket.
    pub(crate) fn unix_sendmsg(
        &self,
        buf: &[u8],
        fds: Vec<ScmRightsFile>,
        explicit_cred: Option<Ucred>,
    ) -> Result<usize, SockError> {
        let fds = scm::QueuedRights::attach(fds)?;
        let sndbuf = self.options.lock().sndbuf as usize;
        let state = self.state.lock();
        let tx = match &*state {
            SocketState::UnixConnected { tx, .. } => tx.clone(),
            _ => return Err(SockError::NotConnected),
        };
        if tx.is_closed() {
            return Err(SockError::Pipe);
        }
        let cred = explicit_cred.or_else(|| {
            (self.passcred() || tx.captures_credentials()).then(crate::handlers::current_scm_ucred)
        });
        let packet = self.kind == SOCK_SEQPACKET || self.kind == SOCK_DGRAM;
        // Linux queues the skb and calls `sk_data_ready` after
        // `unix_state_unlock`: this socket's state lock is not held while the
        // ring takes the bytes and wakes the reader.
        drop(state);
        tx.set_sndbuf(sndbuf);
        let n = if packet {
            tx.write_packet_with_fds(buf, fds, cred)
        } else {
            tx.write_stream_with_fds(buf, fds, cred)
        }?;
        // Ring full (nothing fit) but there WAS data to send: the fd batch was
        // not enqueued (write_*_with_fds bails before queuing when no bytes
        // fit). Report EAGAIN so the caller waits for POLLOUT and RETRIES the
        // whole sendmsg — re-attaching its SCM_RIGHTS fds — instead of seeing a
        // bogus 0-byte "success". A 0 return from sendmsg is not a valid stream
        // result: sd-bus/dbus-broker treat it as no-progress and either
        // busy-loop or tear the connection down ("Connection reset by peer"),
        // and the fds passed in this call would be silently dropped.
        if n == 0 && !buf.is_empty() {
            return Err(SockError::WouldBlock);
        }
        // Use the same directed legacy wake as plain sends. The ring already
        // notified its durable observers; broadcasting here also wakes unrelated
        // listeners and scans every I/O-waiter shard for each ancillary message.
        // Keep the ring alive after dropping `state`; wake_reader advances the
        // generation and retains broadcast when the reader is unknown.
        tx.wake_reader();
        Ok(n)
    }

    /// Whether this AF_UNIX socket is a *connected* endpoint — a
    /// `socketpair(2)` pair, or a stream/seqpacket/datagram that finished
    /// `connect`/`accept` and holds crossed delivery rings — as opposed to a
    /// bound/named datagram that delivers through the address registry.
    ///
    /// Mirrors the routing predicate in [`Self::dispatch_op`], which already
    /// steers a connected `SOCK_DGRAM` socketpair to the connected
    /// stream/packet path. The SCM_RIGHTS send path needs the same test:
    /// systemd's `netns_storage_socket` is a `SOCK_DGRAM` socketpair whose
    /// `sendmsg` stores the netns fd with no `msg_name`, so it must go through
    /// the connected sender (which delivers to the peer ring) and not the
    /// address-registry dispatcher (which has no destination and answers
    /// -ENOTCONN → every `PrivateNetwork=` service failed EXIT_NETWORK).
    pub(crate) fn is_unix_connected(&self) -> bool {
        matches!(&*self.state.lock(), SocketState::UnixConnected { .. })
    }

    /// Bytes a connected AF_UNIX socket could read now; 0 for any other
    /// socket. A receive sizes its staging buffer with this.
    pub(crate) fn unix_stream_queued(&self) -> usize {
        match &*self.state.lock() {
            SocketState::UnixConnected { rx, .. } => rx.len(),
            _ => 0,
        }
    }

    /// Send an AF_UNIX datagram with SCM_RIGHTS. `sd_notify` uses this exact
    /// shape for `FDSTORE=1`: descriptor-bearing notification datagrams are
    /// not AF_UNIX streams, so they must bypass `unix_sendmsg`'s stream ring.
    pub(crate) fn unix_dgram_sendmsg(
        self: &TcbArc<Self>,
        buf: &[u8],
        flags: u32,
        addr: Option<SockAddr>,
        fds: Vec<ScmRightsFile>,
        explicit_cred: Option<Ucred>,
    ) -> Result<usize, SockError> {
        if self.domain != AF_UNIX || self.kind != SOCK_DGRAM {
            return Err(SockError::InvalidArg);
        }
        let fds = scm::QueuedRights::attach(fds)?;
        match self.dispatch_unix_dgram_with_fds(
            SocketOp::Send { buf, flags, addr },
            fds,
            explicit_cred,
        ) {
            SocketOpResult::Ok(n) => Ok(n as usize),
            SocketOpResult::Err(e) => Err(e),
            _ => Err(SockError::InvalidArg),
        }
    }

    /// Pop the next received SCM_RIGHTS fd batch from an AF_UNIX stream
    /// socket's receive ring (empty for non-unix sockets or when none were
    /// passed).
    pub(crate) fn unix_take_recv_fds(&self) -> Vec<ScmRightsFile> {
        let from_dgram = self
            .dgram_recv_ancillary
            .lock()
            .get_mut(&crate::handlers::current_task_id())
            .map(|a| core::mem::take(&mut a.fds))
            .unwrap_or_default();
        if !from_dgram.is_empty() {
            return from_dgram;
        }
        let state = self.state.lock();
        match &*state {
            SocketState::UnixConnected { rx, .. } => rx.take_fds().unwrap_or_default(),
            _ => Vec::new(),
        }
    }
}

// ── In-kernel SPSC byte ring ────────────────────────────────────

/// What a ring for a stream takes at first, and is written to it at once at most. That of a
/// TCP connection grows ([`tcp_window`]).
const RING_CAP: usize = 64 * 1024;

/// What a ring takes for the `sk_sndbuf` of its sender until the first send
/// says it: Linux's default (`net.core.wmem_default`).
const UNIX_DEFAULT_SNDBUF: usize = 212_992;

/// A blocked reader or writer of a stream waits on its ring's cell with the
/// task's own wait entry (Linux: `DEFINE_WAIT` on `sk_sleep(sk)`), and the
/// entry keeps the ring alive while it is queued.
impl narf_lib::readiness::ReadinessOwner for RingBuf {
    fn readiness(&self) -> &narf_lib::readiness::Readiness {
        &self.readiness
    }
}

/// `SKB_DATA_ALIGN(sizeof(struct skb_shared_info))` on x86_64/aarch64.
const SKB_SHINFO_SIZE: usize = 320;

/// `SKB_DATA_ALIGN(sizeof(struct sk_buff))`.
const SKB_STRUCT_SIZE: usize = 256;

/// `SKB_MAX_HEAD(0)`: the linear room of a one-page head.
const SKB_MAX_HEAD0: usize = 4096 - SKB_SHINFO_SIZE;

/// Largest AF_UNIX stream send unit: `unix_stream_sendmsg` caps each skb at
/// `SKB_MAX_HEAD(0) + UNIX_SKB_FRAGS_SZ` (32 KiB of page frags).
const UNIX_MAX_UNIT: usize = SKB_MAX_HEAD0 + 32 * 1024;

/// The `truesize` Linux charges to the sender's `sk_wmem_alloc` for one
/// AF_UNIX stream skb carrying `unit` bytes. `unix_stream_sendmsg` puts
/// everything past `SKB_MAX_HEAD(0)` in page frags (`data_len =
/// PAGE_ALIGN(size - SKB_MAX_HEAD(0))`, at most `size`); `__alloc_skb` rounds
/// the head (`SKB_DATA_ALIGN(head) + shinfo`) up to its slab (the 512-byte
/// small-head cache, then kmalloc powers of two) and `SKB_TRUESIZE` adds the
/// `sk_buff` itself. Checked against x86_64 Linux with the 212992-byte
/// default sndbuf: a non-blocking peer accepts exactly 278 1-byte, 93
/// 1000-byte, 49 3000-byte, 44 4096-byte, 24 8192-byte and 6 36544-byte
/// sends before -EAGAIN.
fn unix_skb_truesize(unit: usize) -> usize {
    // Fast path: a unit this small never touches a page frag (`data_len`
    // is 0 below `SKB_MAX_HEAD0`) and its 64-aligned head fits the
    // 512-byte slab, so the charge is constant — exact for unit <= 192,
    // where `unit.next_multiple_of(64) + SKB_SHINFO_SIZE <= 512`.
    // This is the common case (100-byte socketpair messages charge 768).
    if unit <= 192 {
        return 512 + SKB_STRUCT_SIZE;
    }
    let data_len = if unit > SKB_MAX_HEAD0 {
        unit.min((unit - SKB_MAX_HEAD0).next_multiple_of(4096))
    } else {
        0
    };
    skb_truesize(unit - data_len, data_len)
}

/// The `truesize` of an skb with `linear` bytes in its head and `paged` bytes
/// in page frags.
fn skb_truesize(linear: usize, paged: usize) -> usize {
    let head = linear.next_multiple_of(64) + SKB_SHINFO_SIZE;
    let head_slab = if head <= 512 {
        512
    } else {
        head.next_power_of_two()
    };
    head_slab + SKB_STRUCT_SIZE + paged.next_multiple_of(4096)
}

/// Dropping the last reference to a connected socket end is a HANGUP for
/// the peer: its reads must start returning 0 (EOF) and its
/// `poll`/`epoll` must report `POLLIN`/`POLLHUP`.
///
/// Before this, `RingBuf::close` was reachable ONLY from an explicit
/// `shutdown(2)`. A process that simply `close(2)`d its end — or, far more
/// commonly, just EXITED and let fd-table teardown drop it — left the
/// peer's ring un-closed forever, so the peer saw neither data nor EOF and
/// parked until some coarse timeout.
///
/// dbus-daemon is the canonical victim: its babysitter reports an
/// activated service's exit status over a socketpair and then exits
/// WITHOUT closing it, and dbus waits for the resulting EOF to conclude
/// the activation. With no EOF it sat in `epoll_wait` for the full 120s
/// `service_start_timeout`, which is what made every failed D-Bus
/// activation cost two minutes and stalled the KDE Plasma session.
///
/// `Drop` is the right hook because it fires exactly when the LAST holder
/// goes away — which is precisely POSIX's "last descriptor closed", and
/// covers `close(2)`, `dup`'d copies, fork-inherited copies, and process
/// exit uniformly. (The global socket registry keeps only `Weak` handles,
/// so it does not pin the refcount.)
impl Drop for SocketFile {
    fn drop(&mut self) {
        // UDP_CORK/MSG_MORE: flush the pending datagram on close
        // (Linux `udp_destruct_sock` -> `udp_flush_pending_frames`).
        if let Some(sock) = self.self_weak.upgrade() {
            sock.udp_cork_flush();
        }
        // Push sealed TLS records TCP will still take, scrub the keys.
        self.ktls_release();
        // `espintcp_close`.
        self.ulp_release();
        // sock_map_close: leave every sockmap and sockhash.
        self.psock_release();
        // An alt-protocol endpoint dies with its last descriptor
        // (idempotent with `unregister` on the close path); the
        // peer sees EOF and is woken to observe it.
        if let Some(id) = self.alt_id() {
            alt::close_alt_endpoint(id);
        }
        // Reports for frames still in flight would reach a socket nobody
        // reads.
        narf_net::sock_tstamp::forget_socket(&self.tstamp);
        if proc_sockets::tracked(self.domain, self.kind, self.protocol) {
            proc_sockets::forget(self);
        }
        let native = self.native_source.lock().retire();
        native.notify();
        self.release_multicast();
        // netlink_release → NETLINK_URELEASE for a bound generic socket
        // (nl80211_netlink_notify: the connection owner went away).
        if self.domain == AF_NETLINK && self.protocol == NETLINK_GENERIC {
            let portid = self.netlink_portid.load(Ordering::Acquire);
            if portid != 0 {
                narf_net::netlink_generic::notify_release(self.net_ns_id(), portid);
            }
        }
        self.ping_release();
        if let SocketState::Packet { sock } = &*self.state.lock() {
            sock.release();
        }
        self.release_pfkey();
        self.release_xfrm();
        self.release_can();
        if let SocketState::Inet6Raw {
            icmp6_sock_id: Some(id),
            ..
        } = &*self.state.lock()
        {
            narf_net::ipv6::icmp6_sock::close(*id);
        }
        // L2CAP/RFCOMM/SCO: dropping a listener unregisters its PSM /
        // server channel and dropping a connected socket disconnects
        // its channel or SCO link (issue #814). Idempotent — a socket
        // that was already shut down has nothing left to release.
        if self.domain == AF_BLUETOOTH
            && (self.protocol == BTPROTO_L2CAP
                || self.protocol == BTPROTO_RFCOMM
                || self.protocol == BTPROTO_SCO)
        {
            self.bt_teardown();
        }
        if self.domain == AF_BLUETOOTH && self.protocol == BTPROTO_HCI {
            self.release_user_channel();
        }
        // `tcp_close` → `inet_put_port`: a loopback connection holds its
        // local port for as long as any descriptor refers to the socket.
        let connected = matches!(
            &*self.state.lock(),
            SocketState::InetConnected { .. } | SocketState::Inet6Connected { .. }
        );
        if connected {
            self.tcp_release_port();
        }
        let bypass_state = match &*self.state.lock() {
            SocketState::Bypass { state } => Some(state.clone()),
            _ => None,
        };
        if let Some(state) = bypass_state {
            crate::xdp_socket::close(&state);
        }
        // An explicit close(2) calls `unregister`, which closes an
        // InetWired TCB. Process exit instead releases the fd table directly,
        // so the last SocketFile reference reaches this Drop implementation
        // without that call. Keep the two paths equivalent: otherwise a peer
        // FIN moves an exited process's connection to CLOSE-WAIT forever,
        // gradually exhausting long-lived clients' connection pools.
        let wired_tcb = match &*self.state.lock() {
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                Some(*tcb_id)
            }
            _ => None,
        };
        if let Some(id) = wired_tcb {
            // `inet_release`: "If the close is due to the process exiting, we
            // never linger". Nor may a destructor wait at all: it runs
            // wherever the last reference goes. close(2) waited in
            // `unregister`.
            let abort = {
                let opts = self.options.lock();
                opts.linger_on && opts.linger_sec == 0
            };
            let _ = narf_net::tcp_stack::close_linger(id, abort);
            crate::handlers::clear_tcb_owner(id);
        }
        // Closing this endpoint deads BOTH directions of the connection:
        // - `tx` (this end writes, the PEER reads) → close surfaces EOF to the
        //   peer's read (any buffered bytes still drain first, then EOF).
        // - `rx` (the PEER writes, this end reads) → close surfaces EPIPE to the
        //   peer's SEND: the reader is gone, so a subsequent peer send must fail
        //   with -EPIPE (do_send: `tx.is_closed()` → SockError::Pipe), matching
        //   unix_stream_sendmsg (net/unix/af_unix.c: a SOCK_DEAD peer sets
        //   `err = -EPIPE`). Leaving rx open let a peer keep buffering into a
        //   ring no one would ever read — a lost write reported as success.
        let mut unread = Vec::new();
        let mut reset = false;
        if let Some((rx, tx)) = self.loopback_rings() {
            // `tcp_close`: a FIN, or an RST when received data was unread or
            // SO_LINGER is 0 seconds. One that `accept` has not returned is
            // reset with its listener (`inet_csk_listen_stop`).
            let (no_linger, linger2) = {
                let opts = self.options.lock();
                (opts.linger_on && opts.linger_sec == 0, opts.tcp_linger2)
            };
            reset = rx.has_data() || no_linger || self.pending_accept.load(Ordering::Acquire);
            if reset {
                RingBuf::reset_peer(&rx, &tx);
            }
            if let Some(end) = &tx.writer {
                end.close(reset, self.left_within_host(), linger2);
            }
            Self::psock_loopback_fin(&rx, &tx, reset);
            if linger2 < 0 && !reset {
                // The other end is in CLOSE-WAIT, if it has not sent its FIN.
                RingBuf::reset_peer(&rx, &tx);
                Self::psock_loopback_fin(&rx, &tx, true);
                reset = true;
            }
        }
        let closed = match &*self.state.lock() {
            // `unix_release_sock`: a stream/seqpacket endpoint closing with
            // unread data leaves its peer ECONNRESET in `sk_err`. The peer's
            // send ring is this end's `rx`, so the reset rides on it.
            SocketState::UnixConnected { tx, rx, .. }
                if self.kind == SOCK_STREAM || self.kind == SOCK_SEQPACKET =>
            {
                if rx.has_data() {
                    rx.reset.store(errno::ECONNRESET as i32, Ordering::Release);
                }
                RingBuf::shutdown_unix(rx, tx, SHUT_RDWR);
                unread = rx.inner.lock().purge();
                true
            }
            SocketState::UnixConnected { tx, rx, .. } => {
                tx.close();
                rx.close();
                unread = rx.inner.lock().purge();
                true
            }
            SocketState::InetConnected { tx, rx, .. }
            | SocketState::Inet6Connected { tx, rx, .. } => {
                if reset {
                    tx.close();
                    rx.close();
                } else {
                    RingBuf::shutdown_tcp(rx, tx, SHUT_RDWR);
                }
                true
            }
            _ => false,
        };
        // Files sent to this socket and never received. The ring may live as
        // long as the peer.
        drop(unread);
        if closed {
            // Same reasoning as `do_send`: go through `readiness::notify`
            // rather than a bare wake so the generation is bumped and a
            // peer parked in an INFINITE-timeout epoll_wait/poll actually
            // re-runs its readiness scan instead of silently re-parking.
            narf_net::readiness::notify(0);
        }
    }
}

#[derive(Debug)]
pub struct RingBuf {
    inner: IrqSafeSpinLock<RingInner>,
    shutdown: AtomicU8,
    /// `sk_incoming_cpu` of the TCP socket that reads this ring
    /// ([`SocketFile::packet_within`]).
    incoming_cpu: AtomicI32,
    /// The reading endpoint closed with data still queued, or reset a TCP
    /// connection ([`RingBuf::reset_peer`]): its writer's `sk_err` until
    /// consumed (see [`SocketFile::take_peer_reset`]), otherwise 0. Consumed by
    /// `SO_ERROR`, by a blocking stream send woken from its wait, and by any
    /// send on TCP.
    ///
    /// Reported as POLLERR, from a recv that finds its queue empty
    /// (`unix_stream_read_generic` → `sock_error`), from SO_ERROR, and
    /// from a blocking send woken from its wait — once, like `sk_err`.
    reset: AtomicI32,
    /// Whether the endpoint receiving from this ring currently requests
    /// automatic Unix credentials. The sender samples it at send time, just
    /// like Linux's `unix_maybe_add_creds(sk, other)`.
    capture_credentials: AtomicBool,
    /// Task that READS this ring (the endpoint holding it as `rx`), for a
    /// TARGETED readiness wake. AF_UNIX is point-to-point, so a send that fills
    /// this ring should wake ONLY this reader — not every parked poller. The
    /// old blanket `notify(0)` was a thundering herd (and, under SMP, a
    /// cross-core IPI storm) on ALL Unix-socket / D-Bus traffic. 0 = unknown →
    /// fall back to wake-all. Best-effort like TCP's TCB owner; the readiness
    /// generation guard covers a stale/absent owner so it can never strand.
    owner_task: AtomicU64,
    /// The sockmap psocks this ring feeds (`socket/sockmap.rs`).
    psock: sockmap::RingPsock,
    /// Until something is written here, the reader is not a socket that `accept` returns
    /// (`TCP_DEFER_ACCEPT`).
    half_open: Option<Arc<HalfOpen>>,
    /// Of a loopback TCP stream: the end of the connection that writes this ring.
    writer: Option<End>,
    /// Durable per-ring readiness cell — the sole readiness mechanism (there is
    /// no edge token). A RingBuf is SHARED: it
    /// is one endpoint's `rx` and the peer's `tx`, so its cell carries the full
    /// directional levels — input for queued data or EOF, output for space or
    /// a failed send, RDHUP for receive EOF, and HUP for terminal close.
    /// The reader arms its input bits and HUP; the writer arms
    /// POLL_OUT — both on the SAME cell, so a write that fills the ring wakes
    /// the reader and a read that drains it wakes the writer, with no
    /// cross-endpoint plumbing. Fused arm/set under one lock makes the lost
    /// wakeup unrepresentable (see `narf_lib::readiness`).
    readiness: narf_lib::readiness::Readiness,
}

/// What a ring operation saw of the ring when it finished, for the readiness
/// cell. `seq` grows with every sample, so the cell can tell which of two
/// samples is the newer one after both operations have let go of the ring.
struct RingSample {
    seq: u64,
    data: bool,
    space: bool,
    shutdown: u8,
    reset: bool,
    urgent: bool,
    /// The ring is closed, but the reader's sockmap psock still has bytes
    /// from before that ([`sockmap::RingPsock::eof_held`]).
    eof_held: bool,
}

struct RingInner {
    /// Demand-grown stream storage. An idle connection owns no 64 KiB backing
    /// allocation; capacity grows only as bytes are queued, page by page, as this
    /// lock is a spinlock, and is capped by [`Self::window`].
    buf: ByteQueue,
    window: tcp_window::Window,
    /// Record queue for connected SOCK_SEQPACKET/SOCK_DGRAM pairs.
    packets: TcbQueue<PacketRecord>,
    /// Sum of the charges of [`Self::packets`] ([`send_room::dgram_truesize`]),
    /// the sender's `sk_wmem_alloc` as [`Self::stream_wmem`] is for a stream.
    packet_wmem: usize,
    /// Charged for the memory of the units and records of an AF_UNIX pair.
    memory: send_room::MemoryStock,
    /// Held for the storage of a loopback TCP stream by the socket that reads
    /// it.
    tcp: Option<SkMem>,
    /// There was no memory for a write to a loopback TCP stream. It has no room
    /// until something is read.
    starved: bool,
    /// Ancillary batch attached to each receiving task's most recent read.
    /// A shared socket may have concurrent readers; a socket-global slot lets
    /// the second dequeue overwrite the first record before recvmsg builds its
    /// control messages.
    delivered_ancillary: BTreeMap<u64, DgramRecvAncillary>,
    /// Monotonic byte positions for stream ancillary association.
    stream_read_seq: u64,
    stream_write_seq: u64,
    /// AF_UNIX stream SCM_RIGHTS is attached to the first byte written by
    /// sendmsg, rather than queued independently of the byte stream.
    stream_controls: TcbQueue<StreamControl>,
    /// Credential changes along the stream. Adjacent writes from the same
    /// identity coalesce; recvmsg stops before a different identity so bytes
    /// from two writers are never attributed to one credential record.
    stream_cred_markers: TcbQueue<StreamCredMarker>,
    stream_read_cred: Option<Ucred>,
    stream_tail_cred: Option<Ucred>,
    /// Number of the last readiness sample taken ([`RingBuf::sample`]).
    sample_seq: u64,
    /// AF_UNIX stream send units still (at least partly) queued, oldest
    /// first — NARF's model of the sender's in-flight skbs. Each charges
    /// [`unix_skb_truesize`] to [`Self::stream_wmem`] until the reader
    /// consumes its LAST byte, as Linux releases `sk_wmem_alloc` only when
    /// the whole skb is freed.
    stream_units: TcbQueue<StreamUnit>,
    /// Sum of the charges of [`Self::stream_units`]: the sender's
    /// `sk_wmem_alloc`.
    stream_wmem: usize,
    /// The sending endpoint's `sk_sndbuf` (SO_SNDBUF), refreshed on every
    /// send and on setsockopt.
    sndbuf: usize,
    /// TCP urgent byte (`tp->urg_data`): the last byte of a
    /// `send(MSG_OOB)` on a loopback INET stream, held out of the
    /// normal stream until `recv(MSG_OOB)` consumes it. Its presence
    /// is the POLL_PRI level (#4124). A newer urgent byte supersedes
    /// an unconsumed one, as a new urgent pointer does.
    urgent_byte: Option<u8>,
}

/// One AF_UNIX stream send unit (Linux: one skb from `unix_stream_sendmsg`).
struct StreamUnit {
    /// Stream offset one past the unit's last byte.
    end: u64,
    /// Bytes charged to `stream_wmem` ([`unix_skb_truesize`]).
    charge: usize,
}

struct PacketRecord {
    data: Vec<u8>,
    fds: scm::QueuedRights,
    cred: Option<Ucred>,
}

struct StreamControl {
    offset: u64,
    /// End of the send unit (skb) the rights ride on. `unix_stream_read_generic`
    /// stops a receive once it has consumed from an skb carrying rights, so a
    /// single recvmsg never returns bytes past this point together with them.
    end: u64,
    fds: scm::QueuedRights,
}

struct StreamCredMarker {
    offset: u64,
    cred: Option<Ucred>,
}

impl RingInner {
    /// The sender's `sk_wmem_alloc`: of the units of a stream or of records.
    fn charged(&self) -> usize {
        self.stream_wmem + self.packet_wmem
    }

    /// Writable: `unix_writable` — `sk_wmem_alloc << 2 <= sk_sndbuf` — while
    /// AF_UNIX stream units or packet records are in flight; otherwise the byte
    /// cap that bounds loopback-INET streams.
    fn has_space(&self) -> bool {
        let stream = if self.stream_units.is_empty() {
            self.buf.len() < self.window.room() && !self.starved
        } else {
            self.stream_wmem.saturating_mul(4) <= self.sndbuf
        };
        stream && self.packet_wmem.saturating_mul(4) <= self.sndbuf
    }

    /// `skb_queue_purge(&sk->sk_receive_queue)`: nobody will read this ring
    /// any more. The rights that were queued, for the caller to close once it
    /// has let go of the ring.
    fn purge(&mut self) -> Vec<scm::QueuedRights> {
        let controls = core::mem::take(&mut self.stream_controls);
        let packets = core::mem::take(&mut self.packets);
        self.buf.clear();
        self.release_tcp_memory();
        self.stream_read_seq = self.stream_write_seq;
        self.stream_cred_markers.clear();
        self.packet_wmem = 0;
        self.release_consumed_units();
        self.memory = send_room::MemoryStock::default();
        let mut rights: Vec<_> = controls.into_iter().map(|control| control.fds).collect();
        rights.extend(packets.into_iter().map(|packet| packet.fds));
        rights
    }

    /// Storage for up to `n` more bytes of a loopback TCP stream, of which there
    /// is less than that to spare; returns for how many. When there is no
    /// memory (`tcp_try_rmem_schedule`) those that fit still do, and a reader
    /// that has nothing at all to read gets a page (`sk_forced_mem_schedule`),
    /// or the stream would stand still.
    #[cold]
    #[inline(never)]
    fn grow_for_tcp(&mut self, n: usize) -> Result<usize, SockError> {
        const LEAST: usize = narf_memory::PAGE_SIZE as usize;
        let (len, now) = (self.buf.len(), self.buf.capacity());
        let mut capacity = self.buf.capacity_for(n, self.window.room());
        let mut fits = n;
        if let Some(mem) = self.tcp.as_mut() {
            if !mem.hold(capacity, Want::Receive { queued: len }) {
                if len == 0 {
                    fits = n.min(LEAST.max(now));
                    capacity = self.buf.least_capacity(fits);
                    mem.hold_anyway(capacity);
                } else {
                    fits = n.min(self.buf.room());
                    capacity = now;
                }
            }
        }
        if !self.buf.try_reserve(capacity) {
            // It has what memory there was.
            let has = self.buf.capacity();
            if has == 0 {
                self.release_tcp_memory();
                return Err(SockError::NoMemory);
            }
            if let Some(mem) = self.tcp.as_mut() {
                mem.release_to(has, 0);
            }
            fits = fits.min(self.buf.room());
        }
        self.starved = fits < n;
        Ok(fits)
    }

    /// Something was read from a stream, or the write to a loopback TCP stream
    /// that wanted memory did not take place.
    fn release_tcp_memory(&mut self) {
        self.buf.trim();
        if let Some(mem) = self.tcp.as_mut() {
            self.starved = false;
            mem.release_to(self.buf.capacity(), 0);
        }
    }

    /// Release the wmem charge of every send unit the reader has now fully
    /// consumed (`read_seq` at or past its end) — Linux frees the skb, and
    /// with it the sender's `sk_wmem_alloc` charge, only then.
    fn release_consumed_units(&mut self) {
        while let Some(unit) = self.stream_units.front() {
            if unit.end > self.stream_read_seq {
                break;
            }
            self.stream_wmem = self.stream_wmem.saturating_sub(unit.charge);
            self.stream_units.pop_front();
        }
        let queued = self.charged();
        self.memory.trim(queued);
    }

    /// Cap a receive of `n` bytes from `start` at the end of the first send
    /// unit carrying SCM_RIGHTS that it would consume from: Linux's
    /// `unix_stream_read_generic` breaks after an skb with rights, so a
    /// recvmsg returns at most one rights batch and never glues the bytes
    /// that follow it onto that batch.
    fn cap_at_rights_unit(&self, start: u64, n: usize) -> usize {
        match self.stream_controls.front() {
            Some(control) if control.offset < start.saturating_add(n as u64) => {
                n.min(control.end.saturating_sub(start) as usize)
            }
            _ => n,
        }
    }
}

impl core::fmt::Debug for RingInner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RingInner")
            .field("len", &self.buf.len())
            .field("stream_controls", &self.stream_controls.len())
            .finish()
    }
}

impl RingBuf {
    fn new() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(RingInner {
                buf: ByteQueue::new(),
                window: tcp_window::Window::new(),
                packets: TcbQueue::new(),
                packet_wmem: 0,
                memory: send_room::MemoryStock::default(),
                tcp: None,
                starved: false,
                delivered_ancillary: BTreeMap::new(),
                stream_read_seq: 0,
                stream_write_seq: 0,
                stream_controls: TcbQueue::new(),
                stream_cred_markers: TcbQueue::new(),
                stream_read_cred: None,
                stream_tail_cred: None,
                sample_seq: 0,
                stream_units: TcbQueue::new(),
                stream_wmem: 0,
                sndbuf: UNIX_DEFAULT_SNDBUF,
                urgent_byte: None,
            }),
            shutdown: AtomicU8::new(0),
            incoming_cpu: AtomicI32::new(narf_lib::percpu::current_cpu() as i32),
            reset: AtomicI32::new(0),
            capture_credentials: AtomicBool::new(false),
            owner_task: AtomicU64::new(0),
            psock: sockmap::RingPsock::new(),
            half_open: None,
            writer: None,
            // A fresh ring is empty: writable (has space), not readable, not
            // closed.
            readiness: narf_lib::readiness::Readiness::new(
                narf_filesystem::POLL_OUT | narf_filesystem::POLL_WRNORM,
            ),
        }
    }

    /// A ring for a loopback TCP stream that `writer` writes and whose reader is
    /// charged to `memcg`.
    fn new_tcp(net_ns_id: u64, memcg: SockMemcg, writer: End) -> Self {
        let mut ring = Self::new();
        ring.writer = Some(writer);
        ring.inner.lock().tcp = Some(SkMem::new(&TCP_MEM, net_ns_id, memcg));
        ring
    }

    /// Record the task that reads this ring (its `rx` endpoint owner), so a
    /// send that fills it can wake ONLY that reader. See [`RingBuf::owner_task`].
    #[inline]
    fn set_owner(&self, task_id: u64) {
        self.owner_task.store(task_id, Ordering::Relaxed);
    }

    /// The reader task recorded by [`RingBuf::set_owner`], or 0 if unknown.
    #[inline]
    fn owner(&self) -> u64 {
        self.owner_task.load(Ordering::Relaxed)
    }

    /// Wake ONLY this ring's reader (the peer parked on it) and bump the
    /// readiness generation — the point-to-point targeted wake that replaces
    /// the blanket `notify(0)` herd on AF_UNIX data sends. When the reader is
    /// unknown (owner 0: pre-registration, or an fd shared across tasks), fall
    /// back to the conservative wake-all so correctness never depends on the
    /// owner being right.
    #[inline]
    fn wake_reader(&self) {
        // The ring's readiness cell has already woken whoever sleeps on it.
        // This second wake is for tasks parked on the I/O waiter registry
        // instead. When none is registered there is nobody to wake: a task
        // that registers from now on re-checks its descriptors afterwards
        // and finds this data (see `io_waiters_registered`).
        if !crate::handlers::io_waiters_registered() {
            return;
        }
        let owner = self.owner();
        if owner != 0 {
            narf_net::readiness::bump_generation();
            crate::handlers::wake_io_owner(owner);
        } else {
            narf_net::readiness::notify(0);
        }
    }

    /// Publish a readiness transition from a sampled level.
    /// POLL_IN = buffered data OR closed (a closed ring is
    /// permanently readable so a parked reader wakes to a 0-byte EOF read),
    /// POLL_OUT = has space (a closed ring still reports writable so a
    /// parked writer wakes to discover EPIPE), POLL_HUP = closed.
    ///
    /// `sample` was taken under [`Self::inner`] by the operation that
    /// changed the ring ([`Self::sample`]) and is published here after that
    /// lock is released, with no ring lock held. The cell orders the
    /// samples by their number and takes the level only from the newest, so
    /// a reader and a writer that overtake each other between sampling and
    /// publishing cannot leave the older level behind
    /// (`Readiness::publish_sample`). The wake therefore runs holding at most
    /// the cell's lock: Linux calls `sk_data_ready` /
    /// `sk_write_space` after `unix_state_unlock`, and `__wake_up` holds
    /// only the wait-queue lock (net/unix/af_unix.c, net/core/sock.c).
    ///
    /// Linux wait-queue wakeup: fire the waiters interested in the
    /// DIRECTION that just saw activity even when the level did not change
    /// (a follow-up write on an already-readable ring, a read that frees
    /// space while POLL_OUT was already set) — so an epoll ready-list
    /// edge is produced on every event, not just a rising level edge.
    /// This is the job the per-ring readable/writable edge tokens used to
    /// do.
    ///
    /// The selected exclusive waiter is woken synchronously, for every size and
    /// after the cell's lock (`narf_scheduler::SyncWakes`): Linux
    /// `sock_def_readable` and `unix_write_space` call
    /// `wake_up_interruptible_sync_poll` whatever was transferred. Such a wake
    /// does not ask to preempt the task that is still sending, so a bulk sender
    /// can batch. Its waiter comes to a waker that is about to block, or goes to
    /// an idle CPU of the waker's cache, and is placed like any other wakee when
    /// neither fits. Closed rings wake all, as `sk_state_change` does, and under
    /// the cell's lock.
    fn publish_sampled(&self, event: u32, sample: RingSample) {
        let RingSample {
            seq,
            data,
            space,
            shutdown,
            reset,
            urgent: urgent_pending,
            eof_held,
        } = sample;
        let closed = shutdown & Self::DIRECTION_CLOSED != 0;
        if let Some(half_open) = self.half_open.as_ref() {
            if data || closed || urgent_pending {
                half_open.client_sent();
            }
        }
        let reader_done = shutdown & Self::READER_DONE != 0;
        let ended = (closed && !eof_held) || reader_done;
        let readable = data || ended;
        // A closed ring reports OUT even when full: a writer parked on
        // EPOLLOUT must wake to discover EPIPE/ECONNRESET. Clearing OUT
        // for a full-but-closed ring stranded it — no further publish
        // ever comes from a closed ring.
        let writable = space || closed;
        use narf_filesystem::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT, POLL_RDNORM, POLL_WRNORM};
        let mut event = event;
        if event & POLL_IN != 0 {
            event |= POLL_RDNORM;
        }
        if event & POLL_OUT != 0 {
            event |= POLL_WRNORM;
        }
        let mut add = 0;
        if readable {
            add |= POLL_IN | POLL_RDNORM;
        }
        if writable {
            add |= POLL_OUT | POLL_WRNORM;
        }
        if ended {
            add |= crate::epoll::EPOLLRDHUP;
        }
        if shutdown & Self::HUNG_UP != 0 && !eof_held {
            add |= POLL_HUP;
        }
        if reset {
            add |= POLL_ERR;
        }
        if urgent_pending {
            // `tcp_poll`: EPOLLPRI while urgent data waits (#4124).
            add |= narf_filesystem::POLL_PRI;
        }
        let clear = (POLL_IN
            | POLL_RDNORM
            | POLL_OUT
            | POLL_WRNORM
            | POLL_HUP
            | crate::epoll::EPOLLRDHUP
            | POLL_ERR
            | narf_filesystem::POLL_PRI)
            & !add;
        if closed || reader_done {
            // Every blocked reader/writer must observe EOF/EPIPE, even if no
            // remaining data operation can relay the wake to another waiter.
            self.readiness.publish_sample_wake_all(seq, add, clear);
        } else {
            let mut wakes = narf_scheduler::SyncWakes::new();
            let _ = self.readiness.publish_sample_with_exclusive_wake(
                seq,
                add,
                clear,
                event,
                |task_id, waker| wakes.add(task_id, waker),
            );
            // The cell's lock is gone: wake what was selected.
            drop(wakes);
        }
    }

    /// Sample the ring for its readiness cell. Called with `inner` held,
    /// after the caller's change, so that the numbers follow the order of the
    /// changes. `closed` is read here for the same reason: [`Self::close`]
    /// sets the flag before it takes `inner` for its own sample, so a sample
    /// that still saw the ring open has the smaller number.
    fn sample(&self, g: &mut RingInner) -> RingSample {
        g.sample_seq += 1;
        let shutdown = self.shutdown.load(Ordering::Acquire);
        RingSample {
            seq: g.sample_seq,
            data: !g.buf.is_empty() || !g.packets.is_empty(),
            space: self.psock.has_space().unwrap_or_else(|| g.has_space()),
            eof_held: shutdown & Self::DIRECTION_CLOSED != 0 && self.psock.eof_held(),
            shutdown,
            reset: self.reset_pending(),
            urgent: g.urgent_byte.is_some(),
        }
    }

    /// Queue the TCP urgent byte and publish POLL_PRI (#4124).
    fn set_urgent(&self, byte: u8) {
        let sample = {
            let mut g = self.inner.lock();
            g.urgent_byte = Some(byte);
            self.sample(&mut g)
        };
        self.publish_sampled(narf_filesystem::POLL_PRI, sample);
    }

    /// Whether an urgent byte waits for `recv(MSG_OOB)`.
    fn has_urgent(&self) -> bool {
        self.inner.lock().urgent_byte.is_some()
    }

    /// Consume (or peek) the urgent byte, clearing POLL_PRI.
    fn take_urgent(&self, peek: bool) -> Option<u8> {
        let (byte, sample) = {
            let mut g = self.inner.lock();
            let byte = if peek {
                g.urgent_byte
            } else {
                g.urgent_byte.take()
            };
            let sample = self.sample(&mut g);
            (byte, sample)
        };
        if byte.is_some() && !peek {
            self.publish_sampled(0, sample);
        }
        byte
    }

    /// Recompute the durable readiness cell from the current ring state and
    /// publish the transition. For the paths that do not hold `inner` across
    /// their change (`close`, `set_sndbuf`); the write/read paths take their
    /// sample in the operation's own `inner` hold.
    fn sync_readiness(&self, event: u32) {
        let sample = {
            let mut g = self.inner.lock();
            self.sample(&mut g)
        };
        self.publish_sampled(event, sample);
    }

    /// The durable readiness cell shared by both endpoints of this ring. The
    /// reader arms POLL_IN|POLL_HUP, the writer arms POLL_OUT — see
    /// [`RingBuf::readiness`] (the field).
    #[inline]
    fn readiness(&self) -> &narf_lib::readiness::Readiness {
        &self.readiness
    }

    /// Wake the next exclusive waiter for `bit` when that level is still up.
    /// No edge is published and no observer is notified: this only passes on
    /// work a woken waiter left behind (see `SocketFile::unix_stream_relay`).
    /// The wake is synchronous and after the cell's lock, like the one it
    /// passes on ([`Self::publish_sampled`]).
    fn relay(&self, bit: u32) {
        if bit == 0 || !self.readiness.has_waiters() {
            return;
        }
        let mut wakes = narf_scheduler::SyncWakes::new();
        let _ = self
            .readiness
            .set_event_with_continuation(0, 0, 0, bit, |task_id, waker| {
                wakes.add(task_id, waker);
            });
        drop(wakes);
    }

    #[inline]
    fn set_capture_credentials(&self, enabled: bool) {
        self.capture_credentials.store(enabled, Ordering::Release);
    }

    #[inline]
    fn captures_credentials(&self) -> bool {
        self.capture_credentials.load(Ordering::Acquire)
    }

    /// Take ancillary rights associated with the most recent receive.
    fn take_fds(&self) -> Option<Vec<ScmRightsFile>> {
        let mut inner = self.inner.lock();
        let ancillary = inner
            .delivered_ancillary
            .get_mut(&crate::handlers::current_task_id())?;
        if ancillary.fds.is_empty() {
            None
        } else {
            Some(core::mem::take(&mut ancillary.fds))
        }
    }

    fn take_delivered_packet_cred(&self) -> Option<Option<Ucred>> {
        self.inner
            .lock()
            .delivered_ancillary
            .remove(&crate::handlers::current_task_id())
            .map(|ancillary| ancillary.cred)
    }

    /// A write of the end that sends on this ring, with MSG_MORE if `more`.
    fn write(&self, src: &[u8], more: bool) -> Result<usize, SockError> {
        self.queue(src, self.writer.as_ref(), more)
    }

    /// [`Self::write`] of data that came to the reading end before, and that its
    /// sockmap verdict leaves to it.
    fn write_judged(&self, src: &[u8]) -> Result<usize, SockError> {
        self.queue(src, None, false)
    }

    /// Queue what there is room for, as segments of the end `from`. The lock is not held
    /// for more than [`RING_CAP`] bytes.
    fn queue(&self, src: &[u8], from: Option<&End>, more: bool) -> Result<usize, SockError> {
        let mut done = 0;
        loop {
            let left = &src[done..];
            let part = &left[..left.len().min(RING_CAP)];
            let last = part.len() == left.len();
            let n = match self.queue_part(part, from, more || !last) {
                Err(_) if done != 0 => 0,
                n => n?,
            };
            done += n;
            if last || n < part.len() {
                return Ok(done);
            }
        }
    }

    fn queue_part(&self, src: &[u8], from: Option<&End>, more: bool) -> Result<usize, SockError> {
        // Hold `publish` across the mutation so the sampled level and its
        // publication are one atomic step (see `publish_sampled`).
        let mut g = self.inner.lock();
        let avail = g.window.room().saturating_sub(g.buf.len());
        let mut n = core::cmp::min(src.len(), avail);
        if n > g.buf.room() {
            n = g.grow_for_tcp(n)?;
        }
        n = g.buf.push(&src[..n]);
        g.stream_write_seq = g.stream_write_seq.saturating_add(n as u64);
        if self.writer.is_some() && n != 0 {
            g.data_came();
        }
        let sample = self.sample(&mut g);
        drop(g);
        if let Some(end) = from {
            end.sent(n, more);
            if n < src.len() {
                end.stalled();
            }
        }
        // Fire the readable wait-queue on EVERY write that adds bytes, not only
        // on the empty->non-empty transition (publish_sampled fires POLL_IN
        // unconditionally while a waiter is armed). Linux re-fires an
        // edge-triggered fd on every data arrival — so a follow-up write on a
        // still-unread ring must also produce a fresh edge. Firing only on
        // became-readable dropped the edge for bytes appended before the peer
        // drained: an EPOLLET reader (dbus-broker on an accepted system-bus
        // connection) never re-polled POLLIN and never read the client's
        // follow-up bytes, stranding the D-Bus AUTH handshake. The skip in
        // publish_sampled only fires with no waiter armed, so no EPOLLET
        // reader can be waiting for that edge.
        if n != 0 {
            self.publish_sampled(narf_filesystem::POLL_IN, sample);
        } else if !src.is_empty() {
            // Without memory there is no room, although the ring is not full.
            self.publish_sampled(0, sample);
        }
        Ok(n)
    }

    /// AF_UNIX stream send with Linux `unix_stream_sendmsg` flow control.
    /// The payload is split into units of at most
    /// `min(sndbuf / 2 - 64, UNIX_MAX_UNIT)` bytes; each is queued only while
    /// the sender's in-flight charge (`stream_wmem`) is below `sk_sndbuf`, and
    /// a queued unit may overshoot it (`sock_alloc_send_pskb` checks before
    /// allocating). So a send of at most one unit is all-or-nothing, a larger
    /// one is short only after at least one whole unit went out, and `Ok(0)`
    /// (for a non-empty `src`) means nothing could be queued — the caller's
    /// EAGAIN. SCM_RIGHTS ride on the first unit only.  The syscall handlers
    /// treat a short result as intermediate progress for a blocking stream
    /// send: they retain its offset over a POLL_OUT wait and invoke this
    /// bounded queueing operation again for the remaining suffix.  Direct
    /// callers retain the non-blocking short-write primitive.
    fn write_stream_with_fds(
        &self,
        src: &[u8],
        fds: scm::QueuedRights,
        cred: Option<Ucred>,
    ) -> Result<usize, SockError> {
        // Declared before the lock, so that rights that are not queued are
        // closed after it is released.
        let mut fds = Some(fds);
        // Hold `publish` across the mutation so the sampled level and its
        // publication are one atomic step (see `publish_sampled`).
        let mut g = self.inner.lock();
        // Nothing is queued after a close, which discards the queue under this
        // lock.
        if self.is_closed() {
            return Err(SockError::Pipe);
        }
        let unit_max = (g.sndbuf >> 1).saturating_sub(64).clamp(1, UNIX_MAX_UNIT);
        let mut sent = 0usize;
        while sent < src.len() {
            if g.stream_wmem >= g.sndbuf {
                break;
            }
            let unit = (src.len() - sent).min(unit_max);
            let first = sent == 0;
            let charge = unix_skb_truesize(unit);
            let queued = g.charged() + charge;
            if let Some(need) = g.memory.need(queued) {
                drop(g);
                let memory = need.charge();
                g = self.inner.lock();
                let error = match memory {
                    None => SockError::NoBufs,
                    Some(_) if self.is_closed() => SockError::Pipe,
                    Some(memory) => {
                        if g.memory.add(memory) {
                            // Look again at what may have changed meanwhile.
                            continue;
                        }
                        SockError::NoBufs
                    }
                };
                if first {
                    return Err(error);
                }
                break;
            }
            let capacity = g.buf.least_capacity(unit);
            let reserved = g.buf.try_reserve(capacity)
                && g.stream_units.try_reserve_one().is_ok()
                && (!first
                    || fds.as_ref().is_none_or(|f| f.is_empty())
                    || g.stream_controls.try_reserve_one().is_ok())
                && (!first
                    || g.stream_tail_cred == cred
                    || g.stream_cred_markers.try_reserve_one().is_ok());
            if !reserved {
                if first {
                    return Err(SockError::NoMemory);
                }
                break;
            }
            let marker = g.stream_write_seq;
            let end = marker.saturating_add(unit as u64);
            g.buf.push(&src[sent..sent + unit]);
            g.stream_write_seq = end;
            if first {
                if let Some(fds) = fds.take().filter(|f| !f.is_empty()) {
                    g.stream_controls.push_back(StreamControl {
                        offset: marker,
                        end,
                        fds,
                    });
                }
                if g.stream_tail_cred != cred {
                    g.stream_cred_markers.push_back(StreamCredMarker {
                        offset: marker,
                        cred,
                    });
                    g.stream_tail_cred = cred;
                }
            }
            g.stream_units.push_back(StreamUnit { end, charge });
            g.stream_wmem = g.stream_wmem.saturating_add(charge);
            sent += unit;
        }
        let sample = self.sample(&mut g);
        drop(g);
        // See RingBuf::write: fire the readable wait-queue on every data-bearing
        // write so an EPOLLET reader re-fires on bytes appended before it
        // drained.
        if sent != 0 {
            self.publish_sampled(narf_filesystem::POLL_IN, sample);
        }
        Ok(sent)
    }

    fn write_stream(&self, src: &[u8], cred: Option<Ucred>) -> Result<usize, SockError> {
        self.write_stream_with_fds(src, scm::QueuedRights::default(), cred)
    }

    fn write_packet(&self, src: &[u8], cred: Option<Ucred>) -> Result<usize, SockError> {
        self.write_packet_with_fds(src, scm::QueuedRights::default(), cred)
    }

    /// Queue one record, `unix_dgram_sendmsg` between two connected ends. It
    /// is taken whole or not at all: -EMSGSIZE if `sk_sndbuf` can never hold
    /// it, -EAGAIN while the records in flight are charged with all of that.
    fn write_packet_with_fds(
        &self,
        src: &[u8],
        fds: scm::QueuedRights,
        cred: Option<Ucred>,
    ) -> Result<usize, SockError> {
        // Hold `publish` across the mutation so the sampled level and its
        // publication are one atomic step (see `publish_sampled`).
        let mut g = self.inner.lock();
        // As in `write_stream_with_fds`.
        if self.is_closed() {
            return Err(SockError::Pipe);
        }
        if src.len() > g.sndbuf.saturating_sub(32) {
            return Err(SockError::MsgSize);
        }
        let charge = send_room::dgram_truesize(src.len());
        loop {
            if g.packet_wmem >= g.sndbuf {
                return Err(SockError::WouldBlock);
            }
            let queued = g.charged() + charge;
            let Some(need) = g.memory.need(queued) else {
                break;
            };
            drop(g);
            let memory = need.charge().ok_or(SockError::NoBufs)?;
            g = self.inner.lock();
            if self.is_closed() {
                return Err(SockError::Pipe);
            }
            if !g.memory.add(memory) {
                return Err(SockError::NoBufs);
            }
        }
        g.packets
            .try_reserve_one()
            .map_err(|()| SockError::NoMemory)?;
        let mut data = Vec::new();
        data.try_reserve_exact(src.len())
            .map_err(|_| SockError::NoMemory)?;
        data.extend_from_slice(src);
        g.packets.push_back(PacketRecord { data, fds, cred });
        g.packet_wmem += charge;
        let sample = self.sample(&mut g);
        drop(g);
        self.publish_sampled(narf_filesystem::POLL_IN, sample);
        Ok(src.len())
    }

    fn read(&self, dst: &mut [u8], preserve_cred_boundary: bool) -> usize {
        // Hold `publish` across the mutation so the sampled level and its
        // publication are one atomic step (see `publish_sampled`).
        let mut g = self.inner.lock();
        let task = crate::handlers::current_task_id();
        // Ancillary is attached only when a read actually delivered creds or
        // fds; skip the map walk on the common no-ancillary fast path.
        if !g.delivered_ancillary.is_empty() {
            g.delivered_ancillary.remove(&task);
        }
        let start = g.stream_read_seq;
        let mut active_cred = g.stream_read_cred;
        while g
            .stream_cred_markers
            .front()
            .is_some_and(|marker| marker.offset <= start)
        {
            active_cred = g
                .stream_cred_markers
                .pop_front()
                .and_then(|marker| marker.cred);
        }
        let mut n = core::cmp::min(dst.len(), g.buf.len());
        if preserve_cred_boundary {
            if let Some(next) = g.stream_cred_markers.front() {
                n = n.min(next.offset.saturating_sub(start) as usize);
            }
        }
        n = g.cap_at_rights_unit(start, n);
        g.buf.copy_to(0, &mut dst[..n]);
        g.buf.consume(n);
        if n != 0 {
            g.release_tcp_memory();
            if let Some(writer) = &self.writer {
                g.data_read(n, writer);
            }
        }
        let end = start.saturating_add(n as u64);
        if !preserve_cred_boundary {
            while g
                .stream_cred_markers
                .front()
                .is_some_and(|marker| marker.offset < end)
            {
                active_cred = g
                    .stream_cred_markers
                    .pop_front()
                    .and_then(|marker| marker.cred);
            }
        }
        let mut delivered = Vec::new();
        while g
            .stream_controls
            .front()
            .is_some_and(|control| control.offset < end)
        {
            if let Some(control) = g.stream_controls.pop_front() {
                delivered.extend(control.fds.detach());
            }
        }
        g.stream_read_seq = end;
        g.stream_read_cred = active_cred;
        g.release_consumed_units();
        if n != 0 && (active_cred.is_some() || !delivered.is_empty()) {
            g.delivered_ancillary.insert(
                task,
                DgramRecvAncillary {
                    cred: active_cred,
                    fds: delivered,
                },
            );
        }
        let sample = self.sample(&mut g);
        drop(g);
        if n != 0 {
            if let Some(writer) = &self.writer {
                writer.was_read(!sample.data);
            }
            // Draining bytes can clear POLL_IN (ring now empty) and set POLL_OUT
            // (space freed); republish so a writer parked on this ring wakes.
            self.publish_sampled(narf_filesystem::POLL_OUT, sample);
        }
        n
    }

    /// Copy immediately readable bytes without advancing the stream head.
    fn peek(&self, dst: &mut [u8], preserve_cred_boundary: bool) -> usize {
        let mut g = self.inner.lock();
        let task = crate::handlers::current_task_id();
        // As in `read`: ancillary is attached only when a read actually
        // delivered creds or fds.
        if !g.delivered_ancillary.is_empty() {
            g.delivered_ancillary.remove(&task);
        }
        let start = g.stream_read_seq;
        let mut active_cred = g.stream_read_cred;
        let mut next_boundary = None;
        for marker in &g.stream_cred_markers {
            if marker.offset <= start {
                active_cred = marker.cred;
            } else {
                next_boundary = Some(marker.offset);
                break;
            }
        }
        let mut n = core::cmp::min(dst.len(), g.buf.len());
        if preserve_cred_boundary {
            if let Some(boundary) = next_boundary {
                n = n.min(boundary.saturating_sub(start) as usize);
            }
        }
        n = g.cap_at_rights_unit(start, n);
        g.buf.copy_to(0, &mut dst[..n]);
        let end = start.saturating_add(n as u64);
        let delivered: Vec<_> = g
            .stream_controls
            .iter()
            .take_while(|control| control.offset < end)
            .flat_map(|control| control.fds.peek())
            .collect();
        if n != 0 && (active_cred.is_some() || !delivered.is_empty()) {
            g.delivered_ancillary.insert(
                task,
                DgramRecvAncillary {
                    cred: active_cred,
                    fds: delivered,
                },
            );
        }
        n
    }

    /// Read exactly one record, discarding any tail that does not fit.
    /// Returns `(copied, full_record_len)`.
    fn read_packet(&self, dst: &mut [u8], peek: bool) -> Option<(usize, usize)> {
        // Hold `publish` across the mutation so the sampled level and its
        // publication are one atomic step (see `publish_sampled`).
        let mut g = self.inner.lock();
        let task = crate::handlers::current_task_id();
        if !g.delivered_ancillary.is_empty() {
            g.delivered_ancillary.remove(&task);
        }
        let packet = g.packets.front()?;
        let full = packet.data.len();
        let copied = dst.len().min(full);
        dst[..copied].copy_from_slice(&packet.data[..copied]);
        let (cred, fds) = if peek {
            (packet.cred, packet.fds.peek())
        } else {
            let packet = g.packets.pop_front().unwrap();
            g.packet_wmem = g
                .packet_wmem
                .saturating_sub(send_room::dgram_truesize(full));
            let queued = g.charged();
            g.memory.trim(queued);
            (packet.cred, packet.fds.detach())
        };
        if cred.is_some() || !fds.is_empty() {
            g.delivered_ancillary
                .insert(task, DgramRecvAncillary { cred, fds });
        }
        if !peek {
            let sample = self.sample(&mut g);
            drop(g);
            // A record was consumed: POLL_IN may fall (queue now empty) and
            // POLL_OUT may rise; republish for a writer parked on this ring.
            self.publish_sampled(narf_filesystem::POLL_OUT, sample);
        }
        Some((copied, full))
    }

    const DIRECTION_CLOSED: u8 = 1;
    /// Both ways are shut, for a TCP socket those of the one that reads this ring.
    const HUNG_UP: u8 = 2;
    /// The TCP socket that reads this ring has shut down its receiving side
    /// ([`Self::shutdown_tcp`]). The other end can still write.
    const READER_DONE: u8 = 4;
    /// The TCP socket that writes this ring has sent its FIN.
    const WRITER_DONE: u8 = 8;

    fn is_closed(&self) -> bool {
        self.shutdown.load(Ordering::Acquire) & Self::DIRECTION_CLOSED != 0
    }

    /// Linux net/unix/af_unix.c: unix_shutdown and unix_poll. The two
    /// directions are shared in reverse order at the peer. Only the second half-close publishes
    /// HUP, including when both peers close concurrently.
    fn shutdown_unix(rx: &Self, tx: &Self, how: u32) {
        if how == SHUT_RDWR {
            // Both directional closures must be visible before the first
            // terminal HUP is delivered to either endpoint.
            rx.mark_closed(Self::DIRECTION_CLOSED);
            tx.close();
            rx.close();
            return;
        }
        let (direction, other) = if how == SHUT_RD { (rx, tx) } else { (tx, rx) };
        direction.mark_closed(Self::DIRECTION_CLOSED);
        // Paired with the SeqCst fetch_or in mark_closed: at least one
        // concurrent closer must see the other direction already closed.
        if other.shutdown.load(Ordering::SeqCst) & Self::DIRECTION_CLOSED != 0 {
            direction.close();
            other.close();
        }
    }

    /// `tcp_reset` at the other end of a loopback TCP connection that this end,
    /// which reads `rx` and writes `tx`, resets. It is done before the rings
    /// are closed, so that whoever finds them closed finds the error too, and
    /// before [`SocketFile::psock_loopback_fin`]: once both ends have sent
    /// their FIN there is nothing to reset (`tcp_need_reset`).
    fn reset_peer(rx: &Self, tx: &Self) {
        let error = match (tx.psock.fin(), rx.psock.fin()) {
            (true, true) => return,
            // It is in TCP_CLOSE_WAIT.
            (true, false) => errno::EPIPE,
            _ => errno::ECONNRESET,
        };
        if let Some(half_open) = tx.half_open.as_ref() {
            half_open.drop_request();
        }
        rx.reset.store(error as i32, Ordering::Release);
    }

    fn reset_pending(&self) -> bool {
        self.reset.load(Ordering::Acquire) != 0
    }

    /// Whether the peer had sent its FIN before the reset.
    fn reset_after_fin(&self) -> bool {
        self.reset.load(Ordering::Acquire) == errno::EPIPE as i32
    }

    fn take_reset(&self) -> Option<SockError> {
        let error = match self.reset.swap(0, Ordering::AcqRel) {
            0 => return None,
            error if error == errno::EPIPE as i32 => SockError::Pipe,
            error => SockError::Stack(error),
        };
        // Clear the latched POLLERR from the readiness cell.
        self.sync_readiness(narf_filesystem::POLL_ERR);
        Some(error)
    }

    fn close(&self) {
        self.mark_closed(Self::DIRECTION_CLOSED | Self::HUNG_UP);
    }

    fn mark_closed(&self, flags: u8) {
        let old = self.shutdown.fetch_or(flags, Ordering::SeqCst);
        if old & flags != flags || self.reset_pending() {
            self.sync_readiness(narf_filesystem::POLL_HUP);
        }
    }

    fn has_data(&self) -> bool {
        let g = self.inner.lock();
        !g.buf.is_empty() || !g.packets.is_empty()
    }

    /// Buffered byte count — backs `SIOCINQ`/`FIONREAD` on a stream socket.
    fn len(&self) -> usize {
        let g = self.inner.lock();
        g.packets
            .front()
            .map(|packet| packet.data.len())
            .unwrap_or(g.buf.len())
    }

    fn has_space(&self) -> bool {
        self.psock
            .has_space()
            .unwrap_or_else(|| self.inner.lock().has_space())
    }

    /// What is queued, as charged to the sending endpoint.
    fn charged(&self) -> usize {
        self.inner.lock().charged()
    }

    /// Record the sending endpoint's `sk_sndbuf`, which bounds how much it
    /// may have in flight on this ring. Republishes POLL_OUT: Linux's
    /// SO_SNDBUF calls `sk_write_space`, so a raised limit wakes writers.
    fn set_sndbuf(&self, sndbuf: usize) {
        let changed = {
            let mut g = self.inner.lock();
            let changed = g.sndbuf != sndbuf;
            g.sndbuf = sndbuf;
            changed
        };
        if changed {
            self.sync_readiness(narf_filesystem::POLL_OUT);
        }
    }
}

// ── Bound-listener registry ─────────────────────────────────────

/// Registry map keyed by AF_INET (net_ns_id, ipv4, port). The leading
/// net-ns id scopes bind/port allocation so two processes in different
/// network namespaces can both bind the same (addr, port); the host
/// default netns is id 0. Loopback delivery looks up with the sender's
/// own ns id, so in-process datagrams never cross a netns boundary.
type Inet4Map = inet_listen::ListenerMap<u32>;
/// Registry map keyed by AF_INET6 (ipv6, port).
type Inet6Map = inet_listen::ListenerMap<[u8; 16]>;

/// The stream and seqpacket sockets bound to a pathname, listening or not.
static LISTENERS: IrqSafeSpinLock<Option<BTreeMap<UnixPathKey, TcbArc<SocketFile>>>> =
    IrqSafeSpinLock::new(None);

/// Test-only staging seam for the #1103 ghost-connect window
/// (kernel-test builds only; compiled out of production kernels).
/// Holds the hook [`SocketFile::__test_arm_unix_connect_pre_enqueue_hook`]
/// installs, invoked by `dispatch_unix_stream` Connect after the
/// registry lookup and before the enqueue-time state check.
#[cfg(feature = "kernel-test")]
static UNIX_CONNECT_PRE_ENQUEUE_HOOK: IrqSafeSpinLock<Option<fn(&SocketFile)>> =
    IrqSafeSpinLock::new(None);

/// `unix-latency-trace` starved-accept attribution sweep, called from the
/// stall watchdog's ~1 s window tick.
///
/// The `UNIXENQ`/`UNIXACC` pair measures how long a `connect()` waited for
/// its `accept()`, but a long gap has three mutually exclusive causes and
/// the timestamps alone cannot tell them apart. This prints, for every
/// named AF_UNIX listener with a non-empty pending queue, the listener's
/// own poll readiness plus the park state of the task that called
/// `listen()`:
///
///   * `ready` WITHOUT `POLLIN` (0x1) while `n > 0` — a poll_mask bug,
///     right here: the queue is non-empty and the scan says otherwise, so
///     no amount of waking helps.
///   * `parked=1` with CLIMBING `scans` across repeated sweeps — the
///     acceptor's poll re-scan keeps running and keeps not returning this
///     listener. Kernel readiness bug (and `ready` above says which half).
///   * `parked=1` with FROZEN `scans` and `checks` — the acceptor is in a
///     park that never re-fires. Lost wake.
///   * `parked=1` with `futex != 0`, or `pnfds=0` — the acceptor is
///     blocked in a NON-poll wait, so this listener is in no polled set at
///     all. The starvation is the acceptor's own event loop, not the
///     AF_UNIX wake path.
///   * `parked=0` with a climbing `scans` — it is running and simply has
///     not got round to accepting.
///
/// Every lock here is `try_lock`: the sweep runs in the timer trap, which
/// can interrupt a CPU already holding any of them. A skipped sample is
/// the correct outcome there — blocking would deadlock the machine we are
/// trying to observe.
impl SocketFile {
    /// Record the fd `listen()` was called on. See `listen_owner_fd`.
    #[cfg(feature = "unix-latency-trace")]
    pub fn set_listen_owner_fd(&self, fd: u32) {
        self.listen_owner_fd.store(fd, Ordering::Relaxed);
    }
}

#[cfg(feature = "unix-latency-trace")]
pub fn unix_listener_stall_sweep() {
    use core::fmt::Write as _;
    let Some(guard) = LISTENERS.try_lock() else {
        return;
    };
    let listeners: Vec<(String, TcbArc<SocketFile>)> = guard
        .as_ref()
        .map(|m| m.iter().map(|(k, v)| (k.name.clone(), v.clone())).collect())
        .unwrap_or_default();
    drop(guard);
    let now_ms = narf_scheduler::narf_time::monotonic_ns() / 1_000_000;
    for (name, l) in listeners {
        // Prefer the address recorded in the socket's own state: the
        // registry key's `name` is empty for listeners registered at bind()
        // time (abstract addresses), which is precisely the systemd/KDE
        // shape this sweep is aimed at.
        let (npend, addr) = match l.state.try_lock().as_deref() {
            Some(SocketState::UnixListener { pending, addr, .. }) => (
                pending.len(),
                match addr {
                    UnixAddr::Path(p) => p.clone(),
                    UnixAddr::Abstract(a) => alloc::format!(
                        "<abstract:{}>",
                        a.iter()
                            .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
                            .collect::<String>()
                    ),
                    UnixAddr::Unnamed => String::from("<unnamed>"),
                },
            ),
            _ => continue,
        };
        if npend == 0 {
            continue;
        }
        let name = if name.is_empty() { addr } else { name };
        let ready = narf_filesystem::FileOps::poll_readiness(&*l);
        let tid = l.listen_owner_tid.load(Ordering::Relaxed);
        let _ = writeln!(
            narf_console::TrapWriter,
            "UNIXPEND ms={now_ms} name={name} n={npend} ready={ready:#x} owner_tid={tid} owner_fd={}",
            l.listen_owner_fd.load(Ordering::Relaxed) as i32
        );
        let Some(task) = crate::task::task_get(tid) else {
            let _ = writeln!(
                narf_console::TrapWriter,
                "UNIXPEND-OWNER name={name} tid={tid} GONE — listener outlived its acceptor"
            );
            continue;
        };
        let uc = &task.uctx;
        let _ = writeln!(
            narf_console::TrapWriter,
            "UNIXPEND-OWNER name={name} tid={tid} pid={} st={} parked={} scans={} checks={} pnfds={} epfd_enc={} netio={} futex={:#x} deadline={:#x}",
            task.pid.load(Ordering::Relaxed),
            task.state.load(Ordering::Relaxed),
            uc.parked_in_syscall.load(Ordering::Relaxed) as u8,
            uc.dbg_poll_scans.load(Ordering::Relaxed),
            uc.dbg_park_checks.load(Ordering::Relaxed),
            uc.poll_wait_nfds.load(Ordering::Relaxed),
            uc.epoll_wait_fd.load(Ordering::Relaxed),
            uc.net_io_wait.load(Ordering::Relaxed) as u8,
            uc.futex_uaddr.load(Ordering::Relaxed),
            uc.sleep_deadline_ns.load(Ordering::Relaxed),
        );

        // The owner above is only who called listen() — under socket
        // activation that is PID 1, NOT the daemon that inherited the fd and
        // actually accepts (dbus-broker / journald). Surface every task that
        // holds an fd to THIS listener object (Arc identity) with its park
        // state, so the census names the real stranded acceptor and the fd it
        // watches. `try_with_table` keeps this a NON-BLOCKING read — a table
        // whose lock the interrupted CPU already holds is skipped, not waited
        // on — which is exactly why `listen_owner_tid` avoided this walk; the
        // try-lock makes it trap-safe.
        let l_ptr = Arc::as_ptr(&l);
        for t2 in narf_scheduler::all_task_ids() {
            let tid2 = t2.0;
            let held_fd = crate::fd::try_with_table(tid2, |tab| {
                tab.open_fd_numbers().into_iter().find(|&fd| {
                    tab.get(fd)
                        .and_then(|e| e.ops.as_any())
                        .and_then(|a| a.downcast_ref::<SocketFile>())
                        .is_some_and(|s| core::ptr::eq(s as *const SocketFile, l_ptr))
                })
            })
            .flatten();
            let Some(fd) = held_fd else {
                continue;
            };
            let Some(task2) = crate::task::task_get(tid2) else {
                continue;
            };
            let uc2 = &task2.uctx;
            let _ = writeln!(
                narf_console::TrapWriter,
                "UNIXPEND-HOLDER name={name} tid={tid2} fd={fd} pid={} st={} parked={} scans={} checks={} pnfds={} epfd_enc={} netio={} deadline={:#x}",
                task2.pid.load(Ordering::Relaxed),
                task2.state.load(Ordering::Relaxed),
                uc2.parked_in_syscall.load(Ordering::Relaxed) as u8,
                uc2.dbg_poll_scans.load(Ordering::Relaxed),
                uc2.dbg_park_checks.load(Ordering::Relaxed),
                uc2.poll_wait_nfds.load(Ordering::Relaxed),
                uc2.epoll_wait_fd.load(Ordering::Relaxed),
                uc2.net_io_wait.load(Ordering::Relaxed) as u8,
                uc2.sleep_deadline_ns.load(Ordering::Relaxed),
            );
        }
    }
}

/// Release a bound AF_UNIX pathname from the stream + dgram registries so
/// the address can be re-bound. Called by `unlink(2)` on a socket path —
/// dbus/wayland `unlink()` a stale socket before re-`bind()`-ing it, and
/// in Linux removing the socket inode frees the address. Returns true if
/// an entry was actually removed (the path was a live bound socket).
pub fn unbind_path(path: &str) -> bool {
    let key = UnixPathKey::for_current_path(path);
    unbind_path_key(&key)
}

/// Release a pathname socket after the VFS has already resolved its parent.
///
/// Directory-mutation syscalls already hold the exact backing filesystem and
/// parent inode identity needed by the [`UnixPathKey`] of a name. Reusing it
/// avoids a second complete mount/path walk for every ordinary `unlink(2)`.
/// Legacy filesystems whose directory handles do not expose an inode still need
/// the spelling-based fallback computed by [`unbind_path`].
pub fn unbind_resolved_path(path: &str, filesystem: usize, parent: InodeKey, name: &str) -> bool {
    if parent.ino == 0 {
        return unbind_path(path);
    }
    let key = UnixPathKey {
        filesystem,
        inode: parent,
        fallback_parent_path: None,
        name: String::from(name),
    };
    unbind_path_key(&key)
}

/// `__unix_insert_bsd_socket`: enter `sock` under the name that it is bound to.
/// False if another socket has it, of either type: Linux has one table.
fn insert_bound_unix_path(key: &UnixPathKey, sock: &TcbArc<SocketFile>) -> bool {
    let mut listeners = LISTENERS.lock();
    let mut dgram_bound = UNIX_DGRAM_BOUND.lock();
    let streams = listeners.get_or_insert_with(BTreeMap::new);
    let dgrams = dgram_bound.get_or_insert_with(BTreeMap::new);
    if streams.contains_key(key) || dgrams.contains_key(key) {
        return false;
    }
    let own = if sock.kind == SOCK_DGRAM {
        dgrams
    } else {
        streams
    };
    own.insert(key.clone(), sock.clone());
    true
}

fn unbind_path_key(key: &UnixPathKey) -> bool {
    // No socket is dropped under the locks.
    let stream = LISTENERS.lock().as_mut().and_then(|map| map.remove(key));
    let dgram = UNIX_DGRAM_BOUND
        .lock()
        .as_mut()
        .and_then(|map| map.remove(key));
    stream.is_some() || dgram.is_some()
}

/// Listeners for local IPv4 connects, grouped by namespace, address and port.
/// Different device bindings can listen on the same wildcard endpoint.
static INET_LISTENERS: IrqSafeSpinLock<Option<Inet4Map>> = IrqSafeSpinLock::new(None);

/// Test-only staging seam for the #1995 ghost-connect window
/// (kernel-test builds only; compiled out of production kernels).
/// Holds the hook
/// [`SocketFile::__test_arm_inet_connect_pre_enqueue_hook`] installs,
/// invoked by `SocketFile::tcp_join` for an AF_INET socket after the
/// registry lookup and before the enqueue-time state check.
#[cfg(feature = "kernel-test")]
static INET_CONNECT_PRE_ENQUEUE_HOOK: IrqSafeSpinLock<Option<fn(&SocketFile)>> =
    IrqSafeSpinLock::new(None);

/// `INADDR_LOOPBACK`, 127.0.0.1.
const INADDR_LOOPBACK: u32 = 0x7F00_0001;
/// `in6addr_loopback`, `::1`.
const IN6ADDR_LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// AF_INET6 listener registry, grouped by namespace, address and port. Same
/// loopback-only constraint as INET_LISTENERS.
static INET6_LISTENERS: IrqSafeSpinLock<Option<Inet6Map>> = IrqSafeSpinLock::new(None);

/// Test-only staging seam for the #1995 ghost-connect window, AF_INET6
/// half (kernel-test builds only; compiled out of production kernels).
/// Holds the hook
/// [`SocketFile::__test_arm_inet6_connect_pre_enqueue_hook`] installs,
/// invoked by `SocketFile::tcp_join` for an AF_INET6 socket after the
/// registry lookup and before the enqueue-time state check.
#[cfg(feature = "kernel-test")]
static INET6_CONNECT_PRE_ENQUEUE_HOOK: IrqSafeSpinLock<Option<fn(&SocketFile)>> =
    IrqSafeSpinLock::new(None);

/// AF_UNIX datagram-bound registry: path → socket.
static UNIX_DGRAM_BOUND: IrqSafeSpinLock<Option<BTreeMap<UnixPathKey, TcbArc<SocketFile>>>> =
    IrqSafeSpinLock::new(None);

/// Whether a DATAGRAM socket is bound to the pathname found as `key`.
/// Used to report -EPROTOTYPE when a STREAM connect misses the stream listener
/// registry but a datagram of the wrong type occupies the path (Linux
/// `unix_find_bsd`: `sk->sk_type != type`).
fn unix_dgram_bound_at(key: &UnixPathKey) -> bool {
    UNIX_DGRAM_BOUND
        .lock()
        .as_ref()
        .is_some_and(|m| m.contains_key(key))
}

/// Whether a STREAM socket is bound to the pathname found as `key`.
/// The datagram-send mirror of [`unix_dgram_bound_at`].
fn unix_stream_listener_at(key: &UnixPathKey) -> bool {
    LISTENERS
        .lock()
        .as_ref()
        .is_some_and(|m| m.contains_key(key))
}

// ── Abstract-namespace registries (sun_path[0] == '\0') ─────────
//
// Abstract AF_UNIX sockets have NO filesystem presence. The key is the
// raw name bytes after the leading NUL (may embed NULs / non-UTF-8), so
// these maps are keyed by `Vec<u8>` rather than the `String` path maps
// above. systemd's $NOTIFY_SOCKET (sd_notify datagram) and the private
// D-Bus stream socket both live here.

/// Abstract-namespace SOCK_STREAM / SOCK_SEQPACKET listeners: name → socket.
type AbstractSocketRegistry = BTreeMap<(u64, Vec<u8>), TcbArc<SocketFile>>;

/// Remove `key` from a name → socket registry only if it still maps to
/// `sock`.
fn remove_if_self<K: Ord>(map: &mut BTreeMap<K, TcbArc<SocketFile>>, key: &K, sock: &SocketFile) {
    if map
        .get(key)
        .is_some_and(|s| core::ptr::eq(TcbArc::as_ptr(s), sock))
    {
        map.remove(key);
    }
}

static ABSTRACT_STREAM: IrqSafeSpinLock<Option<AbstractSocketRegistry>> =
    IrqSafeSpinLock::new(None);

/// Abstract-namespace SOCK_DGRAM bound sockets: name → socket.
static ABSTRACT_DGRAM: IrqSafeSpinLock<Option<AbstractSocketRegistry>> = IrqSafeSpinLock::new(None);

/// Monotonic counter for autobind (`Unnamed`) addresses. Linux assigns a
/// 5-hex-digit abstract name; we mint `\0<hex>` names from this counter.
static AUTOBIND_NEXT: AtomicU32 = AtomicU32::new(1);

/// Mint a fresh, unused abstract name for an autobind (`bind` with
/// `addrlen == sizeof(sa_family_t)`). Linux uses `[0-9a-f]{5}`; we do the
/// same, retrying on the (vanishingly unlikely) collision.
fn autobind_name() -> Vec<u8> {
    loop {
        let n = AUTOBIND_NEXT.fetch_add(1, Ordering::Relaxed);
        let name = alloc::format!("{:05x}", n & 0xf_ffff).into_bytes();
        // One abstract namespace across socket types: a name either
        // registry holds is taken.
        let taken = [ABSTRACT_STREAM.lock(), ABSTRACT_DGRAM.lock()]
            .iter()
            .any(|reg| {
                reg.as_ref()
                    .is_some_and(|m| m.keys().any(|(_, existing)| existing == &name))
            });
        if !taken {
            return name;
        }
    }
}

// ── ZC fast-path: registered buffer pool ────────────────────────

/// Registered buffers by owning task id, then buffer id: only the owner can
/// name a buffer, and its buffers go with it.
static REGISTERED_BUFS: IrqSafeSpinLock<BTreeMap<u64, BTreeMap<u32, RegBuf>>> =
    IrqSafeSpinLock::new(BTreeMap::new());
static NEXT_BUF_ID: AtomicU32 = AtomicU32::new(1);

/// The buffers one task may have registered: `IORING_MAX_REG_BUFFERS`
/// (io_uring/rsrc.c).
pub(crate) const MAX_REGISTERED_BUFS: usize = 1 << 14;
/// The largest buffer (`io_validate_user_buf_range`: `ulen > SZ_1G`).
const MAX_REGISTERED_BUF_LEN: u64 = 1 << 30;

#[derive(Debug)]
struct RegBuf {
    /// User vaddr of the registered region.
    base: u64,
    len: u64,
}

/// Register `[ptr, ptr + len)` for `owner`, with io_uring's rules for a
/// registered buffer: EFAULT for a NULL base, an empty or over-long buffer or
/// a range outside the user half, EINVAL past [`MAX_REGISTERED_BUFS`].
pub(crate) fn register_user_buffer(owner: u64, ptr: u64, len: u64) -> Result<u32, i64> {
    if ptr == 0
        || len == 0
        || len > MAX_REGISTERED_BUF_LEN
        || crate::handlers::validate_rw_user_range(ptr, len as usize).is_err()
    {
        return Err(errno::EFAULT);
    }
    let mut owners = REGISTERED_BUFS.lock();
    let bufs = owners.entry(owner).or_default();
    if bufs.len() >= MAX_REGISTERED_BUFS {
        return Err(errno::EINVAL);
    }
    let id = NEXT_BUF_ID.fetch_add(1, Ordering::Relaxed);
    bufs.insert(id, RegBuf { base: ptr, len });
    Ok(id)
}

/// Drop every buffer `owner` registered (task exit).
pub(crate) fn release_registered_buffers(owner: u64) {
    let bufs = REGISTERED_BUFS.lock().remove(&owner);
    drop(bufs);
}

pub(crate) fn registered_buffer_slice(
    owner: u64,
    buf_id: u32,
    off: u64,
    len: u64,
) -> Option<(u64, u64)> {
    let owners = REGISTERED_BUFS.lock();
    let r = owners.get(&owner)?.get(&buf_id)?;
    if off.checked_add(len)? > r.len {
        return None;
    }
    Some((r.base + off, len))
}

// ── Ensure FileOps is `'static`-safe across move. SocketFile uses
//    Arc-shared rings; cloning the Arc into another fd table is the
//    intended dup() shape. ──────────────────────────────────────

#[allow(dead_code)]
fn _assert_send_sync() {
    fn assert<T: Send + Sync>() {}
    assert::<SocketFile>();
    assert::<RingBuf>();
}

// ── Stub for the future pin shape used by the dispatcher. The
//    `dispatch_op` calls today are synchronous; once we add an
//    async accept queue we'll surface a Pin<Box<...>>. Kept here
//    so the symbol is referenced from handlers.rs without an
//    "unused import" warning. ──────────────────────────────────

#[allow(dead_code)]
fn _force_pin() -> Pin<Box<dyn core::future::Future<Output = ()> + Send>> {
    Box::pin(async {})
}

// ── SIOCINQ / FIONREAD queue-length tests ───────────────────────
//
// systemd PID 1 issues `ioctl(fd, SIOCINQ, &n)` on its
// `$NOTIFY_SOCKET` AF_UNIX/SOCK_DGRAM socket to size a notification
// read. Exercise the byte-count logic (`inq_bytes`, which the ioctl
// serialises to user memory) directly so no user pointer is needed.

use narf_kernel_test::{kernel_test_in, TestResult};

/// Directory lookups seen by [`smoke_unix_path_walk_holds_no_socket_lock`]'s
/// filesystem, and how many of them ran under an AF_UNIX spinlock.
static WALKS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static WALKS_LOCKED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// The sockets whose `state` that filesystem checks.
static WALK_SOCKETS: IrqSafeSpinLock<Vec<TcbArc<SocketFile>>> = IrqSafeSpinLock::new(Vec::new());

/// A pathname socket's path is walked with no AF_UNIX spinlock held. The walk
/// sleeps when the dcache misses; asleep under `LISTENERS` it left every CPU
/// that then touched an AF_UNIX socket spinning with interrupts off, and the
/// machine was dead (seen under `stress-ng --epoll` on a btrfs root).
///
/// The filesystem mounted here is asked for the socket's parent directory on
/// every walk, and checks from inside that lookup that the registries and
/// each socket's `state` can be locked. Its lookups never pend, so a
/// regression fails the test rather than hanging it.
fn smoke_unix_path_walk_holds_no_socket_lock() -> TestResult {
    use alloc::boxed::Box;
    use narf_filesystem::{
        bootstrap_mount_authority, registry, DirEntry, DirOps, FileOps, FsError, FsFuture,
        FsInstance,
    };

    /// Free within a bounded number of tries: another CPU may hold it briefly.
    fn free<T>(lock: &IrqSafeSpinLock<T>) -> bool {
        (0..100_000).any(|_| {
            core::hint::spin_loop();
            lock.try_lock().is_some()
        })
    }

    struct Sub;
    impl DirOps for Sub {
        fn ino(&self) -> u64 {
            2
        }
        fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
            None
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }

    struct Root {
        sub: TcbArc<Sub>,
    }
    impl DirOps for Root {
        fn ino(&self) -> u64 {
            1
        }
        fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
            None
        }
        // Async only, like an on-disk filesystem's directories.
        fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
            let found = (name == "sub").then(|| self.sub.clone() as TcbArc<dyn DirOps>);
            Box::pin(async move {
                let sockets = WALK_SOCKETS.lock().clone();
                WALKS.fetch_add(1, Ordering::Relaxed);
                if !free(&LISTENERS)
                    || !free(&UNIX_DGRAM_BOUND)
                    || !sockets.iter().all(|s| free(&s.state))
                {
                    WALKS_LOCKED.fetch_add(1, Ordering::Relaxed);
                }
                found.ok_or(FsError::NotFound)
            })
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }

    struct Fs(TcbArc<Root>);
    impl FsInstance for Fs {
        fn root(&self) -> TcbArc<dyn DirOps> {
            self.0.clone()
        }
        fn name(&self) -> &str {
            "unix-walk"
        }
    }

    const MOUNT: &str = "/unix-walk";
    let addr = |leaf: &str| {
        let mut body = Vec::from(MOUNT.as_bytes());
        body.extend_from_slice(b"/sub/");
        body.extend_from_slice(leaf.as_bytes());
        body.push(0);
        SockAddr {
            family: AF_UNIX,
            body,
        }
    };
    let socket = |kind| {
        let socket = SocketFile::new(AF_UNIX, kind);
        WALK_SOCKETS.lock().push(socket.clone());
        socket
    };
    // Run one operation; it must walk the path and hold nothing while it does.
    let walked = |what: &'static str, run: &dyn Fn() -> bool| -> Result<(), &'static str> {
        WALKS.store(0, Ordering::Relaxed);
        WALKS_LOCKED.store(0, Ordering::Relaxed);
        if !run() {
            return Err(what);
        }
        if WALKS.load(Ordering::Relaxed) == 0 {
            return Err("an AF_UNIX operation never walked its path; the test proves nothing");
        }
        if WALKS_LOCKED.load(Ordering::Relaxed) != 0 {
            return Err("an AF_UNIX path was walked with a socket spinlock held");
        }
        Ok(())
    };

    let auth = bootstrap_mount_authority();
    let Ok(handle) = registry().mount(
        &auth,
        MOUNT,
        Fs(TcbArc::new(Root {
            sub: TcbArc::new(Sub),
        })),
    ) else {
        return TestResult::Fail("mounting the test filesystem failed");
    };
    let outcome = (|| {
        let ok = |r: SocketOpResult| matches!(r, SocketOpResult::Ok(_));
        let server = socket(SOCK_STREAM);
        walked("stream bind failed", &|| {
            ok(server.dispatch_op(SocketOp::Bind { addr: addr("s") }))
        })?;
        if !ok(server.dispatch_op(SocketOp::Listen { backlog: 8 })) {
            return Err("listen failed");
        }
        walked("a second bind of a live name succeeded", &|| {
            let other = socket(SOCK_STREAM);
            matches!(
                other.dispatch_op(SocketOp::Bind { addr: addr("s") }),
                SocketOpResult::Err(SockError::AddrInUse)
            )
        })?;
        let client = socket(SOCK_STREAM);
        walked("stream connect failed", &|| {
            ok(client.dispatch_op(SocketOp::Connect { addr: addr("s") }))
        })?;
        let SocketOpResult::Accepted { socket: child, .. } = server.dispatch_op(SocketOp::Accept)
        else {
            return Err("accept returned no connection");
        };
        WALK_SOCKETS.lock().push(child.clone());
        // An accepted socket owns no name: closing it walks nothing and
        // leaves the listener published.
        WALKS.store(0, Ordering::Relaxed);
        child.unregister();
        client.unregister();
        if WALKS.load(Ordering::Relaxed) != 0 {
            return Err("closing a connected socket walked the listener's path");
        }
        walked("the listener's name went with an accepted socket", &|| {
            let again = socket(SOCK_STREAM);
            ok(again.dispatch_op(SocketOp::Connect { addr: addr("s") }))
        })?;
        server.unregister();
        walked("the closed listener's name was still published", &|| {
            let late = socket(SOCK_STREAM);
            matches!(
                late.dispatch_op(SocketOp::Connect { addr: addr("s") }),
                SocketOpResult::Err(_)
            )
        })?;

        let receiver = socket(SOCK_DGRAM);
        walked("datagram bind failed", &|| {
            ok(receiver.dispatch_op(SocketOp::Bind { addr: addr("d") }))
        })?;
        let sender = socket(SOCK_DGRAM);
        walked("datagram send failed", &|| {
            ok(sender.dispatch_op(SocketOp::Send {
                buf: b"x",
                flags: 0,
                addr: Some(addr("d")),
            }))
        })?;
        receiver.unregister();
        walked("the closed receiver's name was still published", &|| {
            matches!(
                sender.dispatch_op(SocketOp::Send {
                    buf: b"x",
                    flags: 0,
                    addr: Some(addr("d")),
                }),
                SocketOpResult::Err(_)
            )
        })
    })();
    let sockets = core::mem::take(&mut *WALK_SOCKETS.lock());
    for socket in &sockets {
        socket.unregister();
    }
    drop(sockets);
    let _ = registry().unmount(&handle, MOUNT);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_path_walk_holds_no_socket_lock
);

/// An empty AF_UNIX datagram queue reports 0 bytes with success — never
/// an error. This is the case systemd hits at steady state (no pending
/// notification), where an errored ioctl produced the "Failed to read
/// AF_UNIX datagram queue length, ignoring" log.
fn smoke_siocinq_unix_dgram_empty_is_zero() -> TestResult {
    let sock = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    // Bind-equivalent: move to the datagram state with an empty inbox.
    *sock.state.lock() = SocketState::UnixDgram {
        addr: None,
        inbox: TcbQueue::new(),
        peer: None,
        send_waiters: send_room::SendWaiters::default(),
    };
    if sock.inq_bytes() != 0 {
        return TestResult::Fail("empty AF_UNIX dgram queue did not report 0 bytes");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_siocinq_unix_dgram_empty_is_zero);

/// A pathname is one socket's, of whichever type, and a datagram without an
/// address is for the connected peer: whoever has the peer's name after it, a
/// pathname or an abstract one, does not get it.
fn smoke_unix_connected_datagram_is_for_the_peer() -> TestResult {
    let send = |sender: &TcbArc<SocketFile>| {
        sender.dispatch_op(SocketOp::Send {
            buf: b"x",
            flags: 0,
            addr: None,
        })
    };
    let refused =
        |sent: SocketOpResult| matches!(sent, SocketOpResult::Err(SockError::ConnectionRefused));

    let datagram_socket = |peer| {
        let socket = SocketFile::new(AF_UNIX, SOCK_DGRAM);
        *socket.state.lock() = SocketState::UnixDgram {
            addr: None,
            inbox: TcbQueue::new(),
            peer,
            send_waiters: send_room::SendWaiters::default(),
        };
        socket
    };
    // No filesystem has the identity 0.
    let key = UnixPathKey {
        filesystem: 0,
        inode: InodeKey {
            dev: 0,
            space: 0,
            ino: u64::MAX,
        },
        fallback_parent_path: None,
        name: String::new(),
    };
    let old = datagram_socket(None);
    let addr = UnixAddr::Path(String::from("/connected"));
    let sender = datagram_socket(Some((addr, TcbArc::downgrade(&old))));
    *sender.connected_unix_path.lock() = Some(key.clone());
    let entered = insert_bound_unix_path(&key, &old);
    let sent = matches!(send(&sender), SocketOpResult::Ok(1));
    let new = datagram_socket(None);
    let listener = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let taken = insert_bound_unix_path(&key, &new) || insert_bound_unix_path(&key, &listener);
    unbind_path_key(&key);
    let to_nobody = send(&sender);
    let followed = insert_bound_unix_path(&key, &new);
    let to_follower = send(&sender);
    unbind_path_key(&key);
    if !entered || !sent || old.inq_bytes() != 1 {
        return TestResult::Fail("a connected datagram did not reach its peer");
    }
    if taken {
        return TestResult::Fail("a bound name was given to a second socket");
    }
    if !followed || !refused(to_nobody) || !refused(to_follower) || new.inq_bytes() != 0 {
        return TestResult::Fail("a connected datagram went to another socket than its peer");
    }

    let addr = || SockAddr {
        family: AF_UNIX,
        body: b"\0narf-connected-peer".to_vec(),
    };
    let bound = || {
        let socket = SocketFile::new(AF_UNIX, SOCK_DGRAM);
        let bound = socket.dispatch_op(SocketOp::Bind { addr: addr() });
        matches!(bound, SocketOpResult::Ok(_)).then_some(socket)
    };
    let Some(old) = bound() else {
        return TestResult::Fail("an abstract name could not be bound");
    };
    let sender = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let connected = sender.dispatch_op(SocketOp::Connect { addr: addr() });
    let sent = matches!(send(&sender), SocketOpResult::Ok(1));
    old.unregister();
    let to_nobody = send(&sender);
    let new = bound();
    let to_follower = send(&sender);
    if let Some(new) = &new {
        new.unregister();
    }
    if !matches!(connected, SocketOpResult::Ok(_)) || !sent || old.inq_bytes() != 1 {
        return TestResult::Fail("a connected datagram did not reach its abstract peer");
    }
    if new.is_none_or(|new| new.inq_bytes() != 0) || !refused(to_nobody) || !refused(to_follower) {
        return TestResult::Fail("the next socket with an abstract name got its datagram");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_connected_datagram_is_for_the_peer
);

/// A non-empty AF_UNIX datagram queue reports the size of the NEXT
/// (head-of-queue) datagram — matching Linux `SIOCINQ` semantics on a
/// datagram socket (one whole message per recv).
fn smoke_siocinq_unix_dgram_reports_head_len() -> TestResult {
    let sock = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let mut inbox = TcbQueue::new();
    inbox.push_back(DgramPacket {
        peer_unix: None,
        sender_cred: None,
        peer_addr: 0,
        peer_port: 0,
        payload: alloc::vec![0u8; 7], // head datagram: 7 bytes
        fds: scm::QueuedRights::default(),
        _wmem: None,
        inet4_rx: None,
        sum: Default::default(),
    });
    inbox.push_back(DgramPacket {
        peer_unix: None,
        sender_cred: None,
        peer_addr: 0,
        peer_port: 0,
        payload: alloc::vec![0u8; 3], // second datagram: ignored by SIOCINQ
        fds: scm::QueuedRights::default(),
        _wmem: None,
        inet4_rx: None,
        sum: Default::default(),
    });
    *sock.state.lock() = SocketState::UnixDgram {
        addr: None,
        inbox,
        peer: None,
        send_waiters: send_room::SendWaiters::default(),
    };
    if sock.inq_bytes() != 7 {
        return TestResult::Fail("SIOCINQ did not report the head datagram's byte count");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_siocinq_unix_dgram_reports_head_len
);

/// SCM_RIGHTS belongs to the AF_UNIX message, not just stream sockets.
/// systemd's sd_notify FDSTORE path sends an unconnected datagram carrying a
/// descriptor; treating that as a stream produces ENOTCONN and prevents the
/// service from completing its READY=1 handshake.
fn smoke_unix_dgram_scm_rights_delivers_per_datagram() -> TestResult {
    let receiver = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let sender = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let addr = SockAddr {
        family: AF_UNIX,
        body: b"\0narf-test-fdstore".to_vec(),
    };
    if !matches!(
        receiver.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("failed to bind AF_UNIX datagram receiver");
    }
    let passed: TcbArc<dyn FileOps> = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let passed_right = ScmRightsFile {
        ops: passed.clone(),
        status_flags: 0,
        description: None,
    };
    match sender.unix_dgram_sendmsg(b"FDSTORE=1", 0, Some(addr), alloc::vec![passed_right], None) {
        Ok(n) if n == b"FDSTORE=1".len() => {}
        _ => return TestResult::Fail("SCM_RIGHTS AF_UNIX datagram send failed"),
    }
    let mut payload = [0u8; 32];
    match receiver.dispatch_op(SocketOp::Recv {
        buf: &mut payload,
        flags: 0,
    }) {
        SocketOpResult::Received { n, .. } if &payload[..n] == b"FDSTORE=1" => {}
        _ => return TestResult::Fail("AF_UNIX datagram payload was not delivered"),
    }
    let received = receiver.unix_take_recv_fds();
    if received.len() != 1 || !TcbArc::ptr_eq(&received[0].ops, &passed) {
        return TestResult::Fail("AF_UNIX datagram SCM_RIGHTS batch was not delivered");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_dgram_scm_rights_delivers_per_datagram
);

/// Linux `unix_peek_fds`: recvmsg(MSG_PEEK) on a datagram carrying
/// SCM_RIGHTS duplicates the references — every peek gets its own batch
/// and the consuming receive still gets the original.
fn smoke_unix_dgram_peek_duplicates_scm_rights() -> TestResult {
    let receiver = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let sender = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let addr = SockAddr {
        family: AF_UNIX,
        body: b"\0narf-test-peek-fds".to_vec(),
    };
    if !matches!(
        receiver.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("failed to bind peek-fds datagram receiver");
    }
    let passed: TcbArc<dyn FileOps> = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let right = ScmRightsFile {
        ops: passed.clone(),
        status_flags: 0,
        description: None,
    };
    if sender
        .unix_dgram_sendmsg(b"peek", 0, Some(addr), alloc::vec![right], None)
        .is_err()
    {
        return TestResult::Fail("peek-fds datagram send failed");
    }
    for round in 0..3 {
        let flags = if round < 2 { MSG_PEEK } else { 0 };
        let mut payload = [0u8; 8];
        match receiver.dispatch_op(SocketOp::Recv {
            buf: &mut payload,
            flags,
        }) {
            SocketOpResult::Received { n, .. } if &payload[..n] == b"peek" => {}
            _ => return TestResult::Fail("peek-fds datagram payload was not delivered"),
        }
        let fds = receiver.unix_take_recv_fds();
        if fds.len() != 1 || !TcbArc::ptr_eq(&fds[0].ops, &passed) {
            return TestResult::Fail("peek did not duplicate the SCM_RIGHTS batch");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_dgram_peek_duplicates_scm_rights
);

/// #4095 item 1: the datagram receive queue is bounded by
/// `net.unix.max_dgram_qlen`: `unix_recvq_full` is queue
/// length > backlog, so one more than that queue, the next send is
/// WouldBlock (blocking parks, nonblocking -EAGAIN), a connected
/// sender polls not-writable while full, and one receive reopens it.
fn smoke_unix_dgram_recvq_bound() -> TestResult {
    let receiver = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let sender = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let addr = SockAddr {
        family: AF_UNIX,
        body: b"\0narf-test-dgram-recvq".to_vec(),
    };
    if !matches!(
        receiver.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("failed to bind recvq receiver");
    }
    if !matches!(
        sender.dispatch_op(SocketOp::Connect { addr }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("failed to connect recvq sender");
    }
    // What the sender may have on its way must not be the limit here.
    if !matches!(
        sender.dispatch_op(SocketOp::SetSockOpt {
            level: SOL_SOCKET,
            name: SO_SNDBUFFORCE,
            value: &(1i32 << 20).to_ne_bytes(),
        }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("failed to raise the sender's SO_SNDBUF");
    }
    for i in 0..=receiver.dgram_backlog {
        if !matches!(
            sender.dispatch_op(SocketOp::Send {
                buf: b"x",
                flags: 0,
                addr: None,
            }),
            SocketOpResult::Ok(1)
        ) {
            let _ = i;
            return TestResult::Fail("datagram below the qlen bound was refused");
        }
    }
    if !matches!(
        sender.dispatch_op(SocketOp::Send {
            buf: b"x",
            flags: 0,
            addr: None,
        }),
        SocketOpResult::Err(SockError::WouldBlock)
    ) {
        return TestResult::Fail("send to a full dgram recvq was not WouldBlock");
    }
    if sender.poll_readiness() & narf_filesystem::POLL_OUT != 0 {
        return TestResult::Fail("sender polled writable with a full peer recvq");
    }
    let Some(room) = sender.send_room.clone() else {
        return TestResult::Fail("a datagram socket has no send room");
    };
    if room.cell().mask() & narf_filesystem::POLL_OUT != 0 {
        return TestResult::Fail("a sender to a full recvq has nothing to sleep on");
    }
    let mut buf = [0u8; 4];
    if !matches!(
        receiver.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: 0,
        }),
        SocketOpResult::Received { n: 1, .. }
    ) {
        return TestResult::Fail("recvq receiver could not drain one datagram");
    }
    if room.cell().mask() & narf_filesystem::POLL_OUT == 0 {
        return TestResult::Fail("the receive did not wake the waiting sender");
    }
    // The backlog queued is not full (full is > backlog): writable again,
    // and one more datagram fits.
    if sender.poll_readiness() & narf_filesystem::POLL_OUT == 0 {
        return TestResult::Fail("sender did not poll writable after drain");
    }
    if !matches!(
        sender.dispatch_op(SocketOp::Send {
            buf: b"x",
            flags: 0,
            addr: None,
        }),
        SocketOpResult::Ok(1)
    ) {
        return TestResult::Fail("send after one drain was still refused");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_unix_dgram_recvq_bound);

/// Without CONFIG_AF_UNIX_OOB, recv(MSG_OOB) is -EOPNOTSUPP on every
/// AF_UNIX type and must not consume the queued data.
fn smoke_unix_recv_msg_oob_is_eopnotsupp() -> TestResult {
    let (a, b) = SocketFile::unix_stream_pair();
    if !matches!(
        a.dispatch_op(SocketOp::Send {
            buf: b"x",
            flags: 0,
            addr: None,
        }),
        SocketOpResult::Ok(1)
    ) {
        return TestResult::Fail("stream pair send failed");
    }
    let mut buf = [0u8; 4];
    if !matches!(
        b.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: MSG_OOB,
        }),
        SocketOpResult::Err(SockError::NotSupported)
    ) {
        return TestResult::Fail("stream recv(MSG_OOB) was not EOPNOTSUPP");
    }
    match b.dispatch_op(SocketOp::Recv {
        buf: &mut buf,
        flags: 0,
    }) {
        SocketOpResult::Received { n: 1, .. } if buf[0] == b'x' => {}
        _ => return TestResult::Fail("MSG_OOB recv consumed stream data"),
    }
    let (a, b) = SocketFile::unix_pair(SOCK_SEQPACKET);
    if !matches!(
        a.dispatch_op(SocketOp::Send {
            buf: b"y",
            flags: 0,
            addr: None,
        }),
        SocketOpResult::Ok(1)
    ) {
        return TestResult::Fail("seqpacket pair send failed");
    }
    if !matches!(
        b.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: MSG_OOB,
        }),
        SocketOpResult::Err(SockError::NotSupported)
    ) {
        return TestResult::Fail("seqpacket recv(MSG_OOB) was not EOPNOTSUPP");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_unix_recv_msg_oob_is_eopnotsupp);

/// A connected client's peer name is the listener address; the accepted
/// end's peer name is the client's bound address.
fn smoke_unix_peer_name_reports_bound_addresses() -> TestResult {
    let listener = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let client = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let listen_addr = SockAddr {
        family: AF_UNIX,
        body: b"\0narf-test-peer-listener".to_vec(),
    };
    let client_addr = SockAddr {
        family: AF_UNIX,
        body: b"\0narf-test-peer-client".to_vec(),
    };
    if !matches!(
        listener.dispatch_op(SocketOp::Bind {
            addr: listen_addr.clone(),
        }),
        SocketOpResult::Ok(0)
    ) || !matches!(
        listener.dispatch_op(SocketOp::Listen { backlog: 4 }),
        SocketOpResult::Ok(0)
    ) || !matches!(
        client.dispatch_op(SocketOp::Bind {
            addr: client_addr.clone(),
        }),
        SocketOpResult::Ok(0)
    ) || !matches!(
        client.dispatch_op(SocketOp::Connect { addr: listen_addr }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("peer-name bind/listen/connect failed");
    }
    if client.peer_addr().map(|a| a.body) != Some(b"\0narf-test-peer-listener".to_vec()) {
        return TestResult::Fail("client getpeername did not report the listener address");
    }
    let accepted = match listener.dispatch_op(SocketOp::Accept) {
        SocketOpResult::Accepted { socket, .. } => socket,
        _ => return TestResult::Fail("accept failed"),
    };
    if accepted.peer_addr().map(|a| a.body) != Some(b"\0narf-test-peer-client".to_vec()) {
        return TestResult::Fail("accepted getpeername did not report the client address");
    }
    if accepted.local_addr().map(|a| a.body) != Some(b"\0narf-test-peer-listener".to_vec()) {
        return TestResult::Fail("accepted getsockname did not report the listener address");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_peer_name_reports_bound_addresses
);

/// One abstract namespace across types: a name bound by a stream socket
/// refuses a datagram bind (and vice versa) with EADDRINUSE.
fn smoke_unix_abstract_bind_collision_across_types() -> TestResult {
    let stream = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let dgram = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let addr = SockAddr {
        family: AF_UNIX,
        body: b"\0narf-test-cross-type-a".to_vec(),
    };
    if !matches!(
        stream.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("stream abstract bind failed");
    }
    if !matches!(
        dgram.dispatch_op(SocketOp::Bind { addr }),
        SocketOpResult::Err(SockError::AddrInUse)
    ) {
        return TestResult::Fail("datagram bind of a stream abstract name was not EADDRINUSE");
    }
    let dgram = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let stream = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let addr = SockAddr {
        family: AF_UNIX,
        body: b"\0narf-test-cross-type-b".to_vec(),
    };
    if !matches!(
        dgram.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("datagram abstract bind failed");
    }
    if !matches!(
        stream.dispatch_op(SocketOp::Bind { addr }),
        SocketOpResult::Err(SockError::AddrInUse)
    ) {
        return TestResult::Fail("stream bind of a datagram abstract name was not EADDRINUSE");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_abstract_bind_collision_across_types
);

/// The socket ioctl recognises ONLY `SIOCINQ`; any other request is an
/// unknown ioctl → `FsError::Unsupported` (the syscall layer maps this to
/// ENOTTY, Linux's `sock_ioctl` default).
fn smoke_socket_ioctl_unknown_is_unsupported() -> TestResult {
    let sock = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    // 0xDEAD is not a request the socket handles; arg is unused because
    // the unknown-cmd branch returns before touching it.
    match sock.ioctl(0xDEAD, 0) {
        Err(FsError::Unsupported) => TestResult::Pass,
        _ => TestResult::Fail("unknown socket ioctl did not return Unsupported"),
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_socket_ioctl_unknown_is_unsupported
);

/// `SIOCOUTQ` (0x5411) MUST be recognised and succeed. dbus-broker issues it
/// after every socket write; an ENOTTY there is FATAL — the broker exit(1)s,
/// dbus.service restarts, the system bus splits, and the desktop never comes
/// up. With nothing sent it is 0. A real `&mut i32` backs the `copy_to_user` the ioctl performs.
fn smoke_socket_ioctl_siocoutq_is_zero() -> TestResult {
    // `SocketFile::ioctl` exercises the real uaccess path. The destination is
    // a kernel-test stack slot standing in for a user `int`, so opt this test
    // into the same tightly scoped fixture used by the syscall ABI harness.
    let _kernel_buffers = crate::handlers::kernel_buffers_guard();
    let sock = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let mut out: i32 = -1;
    match sock.ioctl(SIOCOUTQ, &mut out as *mut i32 as usize) {
        Ok(0) if out == 0 => TestResult::Pass,
        Ok(_) => TestResult::Fail("SIOCOUTQ did not write 0 to the user int"),
        Err(_) => TestResult::Fail("SIOCOUTQ was not recognised (dbus-broker needs it to succeed)"),
    }
}
kernel_test_in!("userspace/socket", smoke_socket_ioctl_siocoutq_is_zero);

fn smoke_socket_ioctl_reports_network_interface() -> TestResult {
    let _kernel_buffers = crate::handlers::kernel_buffers_guard();
    const NAME: &str = "nioctl0";
    const SIOCGIFADDR: u32 = 0x8915;
    const SIOCGIFMTU: u32 = 0x8921;
    narf_net::iface::register(NAME, [0x02, 1, 2, 3, 4, 5], |_, _| Ok(()));
    narf_net::iface::set_iface_ipv4(NAME, [192, 0, 2, 9], [192, 0, 2, 1]);
    let sock = SocketFile::new(AF_INET, SOCK_DGRAM);
    let mut ifreq = [0u8; 40];
    ifreq[..NAME.len()].copy_from_slice(NAME.as_bytes());
    if sock
        .ioctl(SIOCGIFADDR, ifreq.as_mut_ptr() as usize)
        .is_err()
        || ifreq[16..18] != AF_INET.to_ne_bytes()
        || ifreq[20..24] != [192, 0, 2, 9]
    {
        return TestResult::Fail("SIOCGIFADDR did not return sockaddr_in address");
    }
    ifreq[16..].fill(0);
    if sock.ioctl(SIOCGIFMTU, ifreq.as_mut_ptr() as usize).is_err()
        || i32::from_ne_bytes(ifreq[16..20].try_into().unwrap()) != 1500
    {
        return TestResult::Fail("SIOCGIFMTU did not return interface MTU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_socket_ioctl_reports_network_interface
);

/// `SIOCSIFNAME`: `ifr_newname` for the device `ifr_name`; -EPERM comes before the
/// device is looked up.
fn smoke_socket_ioctl_renames_an_interface() -> TestResult {
    let _kernel_buffers = crate::handlers::kernel_buffers_guard();
    const SIOCSIFNAME: u32 = 0x8923;
    const DEV: &str = "nioren0";
    narf_net::iface::register_loopback_iface();
    narf_net::iface::register(DEV, [0x02, 1, 2, 3, 4, 6], |_, _| Ok(()));
    let request = |admin: bool, from: &str, to: &str| {
        let full = crate::handlers::CAP_FULL_SET;
        let without = full & !(1 << crate::handlers::CAP_NET_ADMIN);
        let caps = if admin { full } else { without };
        crate::handlers::__test_set_caps(crate::handlers::current_task_id(), caps, full);
        let sock = SocketFile::new(AF_INET, SOCK_DGRAM);
        let mut ifreq = [0u8; 40];
        ifreq[..from.len()].copy_from_slice(from.as_bytes());
        ifreq[16..16 + to.len()].copy_from_slice(to.as_bytes());
        sock.ioctl(SIOCSIFNAME, ifreq.as_mut_ptr() as usize)
    };
    let found = |name| narf_net::iface::dev_get_by_name(0, name).map(|dev| dev.name);
    let result = (|| {
        if request(false, "nioren-none", "nioren1") != Err(FsError::OperationNotPermitted) {
            return Err("SIOCSIFNAME without CAP_NET_ADMIN was not EPERM");
        }
        if request(true, "nioren-none", "nioren1") != Err(FsError::NoDevice)
            || request(true, DEV, "a/b") != Err(FsError::InvalidPath)
            || request(true, DEV, "lo") != Err(FsError::AlreadyExists)
        {
            return Err("SIOCSIFNAME did not refuse a name as Linux does");
        }
        if request(true, DEV, "nioren1") != Ok(0)
            || found("nioren1").as_deref() != Some(DEV)
            || found(DEV).is_some()
        {
            return Err("SIOCSIFNAME did not rename the device");
        }
        Ok(())
    })();
    crate::handlers::__test_caps_reset();
    narf_net::iface::unregister(DEV);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("userspace/socket", smoke_socket_ioctl_renames_an_interface);

fn smoke_socket_mutation_ioctl_needs_net_admin() -> TestResult {
    let _kernel_buffers = crate::handlers::kernel_buffers_guard();
    narf_net::iface::register_loopback_iface();
    const SIOCSIFFLAGS: u32 = 0x8914;
    let mut ifreq = [0u8; 40];
    ifreq[..2].copy_from_slice(b"lo");
    ifreq[16..18].copy_from_slice(&1i16.to_ne_bytes());

    // Linux `dev_ioctl`: SIOCSIFFLAGS needs CAP_NET_ADMIN over the socket's
    // network namespace; a delegated per-interface handle also suffices.
    let task = crate::handlers::current_task_id();
    let full = crate::handlers::CAP_FULL_SET;
    crate::handlers::__test_set_caps(task, full & !(1 << crate::handlers::CAP_NET_ADMIN), full);
    let plain = SocketFile::new(AF_INET, SOCK_DGRAM);
    let unprivileged = plain.ioctl(SIOCSIFFLAGS, ifreq.as_mut_ptr() as usize);
    let route = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    let delegated = route
        .delegate_netlink_admin(narf_net::initial_loopback_admin())
        .is_ok()
        && route
            .ioctl(SIOCSIFFLAGS, ifreq.as_mut_ptr() as usize)
            .is_ok();
    crate::handlers::__test_set_caps(task, full, full);
    let privileged = plain.ioctl(SIOCSIFFLAGS, ifreq.as_mut_ptr() as usize);
    crate::handlers::__test_caps_reset();
    if !matches!(unprivileged, Err(FsError::OperationNotPermitted)) {
        return TestResult::Fail("SIOCSIFFLAGS without CAP_NET_ADMIN was not EPERM");
    }
    if !delegated {
        return TestResult::Fail("delegated SIOCSIFFLAGS failed");
    }
    if privileged.is_err() {
        return TestResult::Fail("SIOCSIFFLAGS with CAP_NET_ADMIN failed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_socket_mutation_ioctl_needs_net_admin
);

/// `hci_sec_filter`: what a raw HCI socket may ask for and send without
/// CAP_NET_RAW.
fn smoke_socket_hci_security_filter() -> TestResult {
    const EMPTY: [u8; HCI_FILTER_LEN] = [0; HCI_FILTER_LEN];
    let update = |value: &[u8], net_raw| SocketFile::hci_filter_update(EMPTY, value, net_raw);
    let passes = SocketFile::hci_filter_passes;
    // Command Complete (0x0e), Link Key Notification (0x18), ACL data, and a
    // vendor event past the end of the 64-bit mask.
    let complete = [HCI_EVENT_PKT, 0x0e, 0x01, 0x00];
    let link_key = [HCI_EVENT_PKT, 0x18, 0x01, 0x00];
    let vendor = [HCI_EVENT_PKT, 0xff, 0x01, 0x00];
    let acl = [0x02, 0x00, 0x00, 0x00];

    if passes(&EMPTY, &complete) {
        return TestResult::Fail("a socket that set no filter received an event");
    }
    let everything = update(&[0xff; HCI_FILTER_LEN], true);
    if ![complete, link_key, vendor, acl]
        .iter()
        .all(|packet| passes(&everything, packet))
    {
        return TestResult::Fail("the filter of a CAP_NET_RAW caller was cut down");
    }
    let bounded = update(&[0xff; HCI_FILTER_LEN], false);
    if !passes(&bounded, &complete) {
        return TestResult::Fail("Command Complete must pass without CAP_NET_RAW");
    }
    if [link_key, vendor, acl]
        .iter()
        .any(|packet| passes(&bounded, packet))
    {
        return TestResult::Fail("the security filter let a restricted packet through");
    }
    // A short value sets the start of the filter and leaves the rest empty.
    if passes(&update(&[0xff; 4], false), &complete) {
        return TestResult::Fail("a short filter passed an event it does not name");
    }

    // Inquiry, Read Local Name, Read BD_ADDR, Read RSSI.
    for opcode in [0x0401u16, 0x0c14, 0x1009, 0x1405] {
        let [lo, hi] = opcode.to_le_bytes();
        if !SocketFile::hci_sec_command(&[HCI_COMMAND_PKT, lo, hi, 0]) {
            return TestResult::Fail("a query command was refused");
        }
    }
    // Create Connection, Reset, a LE and a vendor command.
    for opcode in [0x0405u16, 0x0c03, 0x200b, 0xfc01] {
        let [lo, hi] = opcode.to_le_bytes();
        if SocketFile::hci_sec_command(&[HCI_COMMAND_PKT, lo, hi, 0]) {
            return TestResult::Fail("a control command passed the security filter");
        }
    }
    if SocketFile::hci_sec_command(&acl) {
        return TestResult::Fail("ACL data passed the security filter");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_socket_hci_security_filter);

fn smoke_unregistered_netlink_kernel_send_is_refused() -> TestResult {
    let sock = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, 31);
    match sock.dispatch_op(SocketOp::Send {
        buf: b"unsupported-kernel-request",
        flags: 0,
        addr: None,
    }) {
        SocketOpResult::Err(SockError::ConnectionRefused) => TestResult::Pass,
        _ => TestResult::Fail("unregistered netlink kernel endpoint silently accepted a send"),
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_unregistered_netlink_kernel_send_is_refused
);

/// systemd's device manager and systemd-udevd start after NARF queues the
/// distro storage coldplug window. Both need that bounded replay; generic
/// consumers (notably libinput) must remain tail-only.
fn smoke_systemd_netlink_replays_boot_coldplug_only() -> TestResult {
    use crate::handlers::{current_task_id, set_proc_comm};

    narf_filesystem::uevent::__reset_for_test();
    narf_filesystem::uevent::emit(
        narf_filesystem::uevent::UeventAction::Add,
        alloc::string::String::from("/devices/early/stale"),
        alloc::string::String::from("early"),
    );
    narf_filesystem::uevent::begin_boot_udevd_replay();
    narf_filesystem::uevent::emit(
        narf_filesystem::uevent::UeventAction::Add,
        alloc::string::String::from("/devices/virtual/block/smoke-efi"),
        alloc::string::String::from("block"),
    );

    let task = current_task_id();
    set_proc_comm(task, "systemd-udevd");
    let udevd = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    let udevd_event = match &*udevd.state.lock() {
        SocketState::NetlinkUevent { reader } => reader.peek(1).into_iter().next(),
        _ => None,
    };

    set_proc_comm(task, "systemd");
    let manager = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    let manager_event = match &*manager.state.lock() {
        SocketState::NetlinkUevent { reader } => reader.peek(1).into_iter().next(),
        _ => None,
    };

    set_proc_comm(task, "libinput");
    let generic = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    let generic_pending = match &*generic.state.lock() {
        SocketState::NetlinkUevent { reader } => reader.has_pending(),
        _ => true,
    };

    narf_filesystem::uevent::__reset_for_test();
    set_proc_comm(task, "");
    if udevd_event.as_ref().map(|event| event.devpath.as_str())
        != Some("/devices/virtual/block/smoke-efi")
    {
        return TestResult::Fail(
            "systemd-udevd did not receive only the bounded boot coldplug window",
        );
    }
    if manager_event.as_ref().map(|event| event.devpath.as_str())
        != Some("/devices/virtual/block/smoke-efi")
    {
        return TestResult::Fail("systemd did not receive the bounded boot coldplug window");
    }
    if generic_pending {
        return TestResult::Fail("generic uevent monitor replayed stale boot events");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_systemd_netlink_replays_boot_coldplug_only
);

/// EVERY replay-eligible monitor must receive the bounded boot-coldplug
/// window — including the second one a single task opens.
///
/// PID 1 opens two `NETLINK_KOBJECT_UEVENT` sockets and they have different
/// jobs: one is its own device manager's monitor, the other is the listening
/// fd for `systemd-udevd-kernel.socket`, which is handed to `systemd-udevd`
/// by socket activation. They are indistinguishable at `socket()` time — same
/// task, same comm, same protocol — so any rule that grants the replay window
/// "once per consumer" starves whichever one happens to be created second.
///
/// That is not hypothetical: an earlier attempt at a once-per-consumer grant
/// did exactly this. udevd's inherited socket started at the ring TAIL
/// (seqnum 11 in the Fedora gate) instead of the replay boundary (2), so it
/// never saw `add@/devices/platform/narf-drm/card0` at seqnum 3 — the single
/// event the whole udev seat gate depends on. Reverted, and pinned here.
///
/// Duplicate delivery to a FRESH monitor is harmless — it has consumed
/// nothing — so erring toward re-delivery is the safe direction. If a udevd
/// monitor-churn fix is ever needed, it must key on something that actually
/// distinguishes these two sockets, not on the opening task.
fn smoke_boot_coldplug_replay_reaches_every_eligible_monitor() -> TestResult {
    use crate::handlers::{current_task_id, set_proc_comm};

    narf_filesystem::uevent::__reset_for_test();
    narf_filesystem::uevent::begin_boot_udevd_replay();
    narf_filesystem::uevent::emit(
        narf_filesystem::uevent::UeventAction::Add,
        alloc::string::String::from("/devices/platform/narf-drm/card0"),
        alloc::string::String::from("drm"),
    );

    let task = current_task_id();
    set_proc_comm(task, "systemd");

    // PID 1's own device-manager monitor.
    let manager = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    // The listening fd for systemd-udevd-kernel.socket, opened by the SAME
    // task moments later and later handed to udevd.
    let activation = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);

    let first = match &*manager.state.lock() {
        SocketState::NetlinkUevent { reader } => reader.peek(1).into_iter().next(),
        _ => None,
    };
    let second = match &*activation.state.lock() {
        SocketState::NetlinkUevent { reader } => reader.peek(1).into_iter().next(),
        _ => None,
    };

    narf_filesystem::uevent::__reset_for_test();
    set_proc_comm(task, "");

    if first.as_ref().map(|e| e.devpath.as_str()) != Some("/devices/platform/narf-drm/card0") {
        return TestResult::Fail("PID 1's own uevent monitor missed the boot coldplug window");
    }
    if second.as_ref().map(|e| e.devpath.as_str()) != Some("/devices/platform/narf-drm/card0") {
        return TestResult::Fail(
            "the socket-activation uevent fd missed the boot coldplug window (udevd would never see the DRM ADD)",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_boot_coldplug_replay_reaches_every_eligible_monitor
);

/// A userspace multicast send must REACH the group's subscribers.
///
/// This is task #12's root cause. `send_netlink_user` used to answer any
/// `nl_groups != 0` with `NotSupported`, which is what udevd hit after every
/// processed device:
///
/// ```text
/// sd-device-monitor(manager): Failed to send device to netlink monitor:
///     Operation not supported
/// Failed to broadcast event (SEQNUM=23) to libudev listeners
/// Worker [20] exited with return code 1.
/// Event loop failed: Operation not supported
/// ```
///
/// That killed udevd's event loop, so `/run/udev/data` stayed empty, no input
/// device got a `seat` tag, libinput enumerated nothing, and the Wayland seat
/// came up keyboard-only — the dead mouse.
///
/// Linux permits this: `netlink_sendmsg` gates multicast on
/// `netlink_allowed(sock, NL_CFG_F_NONROOT_SEND)` and refuses with EPERM, not
/// EOPNOTSUPP; udevd holds CAP_NET_ADMIN and is allowed.
///
/// The peer-group assertion is not decoration. libudev's
/// `device_monitor_receive_device` treats a message arriving with
/// `nl_groups == 0` as an untrusted UNICAST and discards it, so delivering
/// the bytes while reporting group 0 would leave udev just as broken while
/// making this test pass. Linux reports
/// `netlink_group_mask(NETLINK_CB(skb).dst_group)`.
fn smoke_netlink_multicast_broadcast_reaches_group_subscriber() -> TestResult {
    const UDEV_GROUP_MASK: u32 = 2; // MONITOR_GROUP_UDEV
    let sender = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    let listener = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);

    if !matches!(
        listener.dispatch_op(SocketOp::Bind {
            addr: SocketFile::netlink_sockaddr(0, UDEV_GROUP_MASK),
        }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("listener could not bind to the udev multicast group");
    }

    let payload = b"add@/devices/platform/narf-input/input1/event1";
    match sender.dispatch_op(SocketOp::Send {
        buf: payload,
        flags: 0,
        addr: Some(SocketFile::netlink_sockaddr(0, UDEV_GROUP_MASK)),
    }) {
        SocketOpResult::Ok(n) if n == payload.len() as u64 => {}
        // The exact pre-fix failure.
        SocketOpResult::Err(SockError::NotSupported) => {
            return TestResult::Fail(
                "multicast send returned NotSupported — udevd's event loop dies here",
            )
        }
        _ => return TestResult::Fail("multicast send did not report the full payload length"),
    }

    let mut buf = [0u8; 128];
    let peer = match listener.dispatch_op(SocketOp::Recv {
        buf: &mut buf,
        flags: 0,
    }) {
        SocketOpResult::Received { n, peer } => {
            if n != payload.len() || &buf[..n] != payload {
                return TestResult::Fail("subscriber received the wrong broadcast bytes");
            }
            peer
        }
        _ => return TestResult::Fail("group subscriber never received the broadcast"),
    };
    match peer.as_ref().and_then(SocketFile::netlink_addr) {
        Some((_, groups)) if groups == UDEV_GROUP_MASK => TestResult::Pass,
        Some((_, 0)) => TestResult::Fail(
            "broadcast reported nl_groups=0 — libudev discards that as untrusted unicast",
        ),
        _ => TestResult::Fail("broadcast reported the wrong nl_groups to the receiver"),
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_multicast_broadcast_reaches_group_subscriber
);

/// The negative half: a broadcast goes to the group's subscribers and to
/// NOBODY else. Without this, "deliver to every netlink socket" would pass
/// the positive test above while flooding unrelated listeners.
///
/// Covers three exclusions: a socket subscribed to a DIFFERENT group, a
/// socket on a different PROTOCOL, and the sender itself (Linux skips
/// `sk == ssk` in `do_one_broadcast`).
fn smoke_netlink_multicast_skips_nonsubscribers_and_sender() -> TestResult {
    const UDEV_GROUP_MASK: u32 = 2;
    const KERNEL_GROUP_MASK: u32 = 1;
    let sender = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    let other_group = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    let other_proto = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);

    // The sender joins the very group it will broadcast to: even a genuine
    // subscriber must not receive its own broadcast.
    for (sock, mask) in [
        (&sender, UDEV_GROUP_MASK),
        (&other_group, KERNEL_GROUP_MASK),
        (&other_proto, UDEV_GROUP_MASK),
    ] {
        if !matches!(
            sock.dispatch_op(SocketOp::Bind {
                addr: SocketFile::netlink_sockaddr(0, mask),
            }),
            SocketOpResult::Ok(_)
        ) {
            return TestResult::Fail("setup: netlink bind rejected a valid group mask");
        }
    }

    if !matches!(
        sender.dispatch_op(SocketOp::Send {
            buf: b"add@/devices/virtual/should-not-fan-out",
            flags: 0,
            addr: Some(SocketFile::netlink_sockaddr(0, UDEV_GROUP_MASK)),
        }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("setup: multicast send failed");
    }

    let mut buf = [0u8; 128];
    for (sock, who) in [
        (&sender, "the sender received its own broadcast"),
        (
            &other_group,
            "a different-group subscriber received the broadcast",
        ),
        (
            &other_proto,
            "a different-protocol socket received the broadcast",
        ),
    ] {
        if let SocketOpResult::Received { .. } = sock.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: 0,
        }) {
            return TestResult::Fail(who);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_multicast_skips_nonsubscribers_and_sender
);

/// EPOLLET regression: a group-2 (UDEV_MONITOR_UDEV) broadcast landing in a
/// subscriber's inbox must FIRE the subscriber's readiness wait-queue, not just
/// satisfy `poll_readiness`. An edge-triggered consumer arms a waker on the
/// socket's durable cell; if the broadcast does not wake it, the consumer never
/// re-reports POLL_IN and never drains the delivery. The load-bearing case is
/// logind's `sd-device` monitor: udevd re-broadcasts the processed DRM card
/// (carrying the `master-of-seat` tag) to group 2, but a group-2 socket is not
/// `netlink_uevent_subscribed` (only group 1 is), so the edge must ride the
/// wait-queue wakeup — the mechanism that replaced the per-socket edge token.
/// The positive multicast test above only exercises a level-triggered `recv`.
fn smoke_netlink_group_broadcast_advances_edge_token() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering as O};
    const UDEV_GROUP_MASK: u32 = 2;
    const OTHER_GROUP_MASK: u32 = 4; // group 3 — must NOT receive a group-2 send
    let sender = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    let listener = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    let bystander = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    for (sock, mask) in [(&listener, UDEV_GROUP_MASK), (&bystander, OTHER_GROUP_MASK)] {
        if !matches!(
            sock.dispatch_op(SocketOp::Bind {
                addr: SocketFile::netlink_sockaddr(0, mask),
            }),
            SocketOpResult::Ok(_)
        ) {
            return TestResult::Fail("setup: netlink bind rejected a valid group mask");
        }
    }

    // Arm an edge-triggered consumer's waker on each socket's durable cell, the
    // way an epoll registration does. Baseline: empty inboxes, not readable.
    let lst_wakes = alloc::sync::Arc::new(AtomicU32::new(0));
    let by_wakes = alloc::sync::Arc::new(AtomicU32::new(0));
    listener.arm_readiness(1, narf_filesystem::POLL_IN, &counting_waker(&lst_wakes));
    bystander.arm_readiness(2, narf_filesystem::POLL_IN, &counting_waker(&by_wakes));
    if listener.poll_readiness() & narf_filesystem::POLL_IN != 0 {
        return TestResult::Fail("group-2 listener falsely readable before any broadcast");
    }

    // udevd re-broadcasts a processed device (its tags travel in the payload).
    let payload = b"add@/devices/platform/narf-drm/card0";
    if !matches!(
        sender.dispatch_op(SocketOp::Send {
            buf: payload,
            flags: 0,
            addr: Some(SocketFile::netlink_sockaddr(0, UDEV_GROUP_MASK)),
        }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("group-2 broadcast send failed");
    }

    // Positive: the subscriber's armed waker fired AND it is now readable.
    if lst_wakes.load(O::Acquire) == 0 {
        return TestResult::Fail(
            "wait-queue did not fire on inbox delivery — an EPOLLET monitor never re-fires",
        );
    }
    if listener.poll_readiness() & narf_filesystem::POLL_IN == 0 {
        return TestResult::Fail("group-2 listener not readable after broadcast");
    }

    // Negative: a socket in a different group gets neither the delivery nor a
    // wakeup from the group-2 broadcast.
    if by_wakes.load(O::Acquire) != 0 {
        return TestResult::Fail("a non-group-2 socket saw a spurious wakeup from a group-2 send");
    }
    if bystander.poll_readiness() & narf_filesystem::POLL_IN != 0 {
        return TestResult::Fail("a non-group-2 socket became readable on a group-2 send");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_group_broadcast_advances_edge_token
);

/// A host-test waker that counts wakes via an `Arc<AtomicU32>` smuggled through
/// the `RawWaker` data pointer (mirrors `lib/src/readiness.rs`'s test waker).
fn counting_waker(counter: &alloc::sync::Arc<core::sync::atomic::AtomicU32>) -> core::task::Waker {
    use core::sync::atomic::Ordering as O;
    use core::task::{RawWaker, RawWakerVTable, Waker};
    type Cell = core::sync::atomic::AtomicU32;
    fn clone(p: *const ()) -> RawWaker {
        // SAFETY: `p` is an `Arc<Cell>` raw ptr minted below / by a prior clone.
        let arc = unsafe { alloc::sync::Arc::from_raw(p as *const Cell) };
        let cloned = arc.clone();
        let _ = alloc::sync::Arc::into_raw(arc);
        RawWaker::new(alloc::sync::Arc::into_raw(cloned) as *const (), &VTABLE)
    }
    fn wake(p: *const ()) {
        // SAFETY: consumes the Waker's ref.
        let arc = unsafe { alloc::sync::Arc::from_raw(p as *const Cell) };
        arc.fetch_add(1, O::Relaxed);
    }
    fn wake_by_ref(p: *const ()) {
        // SAFETY: borrows without consuming (re-leak the ref).
        let arc = unsafe { alloc::sync::Arc::from_raw(p as *const Cell) };
        arc.fetch_add(1, O::Relaxed);
        let _ = alloc::sync::Arc::into_raw(arc);
    }
    fn drop_fn(p: *const ()) {
        // SAFETY: drops the Waker's ref.
        unsafe { drop(alloc::sync::Arc::from_raw(p as *const Cell)) }
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop_fn);
    let raw = alloc::sync::Arc::into_raw(counter.clone()) as *const ();
    // SAFETY: `raw` + VTABLE form a valid RawWaker per the fns above.
    unsafe { Waker::from_raw(RawWaker::new(raw, &VTABLE)) }
}

/// Linux perf's tools/perf/bench/sched-messaging.c (ecd997b0189a) starts
/// 400 workers with a single byte. They all poll the same socket without
/// consuming the byte. Exercise NARF's socket waiters and counting waker
/// (github.com/hodgesds/narf, userspace/src/socket.rs at 6d7d1c5d63).
fn smoke_unix_stream_shared_poll_barrier() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::Poll;
    use narf_filesystem::POLL_IN;

    let (sender, receiver) = SocketFile::unix_stream_pair();
    let mut counters = Vec::with_capacity(400);
    for id in 1..=400 {
        let count = Arc::new(AtomicU32::new(0));
        if receiver.arm_readiness(id, POLL_IN, &counting_waker(&count)) != Some(Poll::Pending) {
            return TestResult::Fail("poll waiter failed to arm on the empty socket");
        }
        counters.push(count);
    }
    if !matches!(
        sender.dispatch_op(SocketOp::Send {
            buf: b"x",
            flags: 0,
            addr: None,
        }),
        SocketOpResult::Ok(1)
    ) {
        return TestResult::Fail("shared poll barrier write failed");
    }
    for (i, count) in counters.iter().enumerate() {
        receiver.disarm_readiness(i as u64 + 1);
        if count.load(Ordering::Relaxed) != 1 {
            return TestResult::Fail("shared poll barrier missed or duplicated a wake");
        }
    }
    // The last worker can reach poll after the parent's write.
    match receiver.arm_readiness(401, POLL_IN, &counting_waker(&counters[0])) {
        Some(Poll::Ready(bits)) if bits & POLL_IN != 0 => TestResult::Pass,
        _ => TestResult::Fail("late poll waiter missed the unread byte"),
    }
}
kernel_test_in!("userspace/socket", smoke_unix_stream_shared_poll_barrier);

/// Before GO, Linux perf's tools/perf/bench/sched-messaging.c (ecd997b0189a)
/// has each worker send one READY byte. The parent starts reading only after
/// all forks. Delay the woken writers until the parent itself has to wait.
fn smoke_unix_stream_ready_backpressure() -> TestResult {
    use narf_filesystem::{POLL_HUP, POLL_IN};
    use narf_lib::readiness::WaitNode;

    const WORKERS: usize = 400;
    let (sender, receiver) = SocketFile::unix_stream_pair();
    let interest = sender.send_wait_interest();
    let Some(ring) = sender.unix_stream_wait_ring(interest) else {
        return TestResult::Fail("missing stream send wait queue");
    };
    let send = || sender.stream_sendmsg(b"R", Vec::new(), None);
    let read = || {
        let mut byte = [0];
        matches!(receiver.do_recv(&mut byte, 0), Ok((1, _))) && byte == *b"R"
    };
    // One skb per write. Admission tests the charge before adding the skb.
    let budget = sender.options.lock().sndbuf as usize;
    let charge = unix_skb_truesize(1);
    let admitted = budget.div_ceil(charge);
    let mut writers = Vec::new();
    for id in 0..WORKERS {
        match send() {
            Ok(1) if id < admitted => continue,
            Err(SockError::WouldBlock) if id >= admitted => {}
            _ => return TestResult::Fail("unexpected READY send admission"),
        }
        let node = Box::pin(WaitNode::new());
        let wakes = Arc::new(AtomicU32::new(0));
        if node
            .as_ref()
            .prepare(
                ring.clone(),
                id as u64 + 1,
                interest,
                true,
                counting_waker(&wakes),
            )
            .is_ready()
        {
            return TestResult::Fail("full READY socket reported writable");
        }
        writers.push((node, wakes));
    }
    // POLLOUT returns at a quarter of the send budget. Each subsequent
    // read wakes one writer, leaving the rest dependent on the relay.
    let low = budget / (4 * charge);
    if writers.len() <= low + 2 {
        return TestResult::Fail("READY barrier did not exercise writer relay");
    }
    for remaining in (0..admitted).rev() {
        if !read() || writers[0].1.load(Ordering::Relaxed) != u32::from(remaining <= low) {
            return TestResult::Fail("READY drain missed the writable threshold");
        }
    }
    let queued = || writers.iter().filter(|(node, _)| node.is_queued()).count();
    if queued() != writers.len() - (low + 1) {
        return TestResult::Fail("READY drain did not wake one writer per writable read");
    }
    let parent = Box::pin(WaitNode::new());
    let wakes = Arc::new(AtomicU32::new(0));
    if !matches!(receiver.do_recv(&mut [0], 0), Err(SockError::WouldBlock))
        || parent
            .as_ref()
            .prepare(
                ring.clone(),
                WORKERS as u64 + 1,
                POLL_IN | POLL_HUP,
                true,
                counting_waker(&wakes),
            )
            .is_ready()
    {
        return TestResult::Fail("drained READY socket reported readable");
    }
    for (i, (node, count)) in writers.iter().enumerate() {
        if node.is_queued() || count.load(Ordering::Relaxed) != 1 {
            return TestResult::Fail("READY writer missed or duplicated a wake");
        }
        node.finish();
        if send() != Ok(1) {
            return TestResult::Fail("woken READY writer could not send");
        }
        let before = (i == 0).then(queued);
        sender.unix_stream_relay(interest);
        if before.is_some_and(|n| queued() + 1 != n) {
            return TestResult::Fail("READY writer did not pass on available room");
        }
    }
    if wakes.load(Ordering::Relaxed) != 1 || ring.readiness().has_waiters() {
        return TestResult::Fail("READY barrier stranded a waiter");
    }
    if !writers.iter().all(|_| read()) || ring.has_data() {
        return TestResult::Fail("READY barrier lost or duplicated a byte");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_unix_stream_ready_backpressure);

/// A rising level and the write event are one operation, so they must not
/// select two exclusive readers or notify a persistent observer twice.
fn smoke_unix_stream_write_selects_one_exclusive_reader() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};

    let ring = RingBuf::new();
    let first = Arc::new(AtomicU32::new(0));
    let second = Arc::new(AtomicU32::new(0));
    let observer = Arc::new(AtomicU32::new(0));
    for (id, wakes) in [(1, &first), (2, &second)] {
        if ring
            .readiness()
            .arm_exclusive(id, narf_filesystem::POLL_IN, &counting_waker(wakes))
            .is_ready()
        {
            return TestResult::Fail("empty ring was readable");
        }
    }
    let _ =
        ring.readiness()
            .arm_persistent(3, narf_filesystem::POLL_IN, &counting_waker(&observer));
    if ring.write_stream(b"x", None) != Ok(1) {
        return TestResult::Fail("stream write failed");
    }
    if first.load(Ordering::Relaxed) != 1
        || second.load(Ordering::Relaxed) != 0
        || observer.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("one write performed more than one readiness wake");
    }
    if ring.write_stream(b"y", None) != Ok(1)
        || second.load(Ordering::Relaxed) != 1
        || observer.load(Ordering::Relaxed) != 2
    {
        return TestResult::Fail("same-level write lost its readiness event");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_stream_write_selects_one_exclusive_reader
);

/// A loopback TCP peer's `shutdown(SHUT_WR)` is a half-close: `tcp_poll`
/// reports EPOLLIN|EPOLLRDHUP (and EPOLLOUT, since this end can still
/// send its WebSocket close reply), not EPOLLHUP. An epoll armed for
/// RDHUP alone must wake from the readiness cell. HUP arrives only once
/// the second direction closes too.
fn smoke_inet_stream_half_close_reports_rdhup_not_hup() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_filesystem::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT, POLL_RDNORM, POLL_WRNORM};

    let rx = Arc::new(RingBuf::new());
    let tx = Arc::new(RingBuf::new());
    let server = SocketFile::new(AF_INET, SOCK_STREAM);
    *server.state.lock() = SocketState::InetConnected {
        tx: tx.clone(),
        rx: rx.clone(),
        peer_addr: 0x7f00_0001,
        peer_port: 40000,
        local_addr: 0x7f00_0001,
        local_port: 8080,
    };
    let wakes = Arc::new(AtomicU32::new(0));
    let interest = crate::epoll::EPOLLRDHUP | POLL_ERR | POLL_HUP;
    if server.arm_readiness_persistent(7, interest, &counting_waker(&wakes)) != Some(0) {
        return TestResult::Fail("RDHUP-only arm on a live loopback stream was not pending");
    }
    // The peer's shutdown(SHUT_WR): its rx is our tx, its tx is our rx.
    RingBuf::shutdown_unix(&tx, &rx, SHUT_WR);
    if wakes.load(Ordering::Relaxed) == 0 {
        return TestResult::Fail("peer half-close did not wake an RDHUP-only waiter");
    }
    let bits = server.poll_readiness();
    if bits != POLL_IN | POLL_RDNORM | POLL_OUT | POLL_WRNORM | crate::epoll::EPOLLRDHUP {
        return TestResult::Fail("half-close must report IN|RDNORM|OUT|WRNORM|RDHUP, no HUP/ERR");
    }
    if server.do_send(b"close", 0, None) != Ok(5) {
        return TestResult::Fail("a half-closed peer must still accept our close reply");
    }
    // Our own shutdown(SHUT_WR) closes the second direction: now HUP.
    RingBuf::shutdown_unix(&rx, &tx, SHUT_WR);
    if server.poll_readiness() & POLL_HUP == 0 {
        return TestResult::Fail("closing both directions did not report HUP");
    }
    server.disarm_readiness(7);
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_inet_stream_half_close_reports_rdhup_not_hup
);

/// #4124: `EPOLLWRNORM` alone is a real writable wait. Linux
/// `tcp_poll`/`unix_poll` report OUT|WRNORM together, so a WRNORM-only
/// interest on a stream with send room is ready at arm time (not a
/// rescan-only never-ready), and `poll_readiness` carries the bit.
fn smoke_stream_wrnorm_only_interest_is_ready() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_filesystem::{POLL_OUT, POLL_WRNORM};

    let (sock, _peer) = SocketFile::unix_stream_pair();
    if sock.poll_readiness() & (POLL_OUT | POLL_WRNORM) != POLL_OUT | POLL_WRNORM {
        return TestResult::Fail("writable stream did not report OUT|WRNORM");
    }
    let wakes = Arc::new(AtomicU32::new(0));
    if sock.arm_readiness_persistent(11, POLL_WRNORM, &counting_waker(&wakes)) != Some(POLL_WRNORM)
    {
        return TestResult::Fail("WRNORM-only arm on a writable stream was not ready");
    }
    sock.disarm_readiness(11);
    let _ = wakes.load(Ordering::Relaxed);
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_stream_wrnorm_only_interest_is_ready
);

/// #4124 slice 2: `send(MSG_OOB)` on a loopback TCP pair publishes
/// EPOLLPRI/POLL_PRI, `recv(MSG_OOB)` consumes the urgent byte and
/// clears it, and the preceding bytes stay normal stream data.
fn smoke_msg_oob_publishes_poll_pri() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_filesystem::{POLL_IN, POLL_PRI};

    let listener = SocketFile::new(AF_INET, SOCK_STREAM);
    let addr = make_sockaddr_in(0x7f00_0001, 41_124);
    if !matches!(
        listener.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
        SocketOpResult::Ok(0)
    ) || !matches!(
        listener.dispatch_op(SocketOp::Listen { backlog: 5 }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("oob listener setup failed");
    }
    let client = SocketFile::new(AF_INET, SOCK_STREAM);
    if !matches!(
        client.dispatch_op(SocketOp::Connect { addr }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("oob connect failed");
    }
    let SocketOpResult::Accepted { socket: server, .. } = listener.dispatch_op(SocketOp::Accept)
    else {
        return TestResult::Fail("oob accept failed");
    };
    if server.poll_readiness() & POLL_PRI != 0 {
        return TestResult::Fail("POLL_PRI before any urgent data");
    }
    let wakes = Arc::new(AtomicU32::new(0));
    if server.arm_readiness_persistent(12, POLL_PRI, &counting_waker(&wakes)) != Some(0) {
        return TestResult::Fail("PRI-only arm was not pending before MSG_OOB");
    }
    if !matches!(
        client.dispatch_op(SocketOp::Send {
            buf: b"ab",
            flags: MSG_OOB,
            addr: None,
        }),
        SocketOpResult::Ok(2)
    ) {
        return TestResult::Fail("send(MSG_OOB) failed");
    }
    if wakes.load(Ordering::Relaxed) == 0 {
        return TestResult::Fail("MSG_OOB arrival did not wake the PRI waiter");
    }
    if server.poll_readiness() & (POLL_PRI | POLL_IN) != POLL_PRI | POLL_IN {
        return TestResult::Fail("urgent arrival must poll PRI beside IN");
    }
    let mut buf = [0u8; 4];
    if !matches!(
        server.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: MSG_OOB,
        }),
        SocketOpResult::Received { n: 1, .. }
    ) || buf[0] != b'b'
    {
        return TestResult::Fail("recv(MSG_OOB) did not return the urgent byte");
    }
    if server.poll_readiness() & POLL_PRI != 0 {
        return TestResult::Fail("POLL_PRI not cleared after consuming urgent byte");
    }
    if !matches!(
        server.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: MSG_OOB,
        }),
        SocketOpResult::Err(SockError::InvalidArg)
    ) {
        return TestResult::Fail("second recv(MSG_OOB) must be EINVAL");
    }
    if !matches!(
        server.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: 0,
        }),
        SocketOpResult::Received { n: 1, .. }
    ) || buf[0] != b'a'
    {
        return TestResult::Fail("normal byte before the urgent mark was lost");
    }
    server.disarm_readiness(12);
    server.unregister();
    client.unregister();
    listener.unregister();
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_msg_oob_publishes_poll_pri);

/// #4124 remainder: SO_OOBINLINE delivers the urgent byte inline
/// in the normal stream, recv(MSG_OOB) is -EINVAL under it, and
/// poll reports IN without PRI.
fn smoke_oobinline_delivers_inline() -> TestResult {
    use narf_filesystem::{POLL_IN, POLL_PRI};
    let listener = SocketFile::new(AF_INET, SOCK_STREAM);
    let addr = make_sockaddr_in(0x7f00_0001, 41_125);
    if !matches!(
        listener.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
        SocketOpResult::Ok(0)
    ) || !matches!(
        listener.dispatch_op(SocketOp::Listen { backlog: 5 }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("oobinline listener setup failed");
    }
    let client = SocketFile::new(AF_INET, SOCK_STREAM);
    if !matches!(
        client.dispatch_op(SocketOp::Connect { addr }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("oobinline connect failed");
    }
    let SocketOpResult::Accepted { socket: server, .. } = listener.dispatch_op(SocketOp::Accept)
    else {
        return TestResult::Fail("oobinline accept failed");
    };
    server.options.lock().ext.oobinline = true;
    if !matches!(
        client.dispatch_op(SocketOp::Send {
            buf: b"ab",
            flags: MSG_OOB,
            addr: None,
        }),
        SocketOpResult::Ok(2)
    ) {
        return TestResult::Fail("oobinline send(MSG_OOB) failed");
    }
    let bits = server.poll_readiness();
    if bits & POLL_IN == 0 || bits & POLL_PRI != 0 {
        return TestResult::Fail("oobinline poll must be IN without PRI");
    }
    let mut buf = [0u8; 4];
    if !matches!(
        server.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: MSG_OOB,
        }),
        SocketOpResult::Err(SockError::InvalidArg)
    ) {
        return TestResult::Fail("recv(MSG_OOB) under SO_OOBINLINE must be EINVAL");
    }
    if !matches!(
        server.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: 0,
        }),
        SocketOpResult::Received { n: 2, .. }
    ) || &buf[..2] != b"ab"
    {
        return TestResult::Fail("urgent byte was not delivered inline after normal data");
    }
    server.unregister();
    client.unregister();
    listener.unregister();
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_oobinline_delivers_inline);

/// #4093: `SO_RCVLOWAT` gates stream readiness (`tcp_poll`): below the
/// mark there is no POLL_IN and a blocking receive keeps waiting; at the
/// mark POLL_IN reports; EOF is readable at any count. A receive buffer
/// smaller than the mark lowers the target to the buffer length
/// (`sock_rcvlowat`).
fn smoke_rcvlowat_gates_stream_readiness() -> TestResult {
    let (sock, peer) = SocketFile::unix_stream_pair();
    sock.options.lock().ext.rcvlowat = 4;
    if peer.do_send(b"ab", 0, None) != Ok(2) {
        return TestResult::Fail("setup: peer send failed");
    }
    if sock.poll_readiness() & narf_filesystem::POLL_IN != 0 {
        return TestResult::Fail("POLL_IN below SO_RCVLOWAT");
    }
    if !sock.stream_rcv_below_lowat(16) {
        return TestResult::Fail("blocking recv would not wait below SO_RCVLOWAT");
    }
    if sock.stream_rcv_below_lowat(2) {
        return TestResult::Fail("low-water target not capped by receive length");
    }
    if peer.do_send(b"cd", 0, None) != Ok(2) {
        return TestResult::Fail("setup: second peer send failed");
    }
    if sock.poll_readiness() & narf_filesystem::POLL_IN == 0 {
        return TestResult::Fail("no POLL_IN at SO_RCVLOWAT");
    }
    if sock.stream_rcv_below_lowat(16) {
        return TestResult::Fail("blocking recv still waits at SO_RCVLOWAT");
    }
    // Drain, refill below the mark, then EOF: readable despite the mark.
    let mut buf = [0u8; 4];
    if !matches!(
        sock.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: 0,
        }),
        SocketOpResult::Received { n: 4, .. }
    ) {
        return TestResult::Fail("setup: drain recv failed");
    }
    if peer.do_send(b"e", 0, None) != Ok(1) {
        return TestResult::Fail("setup: third peer send failed");
    }
    let _ = peer.dispatch_op(SocketOp::Shutdown { how: SHUT_WR });
    if sock.poll_readiness() & narf_filesystem::POLL_IN == 0 {
        return TestResult::Fail("EOF below SO_RCVLOWAT not readable");
    }
    if sock.stream_rcv_below_lowat(16) {
        return TestResult::Fail("blocking recv waits past EOF below SO_RCVLOWAT");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_rcvlowat_gates_stream_readiness);

/// An unconnected or stopped stream socket is in TCP_CLOSE, which
/// `tcp_poll`/`unix_poll` report as HUP|OUT — never never-ready, or an
/// epoll armed before `connect()` (or on a listener another fd then
/// shuts down) parks forever. A Unix listener shutdown is the mirror
/// image: it stays listening, polls IN|RDNORM|RDHUP, refuses new
/// connects, and keeps queued connections acceptable.
fn smoke_unconnected_and_stopped_sockets_report_hup() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_filesystem::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT, POLL_RDNORM, POLL_WRNORM};

    // Fresh sockets: stream/seqpacket HUP|OUT, Unix datagram OUT.
    for (domain, kind, want) in [
        (AF_INET, SOCK_STREAM, POLL_OUT | POLL_WRNORM | POLL_HUP),
        (AF_INET6, SOCK_STREAM, POLL_OUT | POLL_WRNORM | POLL_HUP),
        (
            AF_UNIX,
            SOCK_STREAM,
            POLL_OUT | POLL_WRNORM | narf_filesystem::POLL_WRBAND | POLL_HUP,
        ),
        (
            AF_UNIX,
            SOCK_SEQPACKET,
            POLL_OUT | POLL_WRNORM | narf_filesystem::POLL_WRBAND | POLL_HUP,
        ),
        (
            AF_UNIX,
            SOCK_DGRAM,
            POLL_OUT | POLL_WRNORM | narf_filesystem::POLL_WRBAND,
        ),
    ] {
        if SocketFile::new(domain, kind).poll_readiness() != want {
            return TestResult::Fail("fresh socket did not report its TCP_CLOSE poll mask");
        }
    }

    // Bound-but-not-listening TCP: HUP|OUT, and an IN interest (epoll
    // adds ERR|HUP) arms ready with the hangup instead of parking.
    let bound = SocketFile::new(AF_INET, SOCK_STREAM);
    *bound.state.lock() = SocketState::InetListener {
        addr: 0x7f00_0001,
        port: 41_220,
        backlog: 0,
        pending: AcceptQueue::default(),
        listen_id: None,
        listening: false,
    };
    if bound.poll_readiness() != POLL_OUT | POLL_WRNORM | POLL_HUP {
        return TestResult::Fail("bound TCP socket did not poll HUP|OUT");
    }
    let wakes = Arc::new(AtomicU32::new(0));
    if bound.arm_readiness_persistent(9, POLL_IN | POLL_ERR | POLL_HUP, &counting_waker(&wakes))
        != Some(POLL_HUP)
    {
        return TestResult::Fail("bound TCP socket did not arm ready with HUP");
    }
    bound.disarm_readiness(9);

    // A listener armed before shutdown wakes with the terminal level.
    let listener = SocketFile::new(AF_INET, SOCK_STREAM);
    *listener.state.lock() = SocketState::InetListener {
        addr: 0x7f00_0001,
        port: 41_221,
        backlog: 5,
        pending: AcceptQueue::default(),
        listen_id: None,
        listening: true,
    };
    if listener.poll_readiness() != 0
        || listener.arm_readiness_persistent(
            10,
            POLL_IN | POLL_ERR | POLL_HUP,
            &counting_waker(&wakes),
        ) != Some(0)
    {
        return TestResult::Fail("idle listener was not pending before shutdown");
    }
    if !matches!(
        listener.dispatch_op(SocketOp::Shutdown { how: SHUT_RD }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("listener shutdown(SHUT_RD) failed");
    }
    if wakes.load(Ordering::Relaxed) == 0 {
        return TestResult::Fail("stopped listener did not wake its armed waiter");
    }
    // Stopped by shutdown(SHUT_RD): TCP_CLOSE mask plus the recorded
    // receive shutdown's IN|RDNORM|RDHUP (#4193).
    if listener.poll_readiness()
        != POLL_IN | POLL_OUT | POLL_RDNORM | POLL_WRNORM | POLL_HUP | crate::epoll::EPOLLRDHUP
        || !matches!(
            listener.dispatch_op(SocketOp::Accept),
            SocketOpResult::Err(SockError::InvalidArg)
        )
    {
        return TestResult::Fail("stopped listener must poll HUP|OUT and refuse accept");
    }
    listener.disarm_readiness(10);

    // Unix listener: shutdown keeps it listening for queued connections.
    let addr = || SockAddr {
        family: AF_UNIX,
        body: b"\0poll-hup-4122".to_vec(),
    };
    let server = SocketFile::new(AF_UNIX, SOCK_STREAM);
    if !matches!(
        server.dispatch_op(SocketOp::Bind { addr: addr() }),
        SocketOpResult::Ok(0)
    ) || !matches!(
        server.dispatch_op(SocketOp::Listen { backlog: 5 }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("unix listener setup failed");
    }
    let queued = SocketFile::new(AF_UNIX, SOCK_STREAM);
    if !matches!(
        queued.dispatch_op(SocketOp::Connect { addr: addr() }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("unix connect before shutdown failed");
    }
    let wakes = Arc::new(AtomicU32::new(0));
    if server.arm_readiness_persistent(
        11,
        crate::epoll::EPOLLRDHUP | POLL_ERR | POLL_HUP,
        &counting_waker(&wakes),
    ) != Some(0)
    {
        return TestResult::Fail("RDHUP-only arm on a live unix listener was not pending");
    }
    if !matches!(
        server.dispatch_op(SocketOp::Shutdown { how: SHUT_RD }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("unix listener shutdown(SHUT_RD) failed");
    }
    if wakes.load(Ordering::Relaxed) == 0 {
        return TestResult::Fail("unix listener shutdown did not wake its RDHUP waiter");
    }
    if server.poll_readiness() != POLL_IN | POLL_RDNORM | crate::epoll::EPOLLRDHUP {
        return TestResult::Fail("unix listener shutdown must poll IN|RDNORM|RDHUP");
    }
    let late = SocketFile::new(AF_UNIX, SOCK_STREAM);
    if !matches!(
        late.dispatch_op(SocketOp::Connect { addr: addr() }),
        SocketOpResult::Err(SockError::ConnectionRefused)
    ) {
        return TestResult::Fail("connect to a receive-shut unix listener was not refused");
    }
    let SocketOpResult::Accepted { socket: child, .. } = server.dispatch_op(SocketOp::Accept)
    else {
        return TestResult::Fail("connection queued before shutdown was not acceptable");
    };
    if server.poll_readiness() != POLL_IN | POLL_RDNORM | crate::epoll::EPOLLRDHUP {
        return TestResult::Fail("draining the queue cleared the shutdown level");
    }
    if !matches!(
        server.dispatch_op(SocketOp::Shutdown { how: SHUT_WR }),
        SocketOpResult::Ok(0)
    ) || server.poll_readiness() != POLL_IN | POLL_RDNORM | crate::epoll::EPOLLRDHUP | POLL_HUP
    {
        return TestResult::Fail("shutting both directions did not add HUP");
    }
    server.disarm_readiness(11);
    child.unregister();
    queued.unregister();
    late.unregister();
    server.unregister();
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unconnected_and_stopped_sockets_report_hup
);

/// #4193: `sk_shutdown` persists across shutdown/relisten on
/// unconnected sockets. Masks verified against Linux poll(2):
/// fresh TCP shutdown(SHUT_RD) is ENOTCONN yet polls 0x2155
/// (IN|OUT|RDNORM|WRNORM|HUP|RDHUP), SHUT_WR leaves OUT|WRNORM|HUP;
/// fresh Unix stream shutdown succeeds and adds WRBAND; fresh Unix
/// datagram SHUT_RD polls IN|OUT|RDNORM|WRNORM|WRBAND|RDHUP (no
/// HUP), SHUT_RDWR adds HUP; an INET listener shut down then
/// re-listened polls 0 and refuses connects.
fn smoke_sk_shutdown_persists_across_relisten() -> TestResult {
    use narf_filesystem::{POLL_HUP, POLL_IN, POLL_OUT, POLL_RDNORM, POLL_WRBAND, POLL_WRNORM};
    let rdhup = crate::epoll::EPOLLRDHUP;

    for domain in [AF_INET, AF_INET6] {
        let sock = SocketFile::new(domain, SOCK_STREAM);
        if !matches!(
            sock.dispatch_op(SocketOp::Shutdown { how: SHUT_RD }),
            SocketOpResult::Err(SockError::NotConnected)
        ) || sock.poll_readiness()
            != POLL_IN | POLL_OUT | POLL_RDNORM | POLL_WRNORM | POLL_HUP | rdhup
        {
            return TestResult::Fail("fresh TCP SHUT_RD must be ENOTCONN and poll 0x2155");
        }
        let sock = SocketFile::new(domain, SOCK_STREAM);
        if !matches!(
            sock.dispatch_op(SocketOp::Shutdown { how: SHUT_WR }),
            SocketOpResult::Err(SockError::NotConnected)
        ) || sock.poll_readiness() != POLL_OUT | POLL_WRNORM | POLL_HUP
        {
            return TestResult::Fail("fresh TCP SHUT_WR must leave OUT|WRNORM|HUP");
        }
    }

    for kind in [SOCK_STREAM, SOCK_SEQPACKET] {
        let sock = SocketFile::new(AF_UNIX, kind);
        if !matches!(
            sock.dispatch_op(SocketOp::Shutdown { how: SHUT_RD }),
            SocketOpResult::Ok(0)
        ) || sock.poll_readiness()
            != POLL_IN | POLL_OUT | POLL_RDNORM | POLL_WRNORM | POLL_WRBAND | POLL_HUP | rdhup
        {
            return TestResult::Fail("fresh Unix stream SHUT_RD mask wrong");
        }
    }

    let dgram = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    if !matches!(
        dgram.dispatch_op(SocketOp::Shutdown { how: SHUT_RD }),
        SocketOpResult::Ok(0)
    ) || dgram.poll_readiness()
        != POLL_IN | POLL_OUT | POLL_RDNORM | POLL_WRNORM | POLL_WRBAND | rdhup
    {
        return TestResult::Fail("fresh Unix datagram SHUT_RD mask wrong (no HUP)");
    }
    if !matches!(
        dgram.dispatch_op(SocketOp::Shutdown { how: SHUT_WR }),
        SocketOpResult::Ok(0)
    ) || dgram.poll_readiness()
        != POLL_IN | POLL_OUT | POLL_RDNORM | POLL_WRNORM | POLL_WRBAND | POLL_HUP | rdhup
    {
        return TestResult::Fail("Unix datagram SHUT_RDWR must add HUP");
    }

    // INET listener: shutdown(SHUT_RD) stops it, listen() succeeds
    // again and polls 0, but connects are still refused.
    let listener = SocketFile::new(AF_INET, SOCK_STREAM);
    let addr = make_sockaddr_in(0x7f00_0001, 41_293);
    if !matches!(
        listener.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
        SocketOpResult::Ok(0)
    ) || !matches!(
        listener.dispatch_op(SocketOp::Listen { backlog: 5 }),
        SocketOpResult::Ok(0)
    ) || !matches!(
        listener.dispatch_op(SocketOp::Shutdown { how: SHUT_RD }),
        SocketOpResult::Ok(0)
    ) || !matches!(
        listener.dispatch_op(SocketOp::Listen { backlog: 5 }),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("relisten after shutdown(SHUT_RD) setup failed");
    }
    if listener.poll_readiness() != 0 {
        return TestResult::Fail("re-listened RCV-shut listener must poll 0");
    }
    let client = SocketFile::new(AF_INET, SOCK_STREAM);
    if !matches!(
        client.dispatch_op(SocketOp::Connect { addr }),
        SocketOpResult::Err(SockError::ConnectionRefused)
    ) {
        return TestResult::Fail("connect to re-listened RCV-shut listener not refused");
    }
    client.unregister();
    listener.unregister();
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_sk_shutdown_persists_across_relisten
);

/// A blocked stream reader waits with its own entry on the ring. The write
/// that wakes it takes the entry off, so a later write wakes the next sleeper
/// and never the reader that is already runnable; with no sleeper left the
/// ring has no waiter at all.
fn smoke_unix_stream_wait_entry_is_woken_once() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_lib::readiness::WaitNode;

    let ring = Arc::new(RingBuf::new());
    let interest = narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP;
    let first = Arc::new(AtomicU32::new(0));
    let second = Arc::new(AtomicU32::new(0));
    let first_node = alloc::boxed::Box::pin(WaitNode::new());
    let second_node = alloc::boxed::Box::pin(WaitNode::new());
    if first_node
        .as_ref()
        .prepare(ring.clone(), 1, interest, true, counting_waker(&first))
        .is_ready()
        || second_node
            .as_ref()
            .prepare(ring.clone(), 2, interest, true, counting_waker(&second))
            .is_ready()
    {
        return TestResult::Fail("empty ring was readable");
    }
    if ring.write_stream(b"a", None) != Ok(1) {
        return TestResult::Fail("stream write failed");
    }
    if first.load(Ordering::Relaxed) != 1
        || second.load(Ordering::Relaxed) != 0
        || first_node.is_queued()
        || !second_node.is_queued()
    {
        return TestResult::Fail("a write must wake the oldest reader and take it off the ring");
    }
    if ring.write_stream(b"b", None) != Ok(1)
        || first.load(Ordering::Relaxed) != 1
        || second.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("a later write woke a reader that was already runnable");
    }
    if ring.readiness().has_waiters() {
        return TestResult::Fail("woken readers stayed registered on the ring");
    }
    if ring.write_stream(b"c", None) != Ok(1)
        || first.load(Ordering::Relaxed) != 1
        || second.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("a write with no sleeper woke somebody");
    }
    // Leaving the wait after the wake needs no lock: hold the cell's and see.
    first_node.finish();
    second_node.finish();
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_stream_wait_entry_is_woken_once
);

/// One write wakes one blocked reader. When that reader leaves data behind,
/// its relay wakes the next one; when it drained the ring, the relay wakes
/// nobody.
fn smoke_unix_stream_relay_follows_the_level() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_lib::readiness::WaitNode;

    let interest = narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP;
    for (payload, relayed) in [(&b"ab"[..], 1), (&b"a"[..], 0)] {
        let ring = Arc::new(RingBuf::new());
        let first = Arc::new(AtomicU32::new(0));
        let second = Arc::new(AtomicU32::new(0));
        let first_node = alloc::boxed::Box::pin(WaitNode::new());
        let second_node = alloc::boxed::Box::pin(WaitNode::new());
        if first_node
            .as_ref()
            .prepare(ring.clone(), 1, interest, true, counting_waker(&first))
            .is_ready()
            || second_node
                .as_ref()
                .prepare(ring.clone(), 2, interest, true, counting_waker(&second))
                .is_ready()
        {
            return TestResult::Fail("empty ring was readable");
        }
        if ring.write_stream(payload, None) != Ok(payload.len())
            || first.load(Ordering::Relaxed) != 1
            || second.load(Ordering::Relaxed) != 0
        {
            return TestResult::Fail("one write did not wake exactly one reader");
        }
        let mut byte = [0u8; 1];
        if ring.read(&mut byte, false) != 1 {
            return TestResult::Fail("the woken reader found no data");
        }
        ring.relay(narf_filesystem::POLL_IN);
        if second.load(Ordering::Relaxed) != relayed || first.load(Ordering::Relaxed) != 1 {
            return TestResult::Fail("the relay did not follow the data left in the ring");
        }
        if second_node.is_queued() != (relayed == 0) {
            return TestResult::Fail("the relay left the wrong reader on the ring");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_stream_relay_follows_the_level
);

/// A send takes the I/O-waiter registry's wake path only when a task is
/// parked there. With none registered it must not even latch a wake for the
/// ring's reader; with one registered the directed wake still latches.
fn smoke_unix_send_skips_registry_wake_without_waiters() -> TestResult {
    use core::sync::atomic::AtomicU32;
    const READER: u64 = 0x5c6f_0001;
    const BYSTANDER: u64 = 0x5c6f_0002;

    crate::handlers::io_waker_init();
    narf_net::readiness::set_hook(crate::handlers::wake_io_waiters);
    let wakes = Arc::new(AtomicU32::new(0));
    let tx = Arc::new(RingBuf::new());
    tx.set_owner(READER);
    let sender = SocketFile::new(AF_UNIX, SOCK_STREAM);
    *sender.state.lock() = SocketState::UnixConnected {
        tx: tx.clone(),
        rx: Arc::new(RingBuf::new()),
        local_addr: None,
    };
    let result = (|| {
        if crate::handlers::io_waiters_registered() {
            return Err("the registry reported a waiter after its reset");
        }
        if !matches!(sender.unix_sendmsg(b"x", Vec::new(), None), Ok(1)) {
            return Err("stream send failed");
        }
        if crate::handlers::register_io_waiter(READER, counting_waker(&wakes)) {
            return Err("a send with nobody parked on the registry took its wake path");
        }
        crate::handlers::drop_io_waiter(READER);
        if crate::handlers::io_waiters_registered() {
            return Err("dropping the only waiter left the registry counted as occupied");
        }

        crate::handlers::register_io_waiter(BYSTANDER, counting_waker(&wakes));
        if !crate::handlers::io_waiters_registered() {
            return Err("a registered waiter was not counted");
        }
        if !matches!(sender.unix_sendmsg(b"y", Vec::new(), None), Ok(1))
            || !crate::handlers::register_io_waiter(READER, counting_waker(&wakes))
        {
            return Err("with a task parked on the registry the directed wake must latch");
        }
        Ok(())
    })();
    crate::handlers::drop_io_waiter(READER);
    crate::handlers::drop_io_waiter(BYSTANDER);
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_send_skips_registry_wake_without_waiters
);

/// Linux calls `sk_data_ready` after `unix_state_unlock`, and `__wake_up`
/// holds only the wait-queue lock. A send must wake its reader with neither
/// the sender's state lock nor the ring's own lock held. The sleeping reader is
/// woken after the wait-queue lock as well, with interrupts enabled, so that
/// the scheduler looks for an idle CPU for it. The size does not matter: this
/// used to end at 4096 bytes.
fn smoke_unix_send_wakes_holding_only_the_wait_lock() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_lib::readiness::WaitNode;

    struct Probe {
        sender: TcbArc<SocketFile>,
        ring: Arc<RingBuf>,
        free: AtomicU32,
        held: AtomicU32,
        open: AtomicU32,
    }
    impl alloc::task::Wake for Probe {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            let state_free = self.sender.state.try_lock().is_some();
            let ring_free = self.ring.inner.try_lock().is_some();
            if state_free && ring_free {
                self.free.fetch_add(1, Ordering::Relaxed);
            } else {
                self.held.fetch_add(1, Ordering::Relaxed);
            }
            if narf_arch::interrupts_enabled() {
                self.open.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let masked = !narf_arch::interrupts_enabled();
    let tx = Arc::new(RingBuf::new());
    let sender = SocketFile::new(AF_UNIX, SOCK_STREAM);
    *sender.state.lock() = SocketState::UnixConnected {
        tx: tx.clone(),
        rx: Arc::new(RingBuf::new()),
        local_addr: None,
    };
    let probe = Arc::new(Probe {
        sender: sender.clone(),
        ring: tx.clone(),
        free: AtomicU32::new(0),
        held: AtomicU32::new(0),
        open: AtomicU32::new(0),
    });
    let interest = narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP;
    // A sleeping reader, and an observer such as poll keeps on the ring.
    let node = alloc::boxed::Box::pin(WaitNode::new());
    let reader = core::task::Waker::from(probe.clone());
    if node
        .as_ref()
        .prepare(tx.clone(), 0x5c6e_3001, interest, true, reader.clone())
        .is_ready()
        || tx
            .readiness()
            .arm(0x5c6e_3002, interest, &reader)
            .is_ready()
    {
        return TestResult::Fail("empty ring was readable");
    }
    let sent = sender.unix_sendmsg(&[b'x'; 5000], Vec::new(), None);
    // The observer's registration holds the probe, and the probe the socket.
    tx.readiness().disarm(0x5c6e_3002);
    node.finish();
    if !matches!(sent, Ok(5000)) {
        return TestResult::Fail("stream send failed");
    }
    if probe.held.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("a send woke its reader while holding the socket or the ring");
    }
    if probe.free.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("the send did not wake the sleeper and the observer");
    }
    if !masked && probe.open.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("the send woke the sleeper with interrupts masked");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_send_wakes_holding_only_the_wait_lock
);

fn smoke_unix_stream_blocking_wakes_preserve_observers_and_close() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};

    let rx = Arc::new(RingBuf::new());
    let socket = SocketFile::new(AF_UNIX, SOCK_STREAM);
    *socket.state.lock() = SocketState::UnixConnected {
        tx: Arc::new(RingBuf::new()),
        rx: rx.clone(),
        local_addr: None,
    };
    let counts = [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)];
    let counts = counts.map(Arc::new);
    let observer = Arc::new(AtomicU32::new(0));
    for (i, count) in counts.iter().enumerate() {
        if socket.arm_readiness_exclusive(
            0x5c6e_1000 + i as u64,
            narf_filesystem::POLL_IN,
            &counting_waker(count),
        ) != Some(core::task::Poll::Pending)
        {
            return TestResult::Fail("empty stream did not queue a blocked reader");
        }
    }
    let _ = socket.arm_readiness_persistent(
        0x5c6e_2000,
        narf_filesystem::POLL_IN,
        &counting_waker(&observer),
    );
    if rx.write_stream(b"abc", None) != Ok(3) {
        return TestResult::Fail("blocked-reader write failed");
    }
    for i in 0..3 {
        if counts.iter().any(|c| c.load(Ordering::Relaxed) != 1)
            || observer.load(Ordering::Relaxed) != 1
        {
            return TestResult::Fail("stream changed wake-all delivery or duplicated a poll edge");
        }
        socket.disarm_readiness(0x5c6e_1000 + i as u64);
        let mut byte = [0];
        if rx.read(&mut byte, false) != 1 || byte[0] != b'a' + i as u8 {
            return TestResult::Fail("blocked readers changed the stream bytes");
        }
    }
    for (i, count) in counts.iter().enumerate() {
        if socket.arm_readiness_exclusive(
            0x5c6e_1000 + i as u64,
            narf_filesystem::POLL_IN,
            &counting_waker(count),
        ) != Some(core::task::Poll::Pending)
        {
            return TestResult::Fail("drained stream did not requeue a blocked reader");
        }
    }
    rx.close();
    if counts.iter().any(|c| c.load(Ordering::Relaxed) != 2)
        || observer.load(Ordering::Relaxed) != 2
    {
        return TestResult::Fail("terminal stream close stranded a waiter");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_stream_blocking_wakes_preserve_observers_and_close
);

/// Ancillary sends use the same targeted legacy wake as plain sends. Durable
/// observers still wake even when they are not the ring's remembered reader;
/// an unknown reader retains broadcast, and a reader registering late consumes
/// the targeted wake latch rather than losing the notification.
fn smoke_unix_sendmsg_targets_reader_and_preserves_fallback() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};

    const READER: u64 = 0x5c6d_0001;
    const BYSTANDER: u64 = 0x5c6d_0002;
    const OBSERVER: u64 = 0x5c6d_0003;
    crate::handlers::io_waker_init();
    narf_net::readiness::set_hook(crate::handlers::wake_io_waiters);
    let reader = Arc::new(AtomicU32::new(0));
    let bystander = Arc::new(AtomicU32::new(0));
    let observer = Arc::new(AtomicU32::new(0));
    let tx = Arc::new(RingBuf::new());
    let sender = SocketFile::new(AF_UNIX, SOCK_STREAM);
    *sender.state.lock() = SocketState::UnixConnected {
        tx: tx.clone(),
        rx: Arc::new(RingBuf::new()),
        local_addr: None,
    };
    let passed: TcbArc<dyn FileOps> = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let result = (|| {
        tx.set_owner(READER);
        crate::handlers::register_io_waiter(READER, counting_waker(&reader));
        crate::handlers::register_io_waiter(BYSTANDER, counting_waker(&bystander));
        let _ = tx.readiness().arm_persistent(
            OBSERVER,
            narf_filesystem::POLL_IN,
            &counting_waker(&observer),
        );
        let generation = narf_net::readiness::generation();
        let rights = alloc::vec![ScmRightsFile {
            ops: passed.clone(),
            status_flags: 0,
            description: None,
        }];
        if !matches!(sender.unix_sendmsg(b"x", rights, None), Ok(1)) {
            return Err("ancillary send failed");
        }
        if reader.load(Ordering::Relaxed) != 1 || bystander.load(Ordering::Relaxed) != 0 {
            return Err("ancillary send woke an unrelated legacy I/O waiter");
        }
        if observer.load(Ordering::Relaxed) == 0 || narf_net::readiness::generation() == generation
        {
            return Err("targeting lost durable readiness or the generation guard");
        }
        let mut byte = [0];
        if tx.read(&mut byte, false) != 1 || byte != *b"x" {
            return Err("targeted send lost its payload");
        }
        let received = tx.take_fds().ok_or("targeted send lost its rights")?;
        if received.len() != 1 || !TcbArc::ptr_eq(&received[0].ops, &passed) {
            return Err("targeted send changed the ancillary file");
        }

        // The reader is not registered now: the directed wake must latch.
        if !matches!(sender.unix_sendmsg(b"y", Vec::new(), None), Ok(1))
            || !crate::handlers::register_io_waiter(READER, counting_waker(&reader))
            || bystander.load(Ordering::Relaxed) != 0
        {
            return Err("ancillary send lost a late reader or broadcast its wake");
        }
        crate::handlers::register_io_waiter(READER, counting_waker(&reader));
        tx.set_owner(0);
        if !matches!(sender.unix_sendmsg(b"z", Vec::new(), None), Ok(1))
            || reader.load(Ordering::Relaxed) != 2
            || bystander.load(Ordering::Relaxed) != 1
        {
            return Err("unknown ancillary reader did not retain broadcast fallback");
        }
        Ok(())
    })();
    crate::handlers::drop_io_waiter(READER);
    crate::handlers::drop_io_waiter(BYSTANDER);
    tx.readiness().disarm(OBSERVER);
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_sendmsg_targets_reader_and_preserves_fallback
);

/// A listener's durable readiness level must fall when the final queued
/// connection is accepted. A stale POLL_IN makes the next blocking `accept()`
/// re-execute immediately instead of arming its waiter; desktop services then
/// turn unrelated network readiness events into a CPU spin loop.
fn smoke_listener_accept_draining_queue_clears_durable_readiness() -> TestResult {
    use core::task::Poll;

    let listener = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let accepted = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let mut pending = TcbQueue::new();
    pending.push_back(accepted);
    *listener.state.lock() = SocketState::UnixListener {
        addr: UnixAddr::Abstract(b"accept-readiness".to_vec()),
        pending,
        backlog: 8,
        shutdown: 0,
    };
    listener.set_listener_readiness(true);

    if !matches!(
        listener.dispatch_op(SocketOp::Accept),
        SocketOpResult::Accepted { .. }
    ) {
        return TestResult::Fail("setup listener did not accept its queued connection");
    }
    if listener.listener_readiness.mask() & narf_filesystem::POLL_IN != 0 {
        return TestResult::Fail("accept left POLL_IN latched after draining the queue");
    }

    let wakes = alloc::sync::Arc::new(core::sync::atomic::AtomicU32::new(0));
    let waker = counting_waker(&wakes);
    match listener.arm_readiness(0xacce_0001, narf_filesystem::POLL_IN, &waker) {
        Some(Poll::Pending) => {
            listener.disarm_readiness(0xacce_0001);
            TestResult::Pass
        }
        Some(Poll::Ready(_)) => TestResult::Fail("drained listener immediately re-armed as ready"),
        None => TestResult::Fail("listener did not expose a durable readiness cell"),
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_listener_accept_draining_queue_clears_durable_readiness
);

/// A wired TCP listener receives its accept-ready event by kernel TCB id. That
/// id must resolve to the same durable cell a blocking `accept()` arms; a
/// private replacement cell would leave the acceptor asleep until a timer or
/// unrelated network event happened to run it again.
fn smoke_wired_listener_readiness_shares_accept_cell() -> TestResult {
    use core::task::Poll;

    const LISTEN_ID: u32 = 0xacce_0002;
    let listener = SocketFile::new(AF_INET, SOCK_STREAM);
    *listener.state.lock() = SocketState::InetListener {
        addr: u32::from_be_bytes([10, 0, 2, 15]),
        port: 31_123,
        backlog: 1,
        pending: AcceptQueue::default(),
        listen_id: Some(LISTEN_ID),
        listening: true,
    };
    let wakes = alloc::sync::Arc::new(core::sync::atomic::AtomicU32::new(0));
    let waker = counting_waker(&wakes);
    if !matches!(
        listener.arm_readiness(0xacce_0002, narf_filesystem::POLL_IN, &waker),
        Some(Poll::Pending)
    ) {
        return TestResult::Fail("idle wired listener was not pending before its readiness event");
    }

    crate::handlers::register_tcb_readiness(LISTEN_ID, listener.listener_readiness.clone());
    let Some(cell) = crate::handlers::tcb_cell_lookup(LISTEN_ID) else {
        return TestResult::Fail("wired listener did not register its accept readiness cell");
    };
    if !alloc::sync::Arc::ptr_eq(&cell, &listener.listener_readiness) {
        crate::handlers::clear_tcb_owner(LISTEN_ID);
        return TestResult::Fail("wired listener wake key resolved to a private readiness cell");
    }
    cell.set(narf_filesystem::POLL_IN, 0);
    let woke = wakes.load(core::sync::atomic::Ordering::Acquire) != 0;
    listener.disarm_readiness(0xacce_0002);
    crate::handlers::clear_tcb_owner(LISTEN_ID);
    if woke {
        TestResult::Pass
    } else {
        TestResult::Fail("wired accept readiness event did not wake its blocker")
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_wired_listener_readiness_shares_accept_cell
);

/// A full kernel-TCP send queue must clear POLL_OUT so a blocking writer can
/// actually park. When capacity returns, the TCB-keyed readiness notification
/// must raise POLL_OUT and wake the writer's durable waiter.
fn smoke_wired_tcp_send_backpressure_drives_readiness() -> TestResult {
    use core::sync::atomic::Ordering;
    use core::task::Poll;
    use narf_net::tcp::core::{__install_test_tcb, __with_tcb_mut};
    use narf_net::tcp_stack::{
        release, remove_tcb, send_errno, setsockopt_int, TcpState, TCP_NOTSENT_LOWAT,
    };

    let id = __install_test_tcb(
        [10, 0, 2, 15],
        31_124,
        [10, 0, 2, 2],
        5201,
        TcpState::Established,
    );
    __with_tcb_mut(id, |t| t.snd_wnd = 0).expect("installed TCB");
    setsockopt_int(id, TCP_NOTSENT_LOWAT, 4).expect("set TCP_NOTSENT_LOWAT");
    let socket = SocketFile::new(AF_INET, SOCK_STREAM);
    *socket.state.lock() = SocketState::InetWired {
        tcb_id: id,
        peer_addr: u32::from_be_bytes([10, 0, 2, 2]),
        peer_port: 5201,
    };

    let result = (|| {
        if send_errno(id, b"full") != Ok(4) {
            return Err("setup write did not fill TCP_NOTSENT_LOWAT queue");
        }
        if socket.poll_readiness() & narf_filesystem::POLL_OUT != 0 {
            return Err("full kernel-TCP send queue still reported POLL_OUT");
        }

        let wakes = alloc::sync::Arc::new(core::sync::atomic::AtomicU32::new(0));
        let waker = counting_waker(&wakes);
        if !matches!(
            socket.arm_readiness(0xacce_0003, narf_filesystem::POLL_OUT, &waker),
            Some(Poll::Pending)
        ) {
            return Err("full kernel-TCP send queue did not park its writer");
        }

        __with_tcb_mut(id, |t| t.notsent_lowat = 5).expect("installed TCB");
        crate::handlers::wake_io_waiters(id as u64);
        if wakes.load(Ordering::Acquire) == 0 {
            return Err("restored kernel-TCP send capacity did not wake writer");
        }
        if socket.poll_readiness() & narf_filesystem::POLL_OUT == 0 {
            return Err("restored kernel-TCP send capacity did not publish POLL_OUT");
        }
        Ok(())
    })();

    socket.disarm_readiness(0xacce_0003);
    crate::handlers::clear_tcb_owner(id);
    remove_tcb(id);
    release(id);
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_wired_tcp_send_backpressure_drives_readiness
);

/// readv/writev and nonblocking write must report the same TCP errno as
/// recv/send. Rust async clients use these paths after a connection is
/// established; collapsing a reset into EINVAL hides the transport failure.
fn smoke_wired_tcp_vector_syscalls_preserve_errors_and_prefixes() -> TestResult {
    use crate::abi_test_support::{a0, a2, call, with_setup, FAKE_TASK};
    use crate::syscall::Syscall;
    use narf_net::tcp::core::{__install_test_tcb, __with_tcb, __with_tcb_mut};
    use narf_net::tcp_stack::{release, remove_tcb, TcpState};

    with_setup(|| {
        let id = __install_test_tcb(
            [10, 0, 2, 15],
            31_126,
            [10, 0, 2, 2],
            443,
            TcpState::Established,
        );
        let socket = SocketFile::new(AF_INET, SOCK_STREAM);
        *socket.state.lock() = SocketState::InetWired {
            tcb_id: id,
            peer_addr: u32::from_be_bytes([10, 0, 2, 2]),
            peer_port: 443,
        };
        let fd = crate::fd::install(
            FAKE_TASK,
            crate::fd::FdEntry {
                ops: socket.clone(),
                offset: 0,
                flags: 0,
                status_flags: crate::fd::O_RDWR | crate::fd::O_NONBLOCK,
            },
        )
        .ok_or("install TCP fixture fd")?;
        let result = (|| {
            let mut first = *b"ab";
            let mut second = *b"cdef";
            let iovecs = [
                [first.as_mut_ptr() as u64, first.len() as u64],
                [second.as_mut_ptr() as u64, second.len() as u64],
            ];
            for nonblock in [true, false] {
                crate::fd::with_table(FAKE_TASK, |table| {
                    table.get_mut(fd).unwrap().status_flags =
                        crate::fd::O_RDWR | if nonblock { crate::fd::O_NONBLOCK } else { 0 };
                });
                for errno in [104, 110, 113] {
                    // ECONNRESET, ETIMEDOUT, EHOSTUNREACH
                    for syscall in [Syscall::Readv, Syscall::Writev, Syscall::Write] {
                        __with_tcb_mut(id, |t| t.sk_err = errno).unwrap();
                        let args = if syscall == Syscall::Write {
                            a2(fd as u64, first.as_ptr() as u64, first.len() as u64)
                        } else {
                            a2(fd as u64, iovecs.as_ptr() as u64, iovecs.len() as u64)
                        };
                        if call(syscall.raw(), args) != Some(-(errno as i64)) {
                            return Err("TCP scalar/vector syscall changed the protocol errno");
                        }
                    }
                }
            }
            crate::fd::with_table(FAKE_TASK, |table| {
                table.get_mut(fd).unwrap().status_flags = crate::fd::O_RDWR | crate::fd::O_NONBLOCK;
            });
            __with_tcb_mut(id, |t| {
                t.snd_wnd = 0;
                t.notsent_lowat = 4;
            })
            .unwrap();
            let vector = a2(fd as u64, iovecs.as_ptr() as u64, iovecs.len() as u64);
            if call(Syscall::Writev.raw(), vector) != Some(4) {
                return Err("TCP writev did not return the accepted cross-iovec prefix");
            }
            if !__with_tcb(id, |t| t.send_buf.unsent(4).flatten().eq(b"abcd")).unwrap() {
                return Err("TCP writev changed bytes across an iovec boundary");
            }
            if call(Syscall::Writev.raw(), vector) != Some(-11) {
                return Err("a full TCP vector send queue did not return EAGAIN");
            }
            __with_tcb_mut(id, |t| {
                t.rcv_nxt = t.recv_buf.accept(t.rcv_nxt, b"xyzw", t.rcv_nxt);
                t.sk_err = 104;
            })
            .unwrap();
            if call(Syscall::Readv.raw(), vector) != Some(4)
                || first != *b"xy"
                || second[..2] != *b"zw"
            {
                return Err("TCP readv did not scatter queued bytes before the pending error");
            }
            if call(Syscall::Readv.raw(), vector) != Some(-104)
                || call(Syscall::Readv.raw(), vector) != Some(-11)
            {
                return Err("TCP readv did not consume the pending reset once then return EAGAIN");
            }
            __with_tcb_mut(id, |t| t.fin_sent = true).unwrap();
            if call(Syscall::Writev.raw(), vector) != Some(-32)
                || crate::handlers::signal_pending_bits(FAKE_TASK) & (1 << 12) == 0
            {
                return Err("TCP writev did not preserve EPIPE and SIGPIPE");
            }
            Ok(())
        })();
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        remove_tcb(id);
        release(id);
        result
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_wired_tcp_vector_syscalls_preserve_errors_and_prefixes
);

/// Process exit drops its fd table instead of issuing `close(2)` one fd at a
/// time. The final SocketFile drop must therefore close an off-box TCP TCB
/// too; otherwise a peer FIN leaves a permanent CLOSE-WAIT entry after every
/// short-lived process.
fn smoke_wired_tcp_drop_closes_tcb() -> TestResult {
    use narf_net::tcp::core::{__install_test_tcb, __with_tcb, remove_tcb};
    use narf_net::tcp_stack::{release, TcpState};

    let id = __install_test_tcb(
        [10, 0, 2, 15],
        31_125,
        [10, 0, 2, 2],
        5201,
        TcpState::Established,
    );
    {
        let socket = SocketFile::new(AF_INET, SOCK_STREAM);
        *socket.state.lock() = SocketState::InetWired {
            tcb_id: id,
            peer_addr: u32::from_be_bytes([10, 0, 2, 2]),
            peer_port: 5201,
        };
    }

    let result = match __with_tcb(id, |t| (t.state, t.fin_sent, t.orphan)) {
        Some((TcpState::FinWait1, true, true)) => TestResult::Pass,
        Some((TcpState::Established, _, _)) => {
            TestResult::Fail("last SocketFile drop left wired TCP established")
        }
        Some(_) => TestResult::Fail("last SocketFile drop did not start an orphaned TCP close"),
        None => TestResult::Fail("last SocketFile drop removed its TCB unexpectedly"),
    };
    remove_tcb(id);
    release(id);
    result
}
kernel_test_in!("userspace/socket", smoke_wired_tcp_drop_closes_tcb);

/// A connection that a program handed to a kernel service (`NBD_SET_SOCK`)
/// outlives the program's descriptors, and closes with the service.
fn smoke_kept_socket_outlives_its_descriptor() -> TestResult {
    use narf_filesystem::stream_socket::KeptSocket;
    use narf_net::tcp::core::{__install_test_tcb, __with_tcb, remove_tcb};
    use narf_net::tcp_stack::{release, TcpState};

    use crate::abi_test_support::{a0, call, with_setup, FAKE_TASK};
    use crate::syscall::Syscall;

    let peer = [10, 0, 2, 2];
    let id = __install_test_tcb([10, 0, 2, 15], 31_127, peer, 10_809, TcpState::Established);
    let state = || __with_tcb(id, |t| (t.state, t.fin_sent));
    let result = with_setup(|| {
        // `close` before the service is done, and after.
        let socket = SocketFile::new(AF_INET, SOCK_STREAM);
        *socket.state.lock() = SocketState::InetWired {
            tcb_id: id,
            peer_addr: u32::from_be_bytes(peer),
            peer_port: 10_809,
        };
        let entry = || crate::fd::FdEntry {
            ops: socket.clone(),
            offset: 0,
            flags: 0,
            status_flags: crate::fd::O_RDWR,
        };
        let fd = crate::fd::install(FAKE_TASK, entry()).ok_or("no descriptor")?;
        let first = KeptSocket::new(socket.clone()).ok_or("no stream socket")?;
        let second = KeptSocket::new(socket.clone()).ok_or("no stream socket")?;
        drop(second);
        if state() != Some((TcpState::Established, false)) {
            return Err("a service let go of an open socket, and that closed it");
        }
        if call(Syscall::Close.raw(), a0(fd as u64)) != Some(0) {
            return Err("close failed");
        }
        if state() != Some((TcpState::Established, false)) {
            return Err("close took the connection from the service");
        }
        drop(first);
        drop(socket);
        if state() != Some((TcpState::FinWait1, true)) {
            return Err("the connection outlived the service");
        }
        Ok(())
    });
    remove_tcb(id);
    release(id);
    result
}
kernel_test_in!(
    "userspace/socket",
    smoke_kept_socket_outlives_its_descriptor
);

/// The same for one of an `AF_UNIX` pair: it carries data after the program has
/// closed it, and its peer sees the end when the service is done.
fn smoke_kept_unix_socket_carries_on() -> TestResult {
    use narf_filesystem::stream_socket::KeptSocket;

    use crate::abi_test_support::{a0, call, with_setup, FAKE_TASK};
    use crate::syscall::Syscall;

    with_setup(|| {
        let (near, far) = SocketFile::unix_stream_pair();
        let fd = crate::fd::install(
            FAKE_TASK,
            crate::fd::FdEntry {
                ops: near.clone(),
                offset: 0,
                flags: 0,
                status_flags: crate::fd::O_RDWR,
            },
        )
        .ok_or("no descriptor")?;
        let kept = KeptSocket::new(near.clone()).ok_or("no stream socket")?;
        drop(near);
        if call(Syscall::Close.raw(), a0(fd as u64)) != Some(0) {
            return Err("close failed");
        }
        let far = KeptSocket::new(far).ok_or("no stream socket")?;
        let peer = far.stream_socket().ok_or("no stream socket")?;
        let sent = peer.send_now(b"hello", false);
        let mut buf = [0; 8];
        let got = kept.stream_socket().map(|s| s.recv_now(&mut buf));
        if sent != Ok(5) || got != Some(Ok(5)) || buf[..5] != *b"hello" {
            return Err("the pair is broken after close");
        }
        drop(kept);
        match peer.recv_now(&mut buf) {
            Ok(0) => Ok(()),
            _ => Err("the peer did not see the end of the stream"),
        }
    })
}
kernel_test_in!("userspace/socket", smoke_kept_unix_socket_carries_on);

/// A connection accepted off the NIC (sshd's): the child's names are the
/// TCB's four-tuple — `inet_getname` reads `inet_daddr`/`inet_dport` for the
/// peer and `inet_rcv_saddr`/`inet_sport` locally. sshd logged every such
/// login as "from 0.0.0.0 port 0".
fn smoke_wired_tcp_accept_reports_tcb_names() -> TestResult {
    use narf_net::tcp::core::{__install_test_tcb, __with_tcb_mut, remove_tcb};
    use narf_net::tcp_stack::{listen, release, TcpState};

    const LOCAL: [u8; 4] = [10, 0, 2, 15];
    const REMOTE: [u8; 4] = [10, 0, 2, 2];
    let Ok(listen_id) = listen([0, 0, 0, 0], 31_126, 4) else {
        return TestResult::Fail("setup: kernel-stack listen failed");
    };
    let child_id = __install_test_tcb(LOCAL, 31_126, REMOTE, 51_234, TcpState::Established);
    // A real passive-open child carries its owning listener until accept.
    let _ = __with_tcb_mut(child_id, |t| t.parent_listener = Some(listen_id));
    let _ = __with_tcb_mut(listen_id, |t| t.accept_queue.push_back(child_id));
    let listener = SocketFile::new(AF_INET, SOCK_STREAM);
    *listener.state.lock() = SocketState::InetListener {
        addr: 0,
        port: 31_126,
        backlog: 4,
        pending: AcceptQueue::default(),
        listen_id: Some(listen_id),
        listening: true,
    };

    let result = match listener.dispatch_op(SocketOp::Accept) {
        SocketOpResult::Accepted { socket, peer } => {
            let want_peer = make_sockaddr_in(u32::from_be_bytes(REMOTE), 51_234);
            let want_local = make_sockaddr_in(u32::from_be_bytes(LOCAL), 31_126);
            let same = |a: Option<SockAddr>, b: &SockAddr| {
                a.is_some_and(|a| a.family == b.family && a.body == b.body)
            };
            // What accept(2) copies out: `peer.or_else(|| socket.peer_addr())`.
            let accepted = peer.or_else(|| socket.peer_addr());
            let outcome = if !same(accepted, &want_peer) {
                Err("accept() of a wired connection did not report the TCB's remote name")
            } else if !same(socket.peer_addr(), &want_peer) {
                Err("getpeername of a wired accepted socket is not the TCB's remote name")
            } else if !same(socket.local_addr(), &want_local) {
                Err("getsockname of a wired accepted socket is not the TCB's local name")
            } else {
                Ok(())
            };
            drop(socket);
            outcome
        }
        _ => Err("setup: wired listener did not accept its queued connection"),
    };

    *listener.state.lock() = SocketState::Fresh;
    crate::handlers::clear_tcb_owner(child_id);
    remove_tcb(child_id);
    release(child_id);
    remove_tcb(listen_id);
    release(listen_id);
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "userspace/socket_names",
    smoke_wired_tcp_accept_reports_tcb_names
);

/// The durable-wake migration: a group-2 broadcast must fire the subscriber's
/// ARMED `uevent_readiness` cell directly (Readiness::set -> wake_by_ref), not
/// merely advance a token the herd `notify(0)` happens to re-check. This is the
/// "impossible to miss by design" guarantee: the arm and the set serialize on
/// the cell lock, so a broadcast in the check->register window can never be
/// lost. Without the migration the group-2 inbox path never touched this cell.
fn smoke_netlink_group_broadcast_fires_durable_waker() -> TestResult {
    use core::sync::atomic::Ordering as O;
    use core::task::Poll;
    const UDEV_GROUP_MASK: u32 = 2;
    const OTHER_GROUP_MASK: u32 = 4;
    let sender = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    let listener = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    let bystander = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    for (sock, mask) in [(&listener, UDEV_GROUP_MASK), (&bystander, OTHER_GROUP_MASK)] {
        if !matches!(
            sock.dispatch_op(SocketOp::Bind {
                addr: SocketFile::netlink_sockaddr(0, mask),
            }),
            SocketOpResult::Ok(_)
        ) {
            return TestResult::Fail("setup: netlink bind rejected a valid group mask");
        }
    }

    // Arm each cell exactly as an epoll registration would (Arm::Uevent ->
    // uevent_readiness.arm), with a distinct counting waker.
    let want = alloc::sync::Arc::new(core::sync::atomic::AtomicU32::new(0));
    let idle = alloc::sync::Arc::new(core::sync::atomic::AtomicU32::new(0));
    let want_waker = counting_waker(&want);
    let idle_waker = counting_waker(&idle);
    if listener
        .uevent_readiness
        .arm(1, narf_filesystem::POLL_IN, &want_waker)
        != Poll::Pending
    {
        return TestResult::Fail("subscriber cell should arm Pending before any broadcast");
    }
    if bystander
        .uevent_readiness
        .arm(1, narf_filesystem::POLL_IN, &idle_waker)
        != Poll::Pending
    {
        return TestResult::Fail("bystander cell should arm Pending before any broadcast");
    }

    // udevd re-broadcasts a processed device to group 2.
    if !matches!(
        sender.dispatch_op(SocketOp::Send {
            buf: b"add@/devices/platform/narf-drm/card0",
            flags: 0,
            addr: Some(SocketFile::netlink_sockaddr(0, UDEV_GROUP_MASK)),
        }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("group-2 broadcast send failed");
    }

    // Positive: the subscriber's durable waker fired.
    if want.load(O::Relaxed) == 0 {
        return TestResult::Fail(
            "group-2 broadcast did not fire the armed durable waker — wake can still be missed",
        );
    }
    // Negative: a socket in a different group got no durable wake from it.
    if idle.load(O::Relaxed) != 0 {
        return TestResult::Fail("a non-group-2 socket's durable waker fired on a group-2 send");
    }
    listener.uevent_readiness.disarm(1);
    bystander.uevent_readiness.disarm(1);
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_group_broadcast_fires_durable_waker
);

/// A monitor is told of each uevent once, however often it joined the group.
fn smoke_uevent_monitor_registers_once() -> TestResult {
    let sock = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    for _ in 0..3 {
        if !matches!(
            sock.handle_setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &1u32.to_ne_bytes()),
            SocketOpResult::Ok(0)
        ) {
            return TestResult::Fail("NETLINK_ADD_MEMBERSHIP rejected the uevent group");
        }
    }
    let cell = Arc::downgrade(&sock.uevent_readiness);
    let held = UEVENT_READINESS_SUBS
        .lock()
        .iter()
        .filter(|held| held.ptr_eq(&cell))
        .count();
    if held != 1 {
        return TestResult::Fail("a uevent monitor is not registered exactly once");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_uevent_monitor_registers_once);

fn smoke_netlink_lists_high_membership_groups() -> TestResult {
    let sock = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    for group in [2u32, 33] {
        if !matches!(
            sock.handle_setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group.to_ne_bytes()),
            SocketOpResult::Ok(0)
        ) {
            return TestResult::Fail("NETLINK_ADD_MEMBERSHIP rejected a valid group");
        }
    }
    let mut bitmap = [0u8; 8];
    let len = sock.netlink_list_memberships_len();
    if !matches!(
        sock.handle_getsockopt(SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, &mut bitmap),
        SocketOpResult::OptValue { n } if n == len && n >= 8
    ) {
        return TestResult::Fail("NETLINK_LIST_MEMBERSHIPS returned the wrong size");
    }
    if u32::from_ne_bytes(bitmap[0..4].try_into().unwrap_or([0; 4])) != 0b10
        || u32::from_ne_bytes(bitmap[4..8].try_into().unwrap_or([0; 4])) != 1
    {
        return TestResult::Fail("NETLINK_LIST_MEMBERSHIPS returned the wrong bitmap");
    }
    TestResult::Pass
}

fn smoke_generic_multicast_namespace_and_membership() -> TestResult {
    let wanted = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    let other_ns = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    let bystander = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    other_ns.set_net_ns_id(991);
    for socket in [&wanted, &other_ns] {
        if !matches!(
            socket.handle_setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &18u32.to_ne_bytes()),
            SocketOpResult::Ok(0)
        ) {
            return TestResult::Fail("generic multicast subscription failed");
        }
    }
    let _ = wanted.handle_setsockopt(SOL_NETLINK, NETLINK_PKTINFO, &1u32.to_ne_bytes());
    if wanted
        .delegate_netlink_admin(narf_net::initial_loopback_admin())
        .is_err()
        || other_ns
            .delegate_netlink_admin(narf_net::initial_loopback_admin())
            .is_ok()
    {
        return TestResult::Fail("generic admin delegation ignored namespace");
    }
    SocketFile::broadcast_netlink_generic(0, 18, b"scan-complete");
    let mut buffer = [0; 32];
    if !matches!(
        wanted.dispatch_op(SocketOp::Recv {
            buf: &mut buffer,
            flags: 0
        }),
        SocketOpResult::Received { n: 13, .. }
    ) || &buffer[..13] != b"scan-complete"
        || wanted.netlink_pktinfo() != Some(18)
    {
        return TestResult::Fail("generic event/pktinfo delivery failed");
    }
    for socket in [&other_ns, &bystander] {
        if !matches!(
            socket.dispatch_op(SocketOp::Recv {
                buf: &mut buffer,
                flags: 0
            }),
            SocketOpResult::Err(SockError::WouldBlock)
        ) {
            return TestResult::Fail("generic event crossed namespace/membership boundary");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_generic_multicast_namespace_and_membership
);
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_lists_high_membership_groups
);

// Linux reports the FULL required bitmap length in optlen even when the caller
// passes a buffer too small to hold it (or an empty length-query buffer), so
// callers can size a second read. This backs the sd-netlink probe path.
fn smoke_netlink_list_memberships_reports_required_length() -> TestResult {
    let sock = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    // No groups joined: the length query reports zero and the accessor agrees.
    let mut empty: [u8; 0] = [];
    if !matches!(
        sock.handle_getsockopt(SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, &mut empty),
        SocketOpResult::OptValue { n: 0 }
    ) || sock.netlink_list_memberships_len() != 0
    {
        return TestResult::Fail("empty membership set did not report zero length");
    }
    if !matches!(
        sock.handle_setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &33u32.to_ne_bytes()),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("NETLINK_ADD_MEMBERSHIP rejected group 33");
    }
    // The RTNLGRP_MAX groups need two u32 words = 8 bytes, and an empty query
    // reports them.
    if !matches!(
        sock.handle_getsockopt(SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, &mut empty),
        SocketOpResult::OptValue { n: 8 }
    ) || sock.netlink_list_memberships_len() != 8
    {
        return TestResult::Fail("length query did not report the required 8 bytes");
    }
    // A short 4-byte buffer still reports the full 8-byte requirement and only
    // fills the word it can hold (word 0, which has no bits for group 33).
    let mut short = [0xFFu8; 4];
    if !matches!(
        sock.handle_getsockopt(SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, &mut short),
        SocketOpResult::OptValue { n: 8 }
    ) {
        return TestResult::Fail("short buffer did not report the full required length");
    }
    if u32::from_ne_bytes(short) != 0 {
        return TestResult::Fail("short buffer word 0 was not cleared");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_list_memberships_reports_required_length
);

/// `netlink_setsockopt`: a group above those of the protocol is `EINVAL`, to join
/// and to leave, and joins nothing.
fn smoke_netlink_groups_end_with_the_protocol() -> TestResult {
    for (protocol, last) in [
        (NETLINK_ROUTE, 39),
        (NETLINK_USERSOCK, 32),
        (NETLINK_KOBJECT_UEVENT, 32),
        (NETLINK_SOCK_DIAG, 32),
        (
            NETLINK_GENERIC,
            narf_net::netlink_generic::multicast_groups(),
        ),
    ] {
        let sock = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, protocol);
        let ask =
            |option, group: u32| sock.handle_setsockopt(SOL_NETLINK, option, &group.to_ne_bytes());
        for option in [NETLINK_ADD_MEMBERSHIP, NETLINK_DROP_MEMBERSHIP] {
            for group in [0, last + 1, 1000, u32::MAX] {
                if !matches!(
                    ask(option, group),
                    SocketOpResult::Err(SockError::InvalidArg)
                ) {
                    return TestResult::Fail("a group that the protocol has not is not EINVAL");
                }
            }
        }
        if !sock.netlink_memberships.lock().is_empty() {
            return TestResult::Fail("a refused group was joined");
        }
        if !matches!(ask(NETLINK_ADD_MEMBERSHIP, last), SocketOpResult::Ok(0))
            || !sock.netlink_memberships.lock().contains(&last)
        {
            return TestResult::Fail("the last group of a protocol was refused");
        }
    }
    let packet = SocketFile::with_protocol(AF_PACKET, SOCK_DGRAM, 0);
    let udp = SocketFile::with_protocol(AF_INET, SOCK_DGRAM, 0);
    let mut out = [0u8; 4];
    if !matches!(
        udp.handle_setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &1u32.to_ne_bytes()),
        SocketOpResult::Err(SockError::NoProtoOpt)
    ) || !matches!(
        packet.handle_getsockopt(SOL_NETLINK, NETLINK_PKTINFO, &mut out),
        SocketOpResult::Err(SockError::NoProtoOpt)
    ) {
        return TestResult::Fail("a socket that is not netlink took a SOL_NETLINK option");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_groups_end_with_the_protocol
);

fn smoke_netlink_pktinfo_tracks_received_multicast_group() -> TestResult {
    let sock = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    let group = 5u32;
    if !matches!(
        sock.handle_setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group.to_ne_bytes()),
        SocketOpResult::Ok(0)
    ) || !matches!(
        sock.handle_setsockopt(SOL_NETLINK, NETLINK_PKTINFO, &1u32.to_ne_bytes()),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("failed to configure netlink pktinfo smoke");
    }
    SocketFile::broadcast_netlink_route_kernel(0, 1 << (group - 1), b"route-event");
    let mut buf = [0u8; 32];
    let peer = match sock.dispatch_op(SocketOp::Recv {
        buf: &mut buf,
        flags: 0,
    }) {
        SocketOpResult::Received {
            n: 11,
            peer: Some(peer),
        } => peer,
        _ => return TestResult::Fail("route multicast datagram was not received"),
    };
    if sock.netlink_pktinfo() != Some(group) {
        return TestResult::Fail("NETLINK_PKTINFO did not report received multicast group");
    }
    if peer.family != AF_NETLINK
        || peer.body.len() < 10
        || u32::from_ne_bytes(peer.body[6..10].try_into().unwrap_or([0; 4])) != 1u32 << (group - 1)
    {
        return TestResult::Fail("sockaddr_nl did not report the multicast group mask");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_pktinfo_tracks_received_multicast_group
);

fn smoke_unix_ring_storage_is_demand_grown() -> TestResult {
    let ring = RingBuf::new();
    if ring.inner.lock().buf.capacity() != 0 {
        return TestResult::Fail("an idle socket ring allocated stream storage");
    }
    if ring.write(b"x", false) != Ok(1) {
        return TestResult::Fail("demand-grown ring rejected its first byte");
    }
    let capacity = ring.inner.lock().buf.capacity();
    if capacity == 0 || capacity >= RING_CAP {
        return TestResult::Fail("first-byte write eagerly allocated the full ring");
    }
    let mut byte = [0u8; 1];
    if ring.read(&mut byte, false) != 1 || byte != *b"x" {
        return TestResult::Fail("demand-grown ring did not preserve its first byte");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_unix_ring_storage_is_demand_grown);

/// `file` in flight, for the rings that the tests below write directly.
fn queued(file: ScmRightsFile) -> scm::QueuedRights {
    scm::QueuedRights::attach(alloc::vec![file]).unwrap_or_default()
}

fn smoke_unix_stream_rights_follow_byte_boundaries() -> TestResult {
    let ring = RingBuf::new();
    let passed: TcbArc<dyn FileOps> = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let passed_right = ScmRightsFile {
        ops: passed.clone(),
        status_flags: 0,
        description: None,
    };

    if ring.write(b"plain", false) != Ok(5)
        || ring.write_stream_with_fds(b"fd", queued(passed_right), None) != Ok(2)
    {
        return TestResult::Fail("failed to seed stream control boundary");
    }

    let mut prefix = [0u8; 5];
    if ring.read(&mut prefix, false) != 5 || &prefix != b"plain" || ring.take_fds().is_some() {
        return TestResult::Fail("rights escaped before their marker byte");
    }

    let mut first = [0u8; 1];
    if ring.read(&mut first, false) != 1 || first[0] != b'f' {
        return TestResult::Fail("failed to cross stream control marker");
    }
    let Some(fds) = ring.take_fds() else {
        return TestResult::Fail("rights were not delivered at their marker byte");
    };
    if fds.len() != 1 || !TcbArc::ptr_eq(&fds[0].ops, &passed) {
        return TestResult::Fail("wrong rights batch delivered at stream marker");
    }
    if ring.take_fds().is_some() {
        return TestResult::Fail("stream rights batch was delivered more than once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_stream_rights_follow_byte_boundaries
);

fn smoke_unix_stream_multiple_rights_batches_preserve_order() -> TestResult {
    let ring = RingBuf::new();
    let first: TcbArc<dyn FileOps> = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let second: TcbArc<dyn FileOps> = SocketFile::new(AF_UNIX, SOCK_STREAM);
    let first_right = ScmRightsFile {
        ops: first.clone(),
        status_flags: 0,
        description: None,
    };
    let second_right = ScmRightsFile {
        ops: second.clone(),
        status_flags: 0,
        description: None,
    };

    if ring.write_stream_with_fds(b"a", queued(first_right), None) != Ok(1)
        || ring.write(b"-", false) != Ok(1)
        || ring.write_stream_with_fds(b"b", queued(second_right), None) != Ok(1)
    {
        return TestResult::Fail("failed to seed multiple stream control batches");
    }

    let mut one = [0u8; 1];
    if ring.read(&mut one, false) != 1 || one[0] != b'a' {
        return TestResult::Fail("failed to consume first marker byte");
    }
    let Some(first_batch) = ring.take_fds() else {
        return TestResult::Fail("first rights batch was missing");
    };
    if first_batch.len() != 1 || !TcbArc::ptr_eq(&first_batch[0].ops, &first) {
        return TestResult::Fail("first rights batch was reordered");
    }

    let mut tail = [0u8; 2];
    if ring.read(&mut tail, false) != 2 || &tail != b"-b" {
        return TestResult::Fail("failed to consume second marker range");
    }
    let Some(second_batch) = ring.take_fds() else {
        return TestResult::Fail("second rights batch was missing");
    };
    if second_batch.len() != 1 || !TcbArc::ptr_eq(&second_batch[0].ops, &second) {
        return TestResult::Fail("second rights batch was reordered or duplicated");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_stream_multiple_rights_batches_preserve_order
);

fn smoke_unix_stream_credentials_stop_at_identity_boundaries() -> TestResult {
    let ring = RingBuf::new();
    let first_cred = Ucred {
        pid: 101,
        uid: 1001,
        gid: 1002,
    };
    let second_cred = Ucred {
        pid: 202,
        uid: 2001,
        gid: 2002,
    };
    if ring.write_stream(b"first", Some(first_cred)) != Ok(5)
        || ring.write_stream(b"second", Some(second_cred)) != Ok(6)
    {
        return TestResult::Fail("failed to seed stream credential ranges");
    }
    let mut buf = [0u8; 16];
    if ring.read(&mut buf, true) != 5 || &buf[..5] != b"first" {
        return TestResult::Fail("stream recv crossed into a different credential range");
    }
    if ring.take_delivered_packet_cred() != Some(Some(first_cred)) {
        return TestResult::Fail("first stream range reported the wrong credentials");
    }
    if ring.read(&mut buf, true) != 6 || &buf[..6] != b"second" {
        return TestResult::Fail("second stream credential range was not readable");
    }
    if ring.take_delivered_packet_cred() != Some(Some(second_cred)) {
        return TestResult::Fail("second stream range reported the wrong credentials");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_stream_credentials_stop_at_identity_boundaries
);

fn smoke_ipv6_socket_options_and_ancillary_are_per_datagram() -> TestResult {
    let socket = SocketFile::new(AF_INET6, SOCK_DGRAM);
    for (name, value) in [
        (IPV6_RECVPKTINFO, 1u32),
        (IPV6_RECVHOPLIMIT, 1),
        (sockopt::IPV6_RECVTCLASS, 1),
        (sockopt::IPV6_FLOWINFO, 1),
        (IPV6_RECVERR, 1),
        (IPV6_DONTFRAG, 1),
        (IPV6_UNICAST_HOPS, 37),
        (IPV6_MTU_DISCOVER, 2),
        (IPV6_MTU, 1400),
    ] {
        if !matches!(
            socket.handle_setsockopt(IPPROTO_IPV6, name, &value.to_ne_bytes()),
            SocketOpResult::Ok(0)
        ) {
            return TestResult::Fail("IPv6 socket option rejected a valid value");
        }
    }
    let asked = socket.inet6_cmsg_options();
    let labelled = narf_net::ipv6::tx_headers::TxHeaders {
        flow_label: 0x12345,
        ..Default::default()
    };
    let ancillary = Inet6RecvAncillary {
        destination: [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4],
        dropcount: 0,
        dport: 53,
        ifindex: 9,
        hop_limit: 37,
        traffic_class: 0x2e,
        gso_size: 0,
        tstamp_ns: 0,
        hwtstamp_ns: None,
        pkt_len: 0,
        inet4: None,
        headers: narf_net::rx_headers::RxHeaders::of_sent(&labelled, &[0; 16], 17, 0x2e),
    };
    socket.stash_inet6_recv_ancillary(ancillary.clone());
    if asked.pktinfo
        && asked.hoplimit
        && asked.tclass
        && asked.headers.flowinfo
        && !asked.origdstaddr
        && socket.take_inet6_recv_ancillary().is_some_and(|value| {
            value.destination == ancillary.destination
                && value.ifindex == 9
                && value.hop_limit == 37
                && value.traffic_class == 0x2e
                && value.headers.flow_label() == 0x12345
        })
        && socket.take_inet6_recv_ancillary().is_none()
    {
        TestResult::Pass
    } else {
        TestResult::Fail("IPv6 ancillary metadata was missing, stale, or duplicated")
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_ipv6_socket_options_and_ancillary_are_per_datagram
);

fn smoke_socket_inet6_raw_icmp6_filter_and_loopback() -> TestResult {
    let socket = SocketFile::with_protocol(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    // 1. Verify setsockopt/getsockopt for ICMP6_FILTER
    // Set filter to block all types except type 134 (Router Advertisement).
    // Linux model: 0 = pass, 1 = block.
    let mut filter = [!0u32; 8]; // all 1s = block all
                                 // Pass type 134:
    filter[(134 / 32) as usize] &= !(1u32 << (134 % 32));
    let mut filter_bytes = [0u8; 32];
    for (i, word) in filter.iter().enumerate() {
        filter_bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
    }
    if !matches!(
        socket.handle_setsockopt(IPPROTO_ICMPV6, ICMP6_FILTER, &filter_bytes),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("ICMP6_FILTER setsockopt failed");
    }
    let mut get_filter = [0u8; 32];
    if !matches!(
        socket.handle_getsockopt(IPPROTO_ICMPV6, ICMP6_FILTER, &mut get_filter),
        SocketOpResult::OptValue { n: 32 }
    ) || get_filter != filter_bytes
    {
        return TestResult::Fail("ICMP6_FILTER getsockopt did not round-trip");
    }

    // 2. IPPROTO_IPV6 options on raw ICMPv6 socket (e.g. IPV6_RECVPKTINFO)
    if !matches!(
        socket.handle_setsockopt(IPPROTO_IPV6, IPV6_RECVPKTINFO, &1u32.to_ne_bytes()),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("IPV6_RECVPKTINFO setsockopt failed on AF_INET6 SOCK_RAW");
    }

    // 3. Inbound delivery and filtering:
    let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ra_body = [134u8, 0, 0, 0, 64, 0, 0x1e, 0];
    let echo_body = [128u8, 0, 0, 0, 0, 1, 0, 1];
    // Deliver blocked type 128 first, then allowed type 134:
    let net_ns_id = socket.net_ns_id();
    narf_net::ipv6::icmp6_sock::on_rx(net_ns_id, src, dst, 128, 0, &echo_body);
    narf_net::ipv6::icmp6_sock::on_rx(net_ns_id, src, dst, 134, 0, &ra_body);

    // Now recv on socket: should receive the RA (134), while echo (128) was filtered out!
    let mut rx_buf = [0u8; 32];
    match socket.dispatch_op(SocketOp::Recv {
        buf: &mut rx_buf,
        flags: 0,
    }) {
        SocketOpResult::Received { n, peer } => {
            if n != 8 || rx_buf[0] != 134 {
                return TestResult::Fail("received wrong packet or type filter failed");
            }
            if let Some(p) = peer {
                let parsed = match inet6_sockaddr(&p) {
                    Ok(parsed) => parsed,
                    Err(_) => return TestResult::Fail("bad peer sockaddr"),
                };
                if parsed.0 != src {
                    return TestResult::Fail("wrong peer address on received ICMPv6 packet");
                }
            }
        }
        _ => return TestResult::Fail("recv failed to receive allowed ICMPv6 packet"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_socket_inet6_raw_icmp6_filter_and_loopback
);

impl SocketFile {
    /// The kernel AF_XDP socket behind an `AF_XDP` fd once its rings exist
    /// (`xs->rx`): what `xsk_map_update_elem` stores. `Err(EOPNOTSUPP)` for
    /// another family, `Err(ENOBUFS)` without the rings.
    pub(crate) fn xsk_kernel_socket(&self) -> Result<Arc<narf_net::bypass::xdp::XdpSocket>, i64> {
        let state = match &*self.state.lock() {
            SocketState::Bypass { state } => state.clone(),
            _ => return Err(-95),
        };
        let parts = state.kernel_parts.lock();
        parts.as_ref().map(|p| p.socket.clone()).ok_or(-105)
    }
}
