// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bypass classifier — picks the destination for each RX frame.
//!
//! Decision ordering for an inbound L2 frame:
//! 1. Is the originating iface in **daemon-attached** mode? If so the
//!    classifier routes the *raw* frame to the daemon's RX ring and
//!    the kernel TCP/IP stack is bypassed entirely.
//! 2. Otherwise, parse just enough L3/L4 to compute the 5-tuple. Walk
//!    the per-flow claim table, most-specific-first; on match, stage
//!    the frame into the bypass socket's UMEM via FILL → RX.
//! 3. No match → fall through to `tcp_stack::rx_handler`.
//!
//! 5-tuples are 14 bytes (`src_ip`, `src_port`, `dst_ip`, `dst_port`,
//! `proto`). Wildcards are encoded as `0`. "Most specific" is the
//! claim with the fewest wildcard fields — registration order is the
//! tie-break (FIFO).
//!
//! Linux refs:
//! - `linux/net/xdp/xsk.c::__xsk_rcv` — the per-socket RX path
//! - `linux/net/core/dev.c::netif_receive_skb_core` — the classifier
//!   hook XDP installs ahead of the network stack
//!
//! The classifier table is the base matching mechanism, and XDP-style eBPF
//! programs attach ahead of it — see [`install_xdp`]. A program runs before both
//! the daemon claim and the flow table, mirroring Linux's ordering in
//! `netif_receive_skb_core`.
//!
//! The attached surface is **writable and resizable**. It offers `Pass`/`Drop`,
//! in-place **header rewrite** (a bounds-checked store through the packet's
//! `data` pointer), **frame resizing** (`bpf_xdp_adjust_head`/`_tail` move
//! `data`/`data_end` to trim or grow the packet), plus frame *retransmission* —
//! `XDP_TX` (reflect out the ingress iface) and `XDP_REDIRECT` (send out a named
//! iface) — of the **possibly-modified, possibly-resized** frame.
//! [`XdpProgram::run`] takes `&mut [u8]` and returns `(action, len)`: `len` is
//! the resulting `[data, data_end)` length, and the packet occupies
//! `frame[..len]`. The `&mut` slice is threaded from `iface::RxHandler` through
//! each driver's RX path (virtio-net / e1000 hand over a `&mut` borrow of their
//! DMA/scratch buffer); the resize is staged in `narf-bpf` and only the length
//! crosses this seam. That is a real bump-in-the-wire capability — inspect,
//! rewrite, resize, reflect, forward — reachable without a userspace daemon.
//!
//! `XDP_REDIRECT` also drives a devmap/cpumap (`bpf_redirect_map`): a single
//! interface, a CPU's local stack, or — with `BPF_F_BROADCAST` — a fan-out to
//! every live devmap port (optionally excluding the ingress iface).

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_capabilities::{Cap, CapType, Grant};
use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

use super::umem::Umem;
use super::xdp::{UmemSlot, XdpSocket};

/// 5-tuple flow key. Field values of `0` are wildcards (matches any).
/// `proto` 0 matches any IP protocol.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowKey {
    pub src_ip: [u8; 4],
    pub src_port: u16,
    pub dst_ip: [u8; 4],
    pub dst_port: u16,
    pub proto: u8,
}

impl FlowKey {
    /// Match the candidate `other` against `self` treating `self`'s
    /// zero fields as wildcards. Caller pre-computes `other` from the
    /// inbound frame's IP + L4 headers.
    pub fn matches(&self, other: &FlowKey) -> bool {
        (self.src_ip == [0; 4] || self.src_ip == other.src_ip)
            && (self.src_port == 0 || self.src_port == other.src_port)
            && (self.dst_ip == [0; 4] || self.dst_ip == other.dst_ip)
            && (self.dst_port == 0 || self.dst_port == other.dst_port)
            && (self.proto == 0 || self.proto == other.proto)
    }

    /// Number of non-wildcard fields. "More specific" = larger count.
    pub fn specificity(&self) -> u32 {
        let mut s = 0u32;
        if self.src_ip != [0; 4] {
            s += 1;
        }
        if self.src_port != 0 {
            s += 1;
        }
        if self.dst_ip != [0; 4] {
            s += 1;
        }
        if self.dst_port != 0 {
            s += 1;
        }
        if self.proto != 0 {
            s += 1;
        }
        s
    }
}

/// One installed claim. Held by the classifier table.
#[derive(Clone)]
struct Claim {
    key: FlowKey,
    socket: Arc<XdpSocket>,
    /// Registration order — used as a tie-break when two claims have
    /// the same specificity. Lower seq wins (FIFO).
    seq: u32,
}

impl core::fmt::Debug for Claim {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Claim")
            .field("key", &self.key)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

/// Per-iface whole-NIC bypass record. When set, every inbound frame
/// from this iface is forwarded raw to the daemon's RX ring.
#[derive(Clone)]
struct DaemonClaim {
    iface_name: String,
    socket: Arc<XdpSocket>,
}

impl core::fmt::Debug for DaemonClaim {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DaemonClaim")
            .field("iface_name", &self.iface_name)
            .finish_non_exhaustive()
    }
}

static CLAIMS: IrqSafeSpinLock<TcbVec<Claim>> = IrqSafeSpinLock::new(TcbVec::new());
static DAEMON_CLAIMS: IrqSafeSpinLock<TcbVec<DaemonClaim>> = IrqSafeSpinLock::new(TcbVec::new());

static NATIVE_QUEUES: IrqSafeSpinLock<TcbVec<(String, u32, Arc<XdpSocket>)>> =
    IrqSafeSpinLock::new(TcbVec::new());
/// Reserve hardware queues before publishing a zero-copy socket. Native
/// queue ownership is exclusive with software claims for that interface.
pub fn reserve_native(
    iface: &str,
    queue: u32,
    socket: Arc<XdpSocket>,
) -> Result<(), ClassifyError> {
    let mut native = lock_with_spare(|| NATIVE_QUEUES.lock(), 1);
    if native.iter().any(|(n, q, _)| n == iface && *q == queue)
        || DAEMON_CLAIMS.lock().iter().any(|c| c.iface_name == iface)
        || CLAIMS
            .lock()
            .iter()
            .any(|c| c.socket.bound_iface().is_none_or(|n| n == iface))
    {
        return Err(ClassifyError::AlreadyAttached);
    }
    native.push((String::from(iface), queue, socket));
    Ok(())
}
/// Whether an AF_XDP zero-copy socket holds queue `queue` of `iface`
/// (`rxq->pool` / `txq->pool`).
pub fn native_queue_bound(iface: &str, queue: u32) -> bool {
    NATIVE_QUEUES
        .lock()
        .iter()
        .any(|(n, q, s)| n == iface && *q == queue && !s.is_closed())
}

pub fn release_native(iface: &str, queue: u32) {
    NATIVE_QUEUES
        .lock()
        .retain(|(n, q, _)| n != iface || *q != queue);
}
/// Linux `xsk_get_pool_from_qid(dev, queue_id) != NULL`: an AF_XDP socket
/// is bound to queue `queue` of `iface`. `xp_assign_dev` registers the
/// pool at the queue in both modes, so this is a zero-copy socket's
/// reservation ([`reserve_native`]) or a copy-mode socket's claim bound
/// there.
pub fn xsk_queue_bound(iface: &str, queue: u32) -> bool {
    if NATIVE_QUEUES
        .lock()
        .iter()
        .any(|(n, q, _)| n == iface && *q == queue)
    {
        return true;
    }
    CLAIMS.lock().iter().any(|c| {
        c.socket.is_bound()
            && c.socket.queue_id() == queue
            && c.socket.bound_iface().is_some_and(|n| n == iface)
    })
}
static CLAIM_SEQ: AtomicU32 = AtomicU32::new(0);

/// Per-iface poll-mode bit. When set, the iface's RX IRQ is masked
/// in hardware and userspace daemons drive the FILL/RX rings at
/// their own cadence. Tracked here so the classifier can answer
/// `is_poll_mode(iface)` without rebinding the driver vtable.
static POLL_MODE: IrqSafeSpinLock<TcbVec<(String, AtomicBool)>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Errors during claim install / lookup.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClassifyError {
    /// Claim already registered for an identical key + socket.
    Duplicate,
    /// Bypass socket UMEM is gone.
    UmemAccessDenied,
    /// No FILL frame available — driver should drop / kernel-route.
    NoFillBuffer,
    /// Daemon already owns this iface.
    AlreadyAttached,
    /// The capability presented for an XDP attach was revoked.
    CapRevoked,
    /// The capability presented for an XDP attach was of the wrong *kind*.
    ///
    /// Liveness and kind are independent questions, and checking only the first
    /// let any live grant of any kind install an XDP program.
    WrongCapKind,
    /// The program's execution context does not match what this hook provides.
    ///
    /// An XDP hook is `Atomic`; a program verified for `Sleepable` cannot run
    /// here, and installing one anyway made the interface fail open.
    WrongContext,
    /// The interface's driver refused the program change (`ndo_bpf`
    /// `XDP_SETUP_PROG` returned this errno); the previous program stays.
    Device(i32),
    /// `dev_xdp_attach` refused the request (`errno` negative-free, e.g. 16
    /// for `-EBUSY`) with the extack message Linux sets.
    Attach { errno: i32, msg: &'static str },
}

/// The capability kind an XDP attach/detach requires.
///
/// Split out so `install_xdp` and `remove_xdp` cannot disagree about it, and
/// checked *before* liveness because a wrong-kind capability is a programming
/// error rather than an expired authority.
///
/// This check was missing entirely: both entry points were generic over
/// `M: CapType` and only called `check_live()`, so **any** live grant of **any**
/// kind authorised replacing an interface's XDP program. The generated struct-ops installer
/// gets this right (`M::KIND != desc.cap`), one module over.
fn require_attach_cap<M: CapType>() -> Result<(), ClassifyError> {
    if M::KIND != narf_capabilities::CapKind::BpfAttach {
        return Err(ClassifyError::WrongCapKind);
    }
    Ok(())
}

/// Install a per-flow claim. Returns a sequence id callers can use
/// to revoke. Linux ref: `xsk_register_xsk_map_entry` —
/// XDP_REDIRECT-eligible socket lookup.
pub fn register_flow(key: FlowKey, socket: Arc<XdpSocket>) -> Result<u32, ClassifyError> {
    let iface = socket.bound_iface();
    let native = NATIVE_QUEUES.lock();
    if native
        .iter()
        .any(|(n, _, _)| iface.as_deref().is_none_or(|iface| n == iface))
    {
        return Err(ClassifyError::AlreadyAttached);
    }
    let seq = CLAIM_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut g = lock_with_spare(|| CLAIMS.lock(), 1);
    if g.iter()
        .any(|c| c.key == key && Arc::ptr_eq(&c.socket, &socket))
    {
        return Err(ClassifyError::Duplicate);
    }
    g.push(Claim { key, socket, seq });
    // Keep the table sorted most-specific-first. Stable sort: equal
    // specificity preserves registration order so the FIFO tie-break
    // works.
    g.sort_by(|a, b| {
        b.key
            .specificity()
            .cmp(&a.key.specificity())
            .then(a.seq.cmp(&b.seq))
    });
    Ok(seq)
}

/// Remove a per-flow claim by sequence id. Idempotent — no-op if not
/// found.
pub fn unregister_flow(seq: u32) {
    let mut g = CLAIMS.lock();
    g.retain(|c| c.seq != seq);
}

/// Install a whole-NIC daemon claim. Only one daemon per iface;
/// returns `AlreadyAttached` if a prior claim is live.
pub fn attach_daemon(iface_name: String, socket: Arc<XdpSocket>) -> Result<(), ClassifyError> {
    let native = NATIVE_QUEUES.lock();
    if native.iter().any(|(n, _, _)| n == &iface_name) {
        return Err(ClassifyError::AlreadyAttached);
    }
    let mut g = lock_with_spare(|| DAEMON_CLAIMS.lock(), 1);
    if g.iter().any(|c| c.iface_name == iface_name) {
        return Err(ClassifyError::AlreadyAttached);
    }
    g.push(DaemonClaim { iface_name, socket });
    Ok(())
}

/// Detach the whole-NIC claim for `iface_name`. Returns `true` if a
/// claim was removed.
pub fn detach_daemon(iface_name: &str) -> bool {
    let mut g = DAEMON_CLAIMS.lock();
    let before = g.len();
    g.retain(|c| c.iface_name != iface_name);
    g.len() != before
}

/// `true` iff `iface_name` is currently in daemon-attached mode.
pub fn is_daemon_attached(iface_name: &str) -> bool {
    DAEMON_CLAIMS
        .lock()
        .iter()
        .any(|c| c.iface_name == iface_name)
}

/// Look up the daemon socket bound to `iface_name`.
fn daemon_socket(iface_name: &str) -> Option<Arc<XdpSocket>> {
    DAEMON_CLAIMS
        .lock()
        .iter()
        .find(|c| c.iface_name == iface_name)
        .map(|c| c.socket.clone())
}

/// Verdict the classifier returns to the iface-side RX dispatch.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Frame was consumed by the bypass path. Caller must NOT pass
    /// it to the kernel TCP stack.
    Consumed,
    /// No claim matched. Caller dispatches the frame normally.
    PassThrough,
    /// Claim matched but the bypass path couldn't accept the frame
    /// (FILL empty or UMEM gone). Caller decides whether to drop or
    /// fall through. Today we drop — that matches Linux's XDP
    /// XDP_DROP semantics when XSK FILL is starved.
    Dropped,
    /// `XDP_TX`: retransmit the (possibly-rewritten) frame back out the ingress
    /// interface. The caller sends after the program returned —
    /// [`run_xdp`] deliberately does not transmit with IRQs masked.
    Transmit,
    /// `XDP_REDIRECT`: send the (possibly-rewritten) frame out the interface
    /// named by `ifindex` ([`XdpAction::Redirect`]). Same as
    /// [`Verdict::Transmit`] but out a program-chosen NIC; the caller resolves the
    /// ifindex and transmits after the lock is released.
    Redirect { ifindex: u32 },
    /// `XDP_REDIRECT` with `BPF_F_BROADCAST`: fan the (possibly-rewritten) frame
    /// out to every port a devmap named. Same as [`Verdict::Redirect`] but to a
    /// *set* of NICs; the caller drains the staged port list with
    /// [`take_xdp_broadcast`] and sends to each after the lock is released,
    /// skipping the ingress iface when the program asked to exclude it.
    Broadcast,
}

/// Toggle per-iface poll mode. `on = true` masks RX IRQ; `false`
/// re-enables it. The driver is expected to honor the value via its
/// own `rx_irq_enable`-style call; here we just track state so
/// `is_poll_mode` is queryable and the tests pass.
pub fn set_poll_mode(iface_name: &str, on: bool) {
    let mut g = lock_with_spare(|| POLL_MODE.lock(), 1);
    if let Some((_, b)) = g.iter().find(|(n, _)| n == iface_name) {
        b.store(on, Ordering::Release);
        return;
    }
    g.push((alloc::string::String::from(iface_name), AtomicBool::new(on)));
}

/// `true` iff the iface is currently in poll mode (RX IRQ masked).
pub fn is_poll_mode(iface_name: &str) -> bool {
    let g = POLL_MODE.lock();
    g.iter()
        .find(|(n, _)| n == iface_name)
        .map(|(_, b)| b.load(Ordering::Acquire))
        .unwrap_or(false)
}

// ── XDP program attach ──────────────────────────────────────────────

/// An eBPF program attached ahead of the bypass table.
///
/// The seam this module's header has named since it was written. Implemented by
/// `narf-bpf`; declared here so `narf-net` keeps no dependency on the BPF
/// subsystem, which is the same shape `PLUGGABILITY.md` uses everywhere else.
///
/// **Writable and resizable.** [`Self::run`] takes `&mut [u8]`, so a program may
/// rewrite header bytes in place (a store through the packet's `data` pointer,
/// bounds-checked against `data_end` by the verifier and again by the
/// interpreter) and resize the frame (`bpf_xdp_adjust_head`/`_tail`). It returns
/// `(action, len)`: the resulting packet is `frame[..len]`, which `XDP_TX` and
/// `XDP_REDIRECT` retransmit — reflect out the ingress iface, forward out a
/// program-chosen one (`bpf_redirect`/devmap), or deliver to the local stack
/// (cpumap, see [`XdpAction::RedirectCpu`]). What is *not* yet supported is
/// `BPF_F_BROADCAST` fan-out (one frame to many ports), which is deferred.
pub trait XdpProgram: Send + Sync + 'static {
    /// A name, for diagnostics.
    fn name(&self) -> &str;
    /// Decide the frame's fate and report the resulting packet length. Must not
    /// block.
    ///
    /// `frame` is `&mut`: the program may rewrite header bytes in place
    /// (bounds-checked against `data_end` by the BPF verifier + runtime), and may
    /// *resize* the frame with `bpf_xdp_adjust_head`/`_tail`. The returned length
    /// is the effective `[data, data_end)` window after the run, and the packet
    /// bytes occupy `frame[..len]` — that is what an ensuing `XDP_TX`/
    /// `XDP_REDIRECT` retransmits and what the kernel stack sees on `Pass`. A
    /// program that only rewrites bytes (or does nothing) returns `frame.len()`.
    /// `len` never exceeds `frame.len()`.
    fn run(&self, iface: &str, frame: &mut [u8]) -> (XdpAction, usize);
    /// `prog->aux->xdp_has_frags`: the program was loaded as multi-buffer
    /// capable (`BPF_F_XDP_HAS_FRAGS`). Linux's default — and this one —
    /// is a single-buffer program.
    fn xdp_has_frags(&self) -> bool {
        false
    }
    /// `prog->aux->id` (0: none), the identity `XDP_FLAGS_REPLACE` and
    /// `IFLA_XDP_PROG_ID` use.
    fn id(&self) -> u32 {
        0
    }
    /// `prog->aux->offload->netdev` ([`crate::iface::DevUid::raw`]) of a
    /// device-bound program (`BPF_F_XDP_DEV_BOUND_ONLY` with `prog_ifindex`,
    /// `bpf_prog_is_dev_bound`); 0 for a program bound to no device.
    fn dev_bound_uid(&self) -> u32 {
        0
    }
    /// [`Self::run`] with the receiving driver's `xdp_metadata_ops` answers for
    /// the frame (`bpf_xdp_metadata_rx_*`). The default ignores them.
    fn run_meta(
        &self,
        iface: &str,
        frame: &mut [u8],
        meta: &super::xdp_buff::XdpRxMeta,
    ) -> (XdpAction, usize) {
        let _ = meta;
        self.run(iface, frame)
    }
    /// `bpf_prog_run_xdp(prog, xdp)` on a driver-built `xdp_buff`: the
    /// program sees `[data, data_end)` with the head buffer's headroom and
    /// tailroom, and a frags-capable program sees the frags (see
    /// [`super::xdp_buff`]); it leaves `data` / `data_end` / the frags as
    /// the verdict applies to. The default runs [`Self::run`] over the linear
    /// part, which can only trim the tail.
    fn run_buff(&self, iface: &str, xdp: &mut super::xdp_buff::XdpBuff<'_>) -> XdpAction {
        let (act, len) = self.run(iface, xdp.linear_mut());
        xdp.data_end = xdp.data + len.min(xdp.linear_len());
        act
    }
}

// ── Native XDP devices, attach modes, redirect (`xdp_dev`) ──────────

pub use super::cpumap::cpu_map_enqueue;
pub use super::xdp_buff::{
    NoFrags, XdpBuff, XdpFrag, XdpFragOps, XdpFrags, XdpFrame, XdpMetaVal, XdpRxMeta,
};
pub use super::xdp_dev::xdp_frame_copy;
pub use super::xdp_dev::{
    dev_change_xdp_fd, dev_xdp_attach_link, dev_xdp_detach_link, dev_xdp_mode, dev_xdp_prog,
    dev_xdp_prog_count, dev_xdp_prog_id, register_xdp_device, rtnl_xdp_attached, same_prog,
    unregister_xdp_device, xdp_device, xdp_do_flush, xdp_do_flush_frames, xdp_do_generic_redirect,
    xdp_do_generic_redirect_multi, xdp_do_redirect, xdp_do_redirect_multi,
    xdp_enqueue_multi_frames, xdp_features, xdp_ok_fwd_dev, xdp_redirect, xdp_redirect_frame,
    xdp_rtnl_lock, xdp_rx_metadata_features, xdp_zc_max_segs, xdpf_clone, XdpAttachReq, XdpDevice,
    XdpMode, XdpProgInfo, XdpRedirectTarget, NETDEV_XDP_ACT_BASIC, NETDEV_XDP_ACT_HW_OFFLOAD,
    NETDEV_XDP_ACT_MASK, NETDEV_XDP_ACT_NDO_XMIT, NETDEV_XDP_ACT_NDO_XMIT_SG,
    NETDEV_XDP_ACT_REDIRECT, NETDEV_XDP_ACT_RX_SG, NETDEV_XDP_ACT_XSK_ZEROCOPY, XDP_ATTACHED_DRV,
    XDP_ATTACHED_HW, XDP_ATTACHED_MULTI, XDP_ATTACHED_NONE, XDP_ATTACHED_SKB, XDP_FLAGS_DRV_MODE,
    XDP_FLAGS_HW_MODE, XDP_FLAGS_MASK, XDP_FLAGS_MODES, XDP_FLAGS_REPLACE, XDP_FLAGS_SKB_MODE,
    XDP_FLAGS_UPDATE_IF_NOEXIST, XDP_XMIT_FLUSH,
};
pub use super::xdp_frame::{XdpFrameBuf, XdpFrameInfo, XdpFrameSeg, XdpMemType};
pub use super::xsk::xsk_rcv;

/// What an [`XdpProgram`] decided.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum XdpAction {
    /// Continue to the bypass table and then the kernel stack.
    Pass,
    /// Discard the frame.
    Drop,
    /// The program failed. Treated as [`XdpAction::Drop`] and counted
    /// separately, matching Linux's `XDP_ABORTED`, so a broken program is
    /// visible rather than merely quiet.
    Aborted,
    /// `XDP_TX`: reflect the (possibly-rewritten) frame back out the ingress
    /// iface.
    Tx,
    /// `XDP_REDIRECT`: send the (possibly-rewritten) frame out interface
    /// `ifindex`. That is the value a `bpf_redirect` kfunc stashed for this frame,
    /// or a devmap's device, in the form that [`crate::iface::lookup_port`] takes:
    /// a plain ifindex is one of the initial namespace.
    Redirect { ifindex: u32 },
    /// `XDP_REDIRECT` into a cpumap: deliver the (possibly-rewritten) frame to
    /// CPU `cpu`'s network stack. NARF has one RX-processing context, so this
    /// resolves to *local* delivery — the frame continues up the local stack,
    /// exactly as `Pass` does — and `cpu` is carried for fidelity/diagnostics.
    /// Cross-CPU steering is the documented degradation.
    RedirectCpu { cpu: u32 },
    /// `XDP_REDIRECT` into an XSK map: hand the frame to the AF_XDP socket
    /// the slot named (`__xsk_map_redirect`), by its map id
    /// ([`super::xsk::xsk_by_id`]); the receiver calls
    /// [`super::xsk::xsk_rcv`].
    RedirectXsk { id: u32 },
    /// `XDP_REDIRECT` with `BPF_F_BROADCAST`: fan the (possibly-rewritten) frame
    /// out to every port a devmap named. The port list and the exclude-ingress
    /// flag were staged into this CPU's buffer by [`stage_xdp_broadcast`]; the
    /// caller drains them with [`take_xdp_broadcast`] and sends after the
    /// program returned, like the other retransmit verdicts.
    Broadcast,
}

static XDP_ABORTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static XDP_DROPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Frames a program asked to retransmit (`XDP_TX` + `XDP_REDIRECT`). Counted at
/// the *decision*, so a subsequent driver send failure does not un-count it —
/// the counter reflects program intent, and `XDP_TX_DROPS` records the send
/// failures separately.
static XDP_TXS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Retransmit requests (`XDP_TX`/`XDP_REDIRECT`) the caller could not send —
/// unknown target iface, or the driver's send returned `Err`. The frame is
/// dropped in that case, matching Linux, where a redirect to a down/absent
/// device is a drop.
static XDP_TX_DROPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Frames a program redirected into a cpumap. On NARF's single RX-processing
/// context these are delivered to the local stack (the target CPU is us), so
/// they are counted here rather than under `XDP_TXS`, which is retransmission
/// out a device.
static XDP_CPU_REDIRECTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Frames a program broadcast (`BPF_F_BROADCAST`) out a devmap's ports. Counted
/// once per broadcast *decision*, not once per port sent.
static XDP_BROADCASTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The most ports a single `BPF_F_BROADCAST` fans out to here — matches the
/// BPF side's `MAX_BROADCAST_PORTS`, which caps how many the staging call ever
/// passes. A fixed size keeps the per-CPU buffer allocation-free.
pub const MAX_XDP_BROADCAST_PORTS: usize = 16;

/// Per-CPU staging for a pending `BPF_F_BROADCAST`: the devmap ports and the
/// exclude-ingress flag. Written by [`stage_xdp_broadcast`] while the BPF side
/// runs the program (IRQs masked), drained by [`take_xdp_broadcast`] in the
/// same `rx_handler` call on the same CPU — the same discipline as the BPF-side
/// redirect slot, and safe because NARF drains RX one frame at a time in a
/// cooperative poll loop rather than by nested `rx_handler` re-entry.
static XDP_BCAST_PORTS: [[AtomicU32; MAX_XDP_BROADCAST_PORTS]; narf_lib::percpu::MAX_CPUS] =
    [const { [const { AtomicU32::new(0) }; MAX_XDP_BROADCAST_PORTS] }; narf_lib::percpu::MAX_CPUS];
/// Companion to [`XDP_BCAST_PORTS`]: the low 16 bits hold the staged port count,
/// bit 16 the exclude-ingress flag.
static XDP_BCAST_META: [AtomicU32; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU32::new(0) }; narf_lib::percpu::MAX_CPUS];
/// Bit in [`XDP_BCAST_META`] marking `BPF_F_EXCLUDE_INGRESS`.
const XDP_BCAST_EXCLUDE_INGRESS_BIT: u32 = 1 << 16;

/// Stage the ports ([`crate::iface::lookup_port`]) a `BPF_F_BROADCAST` will fan
/// out to on this CPU, plus whether to skip the ingress iface. Called by the BPF
/// `attach_xdp` bridge while it runs the program; [`take_xdp_broadcast`] reads it
/// back in the same `rx_handler` call.
pub fn stage_xdp_broadcast(ports: &[u32], exclude_ingress: bool) {
    let cpu = narf_lib::percpu::current_cpu();
    let n = ports.len().min(MAX_XDP_BROADCAST_PORTS);
    for (slot, &ifindex) in XDP_BCAST_PORTS[cpu].iter().zip(&ports[..n]) {
        slot.store(ifindex, Ordering::Relaxed);
    }
    let mut meta = n as u32;
    if exclude_ingress {
        meta |= XDP_BCAST_EXCLUDE_INGRESS_BIT;
    }
    XDP_BCAST_META[cpu].store(meta, Ordering::Relaxed);
}

/// Drain this CPU's staged broadcast ports into `out`, returning
/// `(count, exclude_ingress)`. `count` is `min(staged, out.len())`. Read once,
/// right after a [`Verdict::Broadcast`], on the same CPU.
#[must_use]
pub fn take_xdp_broadcast(out: &mut [u32]) -> (usize, bool) {
    let cpu = narf_lib::percpu::current_cpu();
    let meta = XDP_BCAST_META[cpu].swap(0, Ordering::Relaxed);
    let staged = (meta & 0xFFFF) as usize;
    let n = staged.min(out.len()).min(MAX_XDP_BROADCAST_PORTS);
    for (dst, slot) in out[..n].iter_mut().zip(&XDP_BCAST_PORTS[cpu]) {
        *dst = slot.load(Ordering::Relaxed);
    }
    (n, meta & XDP_BCAST_EXCLUDE_INGRESS_BIT != 0)
}

/// Attach `prog` to `iface` in the default mode (`dev_change_xdp_fd` with
/// no flags: native when the interface has an [`XdpDevice`], else generic),
/// replacing a program already in that mode.
///
/// # Errors
///
/// [`ClassifyError::CapRevoked`] if the capability is not live; otherwise
/// `dev_xdp_attach`'s refusal ([`ClassifyError::Attach`],
/// [`ClassifyError::Device`]).
pub fn install_xdp<M: CapType>(
    cap: &Cap<M, Grant>,
    iface: alloc::string::String,
    prog: alloc::boxed::Box<dyn XdpProgram>,
) -> Result<(), ClassifyError> {
    install_xdp_flags(cap, &iface, Arc::from(prog), None, 0)
}

/// `dev_change_xdp_fd(dev, extack, fd, expected_fd, flags)` with `prog` as
/// the new program and `expected` as `old_prog` (see
/// [`super::xdp_dev::dev_change_xdp_fd`]), after the capability checks.
pub fn install_xdp_flags<M: CapType>(
    cap: &Cap<M, Grant>,
    iface: &str,
    prog: Arc<dyn XdpProgram>,
    expected: Option<Arc<dyn XdpProgram>>,
    flags: u32,
) -> Result<(), ClassifyError> {
    require_attach_cap::<M>()?;
    cap.check_live().map_err(|_| ClassifyError::CapRevoked)?;
    dev_change_xdp_fd(iface, Some(prog), expected, flags)
}

/// Whether any mode holds a program on `iface` (`dev_xdp_prog_count`).
pub fn xdp_attached(iface: &str) -> bool {
    dev_xdp_prog_count(iface) != 0
}

/// Detach the program in `iface`'s default mode (`dev_change_xdp_fd` with
/// fd -1 and no flags). Returns whether one was removed.
pub fn remove_xdp<M: CapType>(cap: &Cap<M, Grant>, iface: &str) -> Result<bool, ClassifyError> {
    remove_xdp_flags(cap, iface, None, 0)
}

/// `dev_change_xdp_fd(dev, extack, -1, expected_fd, flags)`: detach the
/// program in the mode `flags` names. Returns whether one was removed.
pub fn remove_xdp_flags<M: CapType>(
    cap: &Cap<M, Grant>,
    iface: &str,
    expected: Option<Arc<dyn XdpProgram>>,
    flags: u32,
) -> Result<bool, ClassifyError> {
    require_attach_cap::<M>()?;
    cap.check_live().map_err(|_| ClassifyError::CapRevoked)?;
    let mode = dev_xdp_mode(iface, flags);
    let had = dev_xdp_prog(iface, mode).is_some();
    dev_change_xdp_fd(iface, None, expected, flags)?;
    Ok(had && dev_xdp_prog(iface, mode).is_none())
}

/// `bpf_xdp_link_attach` → `dev_xdp_attach_link` for BPF link `link_id`
/// (`flags`: the link's `XDP_FLAGS_*`, modes only), after the capability
/// checks.
pub fn install_xdp_link<M: CapType>(
    cap: &Cap<M, Grant>,
    iface: &str,
    link_id: u64,
    prog: Arc<dyn XdpProgram>,
    flags: u32,
) -> Result<(), ClassifyError> {
    require_attach_cap::<M>()?;
    cap.check_live().map_err(|_| ClassifyError::CapRevoked)?;
    dev_xdp_attach_link(iface, link_id, prog, flags)
}

/// `bpf_xdp_link_release` → `dev_xdp_detach_link`, after the capability
/// checks.
pub fn remove_xdp_link<M: CapType>(
    cap: &Cap<M, Grant>,
    iface: &str,
    link_id: u64,
    flags: u32,
) -> Result<(), ClassifyError> {
    require_attach_cap::<M>()?;
    cap.check_live().map_err(|_| ClassifyError::CapRevoked)?;
    dev_xdp_detach_link(iface, link_id, flags)
}

/// `bpf_xdp_link_update` for BPF link `link_id`, after the capability
/// checks.
pub fn update_xdp_link<M: CapType>(
    cap: &Cap<M, Grant>,
    iface: &str,
    link_id: u64,
    prog: Arc<dyn XdpProgram>,
) -> Result<(), ClassifyError> {
    require_attach_cap::<M>()?;
    cap.check_live().map_err(|_| ClassifyError::CapRevoked)?;
    super::xdp_dev::bpf_xdp_link_update(iface, link_id, prog)
}

/// (drops, aborts) attributed to XDP programs.
#[must_use]
pub fn xdp_stats() -> (u64, u64) {
    (
        XDP_DROPS.load(Ordering::Relaxed),
        XDP_ABORTS.load(Ordering::Relaxed),
    )
}

/// (retransmit requests, retransmit send failures) attributed to XDP programs.
/// The first counts `XDP_TX` + `XDP_REDIRECT` decisions; the second counts
/// those the caller could not actually send (unknown iface or driver `Err`).
#[must_use]
pub fn xdp_tx_stats() -> (u64, u64) {
    (
        XDP_TXS.load(Ordering::Relaxed),
        XDP_TX_DROPS.load(Ordering::Relaxed),
    )
}

/// Record that a retransmit verdict (`Transmit`/`Redirect`) could not be sent.
/// The `tcp_stack` RX path calls this after a failed `iface::send_on` so a
/// redirect to a down/absent device is visible as a drop rather than silent.
pub fn count_xdp_tx_drop() {
    XDP_TX_DROPS.fetch_add(1, Ordering::Relaxed);
}

/// Frames a program redirected into a cpumap, delivered to the local stack.
#[must_use]
pub fn xdp_cpu_redirects() -> u64 {
    XDP_CPU_REDIRECTS.load(Ordering::Relaxed)
}

/// Frames a program broadcast out a devmap's ports (`BPF_F_BROADCAST`).
#[must_use]
pub fn xdp_broadcasts() -> u64 {
    XDP_BROADCASTS.load(Ordering::Relaxed)
}

/// Run the interface's generic (`XDP_MODE_SKB`) program, if any — the
/// `dev->xdp_prog` `do_xdp_generic` runs. A native (`XDP_MODE_DRV`) program
/// is its driver's to run ([`bpf_prog_run_xdp`]), never the stack's.
///
/// The program runs with interrupts masked and no classifier lock held (the
/// slot hands out an `Arc`, the change `tracing::dispatch::fire` made), so a
/// program reaching back into this module cannot deadlock on it. Fuel bounds
/// a program's *work*, not its *time*: with interrupts masked, a frame can
/// spend up to `DEFAULT_FUEL` interpreted instructions with IRQs off — a
/// latency characteristic of attaching a program at all, recorded in
/// `bpf/specification/spec.md` §8.
///
/// On a device without a link-layer header the program has the packet alone
/// (`bpf_prog_run_generic_xdp`: `mac_len` is 0), and the length that this returns
/// has the header that the stack put before it.
pub fn run_xdp(iface: &str, frame: &mut [u8]) -> (XdpAction, usize) {
    // Fast path for the overwhelmingly common case: nothing attached. Without
    // this, every RX frame paid an IRQ-save, a `lock cmpxchg`, and a linear
    // `String == &str` scan before the existing daemon and flow-table locks.
    let Some(prog) = super::xdp_dev::generic_prog(iface) else {
        return (XdpAction::Pass, frame.len());
    };
    // The program runs with IRQs masked (the per-CPU redirect / staging slots
    // in `narf-bpf` rely on it) but with no classifier lock held: the slot
    // hands out an `Arc`, so a program reaching back into this module cannot
    // deadlock on it.
    let header = super::xdp_dev::own_header(iface, frame);
    let packet = &mut frame[header..];
    let (action, len) = narf_lib::sync::without_interrupts(|| prog.run(iface, packet));
    count_action(action);
    // A resizing program can only deliver up to the caller frame's length; the
    // run path already bounds the copy-back, so this is belt to that brace.
    (action, header + len.min(packet.len()))
}

/// `bpf_prog_run_xdp(prog, xdp)` for a native driver's `xdp_buff`
/// ([`XdpProgram::run_buff`]) with IRQs masked, counted like [`run_xdp`].
pub fn bpf_prog_run_xdp(
    prog: &Arc<dyn XdpProgram>,
    iface: &str,
    xdp: &mut XdpBuff<'_>,
) -> XdpAction {
    let action = narf_lib::sync::without_interrupts(|| prog.run_buff(iface, xdp));
    count_action(action);
    action
}

/// `bpf_prog_run_xdp(prog, xdp)` for a native driver whose receive buffer
/// has no XDP headroom: the program runs over the frame slice
/// ([`XdpProgram::run`], where a resizing program gets the staging buffer's
/// headroom and tailroom) with IRQs masked, counted like [`run_xdp`]. The
/// packet is `frame[..len]` afterwards.
pub fn bpf_prog_run_xdp_slice(
    prog: &Arc<dyn XdpProgram>,
    iface: &str,
    frame: &mut [u8],
) -> (XdpAction, usize) {
    let (action, len) = narf_lib::sync::without_interrupts(|| prog.run(iface, frame));
    count_action(action);
    (action, len.min(frame.len()))
}

/// [`bpf_prog_run_xdp_slice`] with the driver's `xdp_metadata_ops` answers for
/// the frame ([`XdpProgram::run_meta`]), for a device-bound program's
/// `bpf_xdp_metadata_rx_*` kfuncs.
pub fn bpf_prog_run_xdp_slice_meta(
    prog: &Arc<dyn XdpProgram>,
    iface: &str,
    frame: &mut [u8],
    meta: &super::xdp_buff::XdpRxMeta,
) -> (XdpAction, usize) {
    let (action, len) = narf_lib::sync::without_interrupts(|| prog.run_meta(iface, frame, meta));
    count_action(action);
    (action, len.min(frame.len()))
}

fn count_action(action: XdpAction) {
    match action {
        XdpAction::Drop => {
            XDP_DROPS.fetch_add(1, Ordering::Relaxed);
        }
        XdpAction::Aborted => {
            XDP_ABORTS.fetch_add(1, Ordering::Relaxed);
        }
        XdpAction::Tx | XdpAction::Redirect { .. } | XdpAction::RedirectXsk { .. } => {
            XDP_TXS.fetch_add(1, Ordering::Relaxed);
        }
        XdpAction::RedirectCpu { .. } => {
            XDP_CPU_REDIRECTS.fetch_add(1, Ordering::Relaxed);
        }
        XdpAction::Broadcast => {
            XDP_BROADCASTS.fetch_add(1, Ordering::Relaxed);
        }
        XdpAction::Pass => {}
    }
}

/// Classify an inbound L2 frame originating from `iface_name`.
///
/// Returns the verdict and the effective packet length after any XDP program
/// ran: an attached program may resize the frame (`bpf_xdp_adjust_head`/`_tail`),
/// so the live packet is `frame[..len]`, which is what every path below — the
/// daemon/flow bypass, and the caller's `Pass`/`Transmit`/`Redirect` handling —
/// must use. On a `Consumed` verdict the frame is already staged into UMEM +
/// posted to the RX ring of the chosen socket. `len` never exceeds `frame.len()`.
pub fn classify(iface_name: &str, frame: &mut [u8]) -> (Verdict, usize) {
    classify_on(0, iface_name, frame, None)
}

/// [`classify`] for a frame whose RX queue the driver recorded
/// (`skb_record_rx_queue`): a socket bound to another queue of the
/// interface does not take it (`xsk_rcv_check`: `xs->queue_id !=
/// xdp->rxq->queue_index`). `None` (queue not recorded) matches any queue.
/// `net_ns_id` is the namespace of the device the frame arrived on: a flow
/// claim takes frames of the namespace its socket is bound in only.
pub fn classify_on(
    net_ns_id: u64,
    iface_name: &str,
    frame: &mut [u8],
    queue: Option<u16>,
) -> (Verdict, usize) {
    // An XDP program runs first — ahead of the daemon claim and the flow
    // table, mirroring Linux, where XDP sits in front of everything in
    // `netif_receive_skb_core`. It takes the frame `&mut` (in-place header
    // rewrite and/or resize); once it returns, every path below re-borrows
    // immutably over the resulting `frame[..len]` window and so sees the
    // possibly-modified, possibly-resized bytes.
    let len = match run_xdp(iface_name, &mut *frame) {
        (XdpAction::Drop | XdpAction::Aborted, _) => return (Verdict::Dropped, 0),
        // Retransmit verdicts return to the caller unconsumed by the bypass
        // table: the caller sends the frame after the program returned, so
        // no transmit happens with IRQs masked. The frame does NOT continue to
        // the daemon/flow table or the kernel stack.
        (XdpAction::Tx, len) => return (Verdict::Transmit, len),
        (XdpAction::Redirect { ifindex }, len) => return (Verdict::Redirect { ifindex }, len),
        // A devmap broadcast fans out to a set of NICs after the lock releases,
        // the same deferral `Transmit`/`Redirect` use; the ports are already
        // staged for the caller to drain.
        (XdpAction::Broadcast, len) => return (Verdict::Broadcast, len),
        // xdp_do_generic_redirect → __xsk_map_redirect → xsk_generic_rcv: the
        // skb is copied into the socket's UMEM; a refusal is a drop.
        (XdpAction::RedirectXsk { id }, len) => {
            let q = queue.map_or(0, u32::from);
            let header = super::xdp_dev::own_header(iface_name, &frame[..len]);
            let data = &frame[header..len];
            return match super::xsk::xsk_generic_rcv(id, net_ns_id, iface_name, q, data) {
                Ok(()) => (Verdict::Consumed, len),
                Err(_) => {
                    count_xdp_tx_drop();
                    (Verdict::Dropped, 0)
                }
            };
        }
        // A cpumap redirect delivers to the local stack — the running CPU is the
        // only RX-processing context — so it continues down this function exactly
        // as `Pass` does, over the possibly-resized `frame[..len]`.
        (XdpAction::Pass | XdpAction::RedirectCpu { .. }, len) => len,
    };
    (
        classify_after_xdp_on(net_ns_id, iface_name, &frame[..len], queue),
        len,
    )
}
/// Software claims after a native driver has already executed XDP.
pub fn classify_after_xdp(iface_name: &str, packet: &[u8]) -> Verdict {
    classify_after_xdp_on(0, iface_name, packet, None)
}

/// [`classify_after_xdp`] with the device's namespace and the recorded RX
/// queue (see [`classify_on`]).
pub fn classify_after_xdp_on(
    net_ns_id: u64,
    iface_name: &str,
    packet: &[u8],
    queue: Option<u16>,
) -> Verdict {
    // Whole-NIC daemon attach — pure forward, no L3 parse needed.
    if let Some(sock) = daemon_socket(iface_name) {
        return stage_into_socket(&sock, packet);
    }

    // Per-flow path: extract 5-tuple. Only IPv4 today — IPv6 5-tuple
    // matching slots in here when the bypass surface grows v6.
    let key = match extract_flow_key(packet) {
        Some(k) => k,
        None => return Verdict::PassThrough,
    };

    let candidate = {
        let g = CLAIMS.lock();
        // Table is pre-sorted most-specific-first; first match wins.
        g.iter()
            .find(|c| {
                let bound = c.socket.bound_iface();
                let queue_ok =
                    bound.is_none() || queue.is_none_or(|q| c.socket.queue_id() == u32::from(q));
                bound.is_none_or(|n| n == iface_name && c.socket.net_ns_id() == net_ns_id)
                    && queue_ok
                    && c.key.matches(&key)
            })
            .map(|c| c.socket.clone())
    };
    match candidate {
        Some(sock) => stage_into_socket(&sock, packet),
        None => Verdict::PassThrough,
    }
}

/// Extract the 5-tuple from an Ethernet+IPv4+UDP/TCP frame. Returns
/// `None` for non-IPv4 traffic (let the kernel handle ARP /
/// ethertypes the bypass doesn't claim).
fn extract_flow_key(frame: &[u8]) -> Option<FlowKey> {
    use crate::pkt::{parse_eth_header, parse_ipv4, ETHERTYPE_IPV4, IP_PROTO_TCP, IP_PROTO_UDP};
    let (eth, body) = parse_eth_header(frame)?;
    if eth.ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let (ip, l4) = parse_ipv4(body)?;
    // A non-first fragment carries no L4 header: the bytes after its IP
    // header are the middle of the datagram. Reading "ports" there let a
    // crafted payload steer a fragment into another application's bypass
    // socket, so such a fragment is keyed with zero ports (RFC 791).
    let later_fragment = u16::from_be_bytes([body[6], body[7]]) & 0x1FFF != 0;
    let (src_port, dst_port) = if later_fragment {
        (0, 0)
    } else if ip.protocol == IP_PROTO_TCP || ip.protocol == IP_PROTO_UDP {
        if l4.len() < 4 {
            (0, 0)
        } else {
            (
                u16::from_be_bytes([l4[0], l4[1]]),
                u16::from_be_bytes([l4[2], l4[3]]),
            )
        }
    } else {
        (0, 0)
    };
    Some(FlowKey {
        src_ip: ip.src_ip,
        src_port,
        dst_ip: ip.dst_ip,
        dst_port,
        proto: ip.protocol,
    })
}

/// Common path: pop a FILL slot, copy the frame bytes into the
/// UMEM-backed buffer, push the slot onto the socket's RX ring.
/// Drops the frame if FILL is empty or UMEM access fails.
fn stage_into_socket(socket: &Arc<XdpSocket>, frame: &[u8]) -> Verdict {
    let umem = socket.umem();
    let slot = match socket.pop_fill() {
        Some(s) => s,
        None => return Verdict::Dropped,
    };
    if !umem.frame_in_bounds(slot.frame_idx) {
        return Verdict::Dropped;
    }
    let frame_size = umem.frame_size() as usize;
    if frame.len() > frame_size {
        // Frame larger than a UMEM chunk. Linux drops in this case
        // unless XDP_USE_NEED_WAKEUP/zero-copy multi-chunk is on; we
        // mirror.
        return Verdict::Dropped;
    }
    if !write_into_umem(umem, slot.frame_idx, frame) {
        return Verdict::Dropped;
    }
    let out = UmemSlot {
        frame_idx: slot.frame_idx,
        len: frame.len() as u32,
    };
    match socket.push_rx(out) {
        Ok(()) => Verdict::Consumed,
        Err(_) => Verdict::Dropped,
    }
}

/// Write `frame` bytes into UMEM at `frame_idx`. Uses
/// `frame_bytes_mut` indirectly by cloning the Arc's internals; in
/// practice the UMEM's backing `DmaBuffer` is page-pinned and the
/// kernel mapping is identity so we can write directly.
fn write_into_umem(umem: &Arc<Umem>, frame_idx: u32, frame: &[u8]) -> bool {
    let Ok(mut lease) = umem.lease(frame_idx) else {
        return false;
    };
    if frame.len() > lease.capacity() as usize {
        return false;
    }
    // SAFETY: this software path exclusively owns the frame's lease, and
    // the checked CPU copy finishes before that ownership is published.
    unsafe { lease.bytes_mut(frame.len()) }.copy_from_slice(frame);
    true
}

/// Test-only reset hook. Wipes the entire classifier state.
#[doc(hidden)]
pub fn __reset_for_test() {
    CLAIMS.lock().clear();
    DAEMON_CLAIMS.lock().clear();
    POLL_MODE.lock().clear();
    CLAIM_SEQ.store(0, Ordering::Relaxed);
}

/// Number of installed per-flow claims. For tests + `proc-style`
/// diagnostics.
pub fn flow_count() -> usize {
    CLAIMS.lock().len()
}

/// Number of installed whole-NIC daemon claims.
pub fn daemon_count() -> usize {
    DAEMON_CLAIMS.lock().len()
}
