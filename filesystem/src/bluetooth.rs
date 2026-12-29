// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Cross-crate broker for the Bluetooth management (mgmt) handler.
//!
//! `narf-bluetooth` owns the mgmt (`HCI_CHANNEL_CONTROL`) protocol logic, but
//! it cannot be a dependency of the userspace socket layer (that would cycle
//! through `narf-audio`). This crate sits below both, so — like the uevent
//! wake hook — `narf-bluetooth` installs its handler here at boot and the
//! socket layer calls it through a function pointer.

use core::sync::atomic::{AtomicUsize, Ordering};

extern crate alloc;
use alloc::vec::Vec;

use crate::FsError;

/// A mgmt socket, by the number that the socket layer has for it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct MgmtSocket(pub u64);

impl MgmtSocket {
    /// No socket: the change came from this side or from another interface.
    pub const NONE: Self = Self(0);
}

/// The mgmt sockets that a published frame is for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MgmtAudience {
    /// All but this one, which has asked for the change and is answered with
    /// the end of its command (`skip_sk` of Linux `mgmt_event`).
    AllBut(MgmtSocket),
    /// This one alone: the end of a command of its.
    Only(MgmtSocket),
    /// Those but this one that have read the local out of band data before
    /// (Linux `HCI_MGMT_OOB_DATA_EVENTS`).
    OobReadersBut(MgmtSocket),
}

/// Handler shape: one mgmt command frame, whether the socket it came from is
/// trusted (`HCI_SOCK_TRUSTED`) and which that is in; zero or more reply
/// frames out, or what the write() of the command fails with.
pub type MgmtHandler = fn(&[u8], bool, MgmtSocket) -> Result<Vec<Vec<u8>>, FsError>;

// Stored as `MgmtHandler as usize`; 0 means "not installed".
static MGMT_HANDLER: AtomicUsize = AtomicUsize::new(0);

/// Install the mgmt command handler (`narf_bluetooth::mgmt::handle_from`). Called
/// once during Bluetooth bring-up. Returns the one that was there, so that a
/// test can put it back.
pub fn install_mgmt_handler(f: MgmtHandler) -> Option<MgmtHandler> {
    let previous = MGMT_HANDLER.swap(f as usize, Ordering::AcqRel);
    // SAFETY: only ever stored as `MgmtHandler as usize`.
    (previous != 0).then(|| unsafe { core::mem::transmute::<usize, MgmtHandler>(previous) })
}

/// Dispatch a mgmt command frame to the installed handler, returning its
/// reply frames. `trusted` says whether the socket was bound with
/// `CAP_NET_ADMIN`; the handler answers any other one with the read-only
/// commands alone. `from` is that socket: it gets no event for what it changes
/// itself, and the late end of its command. No replies if no Bluetooth stack
/// has registered a handler. An error is what the write() of the command fails
/// with.
pub fn mgmt_handle(
    command: &[u8],
    trusted: bool,
    from: MgmtSocket,
) -> Result<Vec<Vec<u8>>, FsError> {
    let h = MGMT_HANDLER.load(Ordering::Acquire);
    if h == 0 {
        return Ok(Vec::new());
    }
    // SAFETY: only ever stored as `MgmtHandler as usize` by install_mgmt_handler.
    let f: MgmtHandler = unsafe { core::mem::transmute::<usize, MgmtHandler>(h) };
    f(command, trusted, from)
}

/// Raw/user HCI channel hooks: send a type-prefixed HCI packet to a
/// controller, and drain the next HCI event from it.
pub type HciSendHandler = fn(dev: u16, packet: &[u8]) -> bool;
pub type HciDrainHandler = fn(dev: u16) -> Option<Vec<u8>>;

static HCI_SEND: AtomicUsize = AtomicUsize::new(0);
static HCI_DRAIN: AtomicUsize = AtomicUsize::new(0);

/// Install the raw-HCI send/drain handlers (narf_bluetooth::hci_sock).
pub fn install_hci_handlers(send: HciSendHandler, drain: HciDrainHandler) {
    HCI_SEND.store(send as usize, Ordering::Release);
    HCI_DRAIN.store(drain as usize, Ordering::Release);
}

/// Forward a type-prefixed HCI packet to controller `dev`. Returns false if
/// no handler is installed or the stack rejected it.
pub fn hci_send(dev: u16, packet: &[u8]) -> bool {
    let h = HCI_SEND.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `HciSendHandler as usize`.
    let f: HciSendHandler = unsafe { core::mem::transmute::<usize, HciSendHandler>(h) };
    f(dev, packet)
}

/// Drain the next HCI event packet from controller `dev`, or `None`.
pub fn hci_drain(dev: u16) -> Option<Vec<u8>> {
    let h = HCI_DRAIN.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `HciDrainHandler as usize`.
    let f: HciDrainHandler = unsafe { core::mem::transmute::<usize, HciDrainHandler>(h) };
    f(dev)
}

// Legacy HCI ioctl providers (HCIGETDEVLIST / HCIGETDEVINFO / HCIDEVUP/DOWN).
pub type HciDevCountHandler = fn() -> usize;
pub type HciDevInfoHandler = fn(dev: u16) -> Option<Vec<u8>>;
pub type HciDevPowerHandler = fn(dev: u16, on: bool) -> bool;

static HCI_DEV_COUNT: AtomicUsize = AtomicUsize::new(0);
static HCI_DEV_INFO: AtomicUsize = AtomicUsize::new(0);
static HCI_DEV_POWER: AtomicUsize = AtomicUsize::new(0);

/// Install the legacy-ioctl providers (narf_bluetooth::hci_sock).
pub fn install_hci_ioctl_handlers(
    count: HciDevCountHandler,
    info: HciDevInfoHandler,
    power: HciDevPowerHandler,
) {
    HCI_DEV_COUNT.store(count as usize, Ordering::Release);
    HCI_DEV_INFO.store(info as usize, Ordering::Release);
    HCI_DEV_POWER.store(power as usize, Ordering::Release);
}

/// Registered controller count (0 if no stack installed).
pub fn hci_dev_count() -> usize {
    let h = HCI_DEV_COUNT.load(Ordering::Acquire);
    if h == 0 {
        return 0;
    }
    // SAFETY: only ever stored as `HciDevCountHandler as usize`.
    let f: HciDevCountHandler = unsafe { core::mem::transmute::<usize, HciDevCountHandler>(h) };
    f()
}

/// Packed `struct hci_dev_info` bytes for controller `dev`, or `None`.
pub fn hci_dev_info(dev: u16) -> Option<Vec<u8>> {
    let h = HCI_DEV_INFO.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `HciDevInfoHandler as usize`.
    let f: HciDevInfoHandler = unsafe { core::mem::transmute::<usize, HciDevInfoHandler>(h) };
    f(dev)
}

/// HCISETLINKMODE: the `HCI_LM_*` bits for a controller, or why it does not
/// take them.
pub type HciLinkModeHandler = fn(dev: u16, mode: u32) -> Result<(), FsError>;
static HCI_LINK_MODE: AtomicUsize = AtomicUsize::new(0);

/// Install the HCISETLINKMODE provider (narf_bluetooth::hci_sock).
pub fn install_hci_link_mode_handler(set: HciLinkModeHandler) {
    HCI_LINK_MODE.store(set as usize, Ordering::Release);
}

/// Set the link mode of controller `dev`. No device without a stack.
pub fn hci_set_link_mode(dev: u16, mode: u32) -> Result<(), FsError> {
    let h = HCI_LINK_MODE.load(Ordering::Acquire);
    if h == 0 {
        return Err(FsError::NoDevice);
    }
    // SAFETY: only ever stored as `HciLinkModeHandler as usize`.
    let f: HciLinkModeHandler = unsafe { core::mem::transmute::<usize, HciLinkModeHandler>(h) };
    f(dev, mode)
}

/// HCI_CHANNEL_USER: `socket` takes controller `dev` for itself with `true`,
/// and gives it back with `false`. An error is the positive errno that its
/// bind() fails with.
pub type HciUserChannelHandler = fn(dev: u16, socket: MgmtSocket, take: bool) -> Result<(), i64>;
static HCI_USER_CHANNEL: AtomicUsize = AtomicUsize::new(0);

/// Install the HCI_CHANNEL_USER provider (narf_bluetooth::user_channel).
pub fn install_hci_user_channel_handler(switch: HciUserChannelHandler) {
    HCI_USER_CHANNEL.store(switch as usize, Ordering::Release);
}

/// Have `socket` take controller `dev` for itself, or give it back. No device
/// without a stack.
pub fn hci_user_channel(dev: u16, socket: MgmtSocket, take: bool) -> Result<(), i64> {
    let h = HCI_USER_CHANNEL.load(Ordering::Acquire);
    if h == 0 {
        return Err(narf_lib::errno::ENODEV);
    }
    // SAFETY: only ever stored as `HciUserChannelHandler as usize`.
    let f: HciUserChannelHandler =
        unsafe { core::mem::transmute::<usize, HciUserChannelHandler>(h) };
    f(dev, socket, take)
}

/// HCI_CHANNEL_MONITOR bind-time replay provider (per-controller NEW_INDEX).
pub type HciMonitorReplayHandler = fn() -> Vec<Vec<u8>>;
static HCI_MONITOR_REPLAY: AtomicUsize = AtomicUsize::new(0);

/// Install the monitor-replay provider (narf_bluetooth::hci_sock::monitor_replay).
pub fn install_hci_monitor_replay(replay: HciMonitorReplayHandler) {
    HCI_MONITOR_REPLAY.store(replay as usize, Ordering::Release);
}

/// The monitor replay packets to deliver when a socket binds HCI_CHANNEL_MONITOR.
pub fn hci_monitor_replay() -> Vec<Vec<u8>> {
    let h = HCI_MONITOR_REPLAY.load(Ordering::Acquire);
    if h == 0 {
        return Vec::new();
    }
    // SAFETY: only ever stored as `HciMonitorReplayHandler as usize`.
    let f: HciMonitorReplayHandler =
        unsafe { core::mem::transmute::<usize, HciMonitorReplayHandler>(h) };
    f()
}

/// Power controller `dev` on/off; false for an unknown index/no stack.
pub fn hci_dev_power(dev: u16, on: bool) -> bool {
    let h = HCI_DEV_POWER.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `HciDevPowerHandler as usize`.
    let f: HciDevPowerHandler = unsafe { core::mem::transmute::<usize, HciDevPowerHandler>(h) };
    f(dev, on)
}

/// Asynchronous mgmt event sink. The native stack calls `publish_mgmt_event`
/// (e.g. on controller registration or a settings change); the socket layer
/// installs a sink that fans the event out to subscribed mgmt sockets.
pub type MgmtEventSink = fn(&[u8], MgmtAudience);
static MGMT_EVENT_SINK: AtomicUsize = AtomicUsize::new(0);

/// Install the mgmt-event fan-out (the socket layer's broadcaster), returning
/// the previously installed one so a test can restore it afterward.
pub fn install_mgmt_event_sink(sink: MgmtEventSink) -> Option<MgmtEventSink> {
    let prev = MGMT_EVENT_SINK.swap(sink as usize, Ordering::AcqRel);
    if prev == 0 {
        None
    } else {
        // SAFETY: only ever stored as `MgmtEventSink as usize`.
        Some(unsafe { core::mem::transmute::<usize, MgmtEventSink>(prev) })
    }
}

/// Whether the mgmt event `opcode` goes to untrusted sockets too: Linux
/// `mgmt_untrusted_events` (net/bluetooth/mgmt.c), which tell that an adapter
/// or its settings, class or name changed. Every other event names remote
/// devices or carries keys, and goes to trusted sockets only.
pub fn mgmt_event_untrusted(opcode: u16) -> bool {
    matches!(
        opcode,
        // INDEX_ADDED, INDEX_REMOVED, NEW_SETTINGS, CLASS_OF_DEV_CHANGED,
        // LOCAL_NAME_CHANGED.
        0x0004..=0x0008
            // UNCONF_INDEX_ADDED/REMOVED, NEW_CONFIG_OPTIONS,
            // EXT_INDEX_ADDED/REMOVED.
            | 0x001d..=0x0021
            // EXT_INFO_CHANGED, EXP_FEATURE_CHANGED.
            | 0x0025
            | 0x0027
    )
}

/// Which sockets the mgmt event `opcode` is for by what they know: those that
/// have used READ_EXT_INFO get EXT_INFO_CHANGED (`Some(true)`), and only the
/// others CLASS_OF_DEV_CHANGED and LOCAL_NAME_CHANGED (`Some(false)`). `None`
/// for all other events (Linux `HCI_MGMT_EXT_INFO_EVENTS`,
/// `HCI_MGMT_DEV_CLASS_EVENTS`, `HCI_MGMT_LOCAL_NAME_EVENTS`).
pub fn mgmt_event_for_ext_info(opcode: u16) -> Option<bool> {
    match opcode {
        0x0025 => Some(true),
        0x0007 | 0x0008 => Some(false),
        _ => None,
    }
}

/// Deliver an already-framed mgmt event to every subscribed mgmt socket.
/// A no-op until the socket layer has installed its sink.
pub fn publish_mgmt_event(event: &[u8]) {
    publish_mgmt_frame(event, MgmtAudience::AllBut(MgmtSocket::NONE));
}

/// [`publish_mgmt_event`] for the sockets of `audience`.
pub fn publish_mgmt_frame(event: &[u8], audience: MgmtAudience) {
    let h = MGMT_EVENT_SINK.load(Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: only ever stored as `MgmtEventSink as usize`.
    let f: MgmtEventSink = unsafe { core::mem::transmute::<usize, MgmtEventSink>(h) };
    // Each socket keeps a copy for its reader, whoever publishes.
    narf_lib::sync::with_shared_alloc(|| f(event, audience));
}

// ── L2CAP / RFCOMM channel-socket bridge (issue #814) ───────────────
//
// The socket layer (narf-userspace) cannot depend on narf-bluetooth
// (that would cycle through narf-audio), so the channel operations
// the pump owns are exposed here as fn pointers installed by
// narf-bluetooth at bring-up, in the same shape as the mgmt/HCI
// handlers above. Every forward returns the "no stack" value when
// nothing is installed, so a socket op on a stack-less boot fails
// closed instead of touching an absent pump.

/// Link security levels of a Bluetooth socket (Linux `BT_SECURITY_*`,
/// `struct bt_security.level`). SDP asks for nothing and is not for
/// sockets; LOW is a socket's default.
pub const BT_SECURITY_SDP: u8 = 0;
/// Encrypted wherever the link type offers it (every BR/EDR link).
pub const BT_SECURITY_LOW: u8 = 1;
/// Encrypted, with a key from any pairing.
pub const BT_SECURITY_MEDIUM: u8 = 2;
/// Encrypted, with a key from a pairing protected against a middleman.
pub const BT_SECURITY_HIGH: u8 = 3;
/// HIGH, with P-256 and AES-CCM and a full-length key.
pub const BT_SECURITY_FIPS: u8 = 4;

/// One listening L2CAP or RFCOMM socket, as the pump serves it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BtListener {
    /// LE or BR/EDR PSM, or the RFCOMM server channel when `rfcomm`.
    pub psm: u16,
    pub le: bool,
    pub rfcomm: bool,
    /// Weakest `BT_SECURITY_*` level a link may have to open a channel.
    pub sec_level: u8,
    /// `listen(2)` backlog: channels that may wait for `accept`.
    pub backlog: u32,
    /// This side is to be the central of links that come in
    /// (`L2CAP_LM_MASTER`, `RFCOMM_LM_MASTER`).
    pub central: bool,
    /// The socket is bound to the address of its controller, not to any.
    pub exact: bool,
}

/// What a socket may want to know of its channel and the link under it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BtLinkState {
    /// `BT_SECURITY_*` level the link has (Linux `hcon->sec_level`).
    /// Asked for a socket's channel, that channel's (`chan->sec_level`):
    /// what the socket asked for last, or what the link has got since.
    pub sec_level: u8,
    /// Encryption key length in bytes, 0 while the link is not
    /// encrypted (Linux `hcon->enc_key_size`).
    pub key_size: u8,
}

/// What a poll of a connected L2CAP or RFCOMM socket finds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BtChannelReady {
    /// Received data waits to be read.
    pub readable: bool,
    /// Less than half of the send buffer is in use (Linux
    /// `sock_writeable`).
    pub writable: bool,
}

/// A Bluetooth socket's `SO_SNDBUF` and `SO_RCVBUF`, as `getsockopt`
/// reports them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BtBuffers {
    pub snd: usize,
    pub rcv: usize,
}

/// Both buffers of a new RFCOMM socket, in bytes: Linux's
/// `RFCOMM_MAX_CREDITS * RFCOMM_DEFAULT_MTU * 10`.
pub const RFCOMM_SOCKET_BUFFER: usize = 40 * 127 * 10;

/// Outcome of registering a PSM for a listening L2CAP socket, or a
/// server channel for a listening RFCOMM socket.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BtRegisterStatus {
    /// The PSM is now served by the generic staging server.
    Registered,
    /// An in-kernel service (SDP/RFCOMM) or another listener already
    /// owns this PSM.
    InUse,
    /// No pump exists for this controller index.
    NoPump,
}

/// Errors sending on an L2CAP/RFCOMM channel.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BtSendError {
    /// No pump exists for this controller index.
    NoPump,
    /// A pump step currently owns the core, or the link's transmit
    /// queue is full; retry after the next channel event.
    Busy,
    /// No such open channel (closed by the peer, or never opened).
    NoChannel,
    /// LE CoC peer-credit budget exhausted; retry after the peer
    /// grants Flow Control Credit.
    NoCredits,
    /// SDU larger than the peer's MTU (LE CoC).
    TooBig,
    /// The transport cannot carry this packet — e.g. SCO over a USB
    /// controller that offers no isochronous endpoints, or a SCO
    /// packet larger than the selected isoch alternate's budget.
    /// Fail-closed: callers must not fall back to another endpoint
    /// (in particular, never to bulk-OUT).
    Unsupported,
    /// Channel belongs to an in-kernel service (SDP/RFCOMM), not a
    /// socket — use the service path, not `send`.
    WrongService,
}

/// One pending channel, as claimed by `accept`: ACL handle, our local
/// CID, the peer's CID, and the peer address (`[type, bdaddr...]`).
pub type BtPendingChannel = (u16, u16, u16, [u8; 7]);
/// One pending RFCOMM DLC, as claimed by `accept`: ACL handle, our
/// local CID, the peer's CID, the DLCI, and the peer address.
pub type BtPendingRfcomm = (u16, u16, u16, u8, [u8; 7]);

pub type BtRegisterPsmHandler = fn(dev: u16, listener: BtListener) -> BtRegisterStatus;
pub type BtUnregisterPsmHandler = fn(dev: u16, listener: BtListener);
pub type BtTakePendingChannelHandler = fn(dev: u16, psm: u16, le: bool) -> Option<BtPendingChannel>;
pub type BtPendingChannelHandler = fn(dev: u16, psm: u16, le: bool) -> bool;
pub type BtSendChannelHandler =
    fn(dev: u16, handle: u16, cid: u16, payload: &[u8]) -> Result<usize, BtSendError>;
pub type BtDrainChannelHandler = fn(dev: u16, handle: u16, cid: u16) -> Option<Vec<Vec<u8>>>;
pub type BtDisconnectChannelHandler = fn(dev: u16, handle: u16, cid: u16) -> bool;
pub type BtTakePendingRfcommHandler = fn(dev: u16, channel: u8) -> Option<BtPendingRfcomm>;
pub type BtPendingRfcommHandler = fn(dev: u16, channel: u8) -> bool;
pub type BtSendRfcommHandler =
    fn(dev: u16, handle: u16, cid: u16, dlci: u8, payload: &[u8]) -> Result<usize, BtSendError>;
pub type BtDrainRfcommHandler =
    fn(dev: u16, handle: u16, cid: u16, dlci: u8) -> Option<Vec<Vec<u8>>>;
pub type BtCloseRfcommHandler = fn(dev: u16, handle: u16, cid: u16, dlci: u8) -> bool;
pub type BtChannelReadyHandler =
    fn(dev: u16, handle: u16, cid: u16, dlci: u8) -> Option<BtChannelReady>;
pub type BtSetBuffersHandler = fn(dev: u16, handle: u16, cid: u16, dlci: u8, buffers: BtBuffers);

static BT_REGISTER_PSM: AtomicUsize = AtomicUsize::new(0);
static BT_UNREGISTER_PSM: AtomicUsize = AtomicUsize::new(0);
static BT_TAKE_PENDING_CHANNEL: AtomicUsize = AtomicUsize::new(0);
static BT_PENDING_CHANNEL: AtomicUsize = AtomicUsize::new(0);
static BT_SEND_CHANNEL: AtomicUsize = AtomicUsize::new(0);
static BT_DRAIN_CHANNEL: AtomicUsize = AtomicUsize::new(0);
static BT_DISCONNECT_CHANNEL: AtomicUsize = AtomicUsize::new(0);
static BT_TAKE_PENDING_RFCOMM: AtomicUsize = AtomicUsize::new(0);
static BT_PENDING_RFCOMM: AtomicUsize = AtomicUsize::new(0);
static BT_SEND_RFCOMM: AtomicUsize = AtomicUsize::new(0);
static BT_DRAIN_RFCOMM: AtomicUsize = AtomicUsize::new(0);
static BT_CLOSE_RFCOMM: AtomicUsize = AtomicUsize::new(0);
static BT_CHANNEL_READY: AtomicUsize = AtomicUsize::new(0);
static BT_SET_BUFFERS: AtomicUsize = AtomicUsize::new(0);

/// Install the L2CAP channel handlers (narf_bluetooth::pump).
/// Each handler type is distinct, so a swapped argument is a
/// compile error, not a silent misroute.
pub fn install_bt_l2cap_handlers(
    register: BtRegisterPsmHandler,
    unregister: BtUnregisterPsmHandler,
    take_pending: BtTakePendingChannelHandler,
    pending: BtPendingChannelHandler,
    send: BtSendChannelHandler,
    drain: BtDrainChannelHandler,
    disconnect: BtDisconnectChannelHandler,
) {
    BT_REGISTER_PSM.store(register as usize, Ordering::Release);
    BT_UNREGISTER_PSM.store(unregister as usize, Ordering::Release);
    BT_TAKE_PENDING_CHANNEL.store(take_pending as usize, Ordering::Release);
    BT_PENDING_CHANNEL.store(pending as usize, Ordering::Release);
    BT_SEND_CHANNEL.store(send as usize, Ordering::Release);
    BT_DRAIN_CHANNEL.store(drain as usize, Ordering::Release);
    BT_DISCONNECT_CHANNEL.store(disconnect as usize, Ordering::Release);
}

/// Install the RFCOMM channel handlers (narf_bluetooth::pump).
pub fn install_bt_rfcomm_handlers(
    take_pending: BtTakePendingRfcommHandler,
    pending: BtPendingRfcommHandler,
    send: BtSendRfcommHandler,
    drain: BtDrainRfcommHandler,
    close: BtCloseRfcommHandler,
) {
    BT_TAKE_PENDING_RFCOMM.store(take_pending as usize, Ordering::Release);
    BT_PENDING_RFCOMM.store(pending as usize, Ordering::Release);
    BT_SEND_RFCOMM.store(send as usize, Ordering::Release);
    BT_DRAIN_RFCOMM.store(drain as usize, Ordering::Release);
    BT_CLOSE_RFCOMM.store(close as usize, Ordering::Release);
}

/// Install what L2CAP and RFCOMM channels have in common
/// (narf_bluetooth::pump): what a poll asks, and the buffer sizes, which
/// SCO links take too.
pub fn install_bt_channel_handlers(ready: BtChannelReadyHandler, set_buffers: BtSetBuffersHandler) {
    BT_CHANNEL_READY.store(ready as usize, Ordering::Release);
    BT_SET_BUFFERS.store(set_buffers as usize, Ordering::Release);
}

// ── L2CAP / RFCOMM outbound-connect bridge (issue #1532) ───────────
//
// The socket layer's `connect()` reaches the pump's outbound
// channel-open client through these handlers, installed by
// narf-bluetooth at bring-up like the server-side handlers above.
// `psm` is the LE/BR-EDR PSM for L2CAP, or the RFCOMM server
// channel (1..=30) when `rfcomm` is true; `le` is false for
// RFCOMM. `peer` is `[address type, bdaddr...]` (type 0 BR/EDR,
// 1 LE public, 2 LE random).

/// Outcome of one outbound-open poll. `connect` is start-or-poll:
/// the first call starts the open (ACL establishment when needed,
/// then the channel-open exchange) and reports `Pending`; later
/// calls report the live state. `Open` consumes the completed
/// record — a second poll after `Open` finds nothing pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtConnectStatus {
    /// The open is in flight (ACL establishment and/or the
    /// channel-open exchange awaiting the peer's answer).
    Pending,
    /// L2CAP channel open: (ACL handle, local CID, peer CID, peer
    /// address).
    Open(BtPendingChannel),
    /// RFCOMM DLC open: (ACL handle, local CID, peer CID, DLCI,
    /// peer address).
    OpenRfcomm(BtPendingRfcomm),
    /// The peer refused the channel open; the value is the L2CAP
    /// result code (BR/EDR §4.3 / LE CoC §4.23) when the peer sent
    /// one.
    Refused(u16),
    /// The open failed below L2CAP: the ACL link failed, the peer
    /// answered DM to an RFCOMM SABM, or the peer rejected a
    /// signalling command outright (Command Reject).
    Failed,
    /// No pump exists for this controller index.
    NoPump,
    /// A pump step currently owns the core, or the controller's
    /// initiator is busy with another link setup; retry after the
    /// step / link completes. Nothing was started.
    Busy,
    /// The peer was to be asked to connect to this side, and a link to it is
    /// there or an LE link to somebody is being made. Nothing was started,
    /// and the socket is told so (EBUSY).
    Occupied,
}

/// `sec_level` is the `BT_SECURITY_*` level the link must have before the
/// channel is asked for; it counts on the call that starts the open.
pub type BtConnectHandler =
    fn(dev: u16, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool, sec_level: u8) -> BtConnectStatus;
pub type BtConnectReadyHandler =
    fn(dev: u16, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> bool;
/// Cancel handler: `true` when an in-flight outbound open was
/// dropped, `false` when nothing was in flight. Matches
/// `narf_bluetooth::pump::cancel_connect`; the other connect handlers
/// carry their results the same way (`BtDisconnectChannelHandler`,
/// `BtCloseRfcommHandler`).
pub type BtCancelConnectHandler =
    fn(dev: u16, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> bool;

static BT_CONNECT: AtomicUsize = AtomicUsize::new(0);
static BT_CONNECT_READY: AtomicUsize = AtomicUsize::new(0);
static BT_CANCEL_CONNECT: AtomicUsize = AtomicUsize::new(0);

/// Install the outbound-connect handlers (narf_bluetooth::pump).
pub fn install_bt_connect_handlers(
    connect: BtConnectHandler,
    ready: BtConnectReadyHandler,
    cancel: BtCancelConnectHandler,
) {
    BT_CONNECT.store(connect as usize, Ordering::Release);
    BT_CONNECT_READY.store(ready as usize, Ordering::Release);
    BT_CANCEL_CONNECT.store(cancel as usize, Ordering::Release);
}

/// Start (or poll) an outbound L2CAP/RFCOMM channel open to `peer`
/// on controller `dev`, over a link of at least `sec_level`. See
/// [`BtConnectStatus`].
pub fn bt_connect(
    dev: u16,
    peer: [u8; 7],
    psm: u16,
    le: bool,
    rfcomm: bool,
    sec_level: u8,
) -> BtConnectStatus {
    let h = BT_CONNECT.load(Ordering::Acquire);
    if h == 0 {
        return BtConnectStatus::NoPump;
    }
    // SAFETY: only ever stored as `BtConnectHandler as usize`.
    let f: BtConnectHandler = unsafe { core::mem::transmute::<usize, BtConnectHandler>(h) };
    f(dev, peer, psm, le, rfcomm, sec_level)
}

/// Whether an outbound open to `peer` has ended, well or not, and its
/// outcome is ready to take (non-consuming peek for poll writability).
pub fn bt_connect_ready(dev: u16, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> bool {
    let h = BT_CONNECT_READY.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `BtConnectReadyHandler as usize`.
    let f: BtConnectReadyHandler =
        unsafe { core::mem::transmute::<usize, BtConnectReadyHandler>(h) };
    f(dev, peer, psm, le, rfcomm)
}

/// Abandon an in-flight outbound open to `peer` (socket close):
/// drop the record and tear down any half-opened channel. No-op
/// when no stack is installed or nothing is in flight. The
/// handler's "anything dropped" result is fire-and-forget here;
/// socket close does not act on it.
pub fn bt_cancel_connect(dev: u16, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) {
    let h = BT_CANCEL_CONNECT.load(Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: only ever stored as `BtCancelConnectHandler as usize`.
    let f: BtCancelConnectHandler =
        unsafe { core::mem::transmute::<usize, BtCancelConnectHandler>(h) };
    let _ = f(dev, peer, psm, le, rfcomm);
}

/// Register `listener` on controller `dev`'s pump. `NoPump` when no
/// stack is installed.
pub fn bt_register_psm(dev: u16, listener: BtListener) -> BtRegisterStatus {
    let h = BT_REGISTER_PSM.load(Ordering::Acquire);
    if h == 0 {
        return BtRegisterStatus::NoPump;
    }
    // SAFETY: only ever stored as `BtRegisterPsmHandler as usize`.
    let f: BtRegisterPsmHandler = unsafe { core::mem::transmute::<usize, BtRegisterPsmHandler>(h) };
    f(dev, listener)
}

/// Release a listener registered by [`bt_register_psm`]. No-op when no
/// stack is installed or the PSM is service-owned.
pub fn bt_unregister_psm(dev: u16, listener: BtListener) {
    let h = BT_UNREGISTER_PSM.load(Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: only ever stored as `BtUnregisterPsmHandler as usize`.
    let f: BtUnregisterPsmHandler =
        unsafe { core::mem::transmute::<usize, BtUnregisterPsmHandler>(h) };
    f(dev, listener)
}

/// Give a listener registered by [`bt_register_psm`] another security
/// level or backlog. Channels already open keep what they have.
pub type BtUpdateListenerHandler = fn(dev: u16, listener: BtListener);
/// The state of channel `cid` of the link `handle`, or `None` when it is
/// gone.
pub type BtLinkStateHandler = fn(dev: u16, handle: u16, cid: u16) -> Option<BtLinkState>;
/// A connected L2CAP socket's `BT_SECURITY_*` level is `level` from here
/// on. With `ask`, a link that has less is secured again now.
pub type BtSecureChannelHandler = fn(dev: u16, handle: u16, cid: u16, level: u8, ask: bool);
/// Whether what a socket sends on a channel (RFCOMM: DLC `dlci`) waits for
/// the security of its link.
pub type BtSendsWaitHandler = fn(dev: u16, handle: u16, cid: u16, dlci: u8) -> bool;

static BT_UPDATE_LISTENER: AtomicUsize = AtomicUsize::new(0);
static BT_LINK_STATE: AtomicUsize = AtomicUsize::new(0);
static BT_SECURE_CHANNEL: AtomicUsize = AtomicUsize::new(0);
static BT_SENDS_WAIT: AtomicUsize = AtomicUsize::new(0);

/// Install the link-security handlers (narf_bluetooth::pump).
pub fn install_bt_link_handlers(
    update: BtUpdateListenerHandler,
    state: BtLinkStateHandler,
    secure: BtSecureChannelHandler,
    sends_wait: BtSendsWaitHandler,
) {
    BT_UPDATE_LISTENER.store(update as usize, Ordering::Release);
    BT_LINK_STATE.store(state as usize, Ordering::Release);
    BT_SECURE_CHANNEL.store(secure as usize, Ordering::Release);
    BT_SENDS_WAIT.store(sends_wait as usize, Ordering::Release);
}

/// See [`BtSecureChannelHandler`]. No-op when no stack is installed.
pub fn bt_secure_channel(dev: u16, handle: u16, cid: u16, level: u8, ask: bool) {
    let h = BT_SECURE_CHANNEL.load(Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: only ever stored as `BtSecureChannelHandler as usize`.
    let f: BtSecureChannelHandler =
        unsafe { core::mem::transmute::<usize, BtSecureChannelHandler>(h) };
    f(dev, handle, cid, level, ask)
}

/// See [`BtSendsWaitHandler`]. False when no stack is installed.
pub fn bt_sends_wait(dev: u16, handle: u16, cid: u16, dlci: u8) -> bool {
    let h = BT_SENDS_WAIT.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `BtSendsWaitHandler as usize`.
    let f: BtSendsWaitHandler = unsafe { core::mem::transmute::<usize, BtSendsWaitHandler>(h) };
    f(dev, handle, cid, dlci)
}

/// See [`BtUpdateListenerHandler`]. No-op when no stack is installed.
pub fn bt_update_listener(dev: u16, listener: BtListener) {
    let h = BT_UPDATE_LISTENER.load(Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: only ever stored as `BtUpdateListenerHandler as usize`.
    let f: BtUpdateListenerHandler =
        unsafe { core::mem::transmute::<usize, BtUpdateListenerHandler>(h) };
    f(dev, listener)
}

/// The state of channel `cid` of the link `handle` on controller `dev`.
/// `None` when it is gone or no stack is installed.
pub fn bt_link_state(dev: u16, handle: u16, cid: u16) -> Option<BtLinkState> {
    let h = BT_LINK_STATE.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `BtLinkStateHandler as usize`.
    let f: BtLinkStateHandler = unsafe { core::mem::transmute::<usize, BtLinkStateHandler>(h) };
    f(dev, handle, cid)
}

/// Claim the oldest unclaimed channel opened by a peer to `psm` on
/// controller `dev` (`le`: LE CoC vs BR/EDR). `None` when nothing is
/// pending or no stack is installed.
pub fn bt_take_pending_channel(dev: u16, psm: u16, le: bool) -> Option<BtPendingChannel> {
    let h = BT_TAKE_PENDING_CHANNEL.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `BtTakePendingChannelHandler as usize`.
    let f: BtTakePendingChannelHandler =
        unsafe { core::mem::transmute::<usize, BtTakePendingChannelHandler>(h) };
    f(dev, psm, le)
}

/// Whether an unclaimed channel to `psm` is pending on controller
/// `dev` (non-consuming peek for poll/accept readiness).
pub fn bt_pending_channel(dev: u16, psm: u16, le: bool) -> bool {
    let h = BT_PENDING_CHANNEL.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `BtPendingChannelHandler as usize`.
    let f: BtPendingChannelHandler =
        unsafe { core::mem::transmute::<usize, BtPendingChannelHandler>(h) };
    f(dev, psm, le)
}

/// Send `payload` as one SDU on the open channel (`handle`, `cid`)
/// of controller `dev`. Returns the bytes sent.
pub fn bt_send_channel(
    dev: u16,
    handle: u16,
    cid: u16,
    payload: &[u8],
) -> Result<usize, BtSendError> {
    let h = BT_SEND_CHANNEL.load(Ordering::Acquire);
    if h == 0 {
        return Err(BtSendError::NoPump);
    }
    // SAFETY: only ever stored as `BtSendChannelHandler as usize`.
    let f: BtSendChannelHandler = unsafe { core::mem::transmute::<usize, BtSendChannelHandler>(h) };
    f(dev, handle, cid, payload)
}

/// Take staged inbound SDUs of the open channel (`handle`, `cid`): the
/// next, or as many as the stack hands out for one read. `None` when no such channel exists or no stack is installed.
pub fn bt_drain_channel(dev: u16, handle: u16, cid: u16) -> Option<Vec<Vec<u8>>> {
    let h = BT_DRAIN_CHANNEL.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `BtDrainChannelHandler as usize`.
    let f: BtDrainChannelHandler =
        unsafe { core::mem::transmute::<usize, BtDrainChannelHandler>(h) };
    f(dev, handle, cid)
}

/// What a poll of the open channel (`handle`, `cid`), or of the DLC `dlci`
/// on it for RFCOMM (0 for L2CAP), finds. `None` when there is no such
/// channel, or a pump step has it just now.
pub fn bt_channel_ready(dev: u16, handle: u16, cid: u16, dlci: u8) -> Option<BtChannelReady> {
    let h = BT_CHANNEL_READY.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `BtChannelReadyHandler as usize`.
    let f: BtChannelReadyHandler =
        unsafe { core::mem::transmute::<usize, BtChannelReadyHandler>(h) };
    f(dev, handle, cid, dlci)
}

/// Give the socket on a channel, named as in [`bt_channel_ready`], the
/// buffer sizes `buffers`. For a SCO link `handle` is its own and `cid`
/// is 0. No-op when no stack is installed.
pub fn bt_set_buffers(dev: u16, handle: u16, cid: u16, dlci: u8, buffers: BtBuffers) {
    let h = BT_SET_BUFFERS.load(Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: only ever stored as `BtSetBuffersHandler as usize`.
    let f: BtSetBuffersHandler = unsafe { core::mem::transmute::<usize, BtSetBuffersHandler>(h) };
    f(dev, handle, cid, dlci, buffers)
}

/// Tear down the open channel (`handle`, `cid`) on controller `dev`:
/// remove it and send the peer a Disconnection Request. `false` when
/// no stack is installed or no such channel exists.
pub fn bt_disconnect_channel(dev: u16, handle: u16, cid: u16) -> bool {
    let h = BT_DISCONNECT_CHANNEL.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `BtDisconnectChannelHandler as usize`.
    let f: BtDisconnectChannelHandler =
        unsafe { core::mem::transmute::<usize, BtDisconnectChannelHandler>(h) };
    f(dev, handle, cid)
}

/// Claim the oldest unclaimed RFCOMM DLC opened by a peer to server
/// `channel` on controller `dev`. `None` when nothing is pending or
/// no stack is installed.
pub fn bt_take_pending_rfcomm(dev: u16, channel: u8) -> Option<BtPendingRfcomm> {
    let h = BT_TAKE_PENDING_RFCOMM.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `BtTakePendingRfcommHandler as usize`.
    let f: BtTakePendingRfcommHandler =
        unsafe { core::mem::transmute::<usize, BtTakePendingRfcommHandler>(h) };
    f(dev, channel)
}

/// Whether an unclaimed RFCOMM DLC to server `channel` is pending on
/// controller `dev` (non-consuming peek for poll/accept readiness).
pub fn bt_pending_rfcomm(dev: u16, channel: u8) -> bool {
    let h = BT_PENDING_RFCOMM.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `BtPendingRfcommHandler as usize`.
    let f: BtPendingRfcommHandler =
        unsafe { core::mem::transmute::<usize, BtPendingRfcommHandler>(h) };
    f(dev, channel)
}

/// Send `payload` as one UIH frame on the open RFCOMM DLC
/// (`handle`, `cid`, `dlci`) of controller `dev`.
pub fn bt_send_rfcomm(
    dev: u16,
    handle: u16,
    cid: u16,
    dlci: u8,
    payload: &[u8],
) -> Result<usize, BtSendError> {
    let h = BT_SEND_RFCOMM.load(Ordering::Acquire);
    if h == 0 {
        return Err(BtSendError::NoPump);
    }
    // SAFETY: only ever stored as `BtSendRfcommHandler as usize`.
    let f: BtSendRfcommHandler = unsafe { core::mem::transmute::<usize, BtSendRfcommHandler>(h) };
    f(dev, handle, cid, dlci, payload)
}

/// Drain staged inbound UIH payloads for the open RFCOMM DLC
/// (`handle`, `cid`, `dlci`). `None` when no such DLC exists or no
/// stack is installed.
pub fn bt_drain_rfcomm(dev: u16, handle: u16, cid: u16, dlci: u8) -> Option<Vec<Vec<u8>>> {
    let h = BT_DRAIN_RFCOMM.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `BtDrainRfcommHandler as usize`.
    let f: BtDrainRfcommHandler = unsafe { core::mem::transmute::<usize, BtDrainRfcommHandler>(h) };
    f(dev, handle, cid, dlci)
}

/// Close the open RFCOMM DLC (`handle`, `cid`, `dlci`) on controller
/// `dev`: send the peer a DISC and forget the DLC. The L2CAP
/// channel (shared mux) survives. `false` when no stack is installed
/// or no such DLC exists.
pub fn bt_close_rfcomm(dev: u16, handle: u16, cid: u16, dlci: u8) -> bool {
    let h = BT_CLOSE_RFCOMM.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `BtCloseRfcommHandler as usize`.
    let f: BtCloseRfcommHandler = unsafe { core::mem::transmute::<usize, BtCloseRfcommHandler>(h) };
    f(dev, handle, cid, dlci)
}

// ── SCO socket handlers (issue #814, SCO slice) ──────────────────────

/// Outcome of an outbound SCO setup request (`bt_sco_connect` /
/// `bt_sco_connect_status`). Mirrors Linux `sco.c`: `sco_connect`
/// returns EHOSTUNREACH when no route exists, the setup runs
/// asynchronously (BT_CONNECT + `bt_sock_wait_state`), and a refused
/// setup surfaces the controller's HCI status.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BtScoConnectResult {
    /// SCO link established: (SCO handle, SCO MTU, peer class of
    /// device). The MTU is the controller's SCO MTU (Read Buffer
    /// Size; 60 when unset — Linux `sco_conn_add`); the class is
    /// zeros when the peer was never discovered.
    Connected {
        handle: u16,
        mtu: u16,
        dev_class: [u8; 3],
    },
    /// Setup in flight (paging and/or Setup Synchronous Connection
    /// outstanding); poll `bt_sco_connect_status` for the outcome.
    Pending,
    /// No pump exists for this controller index.
    NoPump,
    /// A pump step currently owns the core, or another SCO setup is
    /// already in flight on this controller; retry after the step.
    Busy,
    /// A SCO link (or setup) to this peer already exists and belongs
    /// to another socket (Linux `sco_chan_add` EBUSY).
    AlreadyConnected,
    /// The controller refused the synchronous setup; the payload is
    /// the HCI error status from Synchronous Connection Complete
    /// (or the disconnect reason when the ACL died mid-setup).
    Refused(u8),
    /// The transport failed while the setup was in flight (the
    /// controller is gone); the setup cannot complete.
    Transport,
    /// No setup is in flight for this peer and no link exists — the
    /// setup was cancelled or its link went away before the status
    /// was consumed.
    Aborted,
}

/// One established SCO link, as claimed by `bt_sco_connect_status`:
/// SCO handle, SCO MTU, peer class of device.
pub type BtScoLink = (u16, u16, [u8; 3]);

pub type BtScoConnectHandler =
    fn(dev: u16, peer: [u8; 6], voice_setting: u16) -> BtScoConnectResult;
pub type BtScoConnectStatusHandler = fn(dev: u16, peer: [u8; 6]) -> BtScoConnectResult;
pub type BtSendScoHandler = fn(dev: u16, handle: u16, payload: &[u8]) -> Result<usize, BtSendError>;
pub type BtDrainScoHandler = fn(dev: u16, handle: u16) -> Option<Vec<Vec<u8>>>;
pub type BtScoRxPendingHandler = fn(dev: u16, handle: u16) -> bool;
pub type BtDisconnectScoHandler = fn(dev: u16, handle: u16) -> bool;
pub type BtScoCancelConnectHandler = fn(dev: u16, peer: [u8; 6]);
/// Claim the oldest unclaimed SCO link on `dev` for a listening
/// socket's accept: (SCO handle, peer bdaddr, MTU, peer class).
pub type BtTakePendingScoHandler = fn(dev: u16) -> Option<(u16, [u8; 6], u16, [u8; 3])>;
pub type BtPendingScoHandler = fn(dev: u16) -> bool;

static BT_SCO_CONNECT: AtomicUsize = AtomicUsize::new(0);
static BT_SCO_CONNECT_STATUS: AtomicUsize = AtomicUsize::new(0);
static BT_SEND_SCO: AtomicUsize = AtomicUsize::new(0);
static BT_DRAIN_SCO: AtomicUsize = AtomicUsize::new(0);
static BT_SCO_RX_PENDING: AtomicUsize = AtomicUsize::new(0);
static BT_DISCONNECT_SCO: AtomicUsize = AtomicUsize::new(0);
static BT_SCO_CANCEL_CONNECT: AtomicUsize = AtomicUsize::new(0);
static BT_TAKE_PENDING_SCO: AtomicUsize = AtomicUsize::new(0);
static BT_PENDING_SCO: AtomicUsize = AtomicUsize::new(0);

/// Install the SCO socket handlers (narf_bluetooth::pump).
#[allow(clippy::too_many_arguments)]
pub fn install_bt_sco_handlers(
    connect: BtScoConnectHandler,
    status: BtScoConnectStatusHandler,
    send: BtSendScoHandler,
    drain: BtDrainScoHandler,
    rx_pending: BtScoRxPendingHandler,
    disconnect: BtDisconnectScoHandler,
    cancel: BtScoCancelConnectHandler,
    take_pending: BtTakePendingScoHandler,
    pending: BtPendingScoHandler,
) {
    BT_SCO_CONNECT.store(connect as usize, Ordering::Release);
    BT_SCO_CONNECT_STATUS.store(status as usize, Ordering::Release);
    BT_SEND_SCO.store(send as usize, Ordering::Release);
    BT_DRAIN_SCO.store(drain as usize, Ordering::Release);
    BT_SCO_RX_PENDING.store(rx_pending as usize, Ordering::Release);
    BT_DISCONNECT_SCO.store(disconnect as usize, Ordering::Release);
    BT_SCO_CANCEL_CONNECT.store(cancel as usize, Ordering::Release);
    BT_TAKE_PENDING_SCO.store(take_pending as usize, Ordering::Release);
    BT_PENDING_SCO.store(pending as usize, Ordering::Release);
}

/// Start an outbound SCO setup to `peer` on controller `dev`
/// (`voice_setting`: the socket's BT_VOICE setting, default CVSD
/// 0x0060). Pages the peer first when no ACL connection to it
/// exists, then issues HCI_Setup_Synchronous_Connection on the ACL
/// handle; the link completes on Synchronous Connection Complete.
/// `Connected` only when a link to this peer already exists and is
/// unclaimed; otherwise `Pending` (poll the status) or a terminal
/// refusal.
pub fn bt_sco_connect(dev: u16, peer: [u8; 6], voice_setting: u16) -> BtScoConnectResult {
    let h = BT_SCO_CONNECT.load(Ordering::Acquire);
    if h == 0 {
        return BtScoConnectResult::NoPump;
    }
    // SAFETY: only ever stored as `BtScoConnectHandler as usize`.
    let f: BtScoConnectHandler = unsafe { core::mem::transmute::<usize, BtScoConnectHandler>(h) };
    f(dev, peer, voice_setting)
}

/// Poll the outcome of an outbound SCO setup to `peer` started by
/// [`bt_sco_connect`]: `Connected` claims the established link,
/// `Pending` means still in flight, `Refused`/`Aborted` are
/// terminal. `NoPump` when no stack is installed.
pub fn bt_sco_connect_status(dev: u16, peer: [u8; 6]) -> BtScoConnectResult {
    let h = BT_SCO_CONNECT_STATUS.load(Ordering::Acquire);
    if h == 0 {
        return BtScoConnectResult::NoPump;
    }
    // SAFETY: only ever stored as `BtScoConnectStatusHandler as usize`.
    let f: BtScoConnectStatusHandler =
        unsafe { core::mem::transmute::<usize, BtScoConnectStatusHandler>(h) };
    f(dev, peer)
}

/// Send `payload` as one SCO frame on the open link (`handle`) of
/// controller `dev`. Returns the bytes sent. A payload larger than
/// the link MTU is `TooBig` (the socket layer reports EINVAL, per
/// Linux `sco_send_frame`); a transport that cannot carry SCO data
/// is `Unsupported` (EOPNOTSUPP, fail-closed).
pub fn bt_send_sco(dev: u16, handle: u16, payload: &[u8]) -> Result<usize, BtSendError> {
    let h = BT_SEND_SCO.load(Ordering::Acquire);
    if h == 0 {
        return Err(BtSendError::NoPump);
    }
    // SAFETY: only ever stored as `BtSendScoHandler as usize`.
    let f: BtSendScoHandler = unsafe { core::mem::transmute::<usize, BtSendScoHandler>(h) };
    f(dev, handle, payload)
}

/// Drain staged inbound SCO frames for the open link (`handle`).
/// `None` when no such link exists or no stack is installed.
pub fn bt_drain_sco(dev: u16, handle: u16) -> Option<Vec<Vec<u8>>> {
    let h = BT_DRAIN_SCO.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `BtDrainScoHandler as usize`.
    let f: BtDrainScoHandler = unsafe { core::mem::transmute::<usize, BtDrainScoHandler>(h) };
    f(dev, handle)
}

/// Whether staged inbound SCO frames await on the open link
/// (`handle`) — non-consuming peek for poll.
pub fn bt_sco_rx_pending(dev: u16, handle: u16) -> bool {
    let h = BT_SCO_RX_PENDING.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `BtScoRxPendingHandler as usize`.
    let f: BtScoRxPendingHandler =
        unsafe { core::mem::transmute::<usize, BtScoRxPendingHandler>(h) };
    f(dev, handle)
}

/// Tear down the open SCO link (`handle`) on controller `dev`:
/// remove it and send the controller HCI_Disconnect on the SCO
/// handle. `false` when no stack is installed or no such link exists.
pub fn bt_disconnect_sco(dev: u16, handle: u16) -> bool {
    let h = BT_DISCONNECT_SCO.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `BtDisconnectScoHandler as usize`.
    let f: BtDisconnectScoHandler =
        unsafe { core::mem::transmute::<usize, BtDisconnectScoHandler>(h) };
    f(dev, handle)
}

/// Cancel an in-flight outbound SCO setup to `peer` (shutdown/Drop
/// of a socket whose connect never completed). A page already in
/// flight is left running; its Connection Complete lands a plain
/// ACL connection and issues no SCO setup. No-op when no stack is
/// installed or no setup is in flight for this peer.
pub fn bt_sco_cancel_connect(dev: u16, peer: [u8; 6]) {
    let h = BT_SCO_CANCEL_CONNECT.load(Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: only ever stored as `BtScoCancelConnectHandler as usize`.
    let f: BtScoCancelConnectHandler =
        unsafe { core::mem::transmute::<usize, BtScoCancelConnectHandler>(h) };
    f(dev, peer)
}

/// Claim the oldest unclaimed SCO link on controller `dev` for a
/// listening socket's accept (see `BtTakePendingScoHandler`):
/// (SCO handle, peer bdaddr, MTU, peer class). `None` when nothing
/// is pending or no stack is installed.
pub fn bt_take_pending_sco(dev: u16) -> Option<(u16, [u8; 6], u16, [u8; 3])> {
    let h = BT_TAKE_PENDING_SCO.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `BtTakePendingScoHandler as usize`.
    let f: BtTakePendingScoHandler =
        unsafe { core::mem::transmute::<usize, BtTakePendingScoHandler>(h) };
    f(dev)
}

/// Whether an accept-claimable SCO link is pending on controller
/// `dev` — non-consuming peek for poll/accept readiness. `false`
/// when no stack is installed.
pub fn bt_pending_sco(dev: u16) -> bool {
    let h = BT_PENDING_SCO.load(Ordering::Acquire);
    if h == 0 {
        return false;
    }
    // SAFETY: only ever stored as `BtPendingScoHandler as usize`.
    let f: BtPendingScoHandler = unsafe { core::mem::transmute::<usize, BtPendingScoHandler>(h) };
    f(dev)
}

/// Channel-event wake sink. The pump publishes whenever a peer opens
/// a socket-claimable channel or stages data on one; the socket
/// layer installs a sink that wakes parked poll/accept waiters
/// (a bare readiness-generation bump — waiters re-run their
/// readiness scan, which peeks the pump). A no-op until installed.
pub type BtChannelEventSink = fn();
static BT_CHANNEL_EVENT_SINK: AtomicUsize = AtomicUsize::new(0);

/// Install the channel-event sink (the socket layer's waker),
/// returning the previously installed one.
pub fn install_bt_channel_sink(sink: BtChannelEventSink) -> Option<BtChannelEventSink> {
    let prev = BT_CHANNEL_EVENT_SINK.swap(sink as usize, Ordering::AcqRel);
    if prev == 0 {
        None
    } else {
        // SAFETY: only ever stored as `BtChannelEventSink as usize`.
        Some(unsafe { core::mem::transmute::<usize, BtChannelEventSink>(prev) })
    }
}

/// Publish a channel event to the installed sink. No-op until the
/// socket layer has installed one.
pub fn publish_bt_channel_event() {
    let h = BT_CHANNEL_EVENT_SINK.load(Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: only ever stored as `BtChannelEventSink as usize`.
    let f: BtChannelEventSink = unsafe { core::mem::transmute::<usize, BtChannelEventSink>(h) };
    f()
}

// ── BNEP (PAN) ────────────────────────────────────────────────────────────

/// One BNEP session as `BNEPGETCONNINFO` reports it (`struct
/// bnep_conninfo`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BnepConnInfo {
    pub flags: u32,
    /// PAN service UUID of the local role.
    pub role: u16,
    /// `BT_CONNECTED` for a live session.
    pub state: u16,
    /// The peer's MAC (BD_ADDR, most significant octet first).
    pub dst: [u8; 6],
    /// The session's net device name.
    pub device: alloc::string::String,
}

/// A `BNEPCONNADD` request with the L2CAP socket already resolved
/// to its open channel.
#[derive(Clone, Debug)]
pub struct BnepAddRequest<'a> {
    /// Controller index of the channel.
    pub dev: u16,
    /// ACL handle and our local CID of the channel.
    pub handle: u16,
    pub cid: u16,
    /// Peer BD_ADDR in HCI (little-endian) order.
    pub peer: [u8; 6],
    pub role: u16,
    pub flags: u32,
    /// Requested interface name; empty for `bnep%d`.
    pub device: &'a str,
    /// Packets the socket received that userspace never read.
    pub pending: Vec<Vec<u8>>,
}

/// Handlers return a positive Linux errno on failure.
pub type BnepAddHandler = fn(BnepAddRequest<'_>) -> Result<alloc::string::String, i32>;
pub type BnepDelHandler = fn(flags: u32, dst: [u8; 6]) -> Result<(), i32>;
pub type BnepListHandler = fn() -> Vec<BnepConnInfo>;
pub type BnepInfoHandler = fn(dst: [u8; 6]) -> Option<BnepConnInfo>;

static BNEP_ADD: AtomicUsize = AtomicUsize::new(0);
static BNEP_DEL: AtomicUsize = AtomicUsize::new(0);
static BNEP_LIST: AtomicUsize = AtomicUsize::new(0);
static BNEP_INFO: AtomicUsize = AtomicUsize::new(0);

/// Install the BNEP session handlers (narf_bluetooth::bnep).
pub fn install_bnep_handlers(
    add: BnepAddHandler,
    del: BnepDelHandler,
    list: BnepListHandler,
    info: BnepInfoHandler,
) {
    BNEP_ADD.store(add as usize, Ordering::Release);
    BNEP_DEL.store(del as usize, Ordering::Release);
    BNEP_LIST.store(list as usize, Ordering::Release);
    BNEP_INFO.store(info as usize, Ordering::Release);
}

/// Whether a BNEP implementation is installed (`BTPROTO_BNEP`
/// registered).
pub fn bnep_available() -> bool {
    BNEP_ADD.load(Ordering::Acquire) != 0
}

/// `EPROTONOSUPPORT` until a BNEP implementation is installed.
const EPROTONOSUPPORT: i32 = 93;

/// `BNEPCONNADD`. Returns the net device name.
pub fn bnep_add(req: BnepAddRequest<'_>) -> Result<alloc::string::String, i32> {
    let h = BNEP_ADD.load(Ordering::Acquire);
    if h == 0 {
        return Err(EPROTONOSUPPORT);
    }
    // SAFETY: only ever stored as `BnepAddHandler as usize`.
    let f: BnepAddHandler = unsafe { core::mem::transmute::<usize, BnepAddHandler>(h) };
    f(req)
}

/// `BNEPCONNDEL`.
pub fn bnep_del(flags: u32, dst: [u8; 6]) -> Result<(), i32> {
    let h = BNEP_DEL.load(Ordering::Acquire);
    if h == 0 {
        return Err(EPROTONOSUPPORT);
    }
    // SAFETY: only ever stored as `BnepDelHandler as usize`.
    let f: BnepDelHandler = unsafe { core::mem::transmute::<usize, BnepDelHandler>(h) };
    f(flags, dst)
}

/// `BNEPGETCONNLIST`: every session (empty when not installed).
pub fn bnep_list() -> Vec<BnepConnInfo> {
    let h = BNEP_LIST.load(Ordering::Acquire);
    if h == 0 {
        return Vec::new();
    }
    // SAFETY: only ever stored as `BnepListHandler as usize`.
    let f: BnepListHandler = unsafe { core::mem::transmute::<usize, BnepListHandler>(h) };
    f()
}

/// `BNEPGETCONNINFO`: the session to peer MAC `dst`.
pub fn bnep_info(dst: [u8; 6]) -> Option<BnepConnInfo> {
    let h = BNEP_INFO.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    // SAFETY: only ever stored as `BnepInfoHandler as usize`.
    let f: BnepInfoHandler = unsafe { core::mem::transmute::<usize, BnepInfoHandler>(h) };
    f(dst)
}

// ── ISO socket handler registry (#4062) ─────────────────────────────

/// Whether an ISO socket datapath is installed. The pump installs
/// this when its CIS/SDU datapath lands; until then
/// `BTPROTO_ISO` creation is `-EPROTONOSUPPORT`, so no dead
/// socket is advertised (the BNEP pattern).
static BT_ISO_AVAILABLE: AtomicUsize = AtomicUsize::new(0);

/// Install the ISO socket availability marker (narf_bluetooth pump).
pub fn install_bt_iso_handler(marker: fn() -> bool) {
    BT_ISO_AVAILABLE.store(marker as usize, Ordering::Release);
}

/// Whether `BTPROTO_ISO` sockets are admitted.
pub fn bt_iso_available() -> bool {
    BT_ISO_AVAILABLE.load(Ordering::Acquire) != 0
}

// ── Test support ──────────────────────────────────────────────────────────

/// Every provider slot above. A slot added to this module belongs here too.
static PROVIDER_SLOTS: [&AtomicUsize; 46] = [
    &MGMT_HANDLER,
    &HCI_SEND,
    &HCI_DRAIN,
    &HCI_DEV_COUNT,
    &HCI_DEV_INFO,
    &HCI_DEV_POWER,
    &HCI_LINK_MODE,
    &HCI_USER_CHANNEL,
    &HCI_MONITOR_REPLAY,
    &MGMT_EVENT_SINK,
    &BT_REGISTER_PSM,
    &BT_UNREGISTER_PSM,
    &BT_TAKE_PENDING_CHANNEL,
    &BT_PENDING_CHANNEL,
    &BT_SEND_CHANNEL,
    &BT_DRAIN_CHANNEL,
    &BT_CHANNEL_READY,
    &BT_DISCONNECT_CHANNEL,
    &BT_TAKE_PENDING_RFCOMM,
    &BT_PENDING_RFCOMM,
    &BT_SEND_RFCOMM,
    &BT_DRAIN_RFCOMM,
    &BT_SET_BUFFERS,
    &BT_CLOSE_RFCOMM,
    &BT_CONNECT,
    &BT_CONNECT_READY,
    &BT_CANCEL_CONNECT,
    &BT_UPDATE_LISTENER,
    &BT_LINK_STATE,
    &BT_SECURE_CHANNEL,
    &BT_SENDS_WAIT,
    &BT_SCO_CONNECT,
    &BT_SCO_CONNECT_STATUS,
    &BT_SEND_SCO,
    &BT_DRAIN_SCO,
    &BT_SCO_RX_PENDING,
    &BT_DISCONNECT_SCO,
    &BT_SCO_CANCEL_CONNECT,
    &BT_TAKE_PENDING_SCO,
    &BT_PENDING_SCO,
    &BT_CHANNEL_EVENT_SINK,
    &BNEP_ADD,
    &BNEP_DEL,
    &BNEP_LIST,
    &BNEP_INFO,
    &BT_ISO_AVAILABLE,
];

/// The providers installed in this broker, as a test that installs fakes
/// found them. Kernel tests share one boot: a fake stack left installed is
/// every later test's stack (its controller is the one `HCIGETDEVLIST`
/// counts).
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct ProviderSnapshot([usize; PROVIDER_SLOTS.len()]);

/// Snapshot every provider slot (tests).
#[doc(hidden)]
pub fn __test_snapshot_providers() -> ProviderSnapshot {
    ProviderSnapshot(core::array::from_fn(|i| {
        PROVIDER_SLOTS[i].load(Ordering::Acquire)
    }))
}

/// Put every provider slot back as [`__test_snapshot_providers`] found it
/// (tests).
#[doc(hidden)]
pub fn __test_restore_providers(snapshot: ProviderSnapshot) {
    for (slot, value) in PROVIDER_SLOTS.iter().zip(snapshot.0) {
        slot.store(value, Ordering::Release);
    }
}
