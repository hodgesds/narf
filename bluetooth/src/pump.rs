// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HCI event/ACL pump — the driver task that composes the host stack.
//!
//! Until this module landed, the Bluetooth host stack (L2CAP, ATT /
//! GATT server, SMP, GAP) existed as fixture-tested libraries with no
//! production caller: after `controller::Controller::bring_up` (or a
//! driver's own async bring-up) nothing continuously drained
//! `HciTransport::recv_event` / `recv_acl`, so no in-kernel Bluetooth
//! use was possible at all. The pump is that missing task.
//!
//! ## Shape
//!
//! - One [`PumpCore`] per ready controller, registered by
//!   [`notify_controller_ready`] (called from
//!   `controller::register_ready_transport` and from
//!   `controller::bring_up_all`'s success path).
//! - [`pump_once`] performs one bounded, synchronous step: drain
//!   pending HCI events, dispatch them, drain pending ACL packets,
//!   route reassembled L2CAP frames, flush queued outbound ACL.
//!   It is deliberately synchronous and fixture-drivable — tests run
//!   it against a scripted fake controller with no task involved.
//! - The production driver task is a stackful kernel thread spawned
//!   by [`start_pump_task`] once spawning is enabled from the
//!   Stage::Late `bluetooth-pump` initcall. A stackful thread is
//!   required, not optional: `UsbHciTransport` bridges through
//!   `narf_scheduler::block_on`, which panics inside an executor poll.
//! - Event fan-out: every drained event is also encoded for the raw
//!   HCI socket layer (`hci_sock::drain_event` reads this queue once
//!   a pump is active for the controller, instead of racing the pump
//!   for the transport).
//!
//! ## Dispatch table (inbound)
//!
//! - LE / BR-EDR Connection Complete → connection table entry.
//! - Disconnection Complete → entry removed (L2CAP state dropped).
//! - LE Long Term Key Request → answered from the in-progress
//!   AuthComplete session or the bond store when peer address +
//!   EDIV/Rand match exactly, else LTK Request Negative Reply.
//! - Number Of Completed Packets → ACL flow-control credits.
//! - ACL → per-connection `l2cap::Dispatcher` → CID routing:
//!   ATT → the per-controller `gatt_server::GattServer` (default GAP /
//!   GATT / Device Information / Battery services mounted);
//!   SMP → a per-connection SMP session: `smp::Responder` for
//!   peer-initiated pairings, `smp::Initiator` when the peer sends a
//!   Security Request or the application calls
//!   [`smp_initiate_pairing`]; a completed bonded pairing persists in
//!   the bond store, and an encrypted link starts Phase 3 key
//!   distribution; LE signalling → Connection Parameter Update
//!   accepted, LE credit-based connections answered from the
//!   `l2cap_server::ServerRegistry` (open/credit/disconnect flow,
//!   SDU reassembly, staged receive queues); BR/EDR signalling →
//!   Echo answered, Information answered, Connection Requests
//!   answered from the registry (SDP on PSM 0x0001, RFCOMM on PSM
//!   0x0003, refused otherwise, and only over a link with the
//!   security the service asks for, see `pump_link_security.rs`),
//!   Configure / Disconnection answered so peers do not wedge. Dynamic CIDs route to their channel's
//!   service (SDP server, RFCOMM session, or staged generic queue);
//!   frames on unknown dynamic CIDs are dropped and counted.
//!   initiating pairing (`smp::Initiator` needs an application policy
//!   trigger that does not exist yet).
//! - LE Advertising Report (while scanning) → the central peer table.
//! - Inquiry Result (while inquiring) → the classic peer table;
//!   Inquiry Complete → the classic phase machine, issuing a
//!   deferred page when one is waiting. Inquiry Result with RSSI
//!   (0x22) and Extended Inquiry Result / EIR (0x2F) feed the
//!   same table with RSSI and the EIR local name; Remote Name
//!   Request Complete (0x07) delivers a requested peer name into
//!   the table.
//! - BR/EDR Connection Complete (while paging) → the classic phase
//!   machine + connection table entry.
//! - Command Complete / Command Status for the scan/connect opcodes
//!   → the central phase machine: parameters accepted enables the
//!   scan, disable accepted issues a deferred Create Connection, a
//!   refused command drops the phase back to Idle. The same arms
//!   drive the classic phase machine: a refused Inquiry or Create
//!   Connection drops it to Idle, a refused Inquiry Cancel returns
//!   it to Inquiring, an accepted Write Scan Enable records the mode,
//!   an accepted Write Inquiry Mode records the result format, and
//!   a refused Remote Name Request frees the pending name slot.
//!
//! ## Central initiation (issue #1312)
//!
//! [`central_start_scan`] / [`central_stop_scan`] /
//! [`central_connect`] issue the LE scan + Create Connection commands
//! through the pump's own send path, sequenced on the controller's
//! completions, never on host assumption. [`central_phase`] /
//! [`central_peers`] expose the state for a future mgmt/userspace
//! trigger lane. What this deliberately does NOT do: ATT/GATT client
//! traffic after connect (#1313), pairing initiation (#888), or a
//! host-initiated disconnect — the connection is tracked like any
//! other pump connection and torn down on Disconnection Complete.
//!
//! ## Extended advertising / scanning (issue #823)
//!
//! [`ext_central_start_scan`] / [`ext_central_stop_scan`] issue the
//! LE Set Extended Scan Parameters / Enable commands (§7.8.64/65)
//! through the same sequenced send path; LE Extended Advertising
//! Reports (§7.7.65.13) received while scanning feed the
//! [`gap::ExtendedScanner`] peer table with fragment reassembly, and
//! LE Scan Timeout (§7.7.65.17) ends the scan on its own.
//! [`ext_adv_start`] / [`ext_adv_stop`] drive one advertising set
//! through parameters → data → (scan response) → enable (§7.8.53..56),
//! chained on Command Completes; LE Advertising Set Terminated
//! (§7.7.65.18) and LE Scan Request Received (§7.7.65.19) land on
//! the set's host-side state. [`ext_central_phase`] /
//! [`ext_central_peers`] / [`ext_adv_phase`] /
//! [`ext_adv_selected_tx_power`] expose the state for a future
//! mgmt/userspace trigger lane. What this deliberately does NOT do:
//! periodic advertising (§7.8.61..63) or LE Extended Create
//! Connection (§7.8.66) — both are follow-ups to #823.
//!
//! ## Classic initiation (issue #1315)
//!
//! [`classic_start_inquiry`] / [`classic_cancel_inquiry`] /
//! [`classic_connect`] / [`classic_write_scan_enable`] /
//! [`classic_write_inquiry_mode`] / [`classic_request_remote_name`]
//! issue the BR/EDR inquiry + paging + name commands through the
//! pump's own send path, sequenced on the controller's completions
//! exactly like the LE central above (copied pattern: phase machine
//! in [`classic::ClassicCentral`], deferred connect while the inquiry
//! is cancelled, fail-closed refusal handling). [`classic_phase`] /
//! [`classic_peers`] / [`classic_scan_mode`] /
//! [`classic_inquiry_mode`] expose the state for a future
//! mgmt/userspace trigger lane. BR/EDR pairing (SSP and legacy
//! PIN, link keys, mgmt PAIR_DEVICE) lives in
//! `pump_classic_pairing.rs`: [`classic_pair`] and the reply
//! functions beside it. SCO setup after connect is the AF_BLUETOOTH SCO socket
//! path (issue #814): [`sco_connect`] pages when needed and issues
//! `HCI_Setup_Synchronous_Connection` (§7.1.26) on the ACL handle,
//! completing on Synchronous Connection Complete (§7.7.35); SCO
//! frames ride the transport's `send_sco` / `recv_sco` (#817) and
//! are staged per link for [`drain_sco_rx`].
//!
//! ## Lifecycle
//!
//! [`stop_pump`] asks the task to exit at its next iteration. It does
//! not unregister the controller: full detach composition (registry
//! removal, sysfs teardown, mgmt INDEX_REMOVED) is
//! [`crate::controller::unregister_controller`], which calls [`stop_pump`]
//! and then [`remove_pump`] so the transport is quiescent before
//! anything else is torn down.
//!
//! Spec: Bluetooth Core 5.3 Vol 3 Part A (L2CAP), Part F (ATT),
//! Part G (GATT), Part H (SMP); Vol 4 Part E (HCI).

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_filesystem::bluetooth::{
    BtConnectStatus, BtLinkState, BtListener, BtRegisterStatus, BtScoConnectResult, BtSendError,
    BT_SECURITY_HIGH, BT_SECURITY_LOW,
};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::SharedAlloc;

/// Shared-seam vec: the socket fan-out queues, raises and
/// requests cross between the DRIVER_3 pump and socket/mgmt
/// callers in every domain, so their storage is shared, never
/// tagged with whoever queued first (#4011 S4).
type SharedVec<T> = Vec<T, SharedAlloc>;

fn shared_vec<T>() -> SharedVec<T> {
    Vec::new_in(SharedAlloc)
}

use crate::att;
use crate::bond_store::{Bond, BondStore, KeyRole, FULL_KEY_SIZE};
use crate::classic::{self, ClassicPhase};
use crate::controller::ControllerInfo;
use crate::event::{
    parse_ext_adv_selected_tx_power, parse_extended_inquiry_results, parse_inquiry_results,
    parse_inquiry_results_with_rssi, parse_le_advertising_reports,
    parse_le_extended_advertising_reports, ClassicConnectionComplete, CommandComplete,
    CommandStatus, DisconnectionComplete, EncryptionKeyRefreshComplete, EventCode,
    LeAdvertisingSetTerminated, LeChannelSelectionAlgorithm, LeConnectionComplete,
    LeEnhancedConnectionComplete, LeLongTermKeyRequest, LePeriodicAdvReport,
    LePeriodicAdvSyncEstablished, LePeriodicAdvSyncLost, LePeriodicAdvSyncTransferReceived,
    LeScanRequestReceived, LeScanTimeout, NumberOfCompletedPackets, RemoteFeatures,
    RemoteNameRequestComplete, SyncConnectionComplete,
};
use crate::gap::{
    self, AdvertisingSetPhase, CentralPhase, ExtendedScannerPhase, PeriodicAdvertiserPhase,
    PeriodicSyncPhase,
};
use crate::gatt_client::{self, GattClientError};
use crate::gatt_server::GattServer;
use crate::hci::{AclData, Command, Event, ScoData};
use crate::hogp::HidInformation;
use crate::hogp_client::{HogpClient, HogpHandles};
use crate::identity::{self, is_identity, Irk, KeyKind};
use crate::l2cap::{
    self, BFrame, CidAllocator, CidClass, SignallingCode, CID_ATT, CID_LE_SIGNALLING,
    CID_SIGNALLING, CID_SMP,
};
use crate::l2cap_server::{
    BrEdrChannel, Channel, ChannelService, LeCocChannel, LeReceiveOutcome, RxQueue, ServerKind,
    ServerRegistry, ServiceSpace, LE_COC_INITIAL_CREDITS, LE_COC_MPS, LE_COC_MTU,
};
use crate::opcode as op;
use crate::sdp_server::SdpServer;
use crate::services;
use crate::smp::{self, Initiator, PairingError, Responder, SmpCrypto};
use crate::transport::{HciTransport, TransportError};

#[path = "pump_link_security.rs"]
mod link_security;
use link_security::{Gate, HeldDlc, LinkCipher};

#[path = "pump_classic_pairing.rs"]
mod classic_pairing;
pub(crate) use classic_pairing::classic_pin_must_be_full;
pub use classic_pairing::{
    classic_cancel_pair, classic_pair, classic_pairings, classic_pin_reply, classic_user_confirm,
    classic_user_passkey, ClassicPairError,
};

#[path = "pump_buffers.rs"]
mod buffers;
pub use buffers::{channel_ready, read_channel, read_rfcomm, read_sco, set_buffers};
use buffers::{HeldSend, SocketRequest, SocketTx, TxOwner, MAX_SERVICE_CHANNELS};

// ── Production SMP crypto ───────────────────────────────────────────

/// Production [`smp::SmpCrypto`] backed by `narf-crypto`: P-256 ECDH
/// (RFC 5903 vectors in `crypto/src/p256`), AES-CMAC
/// (`narf_crypto::cmac_aes128`), and the hardware-seeded entropy
/// adapter (`narf_crypto::try_fill_random_bytes`, RDSEED/RNDR only —
/// no timing fallback).
///
/// Byte-order contract: the SMP state machine copies public-key
/// coordinates verbatim into the Pairing Public Key PDU, whose wire
/// format is little-endian (Vol 3 Part H §2.3.5.6). `narf-crypto`
/// works in FIPS big-endian, so this adapter reverses coordinates at
/// the boundary; the DHKey is likewise returned little-endian.
///
/// Failure discipline: entropy failure is retried a bounded number of
/// times and then reported. There is no substitute value: a caller
/// that gets no nonce or key has none, and the pairing fails before
/// anything derived from one is sent. A peer point that is not on the
/// curve likewise gives no DHKey.
#[derive(Copy, Clone, Debug, Default)]
pub struct NarfSmpCrypto;

impl NarfSmpCrypto {
    /// Fill `out` with random bytes; `None` when the source gave none.
    fn fill_random(out: &mut [u8]) -> Option<()> {
        (0..8).any(|_| Self::fill_once(out).is_ok()).then_some(())
    }

    fn fill_once(out: &mut [u8]) -> Result<(), narf_crypto::CryptoError> {
        #[cfg(any(test, feature = "kernel-test"))]
        if let Some(result) = test_entropy::fill(out) {
            return result;
        }
        narf_crypto::try_fill_random_bytes(out)
    }

    fn reverse32(input: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = input[31 - i];
        }
        out
    }
}

impl smp::SmpCrypto for NarfSmpCrypto {
    fn p256_keygen(&self) -> Option<([u8; 32], [u8; 32], [u8; 32])> {
        let mut raw = [0u8; 32];
        Self::fill_random(&mut raw)?;
        let scalar = narf_crypto::p256::Scalar::from_bytes_be_reduce(&raw);
        // The point at infinity (a zero scalar) encodes to nothing.
        let enc = narf_crypto::p256::point::scalar_mul_base(&scalar).to_encoded()?;
        let mut x_be = [0u8; 32];
        let mut y_be = [0u8; 32];
        x_be.copy_from_slice(&enc[0..32]);
        y_be.copy_from_slice(&enc[32..64]);
        Some((
            scalar.to_bytes_be(),
            Self::reverse32(&x_be),
            Self::reverse32(&y_be),
        ))
    }

    fn p256_dh(
        &self,
        private: &[u8; 32],
        peer_pub_x: &[u8; 32],
        peer_pub_y: &[u8; 32],
    ) -> Option<[u8; 32]> {
        let scalar = narf_crypto::p256::Scalar::from_bytes_be(private).filter(|s| !s.is_zero())?;
        let mut enc = [0u8; 64];
        enc[0..32].copy_from_slice(&Self::reverse32(peer_pub_x));
        enc[32..64].copy_from_slice(&Self::reverse32(peer_pub_y));
        let peer = narf_crypto::p256::AffinePoint::from_encoded(&enc)?;
        let shared = narf_crypto::p256::point::scalar_mul(&scalar, &peer).to_encoded()?;
        let mut x_be = [0u8; 32];
        x_be.copy_from_slice(&shared[0..32]);
        Some(Self::reverse32(&x_be))
    }

    fn aes_cmac(&self, key: &[u8; 16], data: &[u8]) -> [u8; 16] {
        narf_crypto::cmac_aes128::cmac_aes128(key, data)
    }

    fn rand128(&self) -> Option<[u8; 16]> {
        let mut out = [0u8; 16];
        Self::fill_random(&mut out)?;
        Some(out)
    }
}

/// Test-only entropy seam for [`NarfSmpCrypto`], compiled only for
/// test / kernel-test builds (same pattern as [`__test_reset`]).
///
/// The production SMP fixtures need two entropy regimes the
/// hardware source cannot be asked for on demand: a deterministic
/// nonzero stream (so a fixture exchange runs the real keygen /
/// ECDH path rather than the degenerate zero-key one, whatever the
/// host CPU advertises) and a hard failure (to pin that no key or
/// nonce comes out of `fill_random` then). Installing a mode replaces
/// `narf_crypto::try_fill_random_bytes` for this adapter only;
/// clearing restores the hardware source. Fixtures must clear what
/// they install — `__test_reset` also clears, so a leaked install
/// cannot poison a later fixture that resets first.
#[cfg(any(test, feature = "kernel-test"))]
pub mod test_entropy {
    use narf_lib::sync::IrqSafeSpinLock;

    #[derive(Copy, Clone, Debug)]
    enum Mode {
        /// Every fill fails, as a dead hardware source does.
        Fail,
        /// Deterministic xorshift64* stream (state must be nonzero).
        Stream(u64),
    }

    static STATE: IrqSafeSpinLock<Option<Mode>> = IrqSafeSpinLock::new(None);

    /// Make every subsequent fill fail with `EntropyUnavailable`.
    pub fn install_fail() {
        *STATE.lock() = Some(Mode::Fail);
    }

    /// Make subsequent fills serve a deterministic nonzero stream.
    pub fn install_stream(seed: u64) {
        *STATE.lock() = Some(Mode::Stream(seed | 1));
    }

    /// Restore the hardware entropy source.
    pub fn clear() {
        *STATE.lock() = None;
    }

    /// `Some` when a test mode is installed: the fill result to use
    /// in place of the hardware source.
    pub(super) fn fill(out: &mut [u8]) -> Option<Result<(), narf_crypto::CryptoError>> {
        let mut state = STATE.lock();
        match &mut *state {
            None => None,
            Some(Mode::Fail) => Some(Err(narf_crypto::CryptoError::EntropyUnavailable)),
            Some(Mode::Stream(s)) => {
                for b in out.iter_mut() {
                    *s ^= *s >> 12;
                    *s ^= *s << 25;
                    *s ^= *s >> 27;
                    *b = (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
                }
                Some(Ok(()))
            }
        }
    }
}

// ── Pump statistics ─────────────────────────────────────────────────

/// Cumulative pump counters for one controller.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PumpStats {
    pub events_seen: u64,
    pub acl_received: u64,
    pub acl_sent: u64,
    pub commands_sent: u64,
    pub frames_dropped_unknown_handle: u64,
    pub frames_dropped_unrouted_cid: u64,
    pub frames_dropped_no_credit: u64,
    /// Received frames dropped because their reader has fallen a whole
    /// receive queue behind.
    pub frames_dropped_rx_full: u64,
    pub socket_events_dropped: u64,
    pub transport_errors: u64,
    /// SCO frames received from the transport and staged on a link.
    pub sco_received: u64,
}

/// Work performed by one [`pump_once`] step.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PumpStep {
    pub events: u32,
    pub acl_received: u32,
    pub acl_sent: u32,
    pub commands_sent: u32,
    /// SCO frames received from the transport and staged on a link.
    pub sco_received: u32,
    /// ISO frames delivered to the bounded raw socket queue.
    pub iso_received: u32,
}

impl PumpStep {
    pub fn is_idle(&self) -> bool {
        self.events == 0
            && self.acl_received == 0
            && self.acl_sent == 0
            && self.commands_sent == 0
            && self.sco_received == 0
            && self.iso_received == 0
    }
}

/// What an outbound channel-open (#1532) is opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutboundKind {
    /// LE credit-based channel to `psm`.
    LeCoc { psm: u16 },
    /// BR/EDR generic channel to `psm`.
    BrEdr { psm: u16 },
    /// RFCOMM DLC to server `channel` (mux open + SABM exchange).
    Rfcomm { channel: u8 },
}

/// Progress of one outbound channel-open (#1532). The record lives
/// in `PumpCore::outbound` from the socket's first `connect()` call
/// until the socket takes the completed (or refused) outcome; the
/// pump drives it from HCI events and signalling responses. A
/// record in `Open` owns its channel (already socket-claimed, so
/// `accept` can never steal it); a record in `Refused`/`Failed`
/// carries the terminal outcome for one poll, then is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutboundState {
    /// No ACL link yet; the HCI connection is being established.
    AclPending,
    /// The link is up and is being authenticated or encrypted first.
    SecurityPending,
    /// Channel-open request sent; awaiting the peer's response.
    RequestSent,
    /// BR/EDR Connection Response accepted; Configure Request sent.
    Configuring,
    /// RFCOMM mux channel open; SABM on DLCI 0 sent.
    MuxSabmSent,
    /// Mux open; SABM on the target DLCI sent.
    DlcSabmSent,
    /// Channel/DLC open and socket-claimed; takeable by `connect`.
    Open,
    /// Peer refused the open; the value is the L2CAP result code.
    Refused(u16),
    /// Failed below L2CAP (link failure, DM, Command Reject).
    Failed,
}

/// One in-flight outbound channel-open (#1532).
#[derive(Clone, Copy, Debug)]
struct OutboundOpen {
    /// Peer address in the HCI domain (`[address type,
    /// bdaddr...]`, 0 public / 1 random): this is what
    /// `Connection.peer_addr` holds, so the live-ACL lookup and
    /// `advance_outbound_on_acl` compare equal. The socket-domain
    /// peer is converted on entry (`socket_peer_to_hci`) and back
    /// on `Open` (`hci_peer_to_socket`).
    peer: [u8; 7],
    kind: OutboundKind,
    state: OutboundState,
    /// Signalling identifier of the outstanding request (0 = none).
    ident: u8,
    /// Second identifier (BR/EDR Configure Request).
    ident2: u8,
    /// ACL handle once the link exists (0 while waiting for it).
    handle: u16,
    /// Our local CID once allocated.
    local_cid: u16,
    /// The peer's CID once the open succeeds.
    peer_cid: u16,
    /// RFCOMM DLCI once the DLC opens (0 for L2CAP).
    dlci: u8,
    /// `BT_SECURITY_*` level the link needs before the open is sent.
    sec_level: u8,
    /// The link was already asked for that level once.
    asked: bool,
}

impl OutboundOpen {
    fn new(peer: [u8; 7], kind: OutboundKind, sec_level: u8) -> Self {
        Self {
            peer,
            kind,
            state: OutboundState::AclPending,
            ident: 0,
            ident2: 0,
            handle: 0,
            local_cid: 0,
            peer_cid: 0,
            dlci: 0,
            sec_level,
            asked: false,
        }
    }

    /// Whether this record is the open the socket is polling for
    /// (`psm` is the PSM, or the RFCOMM server channel).
    fn matches(&self, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> bool {
        if self.peer != peer {
            return false;
        }
        match (self.kind, rfcomm) {
            (OutboundKind::LeCoc { psm: p }, false) => le && p == psm,
            (OutboundKind::BrEdr { psm: p }, false) => !le && p == psm,
            (OutboundKind::Rfcomm { channel }, true) => !le && channel as u16 == psm,
            _ => false,
        }
    }
}

// ── Per-connection state ────────────────────────────────────────────

/// The pump's own answers may queue twice this for transmission on one
/// link, with each packet charged [`TX_PACKET_OVERHEAD`] beside its bytes:
/// Linux's default for a socket. What sockets queue has limits of its own
/// (see `pump_buffers.rs`).
const TX_QUEUE_LIMIT: usize = 212_992;

/// Linux's `sk_buff` truesize overhead.
const TX_PACKET_OVERHEAD: usize = narf_net::raw_sock::SKB_TRUESIZE_OVERHEAD;

/// What a queued ACL packet counts for against its owner's limit.
fn tx_charge(packet: &[u8]) -> usize {
    packet.len() + TX_PACKET_OVERHEAD
}

/// One encoded ACL packet behind the controller's buffer credits.
#[derive(Debug)]
struct QueuedAcl {
    packet: Vec<u8>,
    owner: TxOwner,
}

/// The connection handle an encoded ACL packet is for (§5.4.2).
fn packet_handle(packet: &[u8]) -> u16 {
    match packet {
        [lo, hi, ..] => u16::from_le_bytes([*lo, *hi]) & 0x0FFF,
        _ => 0,
    }
}

/// One side of a pairing: the pump drives a responder for
/// peer-initiated pairings and an initiator for peer Security
/// Requests and application triggers. Exactly one session per
/// connection — a second pairing attempt while one is in flight is
/// refused by the initiator API and routed into the live session
/// for inbound PDUs.
#[derive(Debug)]
enum SmpSession {
    Responder(Responder<NarfSmpCrypto>),
    Initiator(Initiator<NarfSmpCrypto>),
}

/// One ACL connection tracked by the pump.
#[derive(Debug)]
struct Connection {
    handle: u16,
    le: bool,
    /// `[address_type, bd_addr(wire order, 6)]` of the peer: its
    /// identity address once that is known (Linux `hci_conn::dst`).
    peer_addr: [u8; 7],
    /// The address the peer made the link with, which its pairing is
    /// computed over (Linux `hci_conn::init_addr` / `resp_addr`).
    on_air: [u8; 7],
    /// The address this side made it with.
    own_on_air: [u8; 7],
    /// The peer no longer has the key it bonded with (Linux
    /// `HCI_CONN_AUTH_FAILURE`).
    auth_failure: bool,
    dispatcher: l2cap::Dispatcher,
    smp: Option<SmpSession>,
    /// GATT client record, present only on central-role
    /// connections (issue #1313). Peripheral-role connections
    /// keep server-only dispatch.
    client: Option<gatt_client::Client>,
    /// HOGP client record, present only once a central-role
    /// connection's peer has been attached as a HID device
    /// (issue #1314, via `hogp_attach`).
    hogp: Option<HogpClient>,
    /// Channel Selection Algorithm (§7.7.65.20) reported for this
    /// connection, if the controller has sent one: 0x00 = #1,
    /// 0x01 = #2. Extended-create connections always get one
    /// immediately after Enhanced Connection Complete (§7.8.66).
    channel_selection_algorithm: Option<u8>,
    encrypted: bool,
    /// The key the encryption runs on, as services see it.
    cipher: LinkCipher,
    /// SABMs waiting for the link's security.
    held_dlcs: Vec<HeldDlc>,
    /// Send buffers of the sockets on this link.
    tx: Vec<SocketTx>,
    /// What sockets send on DLCs that their peer has stopped.
    held_sends: Vec<HeldSend>,
    /// Charge of the pump's own answers in `PumpCore::pending_acl` (see
    /// [`TX_QUEUE_LIMIT`]).
    tx_answers: usize,
    /// This link's share of `PumpCore::acl_in_flight`.
    tx_in_flight: u32,
    /// The peer made this side queue answers beyond any use it has for
    /// them: the link is to be dropped.
    tx_overrun: bool,
    /// Dynamic-CID allocator for this connection's channels.
    cid_alloc: CidAllocator,
    /// Open L2CAP channel servers (LE COC + BR/EDR), in open order.
    channels: Vec<Channel>,
}

impl Connection {
    fn new(handle: u16, le: bool, peer_addr: [u8; 7]) -> Self {
        Self {
            handle,
            le,
            peer_addr,
            on_air: peer_addr,
            own_on_air: [0; 7],
            auth_failure: false,
            dispatcher: l2cap::Dispatcher::new(),
            smp: None,
            client: None,
            hogp: None,
            channel_selection_algorithm: None,
            encrypted: false,
            cipher: LinkCipher::default(),
            held_dlcs: Vec::new(),
            tx: Vec::new(),
            held_sends: Vec::new(),
            tx_answers: 0,
            tx_in_flight: 0,
            tx_overrun: false,
            cid_alloc: CidAllocator::new(),
            channels: Vec::new(),
        }
    }

    /// Position of the open channel with `local_cid`, if any.
    fn channel_pos(&self, local_cid: u16) -> Option<usize> {
        self.channels
            .iter()
            .position(|c| c.local_cid() == local_cid)
    }
}

// ── SCO link state (issue #814) ─────────────────────────────────────

/// One established SCO/eSCO link: the Synchronous Connection
/// Complete's handle + negotiated lengths, the ACL handle it rides
/// on, and staged inbound frames.
///
/// Negotiated link state (`voice_setting`, `tx_packet_length`,
/// `rx_packet_length`) is recorded for future SCO_CONNINFO
/// reporting; no reader exists yet.
#[allow(dead_code)]
#[derive(Debug)]
struct ScoLink {
    /// SCO connection handle (from Synchronous Connection Complete).
    handle: u16,
    /// ACL connection handle this SCO link rides on.
    acl_handle: u16,
    /// Peer bdaddr (wire order).
    peer: [u8; 6],
    /// Voice setting the link was opened with (socket BT_VOICE).
    voice_setting: u16,
    /// Negotiated packet lengths from Synchronous Connection Complete.
    tx_packet_length: u16,
    rx_packet_length: u16,
    /// SCO MTU for send (controller Read Buffer Size SCO MTU, 60
    /// when unset — Linux `sco_conn_add`).
    mtu: u16,
    /// Peer class of device (SCO_CONNINFO; zeros when unknown).
    dev_class: [u8; 3],
    /// Staged inbound SCO payloads awaiting `drain_sco_rx`.
    rx: RxQueue,
    /// Claimed by a socket's `sco_connect_status` poll. A link is
    /// claimed at most once: a second socket connecting to the same
    /// peer gets AlreadyConnected until the link goes away.
    claimed: bool,
}

/// Outbound SCO setup in flight (at most one per controller — the
/// classic phase machine pages one peer at a time).
#[derive(Debug)]
struct PendingSco {
    /// Peer bdaddr (wire order).
    peer: [u8; 6],
    /// Voice setting the socket asked for.
    voice_setting: u16,
    /// ACL handle once the peer's ACL connection is up; None while paging.
    acl_handle: Option<u16>,
    /// Setup Synchronous Connection already issued; awaiting
    /// Synchronous Connection Complete.
    setup_sent: bool,
    /// Terminal outcome recorded once the setup can no longer
    /// complete (refused Setup Sync, failed page, dead ACL, dead
    /// transport). Consumed by `sco_connect_status` / a re-entered
    /// `sco_connect`, which report it verbatim.
    failed: Option<BtScoConnectResult>,
}

// ── Pump core ───────────────────────────────────────────────────────

/// One controller's PSM and server channel registry, shared by its core
/// and its slot. The lock is held for single registry calls only.
type SharedServers = Arc<IrqSafeSpinLock<ServerRegistry>>;

/// The dispatch state for one controller. Owned by the registry slot
/// but taken out for the duration of a [`pump_once`] step so no
/// `IrqSafeSpinLock` is ever held across transport I/O (the USB
/// transport bridges through `block_on`, which deadlocks with an
/// IRQ-safe lock held).
pub struct PumpCore {
    index: usize,
    transport: Arc<dyn HciTransport>,
    info: ControllerInfo,
    connections: Vec<Connection>,
    gatt: GattServer,
    /// PSM → channel-server registry (SDP + RFCOMM pre-registered
    /// on BR/EDR; LE services register explicitly).
    servers: SharedServers,
    /// SDP record database, shared by all connections.
    sdp: SdpServer,
    /// GAP central initiator state (issue #1312): scan discovery +
    /// outbound connection setup. Driven by `dispatch_event` for
    /// inbound reports/completions and by the `central_*` API for
    /// outbound issuance.
    central: gap::Central,
    /// Connection parameters waiting on scan-disable completion:
    /// Connection parameters waiting on scan-disable completion:
    /// `central_connect` / `central_connect_ext` from Scanning
    /// issue Set_Scan_Enable(0) first and only issue the create
    /// command once the disable completes, so the controller is
    /// never asked to initiate while it is still scanning.
    pending_connect: Option<PendingConnect>,
    /// The address the last LE Create Connection went out under.
    initiating_as: [u8; 7],
    /// The peer it names.
    initiating_to: [u8; 7],
    /// The BR/EDR peer whose Connection Request was accepted last, and the
    /// class it gave.
    called_by: ([u8; 6], [u8; 3]),
    /// LE auto-connect engine (mgmt ADD_DEVICE action 0x02): the
    /// filter accept list it programmed and the accept-list create
    /// it keeps pending. See [`crate::autoconnect`].
    autoconn: AutoConnect,
    /// GAP extended scanner state (issue #823): extended scan
    /// discovery. Mirrors the legacy `central` field; driven by
    /// `dispatch_event` for inbound extended reports / scan timeout
    /// and by the `ext_central_*` API for outbound issuance.
    ext_central: gap::ExtendedScanner,
    /// Advertising sets owned by this controller (issue #823), keyed
    /// by handle. Driven by `dispatch_event` (Advertising Set
    /// Terminated, Scan Request Received) and the `ext_adv_*` API.
    ext_adv_sets: Vec<gap::AdvertisingSet>,
    /// Advertising payloads waiting on the parameters completion of
    /// an `ext_adv_start` chain: `ext_adv_start` issues parameters
    /// first and the data / scan-response / enable commands follow
    /// on successive Command Completes. Only one chain runs at a
    /// time — a second `ext_adv_start` while one is in flight is
    /// refused — so the completion arms can find their set by phase.
    pending_ext_adv: Option<PendingExtAdv>,
    /// Classic BR/EDR central initiator state (issue #1315): inquiry
    /// discovery + outbound paging. Mirrors the LE `central` field;
    /// driven by `dispatch_event` and the `classic_*` API.
    classic: classic::ClassicCentral,
    /// BR/EDR pairing records, one per peer with a live or pending
    /// link (Linux keeps these on `hci_conn`). Driven by the Classic
    /// security events and the `classic_pair` family; see
    /// `pump_classic_pairing.rs`.
    classic_pairings: Vec<crate::classic_security::Pairing>,
    /// LE periodic advertising broadcaster state (issue #1560):
    /// which advertising handle carries a periodic train and
    /// whether it is enabled. Driven by `dispatch_event` (command
    /// completions) and the `periodic_adv_*` API.
    periodic_adv: gap::PeriodicAdvertiser,
    /// LE periodic advertising sync receiver state (issue #1560):
    /// creating / synced / lost. Driven by `dispatch_event` (sync
    /// subevents + command completions) and the `periodic_adv_*` API.
    periodic_sync: gap::PeriodicSync,
    /// Outcome of the most recent §7.8.89..92 sync-transfer
    /// command (issue #1654), from its Command Complete. The
    /// transfer commands change no phase — the sync stays Synced
    /// and the train stays Enabled — so the completion is recorded
    /// here rather than in either state machine; the pump API /
    /// fixtures read it via `periodic_sync_transfer_last_outcome`.
    last_sync_transfer: Option<gap::SyncTransferOutcome>,
    /// Page deferred while an inquiry is being cancelled:
    /// `classic_connect` from Inquiring issues Inquiry_Cancel first
    /// and only issues Create_Connection once Inquiry Complete
    /// arrives, so the controller is never asked to page while it
    /// is still inquiring.
    pending_page: Option<classic::PageRequest>,
    /// Write_Scan_Enable mode awaiting its Command Complete; applied
    /// to `classic.scan_mode` only on success.
    pending_scan_mode: Option<u8>,
    /// BD_ADDR of the in-flight HCI_Remote_Name_Request, if any.
    /// Only one name request may be outstanding (the controller
    /// rejects a second with Command Disallowed); cleared on its
    /// Remote Name Request Complete, or on a refused Command
    /// Status (no Complete follows a refusal).
    pending_name: Option<[u8; 6]>,
    /// Handles with a host-initiated HCI Disconnect in flight, in
    /// issue order (issue #1527): [`PumpCore::disconnect`] sends
    /// HCI_Disconnect and records the handle here; the
    /// Disconnection Complete removes it, or a refused Command
    /// Status does (no Complete follows a refusal — same
    /// discipline as `pending_name`). Command Status events arrive
    /// in issue order (Vol 4 Part E §7.7.15: one status per
    /// command, in order), so a refused status belongs to the
    /// oldest entry. A second disconnect for a handle already
    /// queued here is refused as already-disconnecting instead of
    /// sending the controller a duplicate Disconnect.
    disconnecting: VecDeque<u16>,
    /// Write_Inquiry_Mode mode awaiting its Command Complete;
    /// applied to `classic.inquiry_mode` only on success.
    pending_inquiry_mode: Option<u8>,
    /// Bonds from completed pairings (driver-domain state, never a
    /// global, never exposed to userspace). Survives disconnects;
    /// lost on controller removal or reboot.
    bonds: BondStore,
    /// Provisioned sealing key for the on-disk bond image
    /// (#818). `None` until a key service provisions one — with
    /// no key, sealing is disabled and `sealed_bonds` stays
    /// `None`; bonds are in-memory only. The key is never derived
    /// here: key custody belongs to the suspend programme's
    /// KEYS domain (#996–#1008), and this slot is the hookup
    /// point, not a key service.
    bond_sealing_key: Option<[u8; 32]>,
    /// Latest sealed bond image (`nonce ‖ ciphertext ‖ tag`,
    /// ChaCha20-Poly1305 over the versioned store encoding).
    /// Refreshed after every store mutation while a key is
    /// provisioned; the future disk layer reads it via
    /// `sealed_bonds_image` and restores via
    /// `restore_sealed_bonds`. `None` while sealing is disabled.
    sealed_bonds: Option<Vec<u8>>,
    /// Channels claimed by AF_BLUETOOTH sockets via `accept`, as
    /// (ACL handle, local CID, DLCI). DLCI is 0 for L2CAP channels;
    /// for RFCOMM it names the claimed DLC, so one mux can serve
    /// several server channels at once. A claimed channel/DLC is
    /// owned by its socket: a later `accept` never returns it twice,
    /// and the pump's own services never route to it. Service
    /// channels (SDP/RFCOMM) are never claimed as L2CAP channels.
    /// Released when the socket disconnects it, the peer
    /// disconnects it, or its connection goes away — every
    /// channel-removal site releases, so a reused CID is never
    /// shadowed by a stale claim.
    claimed: Vec<(u16, u16, u8)>,
    /// Claims whose channel, or whole link, ended before their socket has
    /// closed. It still names them, so they are not given to anybody else.
    ended: Vec<(u16, u16, u8)>,
    /// In-flight outbound channel-opens (issue #1532), driven by
    /// HCI events and signalling responses; see [`OutboundOpen`].
    outbound: Vec<OutboundOpen>,
    /// Next L2CAP signalling identifier for outbound requests.
    /// 0 is never issued (it marks commands that expect no
    /// response); the counter cycles 1..=255.
    next_signal_ident: u8,
    /// Encoded outbound ACL packets awaiting flow-control credits.
    pending_acl: VecDeque<QueuedAcl>,
    /// Controller-wide ACL packets currently with the controller.
    acl_in_flight: u32,
    /// Links whose Read Encryption Key Size has not completed, in the
    /// order asked; `None` for one that has gone since.
    key_size_reads: VecDeque<Option<u16>>,
    /// Commands that secure a link and have no Command Status yet, in the
    /// order sent: opcode, and link as in `key_size_reads`.
    security_commands: VecDeque<(u16, Option<u16>)>,
    /// Established SCO links (issue #814): one per peer, owned by
    /// the AF_BLUETOOTH SCO socket that connected it. A link's SCO
    /// handle dies with its ACL connection (Disconnection Complete
    /// removes both).
    sco_links: Vec<ScoLink>,
    /// Outbound SCO setup in flight.
    pending_sco: Option<PendingSco>,
    stats: PumpStats,
}

impl fmt::Debug for PumpCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PumpCore")
            .field("index", &self.index)
            .field("info", &self.info)
            .field("connections", &self.connections.len())
            .field("central_phase", &self.central.phase)
            .field("ext_central_phase", &self.ext_central.phase)
            .field("ext_adv_sets", &self.ext_adv_sets.len())
            .field("classic_phase", &self.classic.phase)
            .field("periodic_adv_phase", &self.periodic_adv.phase)
            .field("periodic_sync_phase", &self.periodic_sync.phase)
            .field("last_sync_transfer", &self.last_sync_transfer)
            .field("bonds", &self.bonds.len())
            .field("claimed", &self.claimed.len())
            .field("outbound", &self.outbound.len())
            .field("pending_acl", &self.pending_acl.len())
            .field("acl_in_flight", &self.acl_in_flight)
            .field("sco_links", &self.sco_links.len())
            .field("pending_sco", &self.pending_sco.is_some())
            .finish_non_exhaustive()
    }
}

impl PumpCore {
    pub fn new(index: usize, transport: Arc<dyn HciTransport>, info: ControllerInfo) -> Self {
        let mut gatt = GattServer::new();
        services::mount_gap_service(&mut gatt.db, "NARF", services::APPEARANCE_GENERIC_COMPUTER);
        services::mount_gatt_service(&mut gatt.db);
        services::mount_device_information_service(
            &mut gatt.db,
            &services::DeviceInformation {
                manufacturer: Some("NARF"),
                model: Some("narf-bluetooth"),
                firmware_revision: Some("1.0"),
                ..Default::default()
            },
        );
        services::mount_battery_service(&mut gatt.db, 100);
        // HID service mount (#1314): always mounted like
        // GAP/GATT/DIS/Battery. Mounting alone does not
        // advertise, and the server cannot emit notifications
        // yet — a central can read the map and flip Protocol
        // Mode, but receives no input reports from this mount.
        services::mount_hid_service(&mut gatt.db);
        let initiating_as = le_address(0, &info.bd_addr);
        Self {
            index,
            transport,
            info,
            connections: Vec::new(),
            gatt,
            servers: Arc::new(IrqSafeSpinLock::new(ServerRegistry::new())),
            sdp: SdpServer::new(),
            central: gap::Central::new(),
            pending_connect: None,
            initiating_as,
            initiating_to: [0; 7],
            called_by: ([0; 6], [0; 3]),
            autoconn: AutoConnect::default(),
            ext_central: gap::ExtendedScanner::new(),
            ext_adv_sets: Vec::new(),
            pending_ext_adv: None,
            classic: classic::ClassicCentral::new(),
            classic_pairings: Vec::new(),
            periodic_adv: gap::PeriodicAdvertiser::new(),
            periodic_sync: gap::PeriodicSync::new(),
            last_sync_transfer: None,
            pending_page: None,
            pending_scan_mode: None,
            pending_name: None,
            disconnecting: VecDeque::new(),
            pending_inquiry_mode: None,
            bonds: BondStore::new(),
            bond_sealing_key: None,
            sealed_bonds: None,
            claimed: Vec::new(),
            ended: Vec::new(),
            outbound: Vec::new(),
            next_signal_ident: 0,
            pending_acl: VecDeque::new(),
            acl_in_flight: 0,
            key_size_reads: VecDeque::new(),
            security_commands: VecDeque::new(),
            sco_links: Vec::new(),
            pending_sco: None,
            stats: PumpStats::default(),
        }
    }

    pub fn index(&self) -> usize {
        self.index
    }

    pub fn connection_count(&self) -> usize {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        self.connections.len()
    }

    /// Channel Selection Algorithm recorded for `handle`
    /// (§7.7.65.20): outer `None` = no such connection; inner
    /// `None` = no CSA event received yet for it.
    pub fn connection_channel_selection(&self, handle: u16) -> Option<Option<u8>> {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        self.connections
            .iter()
            .find(|c| c.handle == handle)
            .map(|c| c.channel_selection_algorithm)
    }

    pub fn stats(&self) -> PumpStats {
        self.stats
    }

    /// Whether `handle`/`local_cid`/`dlci` is claimed by a socket
    /// (DLCI 0 for L2CAP channels).
    fn is_claimed(&self, handle: u16, local_cid: u16, dlci: u8) -> bool {
        self.claimed.contains(&(handle, local_cid, dlci))
    }

    /// Release every socket claim on (`handle`, `local_cid`) — all
    /// DLCIs. Call whenever the channel goes away. Its CID stays unused
    /// until the sockets have closed too (see `PumpCore::socket_closed`).
    fn release_claims(&mut self, handle: u16, local_cid: u16) {
        self.end_claims(|(h, c, _)| (h, c) == (handle, local_cid));
        self.forget_socket_tx(handle, local_cid, None);
    }

    /// Release every socket claim on a connection (connection gone). A
    /// later link may have its handle, so the CIDs stay unused as above.
    fn release_handle_claims(&mut self, handle: u16) {
        self.end_claims(|(h, _, _)| h == handle);
    }

    /// The channels under these claims are gone, their sockets not yet.
    fn end_claims(&mut self, gone: impl Fn((u16, u16, u8)) -> bool) {
        let ended = &mut self.ended;
        self.claimed.retain(|claim| {
            let ends = gone(*claim);
            if ends {
                ended.push(*claim);
            }
            !ends
        });
    }

    /// Release one RFCOMM DLC claim (DLCI closed, mux survives).
    fn release_dlc_claim(&mut self, handle: u16, local_cid: u16, dlci: u8) {
        self.claimed
            .retain(|(h, c, d)| !(*h == handle && *c == local_cid && *d == dlci));
        self.forget_socket_tx(handle, local_cid, Some(dlci));
    }

    /// Claim the oldest unclaimed socket-claimable channel opened by
    /// a peer to `psm`: LE CoC channels for an LE listener, generic
    /// BR/EDR channels otherwise. Service channels (SDP/RFCOMM) are
    /// never claimable — they belong to the pump's own services.
    /// Returns (ACL handle, local CID, peer CID, peer address).
    /// The peer address is in the socket domain: `Connection.peer_addr`
    /// is HCI domain, so an LE peer converts here (0 public -> 1,
    /// 1 random -> 2) exactly as the outbound `take` converts on
    /// `Open` — the socket layer reports this peer verbatim.
    pub fn take_pending_channel(&mut self, psm: u16, le: bool) -> Option<(u16, u16, u16, [u8; 7])> {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        for conn in self.connections.iter() {
            for ch in conn.channels.iter() {
                let (matches, local_cid, peer_cid) = match ch {
                    Channel::Le(lech) if le && lech.le_psm == psm => {
                        (true, lech.local_cid, lech.peer_cid)
                    }
                    Channel::BrEdr(brch)
                        if !le
                            && brch.psm == psm
                            && brch.is_open()
                            && matches!(brch.service, ChannelService::Generic { .. }) =>
                    {
                        (true, brch.local_cid, brch.peer_cid)
                    }
                    _ => (false, 0, 0),
                };
                if matches && !self.is_claimed(conn.handle, local_cid, 0) {
                    self.claimed.push((conn.handle, local_cid, 0));
                    return Some((
                        conn.handle,
                        local_cid,
                        peer_cid,
                        hci_peer_to_socket(conn.peer_addr, le),
                    ));
                }
            }
        }
        None
    }

    /// Whether an unclaimed socket-claimable channel to `psm` is
    /// pending (non-consuming peek for poll/accept readiness).
    pub fn pending_channel(&self, psm: u16, le: bool) -> bool {
        for conn in self.connections.iter() {
            for ch in conn.channels.iter() {
                let matches = match ch {
                    Channel::Le(lech) => le && lech.le_psm == psm,
                    Channel::BrEdr(brch) => {
                        !le && brch.psm == psm
                            && brch.is_open()
                            && matches!(brch.service, ChannelService::Generic { .. })
                    }
                };
                if matches && !self.is_claimed(conn.handle, ch.local_cid(), 0) {
                    return true;
                }
            }
        }
        false
    }

    /// Send one SDU on the open channel (`handle`, `local_cid`).
    /// LE CoC: segmented into K-frames against the peer's MPS and
    /// credit budget (all-or-nothing — see
    /// `LeCocChannel::take_send_frames`). BR/EDR generic: one
    /// B-frame. Returns the bytes sent. Frames are flushed to the
    /// transport here, so a caller outside a pump step still moves
    /// the bytes.
    pub fn send_channel(
        &mut self,
        handle: u16,
        local_cid: u16,
        payload: &[u8],
    ) -> Result<usize, BtSendError> {
        if payload.is_empty() {
            return Ok(0);
        }
        if self.sends_wait(handle, local_cid, 0) {
            return Err(BtSendError::Busy);
        }
        let conn_idx = match self.connections.iter().position(|c| c.handle == handle) {
            Some(i) => i,
            None => return Err(BtSendError::NoChannel),
        };
        let le = self.connections[conn_idx].le;
        let pos = match self.connections[conn_idx].channel_pos(local_cid) {
            Some(p) => p,
            None => return Err(BtSendError::NoChannel),
        };
        if self.connections[conn_idx].tx_full(local_cid, 0) {
            return Err(BtSendError::Busy);
        }
        let owner = TxOwner::Socket {
            cid: local_cid,
            dlci: 0,
        };
        match &mut self.connections[conn_idx].channels[pos] {
            Channel::Le(ch) => {
                let peer_cid = ch.peer_cid;
                let frames = match ch.take_send_frames(payload) {
                    Some(f) => f,
                    None => {
                        // Distinguish the two refusals without
                        // re-deriving the budget: an oversize SDU
                        // is TooBig, anything else is credit.
                        if payload.len() > ch.peer_mtu as usize {
                            return Err(BtSendError::TooBig);
                        }
                        return Err(BtSendError::NoCredits);
                    }
                };
                for frame in frames {
                    self.queue_acl(handle, le, &BFrame::new(peer_cid, frame), owner);
                }
            }
            Channel::BrEdr(ch) => match &ch.service {
                ChannelService::Generic { .. } => {
                    // The peer's configured MTU bounds one SDU (§5.1).
                    if payload.len() > ch.peer_mtu as usize {
                        return Err(BtSendError::TooBig);
                    }
                    let peer_cid = ch.peer_cid;
                    let frame = BFrame::new(peer_cid, payload.to_vec());
                    self.queue_acl(handle, le, &frame, owner);
                }
                // Service channels are never socket-held; a stale
                // socket that kept one must not inject into the
                // service's stream.
                ChannelService::Sdp | ChannelService::Rfcomm(_) => {
                    return Err(BtSendError::WrongService);
                }
            },
        }
        self.flush_acl();
        Ok(payload.len())
    }

    /// Whether staged inbound data awaits on the open channel
    /// (`handle`, `local_cid`) — non-consuming peek for poll.
    pub fn channel_rx_pending(&self, handle: u16, local_cid: u16) -> bool {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        let Some(conn) = self.connections.iter().find(|c| c.handle == handle) else {
            return false;
        };
        let Some(pos) = conn.channel_pos(local_cid) else {
            return false;
        };
        match &conn.channels[pos] {
            Channel::Le(ch) => !ch.rx.is_empty(),
            Channel::BrEdr(ch) => match &ch.service {
                ChannelService::Generic { rx } => !rx.is_empty(),
                // SDP traffic is synchronous request/response and
                // RFCOMM DLCs have their own peek; neither stages
                // on the channel itself.
                ChannelService::Sdp | ChannelService::Rfcomm(_) => false,
            },
        }
    }

    /// Tear down the open channel (`handle`, `local_cid`): release
    /// the socket claim, remove the channel, and send the peer a
    /// Disconnection Request on the connection's signalling CID.
    /// `false` when no such channel exists. The peer's own
    /// Disconnection Request takes the same path through
    /// `answer_*_signalling`, which also releases the claim.
    pub fn disconnect_channel(&mut self, handle: u16, local_cid: u16) -> bool {
        let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) else {
            return false;
        };
        let Some(pos) = self.connections[conn_idx].channel_pos(local_cid) else {
            return false;
        };
        let (peer_cid, le) = {
            let ch = &self.connections[conn_idx].channels[pos];
            (ch.peer_cid(), self.connections[conn_idx].le)
        };
        self.connections[conn_idx].channels.remove(pos);
        self.release_claims(handle, local_cid);
        // Identifier 0 is illegal on every signalling channel (§4);
        // peers drop such a command, so the request needs a real one.
        let ident = self.next_signal_ident();
        let cmd = l2cap::build_disconnection_request(ident, peer_cid, local_cid);
        let mut payload = Vec::new();
        cmd.encode(&mut payload);
        let cid = if le {
            CID_LE_SIGNALLING
        } else {
            CID_SIGNALLING
        };
        self.queue_frame(handle, le, &BFrame::new(cid, payload));
        self.flush_acl();
        true
    }

    /// Claim the oldest unclaimed RFCOMM DLC opened by a peer to
    /// server `channel`: the peer (mux initiator) opens DLCI
    /// `2*channel+1` per TS 07.10 §5.4; the match is lenient on the
    /// direction bit (`dlci >> 1 == channel`) because the session
    /// mirrors any DLCI and the DLCI space partitions by server
    /// channel either way. Returns (ACL handle, local CID, peer
    /// CID, DLCI, peer address).
    pub fn take_pending_rfcomm(&mut self, channel: u8) -> Option<(u16, u16, u16, u8, [u8; 7])> {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        for conn in self.connections.iter() {
            for ch in conn.channels.iter() {
                let Channel::BrEdr(brch) = ch else {
                    continue;
                };
                let ChannelService::Rfcomm(session) = &brch.service else {
                    continue;
                };
                for dlci in session.open_dlcs() {
                    if dlci >> 1 == channel && !self.is_claimed(conn.handle, brch.local_cid, dlci) {
                        // The claim names the DLC, not the channel:
                        // the mux is shared, so a second server
                        // channel on the same L2CAP channel claims
                        // its own DLCI independently.
                        self.claimed.push((conn.handle, brch.local_cid, dlci));
                        return Some((
                            conn.handle,
                            brch.local_cid,
                            brch.peer_cid,
                            dlci,
                            conn.peer_addr,
                        ));
                    }
                }
            }
        }
        None
    }

    /// Whether an unclaimed RFCOMM DLC to server `channel` is
    /// pending (non-consuming peek for poll/accept readiness).
    pub fn pending_rfcomm(&self, channel: u8) -> bool {
        for conn in self.connections.iter() {
            for ch in conn.channels.iter() {
                let Channel::BrEdr(brch) = ch else {
                    continue;
                };
                let ChannelService::Rfcomm(session) = &brch.service else {
                    continue;
                };
                if session
                    .open_dlcs()
                    .iter()
                    .any(|d| d >> 1 == channel && !self.is_claimed(conn.handle, brch.local_cid, *d))
                {
                    return true;
                }
            }
        }
        false
    }

    /// Send one UIH frame on the open RFCOMM DLC (`handle`,
    /// `local_cid`, `dlci`). C/R follows the DLC's side (TS 07.10
    /// §5.1.1): initiator-opened DLCs (#1532) send C/R=1,
    /// responder-side DLCs C/R=0. Returns the bytes sent.
    pub fn send_rfcomm(
        &mut self,
        handle: u16,
        local_cid: u16,
        dlci: u8,
        payload: &[u8],
    ) -> Result<usize, BtSendError> {
        if payload.is_empty() {
            return Ok(0);
        }
        if self.sends_wait(handle, local_cid, dlci) {
            return Err(BtSendError::Busy);
        }
        let conn_idx = match self.connections.iter().position(|c| c.handle == handle) {
            Some(i) => i,
            None => return Err(BtSendError::NoChannel),
        };
        let le = self.connections[conn_idx].le;
        let pos = match self.connections[conn_idx].channel_pos(local_cid) {
            Some(p) => p,
            None => return Err(BtSendError::NoChannel),
        };
        if self.connections[conn_idx].tx_full(local_cid, dlci) {
            return Err(BtSendError::Busy);
        }
        let (peer_cid, open, initiator, stopped) = match &self.connections[conn_idx].channels[pos] {
            Channel::BrEdr(ch) => match &ch.service {
                ChannelService::Rfcomm(session) => (
                    ch.peer_cid,
                    session.is_dlc_open(dlci),
                    session.is_dlc_initiator(dlci),
                    !session.peer_takes_data(dlci),
                ),
                _ => return Err(BtSendError::WrongService),
            },
            Channel::Le(_) => return Err(BtSendError::WrongService),
        };
        if !open {
            return Err(BtSendError::NoChannel);
        }
        let frame = crate::rfcomm::Frame::uih(dlci, initiator, payload.to_vec());
        let frame = BFrame::new(peer_cid, frame.encode());
        // The peer's MSC or FCOff said to hold data back until it takes
        // that back, and what waits already goes first.
        if stopped || self.connections[conn_idx].holds_sends(local_cid, dlci) {
            self.hold_send(conn_idx, local_cid, dlci, frame);
            return Ok(payload.len());
        }
        let owner = TxOwner::Socket {
            cid: local_cid,
            dlci,
        };
        self.queue_acl(handle, le, &frame, owner);
        self.flush_acl();
        Ok(payload.len())
    }

    /// Whether staged inbound data awaits on the open RFCOMM DLC
    /// (`handle`, `local_cid`, `dlci`) — non-consuming peek for poll.
    pub fn rfcomm_rx_pending(&self, handle: u16, local_cid: u16, dlci: u8) -> bool {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        let Some(conn) = self.connections.iter().find(|c| c.handle == handle) else {
            return false;
        };
        let Some(pos) = conn.channel_pos(local_cid) else {
            return false;
        };
        match &conn.channels[pos] {
            Channel::BrEdr(ch) => match &ch.service {
                ChannelService::Rfcomm(session) => session.rx_pending(dlci),
                _ => false,
            },
            Channel::Le(_) => false,
        }
    }

    /// Close the open RFCOMM DLC (`handle`, `local_cid`, `dlci`)
    /// from our side: forget the DLC in the session and send the
    /// peer a DISC (C/R follows the DLC's side — 1 for
    /// initiator-opened DLCs, 0 for responder-side ones). The L2CAP
    /// channel (shared mux) survives, as do its other DLCs. `false`
    /// when no such channel/DLC exists.
    pub fn close_rfcomm_dlc(&mut self, handle: u16, local_cid: u16, dlci: u8) -> bool {
        let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) else {
            return false;
        };
        let Some(pos) = self.connections[conn_idx].channel_pos(local_cid) else {
            return false;
        };
        let (peer_cid, le, was_open, initiator) =
            match &mut self.connections[conn_idx].channels[pos] {
                Channel::BrEdr(ch) => match &mut ch.service {
                    ChannelService::Rfcomm(session) => {
                        let was_open = session.is_dlc_open(dlci);
                        let initiator = session.is_dlc_initiator(dlci);
                        session.close_dlc(dlci);
                        (
                            ch.peer_cid,
                            self.connections[conn_idx].le,
                            was_open,
                            initiator,
                        )
                    }
                    _ => return false,
                },
                Channel::Le(_) => return false,
            };
        if !was_open {
            return false;
        }
        self.release_dlc_claim(handle, local_cid, dlci);
        let frame = crate::rfcomm::Frame::disc(dlci, initiator);
        self.queue_frame(handle, le, &BFrame::new(peer_cid, frame.encode()));
        self.flush_acl();
        true
    }

    /// Drain staged SDUs/payloads for an LE COC or generic BR/EDR
    /// channel. Returns None when no such connection/channel
    /// exists; an SDP channel drains as an empty vec (its traffic
    /// is synchronous request/response, never staged), as does an
    /// RFCOMM channel (use [`drain_rfcomm_rx`] for its DLCs). Credits
    /// the reading frees for the peer are queued here and leave with
    /// the next pump step: the caller may hold the registry lock.
    pub fn drain_channel_rx(&mut self, handle: u16, cid: u16) -> Option<Vec<Vec<u8>>> {
        self.take_channel_rx(handle, cid, usize::MAX)
    }

    /// [`Self::drain_channel_rx`] for no more than `most` SDUs. The rest
    /// goes on counting against the socket's `SO_RCVBUF`.
    pub fn take_channel_rx(&mut self, handle: u16, cid: u16, most: usize) -> Option<Vec<Vec<u8>>> {
        let conn = self.connection_mut(handle)?;
        let pos = conn.channel_pos(cid)?;
        match &mut conn.channels[pos] {
            Channel::Le(ch) => {
                let sdus = ch.take_rx_up_to(most);
                let credits = ch.take_top_up();
                self.grant_le_credits(handle, cid, credits);
                Some(sdus)
            }
            Channel::BrEdr(ch) => match &mut ch.service {
                ChannelService::Generic { rx } => Some(rx.take_up_to(most)),
                ChannelService::Sdp | ChannelService::Rfcomm(_) => Some(Vec::new()),
            },
        }
    }

    /// Grant the peer `credits` more K-frames on our LE channel `cid`
    /// with a Flow Control Credit (§4.24). No response is defined for
    /// it, but identifier 0 is still illegal (§4) and peers drop it.
    fn grant_le_credits(&mut self, handle: u16, cid: u16, credits: u16) {
        if credits == 0 {
            return;
        }
        let ident = self.next_signal_ident();
        let cmd = l2cap::build_le_flow_control_credit(ident, cid, credits);
        let mut payload = Vec::new();
        cmd.encode(&mut payload);
        self.queue_frame(handle, true, &BFrame::new(CID_LE_SIGNALLING, payload));
    }

    /// Drain staged UIH payloads for one RFCOMM DLCI on a channel.
    /// Returns None when no such connection/channel exists. A peer that
    /// was told to stop is told to go on; like credits in
    /// [`Self::drain_channel_rx`], that frame is only queued here.
    pub fn drain_rfcomm_rx(&mut self, handle: u16, cid: u16, dlci: u8) -> Option<Vec<Vec<u8>>> {
        self.take_rfcomm_rx(handle, cid, dlci, usize::MAX)
    }

    /// [`Self::drain_rfcomm_rx`] for no more than `most` payloads.
    pub fn take_rfcomm_rx(
        &mut self,
        handle: u16,
        cid: u16,
        dlci: u8,
        most: usize,
    ) -> Option<Vec<Vec<u8>>> {
        let conn = self.connection_mut(handle)?;
        let peer_cid = conn.channels[conn.channel_pos(cid)?].peer_cid();
        let Some(session) = conn.rfcomm_session_mut(cid) else {
            return Some(Vec::new());
        };
        let staged = session.drain_rx_up_to(dlci, most);
        if let Some(resume) = session.take_flow_resume(dlci) {
            self.queue_frame(handle, false, &BFrame::new(peer_cid, resume.encode()));
        }
        Some(staged)
    }

    // ── Outbound channel-open client (issue #1532) ───────────────
    //
    // `connect()` from our side: LE credit-based Connection Request
    // initiation (+ credit flow), BR/EDR Connection Request
    // initiation, and RFCOMM session/DLC establishment initiated by
    // us (SABM on DLCI 0, then DLC open). The socket layer polls
    // `connect_outbound` until the open completes or fails; the
    // pump drives the record from HCI events (ACL establishment)
    // and signalling responses. SCO connect is NOT here (#817).

    /// Next signalling identifier for an outbound request. 0 is
    /// never issued (it marks commands that expect no response);
    /// the counter cycles 1..=255.
    fn next_signal_ident(&mut self) -> u8 {
        self.next_signal_ident = self.next_signal_ident.wrapping_add(1);
        if self.next_signal_ident == 0 {
            self.next_signal_ident = 1;
        }
        self.next_signal_ident
    }

    /// The peer an outbound record is kept under for the socket address
    /// `peer`: an LE peer's identity, which its link goes by.
    fn outbound_peer(&self, peer: [u8; 7], le: bool) -> [u8; 7] {
        let peer = socket_peer_to_hci(peer);
        if le {
            identity::resolve(self.index as u16, &peer)
        } else {
            peer
        }
    }

    /// Start (or poll) an outbound open to `peer` (`psm` is the
    /// LE/BR-EDR PSM, or the RFCOMM server channel when `rfcomm`).
    /// The first call starts the open and reports `Pending`; later
    /// calls report the live state, and `Open`/`Refused`/`Failed`
    /// consume the record — a second poll after one finds nothing
    /// pending. `Busy` means nothing was started (retry the call).
    /// `sec_level` (`BT_SECURITY_*`) is what the link must have before the
    /// peer is asked for the channel, and, when a later call asks for more,
    /// before the channel is handed out.
    pub fn connect_outbound(
        &mut self,
        peer: [u8; 7],
        psm: u16,
        le: bool,
        rfcomm: bool,
        sec_level: u8,
    ) -> BtConnectStatus {
        // Socket domain in, HCI domain from here on: the record
        // must match `Connection.peer_addr` (see the API header).
        let peer = self.outbound_peer(peer, le);
        // A connect() retry while one is in flight (or after it
        // finished) polls the live record.
        if let Some(pos) = self
            .outbound
            .iter()
            .position(|o| o.matches(peer, psm, le, rfcomm))
        {
            // A record whose link is gone can never complete: the
            // Disconnection Complete hook marks these Failed, but a
            // handle-reuse race is closed here as well.
            let stale = {
                let rec = &self.outbound[pos];
                rec.handle != 0 && !self.connections.iter().any(|c| c.handle == rec.handle)
            };
            if stale {
                self.outbound[pos].state = OutboundState::Failed;
            } else if sec_level > self.outbound[pos].sec_level {
                self.raise_outbound(pos, sec_level);
            }
            return self.take_outbound_status(pos, rfcomm);
        }
        // Validate before starting anything: RFCOMM is BR/EDR-only
        // on server channels 1..=30; L2CAP needs a non-zero PSM.
        let kind = if rfcomm {
            if le || psm == 0 || psm > 30 {
                return BtConnectStatus::Failed;
            }
            OutboundKind::Rfcomm { channel: psm as u8 }
        } else if psm == 0 {
            return BtConnectStatus::Failed;
        } else if le {
            OutboundKind::LeCoc { psm }
        } else {
            OutboundKind::BrEdr { psm }
        };
        // A live ACL to the peer takes the channel-open exchange
        // straight away; otherwise the HCI link is established
        // first and the exchange follows on Connection Complete.
        if let Some(handle) = self
            .connections
            .iter()
            .find(|c| c.peer_addr == peer && c.le == le)
            .map(|c| c.handle)
        {
            self.outbound.push(OutboundOpen::new(peer, kind, sec_level));
            let pos = self.outbound.len() - 1;
            self.outbound[pos].handle = handle;
            self.advance_outbound(pos);
            return self.take_outbound_status(pos, rfcomm);
        }
        let mut addr6 = [0u8; 6];
        addr6.copy_from_slice(&peer[1..7]);
        if le {
            // `peer` is HCI domain here: 1 is LE random.
            let peer_type = if peer[0] == 1 {
                gap::PeerAddressType::Random
            } else {
                gap::PeerAddressType::Public
            };
            match self.central_connect(peer_type, addr6) {
                Ok(()) => {}
                Err(CentralError::WrongPhase) | Err(CentralError::Transport) => {
                    return BtConnectStatus::Busy;
                }
                Err(_) => return BtConnectStatus::Failed,
            }
        } else {
            match self.classic_connect(addr6) {
                Ok(()) => {}
                Err(ClassicError::WrongPhase) | Err(ClassicError::Transport) => {
                    return BtConnectStatus::Busy;
                }
                Err(_) => return BtConnectStatus::Failed,
            }
        }
        self.outbound.push(OutboundOpen::new(peer, kind, sec_level));
        BtConnectStatus::Pending
    }

    /// Whether an outbound open to `peer` has ended, well or not, and
    /// its outcome is ready to take (non-consuming peek for poll
    /// writability).
    pub fn connect_outbound_ready(&self, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> bool {
        let peer = self.outbound_peer(peer, le);
        self.outbound.iter().any(|o| {
            o.matches(peer, psm, le, rfcomm)
                && matches!(
                    o.state,
                    OutboundState::Open | OutboundState::Refused(_) | OutboundState::Failed
                )
        })
    }

    /// Abandon an in-flight outbound open to `peer` (socket close):
    /// drop the record and tear down any half-opened channel, so no
    /// half-open channel survives the socket that asked for it.
    /// `false` when nothing is in flight.
    pub fn cancel_outbound(&mut self, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> bool {
        let peer = self.outbound_peer(peer, le);
        let Some(pos) = self
            .outbound
            .iter()
            .position(|o| o.matches(peer, psm, le, rfcomm))
        else {
            return false;
        };
        let rec = self.outbound.remove(pos);
        if rec.local_cid == 0 || rec.handle == 0 {
            return true;
        }
        if rfcomm && rec.dlci != 0 {
            // DLC open: close it; the shared mux survives.
            self.close_rfcomm_dlc(rec.handle, rec.local_cid, rec.dlci);
        } else if rfcomm {
            // Mux channel, no DLC yet: drop it only when nothing
            // uses it — a peer-opened mux (or one serving peer
            // DLCs) stays for its owner.
            let drop_mux = match self
                .connections
                .iter()
                .find(|c| c.handle == rec.handle)
                .and_then(|c| c.channels.iter().find(|ch| ch.local_cid() == rec.local_cid))
            {
                Some(Channel::BrEdr(ch)) => match &ch.service {
                    ChannelService::Rfcomm(session) => {
                        session.open_dlcs().is_empty() && !session.is_mux_open()
                    }
                    _ => false,
                },
                _ => false,
            };
            if drop_mux {
                self.disconnect_channel(rec.handle, rec.local_cid);
            }
        } else {
            // A client-opened L2CAP channel is ours alone.
            self.disconnect_channel(rec.handle, rec.local_cid);
        }
        self.socket_closed(rec.handle, rec.local_cid, rec.dlci);
        true
    }

    /// Report (and consume, when terminal) one outbound record's
    /// state. `Open`/`Refused`/`Failed` remove the record; any
    /// other state reports `Pending` and keeps it.
    fn take_outbound_status(&mut self, pos: usize, rfcomm: bool) -> BtConnectStatus {
        match self.outbound[pos].state {
            OutboundState::Open => {
                let rec = self.outbound.remove(pos);
                // Back to the socket domain for the tuple: the
                // socket layer reports this peer verbatim.
                let le = matches!(rec.kind, OutboundKind::LeCoc { .. });
                let peer = hci_peer_to_socket(rec.peer, le);
                if rfcomm {
                    BtConnectStatus::OpenRfcomm((
                        rec.handle,
                        rec.local_cid,
                        rec.peer_cid,
                        rec.dlci,
                        peer,
                    ))
                } else {
                    BtConnectStatus::Open((rec.handle, rec.local_cid, rec.peer_cid, peer))
                }
            }
            OutboundState::Refused(result) => {
                self.forget_outbound(pos);
                BtConnectStatus::Refused(result)
            }
            OutboundState::Failed => {
                self.forget_outbound(pos);
                BtConnectStatus::Failed
            }
            _ => BtConnectStatus::Pending,
        }
    }

    /// The outbound open at `pos` ended without a channel for its socket,
    /// which no longer names the one it may have had.
    fn forget_outbound(&mut self, pos: usize) {
        let rec = self.outbound.remove(pos);
        let claim = (rec.handle, rec.local_cid, rec.dlci);
        self.ended.retain(|ended| *ended != claim);
    }

    /// Drive one outbound record whose ACL link exists: wait for the
    /// link's security where the open needs it, then send the
    /// channel-open request (or the RFCOMM SABM, reusing a live mux
    /// when one exists). Called from `connect_outbound` and from
    /// the Connection Complete hooks. One that has its channel already,
    /// and waits for more security than it was opened with, is done.
    fn advance_outbound(&mut self, pos: usize) {
        if self.outbound[pos].local_cid != 0 {
            self.outbound_opened(pos);
            return;
        }
        let (kind, handle) = {
            let rec = &self.outbound[pos];
            (rec.kind, rec.handle)
        };
        let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) else {
            self.outbound[pos].state = OutboundState::Failed;
            return;
        };
        match self.outbound_gate(pos, conn_idx) {
            Gate::Open => {}
            Gate::Hold => {
                self.outbound[pos].state = OutboundState::SecurityPending;
                return;
            }
            Gate::Refuse => {
                // The answer the peer would give for want of security.
                self.outbound[pos].state =
                    OutboundState::Refused(l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK);
                return;
            }
        }
        let le = self.connections[conn_idx].le;
        match kind {
            OutboundKind::LeCoc { psm } => {
                let Some(local_cid) = self.alloc_cid(conn_idx) else {
                    self.outbound[pos].state = OutboundState::Failed;
                    return;
                };
                let ident = self.next_signal_ident();
                let cmd = l2cap::build_le_credit_based_connection_request(
                    ident,
                    psm,
                    local_cid,
                    LE_COC_MTU,
                    LE_COC_MPS,
                    LE_COC_INITIAL_CREDITS,
                );
                let mut payload = Vec::new();
                cmd.encode(&mut payload);
                self.queue_frame(handle, le, &BFrame::new(CID_LE_SIGNALLING, payload));
                let rec = &mut self.outbound[pos];
                rec.ident = ident;
                rec.local_cid = local_cid;
                rec.state = OutboundState::RequestSent;
            }
            OutboundKind::BrEdr { psm } => {
                let Some(local_cid) = self.alloc_cid(conn_idx) else {
                    self.outbound[pos].state = OutboundState::Failed;
                    return;
                };
                let ident = self.next_signal_ident();
                let cmd = l2cap::build_connection_request(ident, psm, local_cid);
                let mut payload = Vec::new();
                cmd.encode(&mut payload);
                self.queue_frame(handle, le, &BFrame::new(CID_SIGNALLING, payload));
                let rec = &mut self.outbound[pos];
                rec.ident = ident;
                rec.local_cid = local_cid;
                rec.state = OutboundState::RequestSent;
            }
            OutboundKind::Rfcomm { .. } => {
                self.advance_outbound_rfcomm(pos, conn_idx);
            }
        }
    }

    /// RFCOMM leg of [`Self::advance_outbound`]: reuse a live mux
    /// channel on this link when one exists (SABM on DLCI 0), or
    /// open the mux (BR/EDR Connection Request to PSM 0x0003)
    /// first and SABM once it opens.
    fn advance_outbound_rfcomm(&mut self, pos: usize, conn_idx: usize) {
        let handle = self.connections[conn_idx].handle;
        let le = self.connections[conn_idx].le;
        let mux = self.connections[conn_idx]
            .channels
            .iter()
            .find_map(|c| match c {
                Channel::BrEdr(ch)
                    if ch.psm == l2cap::PSM_RFCOMM
                        && matches!(ch.service, ChannelService::Rfcomm(_)) =>
                {
                    Some((ch.local_cid, ch.peer_cid, ch.is_open()))
                }
                _ => None,
            });
        match mux {
            Some((local_cid, peer_cid, false)) => {
                // The mux is still configuring: the SABM waits for it
                // to open (`bredr_channel_progress`).
                let rec = &mut self.outbound[pos];
                rec.local_cid = local_cid;
                rec.peer_cid = peer_cid;
                rec.state = OutboundState::Configuring;
            }
            Some((local_cid, peer_cid, true)) => {
                // Initiator SABM on DLCI 0 (C/R=1, TS 07.10 §5.1.1).
                let frame = crate::rfcomm::Frame::sabm(0, true);
                self.queue_frame(handle, le, &BFrame::new(peer_cid, frame.encode()));
                let rec = &mut self.outbound[pos];
                rec.local_cid = local_cid;
                rec.peer_cid = peer_cid;
                rec.state = OutboundState::MuxSabmSent;
            }
            None => {
                let Some(local_cid) = self.alloc_cid(conn_idx) else {
                    self.outbound[pos].state = OutboundState::Failed;
                    return;
                };
                let ident = self.next_signal_ident();
                let cmd = l2cap::build_connection_request(ident, l2cap::PSM_RFCOMM, local_cid);
                let mut payload = Vec::new();
                cmd.encode(&mut payload);
                self.queue_frame(handle, le, &BFrame::new(CID_SIGNALLING, payload));
                let rec = &mut self.outbound[pos];
                rec.ident = ident;
                rec.local_cid = local_cid;
                rec.state = OutboundState::RequestSent;
            }
        }
    }

    /// Drive outbound opens waiting on the ACL link `handle` to
    /// `peer`: a fresh link replaces any stale record for the
    /// handle (its channel died with the old link), then
    /// `AclPending` records for the peer send their open request.
    fn advance_outbound_on_acl(&mut self, handle: u16, peer: [u8; 7], le: bool) {
        for rec in self.outbound.iter_mut() {
            if rec.handle == handle && rec.state != OutboundState::AclPending {
                rec.state = OutboundState::Failed;
            }
        }
        let mut pos = 0;
        while pos < self.outbound.len() {
            let (pending, is_le, rec_peer) = {
                let rec = &self.outbound[pos];
                (
                    rec.state == OutboundState::AclPending,
                    matches!(rec.kind, OutboundKind::LeCoc { .. }),
                    rec.peer,
                )
            };
            if pending && is_le == le && rec_peer == peer {
                self.outbound[pos].handle = handle;
                self.advance_outbound(pos);
            }
            pos += 1;
        }
    }

    /// Fail every outbound open still waiting on an ACL link of
    /// this transport: the HCI initiation was refused (Command
    /// Status or a failed deferred issue), so no link — and no
    /// channel request — will ever arrive for them.
    fn fail_outbound_acl_pending(&mut self, le: bool) {
        for rec in self.outbound.iter_mut() {
            if rec.state == OutboundState::AclPending {
                let is_le = matches!(rec.kind, OutboundKind::LeCoc { .. });
                if is_le == le {
                    rec.state = OutboundState::Failed;
                }
            }
        }
    }

    /// The LE connect this side was about came to nothing: no channel opens
    /// on it, and userspace is told unless it was called off (Linux
    /// `hci_connect_le_scan_cleanup`).
    fn le_connect_failed(&mut self, status: u8) {
        self.fail_outbound_acl_pending(true);
        if status != STATUS_UNKNOWN_CONNECTION_ID {
            let peer = identity::resolve(self.index as u16, &self.initiating_to);
            crate::mgmt::connect_failed(self.index, true, &peer, status);
        }
    }

    /// Fail every outbound record on `handle`: the link is gone, so
    /// a pending open can never complete and a completed one lost
    /// its channel. The socket polls the failure once.
    fn fail_outbound_for_handle(&mut self, handle: u16) {
        for rec in self.outbound.iter_mut() {
            if rec.handle == handle {
                rec.state = OutboundState::Failed;
            }
        }
    }

    /// Fail an outbound open that already created its channel
    /// (BR/EDR `Configuring`, or an RFCOMM mux open): remove the
    /// channel, tell the peer with a Disconnection Request, and
    /// mark the record with the terminal state.
    fn fail_outbound_open(&mut self, pos: usize, terminal: OutboundState) {
        let (handle, local_cid, peer_cid) = {
            let rec = &self.outbound[pos];
            (rec.handle, rec.local_cid, rec.peer_cid)
        };
        let le = self
            .connections
            .iter()
            .find(|c| c.handle == handle)
            .map(|c| c.le);
        if local_cid != 0 {
            if let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) {
                if let Some(ch_pos) = self.connections[conn_idx].channel_pos(local_cid) {
                    self.connections[conn_idx].channels.remove(ch_pos);
                }
            }
            self.release_claims(handle, local_cid);
            if peer_cid != 0 {
                if let Some(le) = le {
                    let ident = self.next_signal_ident();
                    let cmd = l2cap::build_disconnection_request(ident, peer_cid, local_cid);
                    let mut payload = Vec::new();
                    cmd.encode(&mut payload);
                    self.queue_frame(handle, le, &BFrame::new(CID_SIGNALLING, payload));
                }
            }
        }
        self.outbound[pos].state = terminal;
    }

    /// Answer one LE Credit-Based Connection Response (§4.23) to our
    /// request: success creates the channel (claimed for the
    /// connecting socket); any other result is the peer's refusal.
    fn answer_le_coc_response(&mut self, conn_idx: usize, cmd: &l2cap::SignallingCommand) {
        let handle = self.connections[conn_idx].handle;
        let Some(pos) = self.outbound.iter().position(|o| {
            o.handle == handle
                && o.ident == cmd.identifier
                && o.state == OutboundState::RequestSent
                && matches!(o.kind, OutboundKind::LeCoc { .. })
        }) else {
            return;
        };
        // §4.23 response: Dest_CID + Source_CID + Result + MTU +
        // MPS + Initial_Credits = 12 bytes.
        let (dest_cid, source_cid, result, mtu, mps, credits) = if cmd.data.len() >= 12 {
            (
                u16::from_le_bytes([cmd.data[0], cmd.data[1]]),
                u16::from_le_bytes([cmd.data[2], cmd.data[3]]),
                u16::from_le_bytes([cmd.data[4], cmd.data[5]]),
                u16::from_le_bytes([cmd.data[6], cmd.data[7]]),
                u16::from_le_bytes([cmd.data[8], cmd.data[9]]),
                u16::from_le_bytes([cmd.data[10], cmd.data[11]]),
            )
        } else {
            self.outbound[pos].state = OutboundState::Failed;
            return;
        };
        let (kind, local_cid) = {
            let rec = &self.outbound[pos];
            (rec.kind, rec.local_cid)
        };
        let OutboundKind::LeCoc { psm } = kind else {
            self.outbound[pos].state = OutboundState::Failed;
            return;
        };
        // The response echoes our Source_CID; a mismatch is not
        // our open.
        if source_cid != local_cid {
            self.outbound[pos].state = OutboundState::Failed;
            return;
        }
        if result != l2cap::LE_COC_RESULT_SUCCESS {
            self.outbound[pos].state = OutboundState::Refused(result);
            return;
        }
        // A success with unusable parameters cannot carry data.
        if mtu == 0 || mps == 0 {
            self.outbound[pos].state = OutboundState::Failed;
            return;
        }
        self.connections[conn_idx]
            .channels
            .push(Channel::Le(LeCocChannel::new(
                local_cid, dest_cid, psm, mtu, mps, credits,
            )));
        // The channel is the connecting socket's from here: claim
        // it so accept can never steal it, and wake parked waiters.
        self.claimed.push((handle, local_cid, 0));
        self.outbound[pos].peer_cid = dest_cid;
        self.outbound_opened(pos);
    }

    /// Answer one BR/EDR Connection Response (§4.3) to our
    /// request. Result 1 (pending) is not terminal — a second
    /// response with the same identifier follows. On success a
    /// plain channel goes to configuration, while an RFCOMM mux
    /// open goes straight to SABM on DLCI 0.
    fn answer_bredr_conn_response(&mut self, conn_idx: usize, cmd: &l2cap::SignallingCommand) {
        let handle = self.connections[conn_idx].handle;
        let Some(pos) = self.outbound.iter().position(|o| {
            o.handle == handle
                && o.ident == cmd.identifier
                && o.state == OutboundState::RequestSent
                && matches!(
                    o.kind,
                    OutboundKind::BrEdr { .. } | OutboundKind::Rfcomm { .. }
                )
        }) else {
            return;
        };
        // §4.3 response: Dest_CID + Source_CID + Result + Status
        // = 8 bytes.
        let (dest_cid, source_cid, result) = if cmd.data.len() >= 8 {
            (
                u16::from_le_bytes([cmd.data[0], cmd.data[1]]),
                u16::from_le_bytes([cmd.data[2], cmd.data[3]]),
                u16::from_le_bytes([cmd.data[4], cmd.data[5]]),
            )
        } else {
            self.outbound[pos].state = OutboundState::Failed;
            return;
        };
        let (kind, local_cid, sec_level) = {
            let rec = &self.outbound[pos];
            (rec.kind, rec.local_cid, rec.sec_level)
        };
        if source_cid != local_cid {
            self.outbound[pos].state = OutboundState::Failed;
            return;
        }
        if result == l2cap::CONN_RESULT_PENDING {
            return;
        }
        if result != l2cap::CONN_RESULT_SUCCESS {
            self.outbound[pos].state = OutboundState::Refused(result);
            return;
        }
        let le = self.connections[conn_idx].le;
        match kind {
            OutboundKind::BrEdr { psm } => {
                self.connections[conn_idx]
                    .channels
                    .push(Channel::BrEdr(BrEdrChannel::new(
                        local_cid,
                        dest_cid,
                        psm,
                        ServerKind::Generic,
                    )));
                self.raise_channel_level(conn_idx, local_cid, sec_level);
                // Configuration follows the connection (§4.4): the
                // channel opens once both sides' requests are
                // accepted (see `bredr_channel_progress`).
                let cmd = self.bredr_config_request(conn_idx, local_cid);
                let ident2 = cmd.identifier;
                let mut payload = Vec::new();
                cmd.encode(&mut payload);
                self.queue_frame(handle, le, &BFrame::new(CID_SIGNALLING, payload));
                let rec = &mut self.outbound[pos];
                rec.peer_cid = dest_cid;
                rec.ident2 = ident2;
                rec.state = OutboundState::Configuring;
            }
            OutboundKind::Rfcomm { .. } => {
                self.connections[conn_idx]
                    .channels
                    .push(Channel::BrEdr(BrEdrChannel::new(
                        local_cid,
                        dest_cid,
                        l2cap::PSM_RFCOMM,
                        ServerKind::Rfcomm,
                    )));
                self.raise_channel_level(conn_idx, local_cid, sec_level);
                // The mux channel configures like any other (§4.4);
                // the SABM on DLCI 0 waits until it is open, since
                // peers drop data on a channel still configuring.
                let cmd = self.bredr_config_request(conn_idx, local_cid);
                let ident2 = cmd.identifier;
                let mut payload = Vec::new();
                cmd.encode(&mut payload);
                self.queue_frame(handle, le, &BFrame::new(CID_SIGNALLING, payload));
                let rec = &mut self.outbound[pos];
                rec.peer_cid = dest_cid;
                rec.ident2 = ident2;
                rec.state = OutboundState::Configuring;
            }
            OutboundKind::LeCoc { .. } => {
                self.outbound[pos].state = OutboundState::Failed;
            }
        }
    }

    /// Build our Configure Request for the BR/EDR channel
    /// `local_cid` (advertising [`l2cap::BREDR_LOCAL_MTU`]) and record
    /// its identifier on the channel. The caller sends it.
    fn bredr_config_request(
        &mut self,
        conn_idx: usize,
        local_cid: u16,
    ) -> l2cap::SignallingCommand {
        let ident = self.next_signal_ident();
        let mut peer_cid = 0;
        if let Some(pos) = self.connections[conn_idx].channel_pos(local_cid) {
            if let Channel::BrEdr(ch) = &mut self.connections[conn_idx].channels[pos] {
                ch.out_ident = Some(ident);
                peer_cid = ch.peer_cid;
            }
        }
        l2cap::build_configure_request(
            ident,
            peer_cid,
            false,
            &l2cap::config_option_mtu(l2cap::BREDR_LOCAL_MTU),
        )
    }

    /// Answer one BR/EDR Configure Response (§4.5) to our Configure
    /// Request, matched by identifier. Success configures our
    /// receive direction; once the peer's request was accepted too
    /// the channel opens. A refusal tears the channel down (an
    /// outbound open reports the peer's result code).
    fn answer_bredr_config_response(&mut self, conn_idx: usize, cmd: &l2cap::SignallingCommand) {
        let handle = self.connections[conn_idx].handle;
        let Some(ch_pos) = self.connections[conn_idx].channels.iter().position(|c| {
            matches!(c, Channel::BrEdr(ch) if ch.out_ident == Some(cmd.identifier) && !ch.out_done)
        }) else {
            return;
        };
        let local_cid = self.connections[conn_idx].channels[ch_pos].local_cid();
        // §4.5 response: Source_CID(2) Flags(2) Result(2). Source
        // is the requester's endpoint, i.e. our local CID.
        let (source_cid, flags, result) = if cmd.data.len() >= 6 {
            (
                u16::from_le_bytes([cmd.data[0], cmd.data[1]]),
                u16::from_le_bytes([cmd.data[2], cmd.data[3]]),
                u16::from_le_bytes([cmd.data[4], cmd.data[5]]),
            )
        } else {
            (0, 0, l2cap::CONFIG_RESULT_REJECTED)
        };
        let result = if source_cid != local_cid {
            l2cap::CONFIG_RESULT_REJECTED
        } else {
            result
        };
        if result == l2cap::CONFIG_RESULT_PENDING || (result == 0 && flags & 1 != 0) {
            // Pending, or a continuation: the final response follows.
            return;
        }
        if result == l2cap::CONFIG_RESULT_SUCCESS {
            if let Channel::BrEdr(ch) = &mut self.connections[conn_idx].channels[ch_pos] {
                ch.out_ident = None;
                ch.out_done = true;
            }
            self.bredr_channel_progress(conn_idx, local_cid);
            return;
        }
        let waiting: Vec<usize> = self
            .outbound
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.handle == handle
                    && o.local_cid == local_cid
                    && o.state == OutboundState::Configuring
            })
            .map(|(i, _)| i)
            .collect();
        if let Some((&first, rest)) = waiting.split_first() {
            // The first failure closes the channel; opens sharing it
            // (an RFCOMM mux) fail with the same result.
            self.fail_outbound_open(first, OutboundState::Refused(result));
            for &pos in rest {
                self.outbound[pos].state = OutboundState::Refused(result);
            }
        } else {
            // An inbound channel whose configuration the peer will
            // not accept cannot carry data: close it.
            let _ = self.disconnect_channel(handle, local_cid);
        }
    }

    /// Answer one peer Configure Request (§4.4) for our channel
    /// `dest_cid`: evaluate its options (Basic mode, MTU), learn the
    /// peer's MTU on success, and progress the channel toward open.
    fn answer_bredr_config_request(
        &mut self,
        conn_idx: usize,
        cmd: &l2cap::SignallingCommand,
        out: &mut Vec<u8>,
    ) {
        let (dest_cid, flags) = Self::parse_cid_pair(&cmd.data);
        let Some(pos) = self.connections[conn_idx].channel_pos(dest_cid) else {
            // Command Reject, reason 0x0002 (invalid CID in request):
            // data = local CID, remote CID as the request named them.
            let mut data = Vec::with_capacity(6);
            data.extend_from_slice(&0x0002u16.to_le_bytes());
            data.extend_from_slice(&dest_cid.to_le_bytes());
            data.extend_from_slice(&0u16.to_le_bytes());
            l2cap::SignallingCommand {
                code: SignallingCode::CommandReject as u8,
                identifier: cmd.identifier,
                data,
            }
            .encode(out);
            return;
        };
        let Channel::BrEdr(ch) = &mut self.connections[conn_idx].channels[pos] else {
            return;
        };
        let peer_cid = ch.peer_cid;
        let continuation = flags & 1 != 0;
        let verdict = l2cap::evaluate_config_request(cmd.data.get(4..).unwrap_or(&[]));
        if verdict.result == l2cap::CONFIG_RESULT_SUCCESS && !continuation {
            if let Some(mtu) = verdict.peer_mtu {
                ch.peer_mtu = mtu;
            }
            ch.configured = true;
        }
        // The response's Source CID names the requester's endpoint:
        // the peer's CID for this channel.
        l2cap::build_configure_response(
            cmd.identifier,
            peer_cid,
            continuation && verdict.result == l2cap::CONFIG_RESULT_SUCCESS,
            verdict.result,
            &verdict.options,
        )
        .encode(out);
        // Flush the answers so far before the channel progresses: an
        // RFCOMM SABM sent ahead of this response would reach a peer
        // whose channel is still configuring, and be dropped.
        let handle = self.connections[conn_idx].handle;
        let le = self.connections[conn_idx].le;
        let answers = core::mem::take(out);
        self.queue_frame(handle, le, &BFrame::new(CID_SIGNALLING, answers));
        self.bredr_channel_progress(conn_idx, dest_cid);
    }

    /// A BR/EDR channel's configuration moved: once both directions
    /// are configured the channel is open. An outbound plain open is
    /// claimed for its connecting socket; an outbound RFCOMM mux
    /// starts its session with SABM on DLCI 0; an inbound Generic
    /// channel wakes listeners parked in accept.
    fn bredr_channel_progress(&mut self, conn_idx: usize, local_cid: u16) {
        let handle = self.connections[conn_idx].handle;
        let le = self.connections[conn_idx].le;
        let Some(ch_pos) = self.connections[conn_idx].channel_pos(local_cid) else {
            return;
        };
        let (open, generic, peer_cid) = match &self.connections[conn_idx].channels[ch_pos] {
            Channel::BrEdr(ch) => (
                ch.is_open(),
                matches!(ch.service, ChannelService::Generic { .. }),
                ch.peer_cid,
            ),
            Channel::Le(_) => return,
        };
        if !open {
            return;
        }
        let waiting: Vec<usize> = self
            .outbound
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.handle == handle
                    && o.local_cid == local_cid
                    && o.state == OutboundState::Configuring
            })
            .map(|(i, _)| i)
            .collect();
        if waiting.is_empty() {
            if generic {
                narf_filesystem::bluetooth::publish_bt_channel_event();
            }
            return;
        }
        for pos in waiting {
            match self.outbound[pos].kind {
                OutboundKind::BrEdr { .. } => {
                    self.claimed.push((handle, local_cid, 0));
                    self.outbound_opened(pos);
                }
                OutboundKind::Rfcomm { .. } => {
                    // The mux is open: SABM on DLCI 0 (initiator,
                    // C/R=1) starts the RFCOMM session.
                    let frame = crate::rfcomm::Frame::sabm(0, true);
                    self.queue_frame(handle, le, &BFrame::new(peer_cid, frame.encode()));
                    self.outbound[pos].state = OutboundState::MuxSabmSent;
                }
                OutboundKind::LeCoc { .. } => {}
            }
        }
    }

    /// Drive one intercepted RFCOMM UA/DM (#1532): the peer's
    /// answer to our SABM. UA on DLCI 0 opens the mux and sends
    /// the DLC SABM; UA on the target DLCI opens the DLC; DM
    /// refuses either leg.
    fn answer_outbound_rfcomm_frame(&mut self, handle: u16, le: bool, fr: crate::rfcomm::Frame) {
        use crate::rfcomm::{FRAME_DM, FRAME_UA};
        let Some(pos) = self.outbound.iter().position(|o| {
            o.handle == handle
                && match o.state {
                    OutboundState::MuxSabmSent => fr.dlci == 0,
                    OutboundState::DlcSabmSent => fr.dlci == o.dlci,
                    _ => false,
                }
        }) else {
            return;
        };
        let (state, kind, local_cid, peer_cid) = {
            let rec = &self.outbound[pos];
            (rec.state, rec.kind, rec.local_cid, rec.peer_cid)
        };
        match (state, fr.frame_type) {
            (OutboundState::MuxSabmSent, FRAME_UA) => {
                let OutboundKind::Rfcomm { channel } = kind else {
                    self.outbound[pos].state = OutboundState::Failed;
                    return;
                };
                // Mark the mux open in the session, then SABM the
                // target DLCI (initiator DLCI 2*channel+1, C/R=1).
                if let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) {
                    if let Some(ch_pos) = self.connections[conn_idx].channel_pos(local_cid) {
                        if let Channel::BrEdr(ch) = &mut self.connections[conn_idx].channels[ch_pos]
                        {
                            if let ChannelService::Rfcomm(session) = &mut ch.service {
                                session.mux_opened();
                            }
                        }
                    }
                }
                let dlci = 2 * channel + 1;
                let sabm = crate::rfcomm::Frame::sabm(dlci, true);
                self.queue_frame(handle, le, &BFrame::new(peer_cid, sabm.encode()));
                let rec = &mut self.outbound[pos];
                rec.dlci = dlci;
                rec.state = OutboundState::DlcSabmSent;
            }
            (OutboundState::MuxSabmSent, FRAME_DM) => {
                self.outbound[pos].state = OutboundState::Failed;
            }
            (OutboundState::DlcSabmSent, FRAME_UA) => {
                let msc = self
                    .connection_mut(handle)
                    .and_then(|c| c.rfcomm_session_mut(local_cid))
                    .map(|session| session.dlc_opened(fr.dlci));
                if let Some(msc) = msc {
                    self.queue_frame(handle, le, &BFrame::new(peer_cid, msc.encode()));
                }
                if let Some(conn_idx) = self.connections.iter().position(|c| c.handle == handle) {
                    let sec_level = self.outbound[pos].sec_level;
                    self.note_dlc_level(conn_idx, local_cid, fr.dlci, sec_level);
                }
                self.claimed.push((handle, local_cid, fr.dlci));
                self.outbound_opened(pos);
            }
            (OutboundState::DlcSabmSent, FRAME_DM) => {
                self.outbound[pos].state = OutboundState::Failed;
            }
            _ => {}
        }
    }

    // ── SCO socket backend (issue #814) ─────────────────────────────

    /// SCO MTU for send: the controller's Read Buffer Size SCO MTU,
    /// 60 when bring-up left it unset (Linux `sco_conn_add`).
    fn sco_mtu(&self) -> u16 {
        if self.info.sco_data_mtu > 0 {
            u16::from(self.info.sco_data_mtu)
        } else {
            60
        }
    }

    /// Peer class of device from the classic peer table (inquiry
    /// result); zeros when the peer was never discovered.
    fn sco_peer_class(&self, peer: &[u8; 6]) -> [u8; 3] {
        self.classic
            .peer(peer)
            .map(|p| p.class_of_device)
            .unwrap_or([0; 3])
    }

    /// ACL handle of the live BR/EDR connection to `peer`, if any.
    fn acl_handle_for_peer(&self, peer: &[u8; 6]) -> Option<u16> {
        self.connections
            .iter()
            .find(|c| !c.le && c.peer_addr[1..7] == *peer)
            .map(|c| c.handle)
    }

    /// Issue HCI_Setup_Synchronous_Connection (§7.1.26) on `handle`
    /// with the socket's voice setting. Bandwidth 8 kHz both ways,
    /// latency don't-care, retransmission effort 0x02 (HFP CVSD
    /// preferred), all SCO+eSCO packet types
    /// (`ESCO_PACKET_TYPES_ALL` — the in-tree generic default).
    fn issue_setup_sync(&mut self, handle: u16, voice_setting: u16) -> Result<(), TransportError> {
        let cmd = classic::build_setup_synchronous_connection(
            handle,
            classic::SCO_BANDWIDTH_8KHZ,
            classic::SCO_BANDWIDTH_8KHZ,
            0xFFFF,
            voice_setting,
            0x02,
            classic::ESCO_PACKET_TYPES_ALL,
        );
        self.send_command_obj(&cmd)
    }

    /// Consume a recorded terminal failure for `peer`'s pending
    /// setup, clearing the pending slot. `None` when no failed
    /// setup for this peer exists.
    fn take_pending_sco_failure(&mut self, peer: [u8; 6]) -> Option<BtScoConnectResult> {
        if self
            .pending_sco
            .as_ref()
            .is_some_and(|p| p.peer == peer && p.failed.is_some())
        {
            let pending = self.pending_sco.take().unwrap();
            return pending.failed;
        }
        None
    }

    /// Record a terminal failure on the in-flight SCO setup (at most
    /// one setup runs per controller) and publish a channel event so
    /// a parked connect(2) wakes and re-polls. No-op when no setup
    /// is in flight or one already failed.
    fn fail_pending_sco(&mut self, result: BtScoConnectResult) {
        if let Some(pending) = self.pending_sco.as_mut() {
            if pending.failed.is_none() {
                pending.failed = Some(result);
                narf_filesystem::bluetooth::publish_bt_channel_event();
            }
        }
    }

    /// Record a terminal HCI-status failure on the in-flight setup.
    fn fail_pending_sco_status(&mut self, status: u8) {
        self.fail_pending_sco(BtScoConnectResult::Refused(status));
    }

    /// The ACL to `peer` just came up: if an outbound SCO setup is
    /// waiting on its page, issue Setup Synchronous Connection on
    /// the new handle. A refused command fails the setup.
    fn maybe_issue_pending_sco_setup(&mut self, peer: &[u8; 6], handle: u16) {
        let Some(pending) = &self.pending_sco else {
            return;
        };
        if pending.peer != *peer || pending.setup_sent || pending.failed.is_some() {
            return;
        }
        let voice_setting = pending.voice_setting;
        match self.issue_setup_sync(handle, voice_setting) {
            Ok(()) => {
                if let Some(pending) = self.pending_sco.as_mut() {
                    pending.acl_handle = Some(handle);
                    pending.setup_sent = true;
                }
            }
            Err(_) => self.fail_pending_sco(BtScoConnectResult::Transport),
        }
    }

    /// Complete an outbound SCO setup on Synchronous Connection
    /// Complete (§7.7.35). Status 0 with a matching pending setup
    /// records the link (claimed by the socket's status poll); a
    /// refusal fails the pending setup. A completion with no
    /// matching pending setup (the socket cancelled mid-flight, or
    /// a peer-initiated link) still records an unclaimed link — a
    /// later `sco_connect` to that peer claims it.
    fn on_sync_connection_complete(&mut self, sc: SyncConnectionComplete) {
        let pending_matches = self
            .pending_sco
            .as_ref()
            .is_some_and(|p| p.peer == sc.bd_addr && p.setup_sent && p.failed.is_none());
        if sc.status != 0 {
            if self
                .pending_sco
                .as_ref()
                .is_some_and(|p| p.peer == sc.bd_addr && p.setup_sent)
            {
                self.fail_pending_sco_status(sc.status);
            }
            return;
        }
        let Some(acl_handle) = self.acl_handle_for_peer(&sc.bd_addr) else {
            // No ACL to attribute it to (it died between the setup
            // and the completion) — nothing to stage it on.
            return;
        };
        // Voice setting the link was opened with: the pending setup's
        // BT_VOICE when this completion answers our outbound setup.
        // Synchronous Connection Complete carries no voice setting,
        // so a peer-initiated link (no matching pending setup)
        // records the CVSD default — the same default a socket
        // starts with.
        let voice_setting = self
            .pending_sco
            .as_ref()
            .filter(|_| pending_matches)
            .map_or(classic::SCO_VOICE_SETTING_CVSD, |p| p.voice_setting);
        if pending_matches {
            self.pending_sco = None;
        }
        if self.sco_links.iter().any(|l| l.handle == sc.handle) {
            return;
        }
        self.sco_links.push(ScoLink {
            handle: sc.handle,
            acl_handle,
            peer: sc.bd_addr,
            voice_setting,
            tx_packet_length: sc.tx_packet_length,
            rx_packet_length: sc.rx_packet_length,
            mtu: self.sco_mtu(),
            dev_class: self.sco_peer_class(&sc.bd_addr),
            rx: RxQueue::new(),
            claimed: false,
        });
        narf_filesystem::bluetooth::publish_bt_channel_event();
    }

    /// Drop every SCO link riding ACL `handle`, and the link whose
    /// own SCO handle is `handle` (a peer-torn-down synchronous
    /// link). The socket layer learns on its next send/recv
    /// (NotConnected) — the same staleness the L2CAP channel path
    /// has for a dead channel.
    fn drop_sco_links_for_handle(&mut self, handle: u16) {
        self.sco_links
            .retain(|l| l.handle != handle && l.acl_handle != handle);
    }

    /// Route one decoded SCO frame to its link's staging, dropping
    /// frames for unknown handles (stale controller frames after a
    /// link went away). The packet-status flag (§5.4.3) is not
    /// staged: Linux delivers it as ancillary data
    /// (`BT_SCM_PKT_STATUS`), never as payload, and NARF has no BT
    /// ancillary-data path yet — a frame with a nonzero status
    /// still delivers its payload.
    fn route_sco(&mut self, frame: ScoData) -> bool {
        let Some(link) = self.sco_links.iter_mut().find(|l| l.handle == frame.handle) else {
            return false;
        };
        if !link.rx.push(frame.data) {
            self.stats.frames_dropped_rx_full += 1;
            return false;
        }
        true
    }

    /// Start an outbound SCO setup to `peer` (issue #814). When an
    /// ACL connection to the peer already exists the Setup Sync
    /// command goes out immediately; otherwise the peer is paged
    /// first and the setup follows on Connection Complete. `Connected`
    /// only when a link to this peer already exists and is unclaimed.
    pub fn sco_connect(&mut self, peer: [u8; 6], voice_setting: u16) -> BtScoConnectResult {
        // Transparent air coding is mSBC wideband speech: lawful
        // only when userspace enabled it (mgmt SET_WIDEBAND_SPEECH
        // 0x0047). Refuse with HCI Unsupported Feature (0x1A)
        // rather than silently downgrading to CVSD.
        if voice_setting & 0x0003 == 0x0003 && !crate::mgmt::wideband_speech(self.index as u16) {
            return BtScoConnectResult::Refused(0x1A);
        }
        if let Some(failed) = self.take_pending_sco_failure(peer) {
            return failed;
        }
        if let Some(link) = self.sco_links.iter_mut().find(|l| l.peer == peer) {
            if link.claimed {
                return BtScoConnectResult::AlreadyConnected;
            }
            link.claimed = true;
            return BtScoConnectResult::Connected {
                handle: link.handle,
                mtu: link.mtu,
                dev_class: link.dev_class,
            };
        }
        if let Some(pending) = &self.pending_sco {
            if pending.peer == peer {
                return BtScoConnectResult::Pending;
            }
            return BtScoConnectResult::Busy;
        }
        if let Some(handle) = self.acl_handle_for_peer(&peer) {
            if self.issue_setup_sync(handle, voice_setting).is_err() {
                return BtScoConnectResult::Busy;
            }
            self.pending_sco = Some(PendingSco {
                peer,
                voice_setting,
                acl_handle: Some(handle),
                setup_sent: true,
                failed: None,
            });
            return BtScoConnectResult::Pending;
        }
        match self.classic_connect(peer) {
            Ok(()) => {
                self.pending_sco = Some(PendingSco {
                    peer,
                    voice_setting,
                    acl_handle: None,
                    setup_sent: false,
                    failed: None,
                });
                BtScoConnectResult::Pending
            }
            Err(_) => BtScoConnectResult::Busy,
        }
    }

    /// Poll the outcome of an outbound SCO setup to `peer`:
    /// `Connected` claims the established link, `Pending` means
    /// still in flight, `Refused`/`Transport`/`Aborted` are
    /// terminal.
    pub fn sco_connect_status(&mut self, peer: [u8; 6]) -> BtScoConnectResult {
        if let Some(failed) = self.take_pending_sco_failure(peer) {
            return failed;
        }
        if let Some(link) = self
            .sco_links
            .iter_mut()
            .find(|l| l.peer == peer && !l.claimed)
        {
            link.claimed = true;
            return BtScoConnectResult::Connected {
                handle: link.handle,
                mtu: link.mtu,
                dev_class: link.dev_class,
            };
        }
        if self.sco_links.iter().any(|l| l.peer == peer) {
            return BtScoConnectResult::AlreadyConnected;
        }
        if self.pending_sco.as_ref().is_some_and(|p| p.peer == peer) {
            return BtScoConnectResult::Pending;
        }
        BtScoConnectResult::Aborted
    }

    /// Claim the oldest unclaimed SCO link on this controller for a
    /// listening socket's accept (#814 remainder): a peer-initiated
    /// link staged by Synchronous Connection Complete with no
    /// matching outbound setup, in arrival order. A link whose peer
    /// has an outbound setup in flight is never claimed here — it
    /// belongs to the connecting socket's `sco_connect_status`
    /// poll. Returns (SCO handle, peer bdaddr, MTU, peer class).
    /// The claim marks the link so a second accept (or connect
    /// poll) sees it as already claimed, mirroring
    /// `take_pending_channel` for L2CAP.
    pub fn take_pending_sco(&mut self) -> Option<(u16, [u8; 6], u16, [u8; 3])> {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        let pos = self.sco_links.iter().position(|l| {
            !l.claimed && self.pending_sco.as_ref().is_none_or(|p| p.peer != l.peer)
        })?;
        let link = &mut self.sco_links[pos];
        link.claimed = true;
        Some((link.handle, link.peer, link.mtu, link.dev_class))
    }

    /// Whether an accept-claimable SCO link is pending on this
    /// controller (non-consuming peek for poll/accept readiness).
    pub fn pending_sco(&self) -> bool {
        self.sco_links
            .iter()
            .any(|l| !l.claimed && self.pending_sco.as_ref().is_none_or(|p| p.peer != l.peer))
    }

    /// Send one SCO frame on the open link (`handle`). A payload
    /// larger than the link MTU is TooBig (the socket layer reports
    /// EINVAL, per Linux `sco_send_frame`); a transport that cannot
    /// carry SCO data is Unsupported (EOPNOTSUPP, fail-closed).
    /// Frames go straight to the transport — SCO has no ACL-style
    /// flow control or queueing.
    pub fn send_sco(&mut self, handle: u16, payload: &[u8]) -> Result<usize, BtSendError> {
        if payload.is_empty() {
            return Ok(0);
        }
        let Some(link) = self.sco_links.iter().find(|l| l.handle == handle) else {
            return Err(BtSendError::NoChannel);
        };
        if payload.len() > link.mtu as usize {
            return Err(BtSendError::TooBig);
        }
        let frame = ScoData {
            handle,
            packet_status: 0,
            data: payload.to_vec(),
        };
        match self.transport.send_sco(&frame.encode()) {
            Ok(()) => Ok(payload.len()),
            Err(TransportError::Unsupported) => Err(BtSendError::Unsupported),
            Err(_) => Err(BtSendError::Busy),
        }
    }

    /// Drain staged inbound SCO payloads for the open link
    /// (`handle`). `None` when no such link exists.
    pub fn drain_sco_rx(&mut self, handle: u16) -> Option<Vec<Vec<u8>>> {
        self.take_sco_rx(handle, usize::MAX)
    }

    /// [`Self::drain_sco_rx`] for no more than `most` frames.
    pub fn take_sco_rx(&mut self, handle: u16, most: usize) -> Option<Vec<Vec<u8>>> {
        let link = self.sco_links.iter_mut().find(|l| l.handle == handle)?;
        Some(link.rx.take_up_to(most))
    }

    /// Whether staged inbound SCO frames await on the open link
    /// (`handle`) — non-consuming peek for poll.
    pub fn sco_rx_pending(&self, handle: u16) -> bool {
        self.sco_links
            .iter()
            .find(|l| l.handle == handle)
            .is_some_and(|l| !l.rx.is_empty())
    }

    /// Tear down the open SCO link (`handle`): remove it and send
    /// the controller HCI_Disconnect on the SCO handle (reason 0x13
    /// Remote User Terminated Connection). `false` when no such
    /// link exists. The ACL connection itself survives — only the
    /// synchronous link goes away. (A shared host-initiated
    /// disconnect backend, #1527, may subsume this direct command
    /// later.)
    pub fn disconnect_sco(&mut self, handle: u16) -> bool {
        let Some(pos) = self.sco_links.iter().position(|l| l.handle == handle) else {
            return false;
        };
        self.sco_links.remove(pos);
        let params = gap::build_disconnect(handle, gap::DISCONNECT_REASON_REMOTE_USER);
        let _ = self.send_command(op::HCI_DISCONNECT, &params);
        true
    }

    /// Cancel an in-flight outbound SCO setup to `peer` (shutdown /
    /// Drop of a socket whose connect never completed). A page
    /// already in flight is left running; its Connection Complete
    /// lands a plain ACL connection and issues no SCO setup.
    pub fn cancel_sco_connect(&mut self, peer: [u8; 6]) {
        if self.pending_sco.as_ref().is_some_and(|p| p.peer == peer) {
            self.pending_sco = None;
        }
    }

    fn acl_mtu(&self) -> u16 {
        if self.info.acl_data_mtu >= 27 {
            self.info.acl_data_mtu
        } else {
            // Vol 4 Part E §5.4.2: every controller accepts at least a
            // 27-byte ACL payload (BR/EDR DH1 / LE minimum). Used only
            // when bring-up left the MTU unset.
            27
        }
    }

    /// This side's identity address (Linux `hci_copy_identity_address`).
    fn local_addr(&self) -> [u8; 7] {
        match crate::mgmt::static_identity(self.index as u16) {
            Some(address) => le_address(1, &address),
            None => le_address(0, &self.info.bd_addr),
        }
    }

    /// The address that a scan or a connect goes out under, which the
    /// controller is told of first where it is another random one (Linux
    /// `hci_update_random_address_sync`). Without one of the kind that is
    /// to be used nothing goes out.
    fn link_address(&mut self) -> Result<[u8; 7], TransportError> {
        let index = self.index as u16;
        let random = crate::mgmt::link_address(index).map_err(|_| TransportError::Transient)?;
        let Some((address, new)) = random else {
            return Ok(le_address(0, &self.info.bd_addr));
        };
        if new {
            self.send_command(op::HCI_LE_SET_RANDOM_ADDRESS, &address)
                .inspect_err(|_| identity::set_programmed(index, None))?;
        }
        Ok(le_address(1, &address))
    }

    /// Send LE Set Scan Parameters, for this side's address of the moment.
    fn send_scan_parameters(
        &mut self,
        mut params: gap::ScanParameters,
    ) -> Result<(), TransportError> {
        if self.link_address()?[0] == 1 {
            params.own_address_type = gap::OwnAddressType::Random;
        }
        self.send_command(op::HCI_LE_SET_SCAN_PARAMETERS, &params.encode())
    }

    /// Send LE Create Connection, likewise.
    fn send_create_connection(
        &mut self,
        mut cc: gap::CreateConnection,
    ) -> Result<(), TransportError> {
        let own = self.link_address()?;
        if own[0] == 1 {
            cc.own_address_type = gap::OwnAddressType::Random;
        }
        self.initiating_as = own;
        self.initiating_to = le_address(cc.peer_address_type as u8, &cc.peer_address);
        self.send_command(op::HCI_LE_CREATE_CONNECTION, &cc.encode())
    }

    /// Send LE Extended Create Connection, for the public address as its
    /// caller asks.
    fn send_extended_create(&mut self, params: &[u8]) -> Result<(), TransportError> {
        self.initiating_as = le_address(0, &self.info.bd_addr);
        // Peer_Address_Type and Peer_Address (§7.8.66).
        if let Some(peer) = params.get(2..9) {
            self.initiating_to.copy_from_slice(peer);
        }
        self.send_command(op::HCI_LE_EXTENDED_CREATE_CONNECTION, params)
    }

    /// When this side's resolvable private address is to be changed on the
    /// air: once it has run out, while an advertisement or the background
    /// create goes on under it and the controller can take another. Anything
    /// that starts later gets a new address by itself.
    pub(super) fn next_address_change(&self) -> Option<narf_time::Deadline> {
        let index = self.index as u16;
        crate::mgmt::local_irk(index)?;
        let private = identity::advertises_privately(index);
        let changes = if self.autoconnect_owns_initiator() {
            // Next to an advertisement that shows the identity address the
            // create would only go out under the old one again.
            !self.autoconn.cancelling && private != Some(false)
        } else {
            self.central.at_rest() && private == Some(true)
        };
        let (_, until) = identity::last_own_rpa(index).filter(|_| changes)?;
        Some(until)
    }

    /// Change the address when [`Self::next_address_change`] says so (Linux
    /// `rpa_expired_sync`).
    pub(super) fn change_address(&mut self) {
        let index = self.index as u16;
        if !self.next_address_change().is_some_and(|at| at.expired()) {
            return;
        }
        if self.autoconnect_owns_initiator() {
            // The next create goes out under a new address.
            self.autoconn.cancelling = self
                .send_command(op::HCI_LE_CREATE_CONNECTION_CANCEL, &[])
                .is_ok();
            if !self.autoconn.cancelling {
                identity::keep_own_rpa(index);
            }
            return;
        }
        let Some(address) = crate::mgmt::renew_advertised_address(index) else {
            identity::keep_own_rpa(index);
            return;
        };
        for (opcode, params) in [
            (op::HCI_LE_SET_ADVERTISING_ENABLE, &[0x00][..]),
            (op::HCI_LE_SET_RANDOM_ADDRESS, &address[..]),
            (op::HCI_LE_SET_ADVERTISING_ENABLE, &[0x01][..]),
        ] {
            let _ = self.send_command(opcode, params);
        }
    }

    /// The keys this side hands out in a pairing and asks for (Linux
    /// `build_pairing_cmd`).
    fn key_offer(&self) -> smp::KeyOffer {
        let index = self.index as u16;
        smp::KeyOffer {
            bonding: crate::mgmt::bondable(index),
            own_identity: crate::mgmt::local_irk(index).map(|irk| smp::OwnIdentity {
                irk,
                address: self.local_addr(),
            }),
            peer_identity: identity::resolving(index),
        }
    }

    fn connection_mut(&mut self, handle: u16) -> Option<&mut Connection> {
        self.connections.iter_mut().find(|c| c.handle == handle)
    }

    fn send_command(&mut self, opcode: u16, params: &[u8]) -> Result<(), TransportError> {
        self.send_command_obj(&Command::with_params(opcode, params))
    }

    /// Send a pre-built [`Command`] (the Classic builders return
    /// one) and count it like [`send_command`].
    fn send_command_obj(&mut self, cmd: &Command) -> Result<(), TransportError> {
        self.transport.send_command(cmd)?;
        self.stats.commands_sent += 1;
        self.note_security_command(cmd);
        Ok(())
    }

    /// Outbound ACL packets queued behind the controller's buffer
    /// credits (BNEP paces its frames against this).
    pub(crate) fn acl_backlog(&self) -> usize {
        self.pending_acl.len()
    }

    /// Queue one L2CAP B-frame of the pump's own for transmission on
    /// `handle`. A peer that asks for more answers than it takes loses
    /// the link (see [`Self::drop_overrun_links`]).
    fn queue_frame(&mut self, handle: u16, le: bool, frame: &BFrame) {
        let Some(conn) = self.connection_mut(handle) else {
            return;
        };
        if frame.cid == CID_SMP {
            conn.cipher.note_smp_sent();
        }
        if conn.tx_overrun || conn.tx_answers >= 2 * TX_QUEUE_LIMIT {
            conn.tx_overrun = true;
            return;
        }
        self.queue_acl(handle, le, frame, TxOwner::Pump);
    }

    /// Queue one B-frame, wrapped into ACL packets sized to the
    /// controller's ACL MTU. A socket's frame comes straight here: its
    /// send has looked at `Connection::tx_full`, and an SDU goes out whole.
    fn queue_acl(&mut self, handle: u16, le: bool, frame: &BFrame, owner: TxOwner) {
        let mtu = self.acl_mtu();
        let Some(conn) = self.connections.iter_mut().find(|c| c.handle == handle) else {
            return;
        };
        for packet in l2cap::wrap_frame_into_acl(handle, frame, mtu, le) {
            let packet = packet.encode();
            conn.tx_queue(owner, tx_charge(&packet));
            self.pending_acl.push_back(QueuedAcl { packet, owner });
        }
    }

    /// Drop links whose peer keeps asking for answers it does not take.
    /// Run by the pump step, where a command may be sent.
    fn drop_overrun_links(&mut self) {
        let overrun: Vec<u16> = self
            .connections
            .iter()
            .filter(|c| c.tx_overrun)
            .map(|c| c.handle)
            .collect();
        for handle in overrun {
            // An error means that it is already on its way down.
            let _ = self.disconnect(handle);
        }
    }

    /// The link `handle` is gone: so are its queued packets, and the
    /// controller has freed the buffers of those it held (§4.3 of Vol 4
    /// Part E; Linux `hci_conn_del`).
    fn forget_link_packets(&mut self, handle: u16) {
        self.forget_key_size_reads(handle);
        self.pending_acl
            .retain(|p| packet_handle(&p.packet) != handle);
        let held: u32 = self
            .connections
            .iter()
            .filter(|c| c.handle == handle)
            .map(|c| c.tx_in_flight)
            .sum();
        self.acl_in_flight = self.acl_in_flight.saturating_sub(held);
    }

    /// Transmit queued ACL packets while flow-control credits last.
    /// Returns the number of packets sent.
    fn flush_acl(&mut self) -> u32 {
        let mut sent = 0;
        let mut room = false;
        loop {
            if self.info.acl_total_num != 0
                && self.acl_in_flight >= u32::from(self.info.acl_total_num)
            {
                break;
            }
            let Some(queued) = self.pending_acl.pop_front() else {
                break;
            };
            match self.transport.send_acl(&queued.packet) {
                Ok(()) => {
                    self.acl_in_flight += 1;
                    self.stats.acl_sent += 1;
                    sent += 1;
                    let handle = packet_handle(&queued.packet);
                    if let Some(conn) = self.connection_mut(handle) {
                        let charge = tx_charge(&queued.packet);
                        conn.tx_in_flight += 1;
                        room |= conn.tx_sent(queued.owner, charge);
                    }
                }
                Err(_) => {
                    self.stats.transport_errors += 1;
                    self.pending_acl.push_front(queued);
                    break;
                }
            }
        }
        if room {
            narf_filesystem::bluetooth::publish_bt_channel_event();
        }
        sent
    }
}

/// A deferred connection initiation, waiting on scan-disable
/// completion. The legacy (§7.8.12) and extended (§7.8.66) forms
/// share the same phase discipline; the enum keeps every site
/// that issues a deferred connect honest about both forms.
#[derive(Clone, Debug)]
enum PendingConnect {
    /// Legacy LE Create Connection (§7.8.12).
    Legacy(gap::CreateConnection),
    /// Extended LE Create Connection (§7.8.66).
    Extended(gap::ExtendedCreateConnection),
}

/// Errors from the GAP central initiator API (issue #1312).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CentralError {
    /// No pump registered for this controller index.
    NoPump,
    /// A pump step currently owns the core; retry after the step.
    Busy,
    /// The central state machine is in a phase that forbids this call.
    WrongPhase,
    /// The transport rejected the HCI command.
    Transport,
    /// The extended-create request cannot be encoded: no scanning
    /// PHY, an unsupported PHY bit, a missing per-PHY block, or an
    /// inverted interval / connection-event-length range (§7.8.66).
    BadParams,
    /// Advertising data or scan-response data exceeds the 251-byte
    /// extended maximum (§7.8.54).
    BadData,
}

impl PumpCore {
    /// Begin LE discovery: issue LE Set Scan Parameters (Vol 4 Part E
    /// §7.8.10). The follow-up LE Set Scan Enable(1) is issued from
    /// `dispatch_event` once the parameters complete successfully,
    /// so the controller never receives Enable before its parameters
    /// are accepted. Only from Idle.
    pub fn central_start_scan(&mut self, params: gap::ScanParameters) -> Result<(), CentralError> {
        if self.autoconnect_owns_initiator() {
            // The background auto-connect yields: cancel its create
            // and start the scan once the cancel lands.
            return self.autoconnect_yield(Deferred::Scan(params));
        }
        if !self.central.at_rest() {
            return Err(CentralError::WrongPhase);
        }
        self.send_scan_parameters(params)
            .map_err(|_| CentralError::Transport)?;
        self.central.note_parameters_sent();
        Ok(())
    }

    /// Stop LE discovery: issue LE Set Scan Enable(0) (§7.8.11).
    /// Only from Scanning; completion returns the phase to Idle.
    pub fn central_stop_scan(&mut self) -> Result<(), CentralError> {
        if self.central.phase != CentralPhase::Scanning {
            // A scan still waiting behind an auto-connect cancel is
            // stopped by dropping it.
            if matches!(self.autoconn.deferred, Some(Deferred::Scan(_))) {
                self.autoconn.deferred = None;
                return Ok(());
            }
            return Err(CentralError::WrongPhase);
        }
        self.send_command(
            op::HCI_LE_SET_SCAN_ENABLE,
            &gap::ScanEnable {
                enable: false,
                filter_duplicates: false,
            }
            .encode(),
        )
        .map_err(|_| CentralError::Transport)?;
        self.central.note_scan_stopping();
        self.pending_connect = None;
        Ok(())
    }

    /// Connect to a peer (§7.8.12). From Scanning this first issues
    /// Set_Scan_Enable(0) and defers LE_Create_Connection until the
    /// disable completes; from Idle it issues LE_Create_Connection
    /// directly. Forbidden while a setup is already in flight or a
    /// central connection is established.
    pub fn central_connect(
        &mut self,
        peer_address_type: gap::PeerAddressType,
        peer_address: [u8; 6],
    ) -> Result<(), CentralError> {
        match self.central.phase {
            CentralPhase::Scanning => {
                self.send_command(
                    op::HCI_LE_SET_SCAN_ENABLE,
                    &gap::ScanEnable {
                        enable: false,
                        filter_duplicates: false,
                    }
                    .encode(),
                )
                .map_err(|_| CentralError::Transport)?;
                self.pending_connect = Some(PendingConnect::Legacy(
                    self.create_connection_to(peer_address_type, peer_address),
                ));
                self.central.note_scan_stopping();
                Ok(())
            }
            CentralPhase::Idle | CentralPhase::Connected => {
                let cc = self.create_connection_to(peer_address_type, peer_address);
                self.send_create_connection(cc)
                    .map_err(|_| CentralError::Transport)?;
                self.central.note_connecting();
                Ok(())
            }
            CentralPhase::Connecting if self.autoconnect_owns_initiator() => {
                let cc = self.create_connection_to(peer_address_type, peer_address);
                self.autoconnect_yield(Deferred::Connect(PendingConnect::Legacy(cc)))
            }
            _ => Err(CentralError::WrongPhase),
        }
    }

    /// Connect to a peer with LE Extended Create Connection
    /// (§7.8.66). Same phase discipline as [`Self::central_connect`]:
    /// from Scanning the scan is disabled first and the extended
    /// create follows on the disable completion; from Idle it is
    /// issued directly. Forbidden while a setup is already in
    /// flight or a central connection is established. `BadParams`
    /// when the request cannot be encoded — the parameters are
    /// validated before anything is sent, so a malformed request
    /// never disables a scan in progress.
    pub fn central_connect_ext(
        &mut self,
        params: gap::ExtendedCreateConnection,
    ) -> Result<(), CentralError> {
        let encoded = params.encode().ok_or(CentralError::BadParams)?;
        match self.central.phase {
            CentralPhase::Scanning => {
                self.send_command(
                    op::HCI_LE_SET_SCAN_ENABLE,
                    &gap::ScanEnable {
                        enable: false,
                        filter_duplicates: false,
                    }
                    .encode(),
                )
                .map_err(|_| CentralError::Transport)?;
                self.pending_connect = Some(PendingConnect::Extended(params));
                self.central.note_scan_stopping();
                Ok(())
            }
            CentralPhase::Idle | CentralPhase::Connected => {
                self.send_extended_create(&encoded)
                    .map_err(|_| CentralError::Transport)?;
                self.central.note_connecting();
                Ok(())
            }
            CentralPhase::Connecting if self.autoconnect_owns_initiator() => {
                self.autoconnect_yield(Deferred::Connect(PendingConnect::Extended(params)))
            }
            _ => Err(CentralError::WrongPhase),
        }
    }

    /// Issue a deferred connection command taken from
    /// `pending_connect`; on any failure the phase returns to Idle
    /// rather than leaving a half-issued initiation behind.
    fn issue_pending_connect(&mut self, pending: PendingConnect) {
        let issued = match &pending {
            PendingConnect::Legacy(cc) => self.send_create_connection(*cc).is_ok(),
            PendingConnect::Extended(ecc) => match ecc.encode() {
                Some(params) => self.send_extended_create(&params).is_ok(),
                None => false,
            },
        };
        if issued {
            self.central.note_connecting();
        } else {
            self.central.settle();
            // The deferred create never went out: any outbound
            // open waiting on it can never complete.
            self.fail_outbound_acl_pending(true);
        }
    }

    /// Advance the central state machine on a completed scan/connect
    /// command. Shared by the Command Complete and Command Status
    /// arms: scan commands return Complete, while Create Connection
    /// returns Status first and completes later via LE Connection
    /// Complete.
    fn on_central_command_done(&mut self, opcode: u16, status: u8) {
        match opcode {
            op::HCI_LE_SET_SCAN_PARAMETERS => {
                if self.central.phase == CentralPhase::ParametersSent {
                    if status == 0 {
                        // Parameters accepted: enable scanning now.
                        if self
                            .send_command(
                                op::HCI_LE_SET_SCAN_ENABLE,
                                &gap::ScanEnable {
                                    enable: true,
                                    filter_duplicates: false,
                                }
                                .encode(),
                            )
                            .is_ok()
                        {
                            self.central.note_scanning();
                        } else {
                            self.central.settle();
                        }
                    } else {
                        self.central.settle();
                    }
                }
            }
            op::HCI_LE_SET_SCAN_ENABLE => {
                if self.central.phase == CentralPhase::ScanStopping {
                    if status == 0 {
                        match self.pending_connect.take() {
                            Some(pending) => self.issue_pending_connect(pending),
                            None => self.central.settle(),
                        }
                    } else {
                        // Disable refused: drop the deferred connect
                        // rather than issue it against a controller
                        // that may still be scanning.
                        self.pending_connect = None;
                        self.central.settle();
                    }
                }
            }
            // Legacy (§7.8.12) and extended (§7.8.66) creates both
            // return Command Status first and complete later via an
            // LE (Enhanced) Connection Complete subevent; a refused
            // status returns the phase to Idle in either case.
            op::HCI_LE_CREATE_CONNECTION | op::HCI_LE_EXTENDED_CREATE_CONNECTION => {
                if self.central.phase == CentralPhase::Connecting && status != 0 {
                    self.central.settle();
                    if self.autoconn.connecting {
                        // Our background create was refused: stop
                        // retrying until the wanted set changes, and
                        // run whatever was waiting behind it.
                        self.autoconn.connecting = false;
                        self.autoconn.cancelling = false;
                        self.autoconn.stall();
                        self.autoconnect_issue_deferred();
                    } else {
                        // The controller refused the create: the link
                        // — and any outbound open waiting on it — is
                        // dead.
                        self.le_connect_failed(status);
                    }
                }
            }
            op::HCI_LE_CREATE_CONNECTION_CANCEL => {
                // Command Complete (§7.8.13). Success means an LE
                // Connection Complete with status 0x02 follows; a
                // failure means the create already finished and its
                // own Connection Complete is on the way.
                if status != 0 {
                    self.autoconn.cancelling = false;
                }
            }
            op::HCI_LE_CLEAR_FILTER_ACCEPT_LIST
            | op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST
            | op::HCI_LE_REMOVE_DEVICE_FROM_FILTER_ACCEPT_LIST => {
                self.autoconnect_list_op_done(opcode, status);
            }
            _ => {}
        }
    }
}

// ── LE auto-connect engine (mgmt ADD_DEVICE action 0x02) ─────────────

/// HCI status 0x02, Unknown Connection Identifier: what an LE
/// Connection Complete carries after LE Create Connection Cancel
/// (§7.8.13).
const STATUS_UNKNOWN_CONNECTION_ID: u8 = 0x02;

/// HCI status 0x06, PIN or Key Missing: the peer has no key for the link.
const STATUS_KEY_MISSING: u8 = 0x06;

/// Role value of an LE (Enhanced) Connection Complete (§7.7.65.1) for
/// a link this controller is the Central of.
const ROLE_CENTRAL: u8 = 0x00;

/// Failed background connection attempts in a row before the
/// engine stops retrying (until the wanted set changes).
const AUTOCONNECT_MAX_FAILURES: u8 = 3;

/// A user request that arrived while the background create held the
/// initiator; it runs once the create's cancel completes.
#[derive(Clone, Debug)]
enum Deferred {
    /// `central_connect` / `central_connect_ext`.
    Connect(PendingConnect),
    /// `central_start_scan`.
    Scan(gap::ScanParameters),
}

/// One filter accept list command: Clear (no peer), Add or Remove.
type ListOp = (u16, Option<[u8; 7]>);

/// Host-side state of the auto-connect engine. The registry in
/// [`crate::autoconnect`] says which peers are wanted; this says
/// what the controller was told.
#[derive(Debug, Default)]
struct AutoConnect {
    /// Peers in the controller's filter accept list, as far as the
    /// host knows. Meaningful only while `programmed_known`.
    programmed: Vec<[u8; 7]>,
    /// False until a Clear succeeds, and again after any list
    /// command fails or the controller is reset.
    programmed_known: bool,
    /// The list command awaiting its Command Complete.
    awaiting: Option<ListOp>,
    /// List commands still to send, in order.
    queue: VecDeque<ListOp>,
    /// What the list sync in flight is for: (generation, peers).
    syncing_for: Option<(u64, Vec<[u8; 7]>)>,
    /// The accept-list LE Create Connection is pending.
    connecting: bool,
    /// LE Create Connection Cancel was sent for it.
    cancelling: bool,
    /// A user request waiting for the cancel.
    deferred: Option<Deferred>,
    /// Failed attempts in a row.
    failures: u8,
    /// The (generation, peers) the engine gave up on; it retries
    /// only once the wanted set differs.
    stalled_for: Option<(u64, Vec<[u8; 7]>)>,
    /// The wanted set as last computed by the service step.
    last_wanted: Option<(u64, Vec<[u8; 7]>)>,
    /// [`crate::autoconnect::power_epoch`] this state belongs to.
    power_epoch: u64,
}

impl AutoConnect {
    /// Give up on the current wanted set.
    fn stall(&mut self) {
        self.stalled_for = self.last_wanted.clone();
    }

    /// One more failed attempt; stall after too many.
    fn note_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= AUTOCONNECT_MAX_FAILURES {
            self.stall();
        }
    }

    /// Forget everything the controller was told (it was reset).
    fn forget_controller(&mut self) {
        self.programmed.clear();
        self.programmed_known = false;
        self.awaiting = None;
        self.queue.clear();
        self.syncing_for = None;
        self.failures = 0;
        self.stalled_for = None;
    }
}

impl PumpCore {
    /// Whether the background create holds the LE initiator.
    fn autoconnect_owns_initiator(&self) -> bool {
        self.autoconn.connecting && self.central.phase == CentralPhase::Connecting
    }

    /// Hand the initiator to a user request: cancel the background
    /// create (once) and park the request until the cancel's LE
    /// Connection Complete. One request can wait; a second is a
    /// phase error, as while any setup is in flight.
    fn autoconnect_yield(&mut self, request: Deferred) -> Result<(), CentralError> {
        if self.autoconn.deferred.is_some() {
            return Err(CentralError::WrongPhase);
        }
        if !self.autoconn.cancelling {
            self.send_command(op::HCI_LE_CREATE_CONNECTION_CANCEL, &[])
                .map_err(|_| CentralError::Transport)?;
            self.autoconn.cancelling = true;
        }
        self.autoconn.deferred = Some(request);
        Ok(())
    }

    /// Run the user request that waited behind the background
    /// create. The central is at rest here.
    fn autoconnect_issue_deferred(&mut self) {
        match self.autoconn.deferred.take() {
            Some(Deferred::Connect(pending)) => self.issue_pending_connect(pending),
            Some(Deferred::Scan(params)) => {
                if self.send_scan_parameters(params).is_ok() {
                    self.central.note_parameters_sent();
                }
            }
            None => {}
        }
    }

    /// LE Create Connection to one peer, with the connection
    /// parameters LOAD_CONN_PARAM stored for it (else the
    /// defaults of [`gap::CreateConnection::to_peer`]). A peer that
    /// uses private addresses is called at the one it was last seen
    /// under (Linux `hci_connect_le`).
    fn create_connection_to(
        &self,
        peer_address_type: gap::PeerAddressType,
        peer_address: [u8; 6],
    ) -> gap::CreateConnection {
        let kind = u8::from(!matches!(peer_address_type, gap::PeerAddressType::Public));
        let peer = identity::resolve(self.index as u16, &le_address(kind, &peer_address));
        let on_air = identity::address_to_call(self.index as u16, &peer);
        let mut address = [0u8; 6];
        address.copy_from_slice(&on_air[1..]);
        let peer_address_type = if on_air[0] == 0 {
            gap::PeerAddressType::Public
        } else {
            gap::PeerAddressType::Random
        };
        let mut cc = gap::CreateConnection::to_peer(peer_address_type, address);
        if let Some(p) = crate::autoconnect::params(self.index, &peer) {
            apply_conn_params(&mut cc, p);
        }
        cc
    }

    /// The peers the engine should be connecting to now: the
    /// registry's auto-connect peers that are neither blocked
    /// (mgmt BLOCK_DEVICE) nor already connected over LE.
    fn autoconnect_wanted(&self) -> (u64, Vec<[u8; 7]>) {
        let (generation, mut peers) = crate::autoconnect::targets(self.index);
        peers.retain(|p| {
            let mut mgmt_peer = *p;
            // mgmt address types: 1 LE public, 2 LE random.
            mgmt_peer[0] = p[0] + 1;
            if crate::mgmt::is_blocked(self.index as u16, &mgmt_peer) {
                return false;
            }
            !self
                .connections
                .iter()
                .any(|c| c.le && (c.peer_addr[0] & 0x01) == p[0] && c.peer_addr[1..] == p[1..])
        });
        (generation, peers)
    }

    /// One service pass, run at the end of every unparked pump step:
    /// keep the filter accept list equal to the wanted peers and an
    /// accept-list create pending while any are wanted.
    fn autoconnect_service(&mut self) {
        let epoch = crate::autoconnect::power_epoch(self.index);
        if epoch != self.autoconn.power_epoch {
            // Power-on reset the controller: its accept list and any
            // pending create are gone, with no completion to say so.
            self.autoconn.power_epoch = epoch;
            self.autoconn.forget_controller();
            if self.autoconn.connecting {
                self.autoconn.connecting = false;
                self.autoconn.cancelling = false;
                if self.central.phase == CentralPhase::Connecting {
                    self.central.settle();
                }
                self.autoconnect_issue_deferred();
            }
        }
        if !crate::mgmt::is_powered(self.index as u16) {
            return;
        }
        let wanted = self.autoconnect_wanted();
        if self.autoconn.last_wanted.as_ref() != Some(&wanted) {
            self.autoconn.failures = 0;
        }
        self.autoconn.last_wanted = Some(wanted.clone());
        let (generation, peers) = wanted;

        if self.autoconn.connecting {
            // The accept list cannot change under a pending create
            // (§7.8.16): cancel it when the wanted set moved, and
            // re-sync once the cancel completes.
            if !self.autoconn.cancelling
                && self.autoconn.programmed != peers
                && self
                    .send_command(op::HCI_LE_CREATE_CONNECTION_CANCEL, &[])
                    .is_ok()
            {
                self.autoconn.cancelling = true;
            }
            return;
        }
        if self.autoconn.awaiting.is_some() || peers.is_empty() {
            return;
        }
        if self
            .autoconn
            .stalled_for
            .as_ref()
            .is_some_and(|(g, p)| *g == generation && *p == peers)
        {
            return;
        }
        self.autoconn.stalled_for = None;
        // User scans and connects, and extended scanning, own the
        // initiator; the engine waits for them to finish.
        if !self.central.at_rest() || self.ext_central.phase != ExtendedScannerPhase::Idle {
            return;
        }
        if !self.autoconn.programmed_known || self.autoconn.programmed != peers {
            self.autoconnect_start_sync(generation, peers);
            return;
        }
        let mut cc = gap::CreateConnection::to_peer(gap::PeerAddressType::Public, [0; 6]);
        // Peer address and type are ignored under the accept-list
        // policy (§7.8.12). One wanted peer gets its own stored
        // parameters; several share the defaults (the accept list
        // has no per-peer parameters).
        cc.initiator_filter_policy = gap::InitiatorFilterPolicy::AcceptList;
        if let [only] = peers.as_slice() {
            if let Some(p) = crate::autoconnect::params(self.index, only) {
                apply_conn_params(&mut cc, p);
            }
        }
        if self.send_create_connection(cc).is_ok() {
            self.central.note_connecting();
            self.autoconn.connecting = true;
        } else {
            self.autoconn.stall();
        }
    }

    /// Plan and start the list commands that turn the controller's
    /// accept list into `peers`: a full Clear + Add when the host
    /// does not know the list, else Remove/Add for the difference.
    fn autoconnect_start_sync(&mut self, generation: u64, peers: Vec<[u8; 7]>) {
        self.autoconn.queue.clear();
        if !self.autoconn.programmed_known {
            self.autoconn
                .queue
                .push_back((op::HCI_LE_CLEAR_FILTER_ACCEPT_LIST, None));
            for p in &peers {
                self.autoconn
                    .queue
                    .push_back((op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST, Some(*p)));
            }
        } else {
            for p in self.autoconn.programmed.clone() {
                if !peers.contains(&p) {
                    self.autoconn
                        .queue
                        .push_back((op::HCI_LE_REMOVE_DEVICE_FROM_FILTER_ACCEPT_LIST, Some(p)));
                }
            }
            for p in &peers {
                if !self.autoconn.programmed.contains(p) {
                    self.autoconn
                        .queue
                        .push_back((op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST, Some(*p)));
                }
            }
        }
        self.autoconn.syncing_for = Some((generation, peers));
        self.autoconnect_send_next_list_op();
    }

    /// Send the next queued list command, if any.
    fn autoconnect_send_next_list_op(&mut self) {
        let Some((opcode, peer)) = self.autoconn.queue.pop_front() else {
            self.autoconn.syncing_for = None;
            return;
        };
        // Add / Remove carry Address_Type + Address (§7.8.15/16).
        let sent = match peer {
            Some(p) => self.send_command(opcode, &p),
            None => self.send_command(opcode, &[]),
        };
        if sent.is_ok() {
            self.autoconn.awaiting = Some((opcode, peer));
        } else {
            self.autoconnect_list_failed();
        }
    }

    /// A list command failed: the host no longer knows the list and
    /// stops until the wanted set changes.
    fn autoconnect_list_failed(&mut self) {
        self.autoconn.programmed_known = false;
        self.autoconn.awaiting = None;
        self.autoconn.queue.clear();
        self.autoconn.stalled_for = self.autoconn.syncing_for.take();
    }

    /// Command Complete for a filter accept list command.
    fn autoconnect_list_op_done(&mut self, opcode: u16, status: u8) {
        let Some((awaited, peer)) = self.autoconn.awaiting else {
            return;
        };
        if awaited != opcode {
            return;
        }
        self.autoconn.awaiting = None;
        if status != 0 {
            self.autoconnect_list_failed();
            return;
        }
        match (opcode, peer) {
            (op::HCI_LE_CLEAR_FILTER_ACCEPT_LIST, _) => {
                self.autoconn.programmed.clear();
                self.autoconn.programmed_known = true;
            }
            (op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST, Some(p)) => {
                if !self.autoconn.programmed.contains(&p) {
                    self.autoconn.programmed.push(p);
                    self.autoconn.programmed.sort_unstable();
                }
            }
            (op::HCI_LE_REMOVE_DEVICE_FROM_FILTER_ACCEPT_LIST, Some(p)) => {
                self.autoconn.programmed.retain(|q| *q != p);
            }
            _ => {}
        }
        self.autoconnect_send_next_list_op();
    }

    /// Power-off: cancel the background create so the controller
    /// does not connect while the host considers it off.
    fn autoconnect_quiesce(&mut self) {
        if self.autoconnect_owns_initiator()
            && !self.autoconn.cancelling
            && self
                .send_command(op::HCI_LE_CREATE_CONNECTION_CANCEL, &[])
                .is_ok()
        {
            self.autoconn.cancelling = true;
        }
    }
}

/// An LE address with the type that goes with it in an HCI event. Types
/// 0x02 and 0x03 say that the controller has resolved it to a public or a
/// random identity address (Linux `ev_bdaddr_type`).
fn le_address(kind: u8, address: &[u8; 6]) -> [u8; 7] {
    let mut out = [kind & 0x01; 7];
    out[1..].copy_from_slice(address);
    out
}

/// Copy stored connection parameters into an LE Create Connection.
fn apply_conn_params(cc: &mut gap::CreateConnection, p: crate::autoconnect::ConnParams) {
    cc.conn_interval_min = p.min_interval;
    cc.conn_interval_max = p.max_interval;
    cc.max_latency = p.latency;
    cc.supervision_timeout = p.timeout;
}

// ── LE Periodic Advertising API (issue #1560) ───────────────────────

/// Errors from the periodic advertising API.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PeriodicError {
    /// No pump registered for this controller index.
    NoPump,
    /// A pump step currently owns the core; retry after the step.
    Busy,
    /// The periodic advertiser / sync state machine is in a phase
    /// that forbids this call.
    WrongPhase,
    /// The transport rejected the HCI command.
    Transport,
    /// A parameter is outside its spec range (interval, data
    /// length, skip, timeout, CTE type).
    BadParameter,
}

impl PumpCore {
    /// Set periodic advertising parameters for a handle (§7.8.61).
    /// Callable any time; the handle becomes Configured only once
    /// the controller accepts the parameters (Command Complete).
    pub fn periodic_adv_set_parameters(
        &mut self,
        params: gap::PeriodicAdvertisingParameters,
    ) -> Result<(), PeriodicError> {
        if !params.is_valid() {
            return Err(PeriodicError::BadParameter);
        }
        self.send_command(
            op::HCI_LE_SET_PERIODIC_ADVERTISING_PARAMETERS,
            &params.encode(),
        )
        .map_err(|_| PeriodicError::Transport)?;
        self.periodic_adv
            .note_parameters_sent(params.advertising_handle);
        Ok(())
    }

    /// Set periodic advertising data for a handle (§7.8.62). Only
    /// for the configured handle (Configured or Enabled); the
    /// controller rejects data for any other handle, so the pump
    /// refuses first. `data.len()` must be <= 251 and empty for the
    /// Unchanged operation.
    pub fn periodic_adv_set_data(
        &mut self,
        advertising_handle: u8,
        operation: gap::PeriodicAdvDataOperation,
        data: &[u8],
    ) -> Result<(), PeriodicError> {
        if self.periodic_adv.advertising_handle != Some(advertising_handle)
            || (self.periodic_adv.phase != PeriodicAdvertiserPhase::Configured
                && self.periodic_adv.phase != PeriodicAdvertiserPhase::Enabled)
        {
            return Err(PeriodicError::WrongPhase);
        }
        if data.len() > gap::PER_ADV_DATA_MAX_LEN
            || (operation == gap::PeriodicAdvDataOperation::Unchanged && !data.is_empty())
        {
            return Err(PeriodicError::BadParameter);
        }
        let params = gap::encode_periodic_adv_data(advertising_handle, operation, data);
        self.send_command(op::HCI_LE_SET_PERIODIC_ADVERTISING_DATA, &params)
            .map_err(|_| PeriodicError::Transport)?;
        Ok(())
    }

    /// Enable or disable the periodic advertising train (§7.8.63).
    /// Enable only from Configured, disable only from Enabled; the
    /// phase follows only once the controller accepts the command.
    pub fn periodic_adv_set_enable(&mut self, enable: bool) -> Result<(), PeriodicError> {
        let handle = match (enable, self.periodic_adv.phase) {
            (true, PeriodicAdvertiserPhase::Configured) => self.periodic_adv.advertising_handle,
            (false, PeriodicAdvertiserPhase::Enabled) => self.periodic_adv.advertising_handle,
            _ => return Err(PeriodicError::WrongPhase),
        };
        let handle = match handle {
            Some(h) => h,
            None => return Err(PeriodicError::WrongPhase),
        };
        self.send_command(
            op::HCI_LE_SET_PERIODIC_ADVERTISING_ENABLE,
            &gap::PeriodicAdvertisingEnable {
                enable,
                advertising_handle: handle,
            }
            .encode(),
        )
        .map_err(|_| PeriodicError::Transport)?;
        self.periodic_adv.note_enable_sent(handle, enable);
        Ok(())
    }

    /// Synchronise to a periodic advertising train (§7.8.67). Only
    /// from Idle — the spec allows a single pending Create Sync at
    /// a time. The command returns Command Status; the outcome is
    /// signalled by Sync Established (§7.7.65.15) or a rejection.
    pub fn periodic_adv_create_sync(
        &mut self,
        req: gap::PeriodicAdvertisingCreateSync,
    ) -> Result<(), PeriodicError> {
        if self.periodic_sync.phase != PeriodicSyncPhase::Idle {
            return Err(PeriodicError::WrongPhase);
        }
        if !req.is_valid() {
            return Err(PeriodicError::BadParameter);
        }
        self.send_command(op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC, &req.encode())
            .map_err(|_| PeriodicError::Transport)?;
        self.periodic_sync.note_create_sync_sent();
        Ok(())
    }

    /// Cancel a pending Create Sync (§7.8.68). Only from Creating.
    pub fn periodic_adv_cancel_create_sync(&mut self) -> Result<(), PeriodicError> {
        if self.periodic_sync.phase != PeriodicSyncPhase::Creating {
            return Err(PeriodicError::WrongPhase);
        }
        self.send_command(op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC_CANCEL, &[])
            .map_err(|_| PeriodicError::Transport)?;
        Ok(())
    }

    /// Terminate an established sync (§7.8.69). Only from Synced;
    /// the sync is gone only once the controller accepts the
    /// command (Command Complete).
    pub fn periodic_adv_terminate_sync(&mut self) -> Result<(), PeriodicError> {
        if self.periodic_sync.phase != PeriodicSyncPhase::Synced {
            return Err(PeriodicError::WrongPhase);
        }
        let handle = match self.periodic_sync.sync_handle {
            Some(h) => h,
            None => return Err(PeriodicError::WrongPhase),
        };
        self.send_command(
            op::HCI_LE_PERIODIC_ADVERTISING_TERMINATE_SYNC,
            &gap::build_periodic_adv_terminate_sync(handle),
        )
        .map_err(|_| PeriodicError::Transport)?;
        self.periodic_sync.note_terminate_sent();
        Ok(())
    }

    /// Transfer our established sync to a connected device
    /// (§7.8.89, issue #1654). Only from Synced, and only for the
    /// sync we actually hold — transferring a handle we do not hold
    /// would draw Unknown Advertising Identifier (0x42) from the
    /// controller, so the pump refuses first. The peer connection
    /// must exist in the connection table (otherwise the controller
    /// would return Unknown Connection Identifier, 0x02). State is
    /// checked before the handle ranges, matching Create Sync. The
    /// command completes once the information is queued, before it
    /// is actually sent; the outcome lands in `last_sync_transfer`
    /// and the sync stays Synced either way.
    pub fn periodic_adv_sync_transfer(
        &mut self,
        connection_handle: u16,
        service_data: u16,
        sync_handle: u16,
    ) -> Result<(), PeriodicError> {
        if self.periodic_sync.phase != PeriodicSyncPhase::Synced
            || self.periodic_sync.sync_handle != Some(sync_handle)
        {
            return Err(PeriodicError::WrongPhase);
        }
        if self.connection(connection_handle).is_none() {
            return Err(PeriodicError::WrongPhase);
        }
        if connection_handle > gap::PA_SYNC_HANDLE_MAX || sync_handle > gap::PA_SYNC_HANDLE_MAX {
            return Err(PeriodicError::BadParameter);
        }
        self.send_command(
            op::HCI_LE_PERIODIC_ADVERTISING_SYNC_TRANSFER,
            &gap::build_periodic_adv_sync_transfer(connection_handle, service_data, sync_handle),
        )
        .map_err(|_| PeriodicError::Transport)?;
        Ok(())
    }

    /// Transfer our own periodic advertising set's sync information
    /// to a connected device (§7.8.90, issue #1654). Only while the
    /// train is Enabled for `advertising_handle` — the controller
    /// returns Command Disallowed (0x0C) for a train that is not in
    /// progress and Unknown Advertising Identifier (0x42) for a
    /// handle with no set, so the pump refuses first. The peer
    /// connection must exist in the connection table. The outcome
    /// lands in `last_sync_transfer`; the train stays Enabled
    /// either way.
    pub fn periodic_adv_set_info_transfer(
        &mut self,
        connection_handle: u16,
        service_data: u16,
        advertising_handle: u8,
    ) -> Result<(), PeriodicError> {
        if self.periodic_adv.phase != PeriodicAdvertiserPhase::Enabled
            || self.periodic_adv.advertising_handle != Some(advertising_handle)
        {
            return Err(PeriodicError::WrongPhase);
        }
        if self.connection(connection_handle).is_none() {
            return Err(PeriodicError::WrongPhase);
        }
        if connection_handle > gap::PA_SYNC_HANDLE_MAX
            || advertising_handle > gap::PA_ADV_HANDLE_MAX
        {
            return Err(PeriodicError::BadParameter);
        }
        self.send_command(
            op::HCI_LE_PERIODIC_ADVERTISING_SET_INFO_TRANSFER,
            &gap::build_periodic_adv_set_info_transfer(
                connection_handle,
                service_data,
                advertising_handle,
            ),
        )
        .map_err(|_| PeriodicError::Transport)?;
        Ok(())
    }

    /// Set how the controller processes periodic advertising sync
    /// information received over a connection (§7.8.91, issue
    /// #1654). Only for a connection in the table; the mode / skip
    /// / timeout / CTE ranges are validated host-side. The values
    /// override the §7.8.92 defaults (and any earlier §7.8.91
    /// values) for this connection; they do not affect sync
    /// information already received. The outcome lands in
    /// `last_sync_transfer`.
    pub fn periodic_adv_set_sync_transfer_parameters(
        &mut self,
        params: gap::PeriodicAdvertisingSyncTransferParameters,
    ) -> Result<(), PeriodicError> {
        if self.connection(params.connection_handle).is_none() {
            return Err(PeriodicError::WrongPhase);
        }
        if !params.is_valid() {
            return Err(PeriodicError::BadParameter);
        }
        self.send_command(
            op::HCI_LE_SET_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
            &params.encode(),
        )
        .map_err(|_| PeriodicError::Transport)?;
        Ok(())
    }

    /// Set the default transfer parameters for all subsequent LE
    /// connections (§7.8.92, issue #1654). No connection or phase
    /// requirement: the values are the initial mode / skip /
    /// timeout / CTE type for connections made after this command,
    /// and the command does not affect existing connections. Only
    /// the parameter ranges are validated host-side. The outcome
    /// lands in `last_sync_transfer`.
    pub fn periodic_adv_set_default_sync_transfer_parameters(
        &mut self,
        params: gap::PeriodicAdvertisingDefaultSyncTransferParameters,
    ) -> Result<(), PeriodicError> {
        if !params.is_valid() {
            return Err(PeriodicError::BadParameter);
        }
        self.send_command(
            op::HCI_LE_SET_DEFAULT_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
            &params.encode(),
        )
        .map_err(|_| PeriodicError::Transport)?;
        Ok(())
    }

    /// Advance the periodic state machines on a completed periodic
    /// command. Shared by the Command Complete and Command Status
    /// arms: the §7.8.61..63 broadcaster commands and Terminate
    /// Sync return Complete, while Create Sync returns Status
    /// first and completes later via Sync Established.
    ///
    /// `return_params` is `Some` for a Command Complete (the
    /// return parameters after the opcode, starting with the status
    /// byte) and `None` for a Command Status. Only a Command
    /// Complete records a §7.8.89..92 transfer outcome: those
    /// commands never return Command Status, so a Status event for
    /// one of them is not its completion.
    fn on_periodic_command_done(&mut self, opcode: u16, status: u8, return_params: Option<&[u8]>) {
        match opcode {
            op::HCI_LE_SET_PERIODIC_ADVERTISING_PARAMETERS => {
                self.periodic_adv.note_parameters_set(status);
            }
            op::HCI_LE_SET_PERIODIC_ADVERTISING_ENABLE => {
                self.periodic_adv.note_enable_done(status);
            }
            op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC => {
                // A non-zero Command Status means the controller
                // refused the attempt outright; no Sync Established
                // will ever follow it.
                if status != 0 {
                    self.periodic_sync.note_create_sync_rejected();
                }
            }
            op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC_CANCEL => {
                self.periodic_sync.note_create_sync_cancelled(status);
            }
            op::HCI_LE_PERIODIC_ADVERTISING_TERMINATE_SYNC => {
                self.periodic_sync.note_terminated(status);
            }
            op::HCI_LE_PERIODIC_ADVERTISING_SYNC_TRANSFER
            | op::HCI_LE_PERIODIC_ADVERTISING_SET_INFO_TRANSFER
            | op::HCI_LE_SET_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS => {
                // §7.8.89..91 return Status + Connection_Handle.
                // The transfer changes no phase, so the outcome is
                // recorded for the API / fixtures.
                if let Some(ret) = return_params {
                    self.last_sync_transfer = Some(gap::SyncTransferOutcome {
                        opcode,
                        status,
                        connection_handle: ret.get(1..3).map(|b| u16::from_le_bytes([b[0], b[1]])),
                    });
                }
            }
            op::HCI_LE_SET_DEFAULT_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS => {
                // §7.8.92 returns Status only.
                if return_params.is_some() {
                    self.last_sync_transfer = Some(gap::SyncTransferOutcome {
                        opcode,
                        status,
                        connection_handle: None,
                    });
                }
            }
            _ => {}
        }
    }
}

// ── GAP extended advertising / scanning (issue #823) ───────────────

/// Advertising payloads waiting on the parameters completion of an
/// `ext_adv_start` chain.
#[derive(Clone, Debug)]
struct PendingExtAdv {
    handle: u8,
    data: Vec<u8>,
    scan_response: Option<Vec<u8>>,
}

impl PumpCore {
    /// Begin extended LE discovery: issue LE Set Extended Scan
    /// Parameters (Vol 4 Part E §7.8.64). The follow-up LE Set
    /// Extended Scan Enable(1) is issued from `dispatch_event` once
    /// the parameters complete successfully, so the controller never
    /// receives Enable before its parameters are accepted. Only from
    /// Idle. At least one PHY must be set in `params` — an empty
    /// mask is rejected by the controller and the phase returns to
    /// Idle on the failed completion.
    pub fn ext_central_start_scan(
        &mut self,
        params: gap::ExtendedScanParameters,
    ) -> Result<(), CentralError> {
        if self.ext_central.phase != ExtendedScannerPhase::Idle {
            return Err(CentralError::WrongPhase);
        }
        self.send_command(op::HCI_LE_SET_EXTENDED_SCAN_PARAMETERS, &params.encode())
            .map_err(|_| CentralError::Transport)?;
        self.ext_central.note_parameters_sent();
        Ok(())
    }

    /// Stop extended LE discovery: issue LE Set Extended Scan
    /// Enable(0) (§7.8.65). Only from Scanning; completion returns
    /// the phase to Idle. A scan whose duration expired ends on its
    /// own via LE Scan Timeout (§7.7.65.17) instead.
    pub fn ext_central_stop_scan(&mut self) -> Result<(), CentralError> {
        if self.ext_central.phase != ExtendedScannerPhase::Scanning {
            return Err(CentralError::WrongPhase);
        }
        self.send_command(
            op::HCI_LE_SET_EXTENDED_SCAN_ENABLE,
            &gap::ExtendedScanEnable {
                enable: false,
                filter_duplicates: gap::ExtendedDuplicateFilter::Disabled,
                duration: 0,
                period: 0,
            }
            .encode(),
        )
        .map_err(|_| CentralError::Transport)?;
        self.ext_central.note_scan_stopping();
        Ok(())
    }

    /// Begin advertising set `params.handle`: issue LE Set Extended
    /// Advertising Parameters (§7.8.53). On the parameters'
    /// Command Complete the pump issues Set Extended Advertising
    /// Data (§7.8.54) with `data`, then — if `scan_response` is
    /// given — Set Extended Scan Response Data (§7.8.55), then Set
    /// Extended Advertising Enable(enable=1) (§7.8.56), each step
    /// only on the previous step's success. Any failed step drops
    /// the set to Idle and clears the chain. Only from Idle, and
    /// only one set may be mid-chain at a time.
    pub fn ext_adv_start(
        &mut self,
        params: gap::ExtendedAdvertisingParameters,
        data: &[u8],
        scan_response: Option<&[u8]>,
    ) -> Result<(), CentralError> {
        if data.len() > gap::EXT_ADV_DATA_MAX_LEN
            || scan_response.is_some_and(|s| s.len() > gap::EXT_ADV_DATA_MAX_LEN)
        {
            return Err(CentralError::BadData);
        }
        // One configuration chain at a time: a second start while a
        // set is mid-chain would make the completion arms ambiguous.
        if self.pending_ext_adv.is_some()
            || self.ext_adv_sets.iter().any(|s| {
                s.phase == AdvertisingSetPhase::ParametersSent
                    || s.phase == AdvertisingSetPhase::Configuring
                    || s.phase == AdvertisingSetPhase::Enabling
            })
        {
            return Err(CentralError::WrongPhase);
        }
        let handle = params.handle;
        if self.ext_adv_set(handle).phase != AdvertisingSetPhase::Idle {
            return Err(CentralError::WrongPhase);
        }
        self.send_command(
            op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS,
            &params.encode(),
        )
        .map_err(|_| CentralError::Transport)?;
        self.pending_ext_adv = Some(PendingExtAdv {
            handle,
            data: data.to_vec(),
            scan_response: scan_response.map(|s| s.to_vec()),
        });
        self.ext_adv_set_mut(handle).note_parameters_sent();
        Ok(())
    }

    /// Stop advertising set `handle`: issue LE Set Extended
    /// Advertising Enable(enable=0) for that set (§7.8.56). Only
    /// from Advertising; completion returns the set to Idle. A set
    /// whose duration / max-events expired ends on its own via LE
    /// Advertising Set Terminated (§7.7.65.18) instead.
    pub fn ext_adv_stop(&mut self, handle: u8) -> Result<(), CentralError> {
        let phase = self
            .ext_adv_sets
            .iter()
            .find(|s| s.handle == handle)
            .map(|s| s.phase);
        if phase != Some(AdvertisingSetPhase::Advertising) {
            return Err(CentralError::WrongPhase);
        }
        self.send_command(
            op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE,
            &gap::ExtendedAdvertisingEnable::disable_one(handle),
        )
        .map_err(|_| CentralError::Transport)?;
        self.ext_adv_set_mut(handle).note_disabling();
        Ok(())
    }

    /// Host-side state for advertising set `handle`, creating it in
    /// Idle when this controller has never configured the set.
    fn ext_adv_set(&mut self, handle: u8) -> &gap::AdvertisingSet {
        if self.ext_adv_sets.iter().all(|s| s.handle != handle) {
            self.ext_adv_sets.push(gap::AdvertisingSet::new(handle));
        }
        self.ext_adv_sets
            .iter()
            .find(|s| s.handle == handle)
            .expect("set just created")
    }

    /// Mutable host-side state for advertising set `handle`,
    /// creating it in Idle when this controller has never configured
    /// the set.
    fn ext_adv_set_mut(&mut self, handle: u8) -> &mut gap::AdvertisingSet {
        if self.ext_adv_sets.iter().all(|s| s.handle != handle) {
            self.ext_adv_sets.push(gap::AdvertisingSet::new(handle));
        }
        self.ext_adv_sets
            .iter_mut()
            .find(|s| s.handle == handle)
            .expect("set just created")
    }

    /// Advance the extended scanner on a completed extended scan
    /// command. Shared by the Command Complete and Command Status
    /// arms: scan commands return Complete.
    fn on_ext_central_command_done(&mut self, opcode: u16, status: u8) {
        match opcode {
            op::HCI_LE_SET_EXTENDED_SCAN_PARAMETERS => {
                if self.ext_central.phase == ExtendedScannerPhase::ParametersSent {
                    if status == 0 {
                        // Parameters accepted: enable scanning now.
                        if self
                            .send_command(
                                op::HCI_LE_SET_EXTENDED_SCAN_ENABLE,
                                &gap::ExtendedScanEnable {
                                    enable: true,
                                    filter_duplicates: gap::ExtendedDuplicateFilter::Disabled,
                                    duration: 0,
                                    period: 0,
                                }
                                .encode(),
                            )
                            .is_ok()
                        {
                            self.ext_central.note_scanning();
                        } else {
                            self.ext_central.phase = ExtendedScannerPhase::Idle;
                        }
                    } else {
                        self.ext_central.phase = ExtendedScannerPhase::Idle;
                    }
                }
            }
            op::HCI_LE_SET_EXTENDED_SCAN_ENABLE => {
                // The enable(1) completion while Scanning changes
                // nothing on success; the disable completion while
                // ScanStopping ends the scan. A rejected enable
                // leaves the phase where the controller actually is:
                // enable rejected while Scanning means scanning never
                // started (back to Idle); disable rejected while
                // ScanStopping means the controller is still scanning.
                if status != 0 {
                    match self.ext_central.phase {
                        ExtendedScannerPhase::ScanStopping => {
                            self.ext_central.phase = ExtendedScannerPhase::Scanning;
                        }
                        ExtendedScannerPhase::Scanning => {
                            self.ext_central.phase = ExtendedScannerPhase::Idle;
                        }
                        _ => {}
                    }
                } else if self.ext_central.phase == ExtendedScannerPhase::ScanStopping {
                    self.ext_central.phase = ExtendedScannerPhase::Idle;
                }
            }
            _ => {}
        }
    }

    /// Issue the enable step of an advertising-set chain for
    /// `handle`: Set Extended Advertising Enable(enable=1) with no
    /// duration limit and no event cap (§7.8.56).
    fn send_ext_adv_enable(&mut self, handle: u8) -> Result<(), TransportError> {
        self.send_command(
            op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE,
            &gap::ExtendedAdvertisingEnable::enable_one(handle),
        )
    }

    /// Advance the advertising-set chain on a completed extended
    /// advertising command. `selected_tx_power` is the §7.8.53
    /// return parameter, present only on the parameters' Command
    /// Complete; Command Status completions pass `None`.
    fn on_ext_adv_command_done(&mut self, opcode: u16, status: u8, selected_tx_power: Option<i8>) {
        match opcode {
            op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS => {
                let Some(handle) = self
                    .ext_adv_sets
                    .iter()
                    .find(|s| s.phase == AdvertisingSetPhase::ParametersSent)
                    .map(|s| s.handle)
                else {
                    return;
                };
                if status != 0 {
                    self.ext_adv_set_mut(handle).note_failed();
                    self.pending_ext_adv = None;
                    return;
                }
                let tx = selected_tx_power.unwrap_or(gap::EXT_ADV_TX_POWER_NO_PREFERENCE);
                self.ext_adv_set_mut(handle)
                    .note_parameters_complete(status, tx);
                let Some(pending) = self.pending_ext_adv.clone() else {
                    self.ext_adv_set_mut(handle).note_failed();
                    return;
                };
                let data = gap::ExtendedAdvertisingData {
                    handle: pending.handle,
                    operation: gap::AdvertisingDataOperation::Complete,
                    fragment_preference: gap::FragmentPreference::MinimizeFragmentation,
                    data: &pending.data,
                };
                if self
                    .send_command(op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA, &data.encode())
                    .is_err()
                {
                    self.ext_adv_set_mut(handle).note_failed();
                    self.pending_ext_adv = None;
                }
            }
            op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA => {
                let Some(handle) = self
                    .ext_adv_sets
                    .iter()
                    .find(|s| s.phase == AdvertisingSetPhase::Configuring)
                    .map(|s| s.handle)
                else {
                    return;
                };
                if status != 0 {
                    self.ext_adv_set_mut(handle).note_failed();
                    self.pending_ext_adv = None;
                    return;
                }
                let Some(pending) = self.pending_ext_adv.clone() else {
                    self.ext_adv_set_mut(handle).note_failed();
                    return;
                };
                match &pending.scan_response {
                    Some(sr) => {
                        let sr_data = gap::ExtendedAdvertisingData {
                            handle: pending.handle,
                            operation: gap::AdvertisingDataOperation::Complete,
                            fragment_preference: gap::FragmentPreference::MinimizeFragmentation,
                            data: sr,
                        };
                        if self
                            .send_command(
                                op::HCI_LE_SET_EXTENDED_SCAN_RESPONSE_DATA,
                                &sr_data.encode(),
                            )
                            .is_err()
                        {
                            self.ext_adv_set_mut(handle).note_failed();
                            self.pending_ext_adv = None;
                        }
                    }
                    None => {
                        if self.send_ext_adv_enable(pending.handle).is_err() {
                            self.ext_adv_set_mut(handle).note_failed();
                            self.pending_ext_adv = None;
                        } else {
                            self.ext_adv_set_mut(handle).note_enabling();
                        }
                    }
                }
            }
            op::HCI_LE_SET_EXTENDED_SCAN_RESPONSE_DATA => {
                let Some(handle) = self
                    .ext_adv_sets
                    .iter()
                    .find(|s| s.phase == AdvertisingSetPhase::Configuring)
                    .map(|s| s.handle)
                else {
                    return;
                };
                if status != 0 {
                    self.ext_adv_set_mut(handle).note_failed();
                    self.pending_ext_adv = None;
                    return;
                }
                let Some(pending) = self.pending_ext_adv.clone() else {
                    self.ext_adv_set_mut(handle).note_failed();
                    return;
                };
                if self.send_ext_adv_enable(pending.handle).is_err() {
                    self.ext_adv_set_mut(handle).note_failed();
                    self.pending_ext_adv = None;
                } else {
                    self.ext_adv_set_mut(handle).note_enabling();
                }
            }
            op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE => {
                if let Some(handle) = self
                    .ext_adv_sets
                    .iter()
                    .find(|s| s.phase == AdvertisingSetPhase::Enabling)
                    .map(|s| s.handle)
                {
                    // Enable step of a configuration chain.
                    self.ext_adv_set_mut(handle).note_enable_complete(status);
                    self.pending_ext_adv = None;
                } else if let Some(handle) = self
                    .ext_adv_sets
                    .iter()
                    .find(|s| s.phase == AdvertisingSetPhase::Disabling)
                    .map(|s| s.handle)
                {
                    self.ext_adv_set_mut(handle).note_disable_complete(status);
                }
            }
            _ => {}
        }
    }
}

// ── Classic BR/EDR central initiator API (issue #1315) ─────────────

/// Errors from the Classic BR/EDR central initiator API (issue #1315).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClassicError {
    /// No pump registered for this controller index.
    NoPump,
    /// A pump step currently owns the core; retry after the step.
    Busy,
    /// The classic state machine is in a phase that forbids this call.
    WrongPhase,
    /// The transport rejected the HCI command.
    Transport,
    /// A name request for an address no inquiry has reported: there is
    /// no record to keep the name in.
    UnknownPeer,
    /// `classic_write_scan_enable` mode outside 0..=3 (§7.3.18).
    BadScanMode,
    /// `classic_write_inquiry_mode` mode outside 0..=2 (§7.3.45).
    BadInquiryMode,
    /// `classic_request_remote_name` while another name request is
    /// already in flight — the controller allows only one.
    NameRequestPending,
    /// Extended advertising data passed through a classic entry
    /// point exceeds the 251-byte maximum (§7.8.54). Only reachable
    /// via the shared `with_pump_core` error conversion.
    BadData,
}

impl From<CentralError> for ClassicError {
    /// `with_pump_core` only ever fails as NoPump/Busy (its own
    /// slot errors); WrongPhase/Transport map identically so the
    /// module-level `classic_*` API can use `?` on it.
    fn from(e: CentralError) -> Self {
        match e {
            CentralError::NoPump => ClassicError::NoPump,
            CentralError::Busy => ClassicError::Busy,
            CentralError::WrongPhase => ClassicError::WrongPhase,
            CentralError::Transport => ClassicError::Transport,
            // Unreachable through this conversion: BadParams is
            // only produced by `central_connect_ext`, which never
            // flows into the classic API. Mapped to WrongPhase to
            // keep the match exhaustive.
            CentralError::BadParams => ClassicError::WrongPhase,
            CentralError::BadData => ClassicError::BadData,
        }
    }
}

impl PumpCore {
    /// Begin BR/EDR discovery: issue HCI_Inquiry (§7.1.1). Only
    /// from Idle. Results arrive as Inquiry Result events; Inquiry
    /// Complete ends the scan.
    pub fn classic_start_inquiry(
        &mut self,
        lap: [u8; 3],
        inquiry_length: u8,
        num_responses: u8,
    ) -> Result<(), ClassicError> {
        if self.classic.phase != ClassicPhase::Idle {
            return Err(ClassicError::WrongPhase);
        }
        let cmd = classic::build_inquiry(lap, inquiry_length, num_responses);
        self.send_command_obj(&cmd)
            .map_err(|_| ClassicError::Transport)?;
        self.classic.note_inquiry_started();
        Ok(())
    }

    /// Stop BR/EDR discovery early: issue HCI_Inquiry_Cancel
    /// (§7.1.2). Only from Inquiring; the phase reaches Idle on
    /// Inquiry Complete.
    pub fn classic_cancel_inquiry(&mut self) -> Result<(), ClassicError> {
        if self.classic.phase != ClassicPhase::Inquiring {
            return Err(ClassicError::WrongPhase);
        }
        self.send_command_obj(&classic::build_inquiry_cancel())
            .map_err(|_| ClassicError::Transport)?;
        self.pending_page = None;
        self.classic.note_inquiry_stopping();
        Ok(())
    }

    /// How to page `bd_addr`: with what its inquiry result said, and
    /// otherwise as Linux's `hci_acl_create_connection` pages a peer it has
    /// not seen, with repetition mode R2 and no clock offset.
    fn page_request(&self, bd_addr: [u8; 6]) -> classic::PageRequest {
        let (page_scan_repetition_mode, clock_offset) = self
            .classic
            .peer(&bd_addr)
            .map_or((0x02, 0), |p| (p.page_scan_repetition_mode, p.clock_offset));
        classic::PageRequest {
            bd_addr,
            page_scan_repetition_mode,
            clock_offset,
        }
    }

    /// Page a peer (§7.1.5). From Inquiring this first
    /// issues Inquiry_Cancel and defers Create_Connection until
    /// Inquiry Complete arrives; from Idle it issues
    /// Create_Connection directly. Forbidden while a page is
    /// already in flight or a classic connection is established.
    pub fn classic_connect(&mut self, bd_addr: [u8; 6]) -> Result<(), ClassicError> {
        let page = self.page_request(bd_addr);
        match self.classic.phase {
            ClassicPhase::Inquiring => {
                self.send_command_obj(&classic::build_inquiry_cancel())
                    .map_err(|_| ClassicError::Transport)?;
                self.pending_page = Some(page);
                self.classic.note_inquiry_stopping();
                Ok(())
            }
            ClassicPhase::Idle => self.issue_page(page),
            _ => Err(ClassicError::WrongPhase),
        }
    }

    /// Issue HCI_Create_Connection for a captured page request
    /// (§7.1.5) and enter Paging. Shared by the direct and deferred
    /// paths; the caller has already phase-checked.
    fn issue_page(&mut self, page: classic::PageRequest) -> Result<(), ClassicError> {
        let cmd = classic::build_create_connection(
            page.bd_addr,
            classic::ACL_PACKET_TYPES_DEFAULT,
            page.page_scan_repetition_mode,
            page.clock_offset,
            1, // allow role switch
        );
        self.send_command_obj(&cmd)
            .map_err(|_| ClassicError::Transport)?;
        self.classic.note_paging();
        Ok(())
    }

    /// Make this controller discoverable/connectable: issue
    /// HCI_Write_Scan_Enable (§7.3.18). No phase gate — host
    /// configuration, callable any time. The mode is recorded only
    /// once the controller accepts it (see `on_classic_command_done`).
    pub fn classic_write_scan_enable(&mut self, mode: u8) -> Result<(), ClassicError> {
        if mode > 3 {
            return Err(ClassicError::BadScanMode);
        }
        let cmd = classic::build_write_scan_enable(mode);
        self.send_command_obj(&cmd)
            .map_err(|_| ClassicError::Transport)?;
        self.pending_scan_mode = Some(mode);
        Ok(())
    }

    /// Select the inquiry-result format: issue HCI_Write_Inquiry_Mode
    /// (§7.3.45). No phase gate — host configuration, callable any
    /// time. The mode is recorded only once the controller accepts
    /// it (see `on_classic_command_done`). Mode 1 arms Inquiry
    /// Result with RSSI (0x22); mode 2 additionally arms Extended
    /// Inquiry Result / EIR (0x2F). Until a mode is accepted the
    /// controller sends standard results (0x02) only.
    pub fn classic_write_inquiry_mode(&mut self, mode: u8) -> Result<(), ClassicError> {
        if mode > 2 {
            return Err(ClassicError::BadInquiryMode);
        }
        let cmd = classic::build_write_inquiry_mode(mode);
        self.send_command_obj(&cmd)
            .map_err(|_| ClassicError::Transport)?;
        self.pending_inquiry_mode = Some(mode);
        Ok(())
    }

    /// Ask a discovered peer for its user-friendly name: issue
    /// HCI_Remote_Name_Request (§7.1.19) with the PSRM + clock
    /// offset from its inquiry result — never guessed. Only from
    /// Idle or Connected: the controller rejects a name request
    /// issued while inquiring (Command Disallowed, 0x0C — the
    /// radio is busy; Android/Floss starts RNR only after
    /// Inquiry Complete, and BTstack serialises inquiry, name
    /// request and page), and a page in flight (Paging) or being
    /// set up (InquiryStopping) is the same refusal. Only one
    /// name request may be outstanding at a time. The name lands
    /// in the peer table on Remote Name Request Complete (§7.7.7).
    pub fn classic_request_remote_name(&mut self, bd_addr: [u8; 6]) -> Result<(), ClassicError> {
        let peer = self
            .classic
            .peer(&bd_addr)
            .ok_or(ClassicError::UnknownPeer)?;
        if self.pending_name.is_some() {
            return Err(ClassicError::NameRequestPending);
        }
        match self.classic.phase {
            ClassicPhase::Idle | ClassicPhase::Connected => {}
            _ => return Err(ClassicError::WrongPhase),
        }
        let cmd = classic::build_remote_name_request(
            bd_addr,
            peer.page_scan_repetition_mode,
            peer.clock_offset,
        );
        self.send_command_obj(&cmd)
            .map_err(|_| ClassicError::Transport)?;
        self.pending_name = Some(bd_addr);
        Ok(())
    }

    /// Advance the classic state machine on a completed
    /// inquiry/page/scan/name command. Shared by the Command Complete
    /// and Command Status arms: Inquiry, Create Connection and
    /// Remote Name Request return Status first; Inquiry Cancel,
    /// Write Scan Enable and Write Inquiry Mode return Complete.
    fn on_classic_command_done(&mut self, opcode: u16, status: u8) {
        match opcode {
            op::HCI_INQUIRY => {
                // Refused inquiry: back to Idle, nothing to wait for.
                if self.classic.phase == ClassicPhase::Inquiring && status != 0 {
                    self.classic.note_idle();
                }
            }
            op::HCI_INQUIRY_CANCEL => {
                if self.classic.phase == ClassicPhase::InquiryStopping {
                    if status == 0 {
                        // Cancel accepted: Inquiry Complete still
                        // follows; the deferred page (if any) is
                        // issued there, never here — the controller
                        // is inquiring until that event arrives.
                    } else {
                        // Cancel refused: the inquiry is still
                        // running; drop the deferred page rather
                        // than page against a controller that may
                        // still be inquiring.
                        let dropped_peer = self.pending_page.take().map(|p| p.bd_addr);
                        self.classic.note_inquiry_started();
                        if dropped_peer.is_some_and(|peer| {
                            self.pending_sco.as_ref().is_some_and(|p| p.peer == peer)
                        }) {
                            self.fail_pending_sco_status(status);
                        }
                    }
                }
            }
            op::HCI_CREATE_CONNECTION => {
                if self.classic.phase == ClassicPhase::Paging && status != 0 {
                    self.classic.note_idle();
                    // The controller refused the page: the link —
                    // and any outbound open waiting on it — is dead.
                    self.fail_outbound_acl_pending(false);
                    // A refused page kills the SCO setup waiting on it.
                    if self
                        .pending_sco
                        .as_ref()
                        .is_some_and(|p| p.acl_handle.is_none())
                    {
                        self.fail_pending_sco_status(status);
                    }
                }
            }
            op::HCI_SETUP_SYNCHRONOUS_CONNECTION => {
                // Refused Setup Sync: no Synchronous Connection
                // Complete follows, so the pending setup fails here.
                // An accepted command keeps it until the Complete
                // event arrives (see dispatch_event).
                if status != 0 {
                    self.fail_pending_sco_status(status);
                }
            }
            op::HCI_WRITE_SCAN_ENABLE => {
                if status == 0 {
                    if let Some(mode) = self.pending_scan_mode.take() {
                        self.classic.note_scan_enable(mode);
                    }
                } else {
                    self.pending_scan_mode = None;
                }
            }
            op::HCI_WRITE_INQUIRY_MODE => {
                if status == 0 {
                    if let Some(mode) = self.pending_inquiry_mode.take() {
                        self.classic.note_inquiry_mode(mode);
                    }
                } else {
                    self.pending_inquiry_mode = None;
                }
            }
            op::HCI_REMOTE_NAME_REQUEST => {
                // Refused name request: no Remote Name Request
                // Complete follows, so the pending slot is freed
                // here. An accepted request keeps it until the
                // Complete event arrives (see dispatch_event).
                if status != 0 {
                    self.pending_name = None;
                }
            }
            _ => {}
        }
    }
}
// ── SMP initiator + bonding ─────────────────────────────────────────

/// Errors starting an initiator pairing on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmpInitiateError {
    /// No connection with this handle.
    UnknownHandle,
    /// A pairing session is already in flight on this connection.
    AlreadyPairing,
    /// SMP initiation here is LE-only; BR/EDR cross-transport
    /// pairing is out of scope.
    NotLe,
    /// `smp_initiate_pairing_with_io` was given an IO capability
    /// byte outside the §3.5.1 set (0..=4).
    InvalidIoCap,
    /// As many bonds are held as there can be, and none with this peer.
    NoRoom,
}

/// Errors starting encryption from a stored bond.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmpEncryptError {
    /// No connection with this handle.
    UnknownHandle,
    /// A pairing session is in flight; re-encrypting from an old
    /// bond mid-pairing would leave the new session parked at
    /// AuthComplete with no EncryptionChange left to trigger it.
    PairingInProgress,
    /// No bond for this connection's peer.
    NoBond,
    /// The HCI command itself failed to send.
    Transport,
}

/// Outcome of feeding one SMP PDU, captured before acting so the
/// session borrow ends before any `queue_frame` / bond-store call.
struct SmpFeedOutcome {
    outs: Vec<smp::Pdu>,
    /// Bond to store when the session completed bonded.
    bond: Option<Paired>,
    /// Pairing Failed reason to send when the session errored
    /// (`None` on the silent PeerFailed path).
    fail_reason: Option<u8>,
    /// True when the session must be cleared (Done, or any error).
    clear: bool,
    /// The session ended without a key.
    failed: bool,
    /// LTK to start encryption with when an initiator session just
    /// entered AuthComplete: the Central starts encryption (the
    /// Peripheral cannot), and Phase 3 needs the encrypted link.
    /// `None` for every other outcome.
    auto_encrypt: Option<[u8; 16]>,
    /// Terminal state of a mgmt-initiated pairing: `Some(true)`
    /// when an initiator session just completed (Done),
    /// `Some(false)` when one just failed; `None` for responder
    /// sessions and non-terminal initiator outcomes. The pump
    /// reports it to mgmt ([`crate::mgmt::pairing_complete`]),
    /// which only acts when a PAIR_DEVICE started the pairing
    /// (issue #815).
    initiator_terminal: Option<bool>,
    /// User attention the session raised while feeding this PDU
    /// (Numeric Comparison value to confirm, passkey to type in
    /// or to display). Drained once via `take_attention` and
    /// published by the pump as the matching mgmt event — the
    /// session raises it exactly once, so a dropped drain would
    /// strand the pairing at its park.
    attention: Option<smp::SmpAttention>,
}

impl SmpFeedOutcome {
    /// The session ended without completing. `initiator` sessions may
    /// belong to a mgmt PAIR_DEVICE, which is told; the peer is told
    /// unless it is the one that ended it.
    fn failed(err: &PairingError, initiator: bool) -> Self {
        Self {
            outs: Vec::new(),
            bond: None,
            fail_reason: match err {
                PairingError::PeerFailed(_) => None,
                err => Some(smp_fail_reason(err)),
            },
            clear: true,
            failed: true,
            auto_encrypt: None,
            initiator_terminal: initiator.then_some(false),
            attention: None,
        }
    }
}

impl SmpSession {
    /// Whether the link, once encrypted, runs on this session's key: from
    /// Phase 3 on. Before that it can only run on an earlier bond.
    fn keys_the_link(&self) -> bool {
        match self {
            SmpSession::Responder(r) => matches!(
                r.state,
                smp::ResponderState::WaitDistribution | smp::ResponderState::Done
            ),
            SmpSession::Initiator(i) => matches!(
                i.state,
                smp::PairingState::WaitDistribution | smp::PairingState::Done
            ),
        }
    }

    /// Whether the session's pairing method protects against a middleman.
    fn authenticated(&self) -> bool {
        let method = match self {
            SmpSession::Responder(r) => r.method,
            SmpSession::Initiator(i) => i.method,
        };
        method != smp::PairingMethod::JustWorks
    }

    /// The identity address the peer has handed out, if it has.
    fn peer_identity(&self) -> Option<[u8; 7]> {
        match self {
            SmpSession::Responder(r) => r.peer_identity_addr,
            SmpSession::Initiator(i) => i.peer_identity_addr,
        }
    }

    /// Whether nothing is left to do for the pairing.
    fn is_done(&self) -> bool {
        match self {
            SmpSession::Responder(r) => r.state == smp::ResponderState::Done,
            SmpSession::Initiator(i) => i.state == smp::PairingState::Done,
        }
    }

    /// Whether the session waits for its user's yes or no.
    fn awaits_confirm(&self) -> bool {
        match self {
            SmpSession::Responder(r) => r.state == smp::ResponderState::WaitUserConfirm,
            SmpSession::Initiator(i) => i.state == smp::PairingState::WaitUserConfirm,
        }
    }

    fn feed(&mut self, pdu: &smp::Pdu, peer_addr: [u8; 7]) -> SmpFeedOutcome {
        let fed = match self {
            SmpSession::Responder(r) => r.feed(pdu),
            SmpSession::Initiator(i) => i.feed(pdu),
        };
        self.settle(fed, peer_addr)
    }

    /// Answer the question a session raised with [`Self::awaits_confirm`].
    fn confirm(&mut self, accepted: bool, peer_addr: [u8; 7]) -> SmpFeedOutcome {
        let fed = match self {
            SmpSession::Responder(r) => r.confirm_numeric_comparison(accepted),
            SmpSession::Initiator(i) => i.confirm_numeric_comparison(accepted),
        };
        self.settle(fed, peer_addr)
    }

    /// What the pump has to do after one step of the session.
    fn settle(
        &mut self,
        fed: Result<Vec<smp::Pdu>, PairingError>,
        peer_addr: [u8; 7],
    ) -> SmpFeedOutcome {
        let outs = match fed {
            Ok(outs) => outs,
            Err(err) => {
                return SmpFeedOutcome::failed(&err, matches!(self, SmpSession::Initiator(_)))
            }
        };
        match self {
            SmpSession::Responder(r) => {
                let done = r.state == smp::ResponderState::Done;
                SmpFeedOutcome {
                    outs,
                    bond: (done && r.bonded).then(|| responder_bond(r, peer_addr)),
                    fail_reason: None,
                    clear: done,
                    failed: false,
                    auto_encrypt: None,
                    initiator_terminal: None,
                    attention: r.take_attention(),
                }
            }
            SmpSession::Initiator(i) => {
                let done = i.state == smp::PairingState::Done;
                SmpFeedOutcome {
                    outs,
                    bond: (done && i.bonded).then(|| initiator_bond(i, peer_addr)),
                    fail_reason: None,
                    clear: done,
                    failed: false,
                    // The Central starts encryption: an initiator parked
                    // at AuthComplete issues Start Encryption with the
                    // just-derived LTK (SC: EDIV/Rand 0) so Phase 3 can
                    // proceed.
                    auto_encrypt: (i.state == smp::PairingState::AuthComplete).then_some(i.ltk),
                    // Done here is terminal: the peer's distribution
                    // completed the pairing (the other terminal path is
                    // begin_distribution in the EncryptionChange arm,
                    // when nothing was expected from the peer).
                    initiator_terminal: done.then_some(true),
                    attention: i.take_attention(),
                }
            }
        }
    }
}

/// What a completed session that bonds leaves: the keys to store, and the
/// CSRK this side handed out, which only userspace keeps.
struct Paired {
    bond: Bond,
    own_csrk: Option<[u8; 16]>,
}

/// The bond a completed responder session leaves for `peer_addr`.
fn responder_bond(r: &Responder<NarfSmpCrypto>, peer_addr: [u8; 7]) -> Paired {
    let bond = Bond {
        peer_addr,
        role: KeyRole::Both,
        ltk: r.ltk,
        ediv: 0,
        rand: [0; 8],
        key_size: FULL_KEY_SIZE,
        authenticated: r.method != smp::PairingMethod::JustWorks,
        peer_irk: r.peer_irk,
        peer_identity_addr: r.peer_identity_addr,
        peer_csrk: r.peer_csrk,
    };
    Paired {
        bond,
        own_csrk: r.own_csrk(),
    }
}

/// The bond a completed initiator session leaves for `peer_addr`.
fn initiator_bond(i: &Initiator<NarfSmpCrypto>, peer_addr: [u8; 7]) -> Paired {
    let bond = Bond {
        peer_addr,
        role: KeyRole::Both,
        ltk: i.ltk,
        ediv: 0,
        rand: [0; 8],
        key_size: FULL_KEY_SIZE,
        authenticated: i.method != smp::PairingMethod::JustWorks,
        peer_irk: i.peer_irk,
        peer_identity_addr: i.peer_identity_addr,
        peer_csrk: i.peer_csrk,
    };
    Paired {
        bond,
        own_csrk: i.own_csrk(),
    }
}

/// Map a state-machine error to its Pairing Failed reason byte
/// (Vol 3 Part H §3.5.5).
fn smp_fail_reason(err: &PairingError) -> u8 {
    match err {
        PairingError::BadConfirm => smp::SMP_FAILED_CONFIRM_VALUE,
        PairingError::BadDhKeyCheck => smp::SMP_FAILED_DHKEY_CHECK_FAILED,
        PairingError::NumericComparisonRejected => smp::SMP_FAILED_NUMERIC_COMPARISON_FAILED,
        PairingError::PasskeyEntryFailed => smp::SMP_FAILED_PASSKEY_ENTRY,
        PairingError::OobNotAvailable => smp::SMP_FAILED_OOB_NOT_AVAILABLE,
        PairingError::AuthRequirements => smp::SMP_FAILED_AUTH_REQUIREMENTS,
        PairingError::BlockedKey => smp::SMP_FAILED_INVALID_PARAMETERS,
        PairingError::KnownIdentity => smp::SMP_FAILED_KEY_REJECTED,
        _ => smp::SMP_FAILED_UNSPECIFIED,
    }
}

/// Errors starting a host-initiated disconnect (issue #1527).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisconnectError {
    /// No connection with this handle.
    UnknownHandle,
    /// An HCI Disconnect is already in flight for this handle.
    AlreadyDisconnecting,
    /// The transport rejected the HCI Disconnect.
    Transport,
}

impl PumpCore {
    /// Disconnect a connection by handle: issue HCI_Disconnect
    /// (§7.1.6, reason Remote User Terminated Connection 0x13)
    /// and record the handle as disconnecting until the
    /// Disconnection Complete (§7.7.5) — or a refused Command
    /// Status — resolves it. The mgmt DISCONNECT completion is
    /// reported from the event handlers, not here: this only
    /// proves the command was issued.
    pub fn disconnect(&mut self, handle: u16) -> Result<(), DisconnectError> {
        self.hang_up(handle, gap::DISCONNECT_REASON_REMOTE_USER)
    }

    /// [`Self::disconnect`] with another reason for the peer.
    fn hang_up(&mut self, handle: u16, reason: u8) -> Result<(), DisconnectError> {
        if self.connection(handle).is_none() {
            return Err(DisconnectError::UnknownHandle);
        }
        if self.disconnecting.contains(&handle) {
            return Err(DisconnectError::AlreadyDisconnecting);
        }
        self.send_command(op::HCI_DISCONNECT, &gap::build_disconnect(handle, reason))
            .map_err(|_| DisconnectError::Transport)?;
        self.disconnecting.push_back(handle);
        Ok(())
    }

    /// Resolve a refused HCI Disconnect Command Status: no
    /// Disconnection Complete follows a refusal, so the oldest
    /// in-flight disconnect completes as FAILED here instead of
    /// hanging until the link dies another way. A successful
    /// status is a no-op — the Disconnection Complete is the
    /// completion. Only a mgmt DISCONNECT that is pending gets a
    /// Command Complete ([`crate::mgmt::disconnect_complete`]
    /// ignores anything else, e.g. an UNPAIR-driven disconnect).
    fn on_disconnect_command_done(&mut self, opcode: u16, status: u8) {
        if opcode != op::HCI_DISCONNECT || status == 0 {
            return;
        }
        if let Some(handle) = self.disconnecting.pop_front() {
            crate::mgmt::disconnect_complete(self.index, handle, crate::mgmt::STATUS_FAILED);
        }
    }

    /// Start an initiator pairing on an LE connection: emit the
    /// Pairing Request and park the new session on the connection.
    /// This is the application trigger — the kernel side of pairing
    /// initiation. There is no ATT-triggered path yet: no
    /// auth-gated attribute exists to produce an
    /// Insufficient-Authentication error, so nothing today calls
    /// this from the ATT path. The IO capability comes from
    /// mgmt's SET_IO_CAPABILITY store (default NoInputNoOutput);
    /// PAIR_DEVICE pairings use [`smp_initiate_pairing_with_io`]
    /// instead, so their per-pairing io_cap is what the peer
    /// sees.
    pub fn smp_initiate_pairing(&mut self, handle: u16) -> Result<(), SmpInitiateError> {
        self.smp_initiate_pairing_with_io(handle, self.smp_io_capability() as u8)
    }

    /// Start an initiator pairing advertising `io_cap` (a §3.5.1
    /// IO capability byte; invalid values are refused with
    /// [`SmpInitiateError::InvalidIoCap`]). The MITM bit follows
    /// the capability — any capability other than NoInputNoOutput
    /// asks for MITM, so Numeric Comparison / Passkey Entry are
    /// reachable (#818).
    pub fn smp_initiate_pairing_with_io(
        &mut self,
        handle: u16,
        io_cap: u8,
    ) -> Result<(), SmpInitiateError> {
        let io = smp::IoCapability::from_u8(io_cap).ok_or(SmpInitiateError::InvalidIoCap)?;
        self.start_pairing(handle, io, false)
    }

    /// The pairing behind [`Self::smp_initiate_pairing_with_io`]. With
    /// `mitm` it gives an authenticated key or none.
    fn start_pairing(
        &mut self,
        handle: u16,
        io: smp::IoCapability,
        mitm: bool,
    ) -> Result<(), SmpInitiateError> {
        let (peer, on_air, local) = {
            let conn = self
                .connections
                .iter()
                .find(|c| c.handle == handle)
                .ok_or(SmpInitiateError::UnknownHandle)?;
            if !conn.le {
                return Err(SmpInitiateError::NotLe);
            }
            if conn.smp.is_some() {
                return Err(SmpInitiateError::AlreadyPairing);
            }
            (conn.peer_addr, conn.on_air, conn.own_on_air)
        };
        if !self.bonds.has_room_for(&peer) {
            return Err(SmpInitiateError::NoRoom);
        }
        let mut initiator = Initiator::with_io_capability(NarfSmpCrypto, local, on_air, io);
        initiator.offer(self.key_offer());
        if let Some(oob) = crate::mgmt::remote_oob(self.index as u16, &peer) {
            initiator.set_peer_oob(oob);
        }
        if mitm {
            initiator.require_mitm();
        }
        let req = initiator.start();
        let conn = self
            .connection_mut(handle)
            .ok_or(SmpInitiateError::UnknownHandle)?;
        conn.smp = Some(SmpSession::Initiator(initiator));
        let le = conn.le;
        self.queue_frame(handle, le, &BFrame::new(CID_SMP, req.encode()));
        Ok(())
    }

    /// Re-encrypt a connection from its stored bond: issue HCI LE
    /// Start Encryption with the bond's EDIV/Rand/LTK (Vol 4 Part E
    /// §7.8.24). The peer's controller answers with an LE LTK
    /// Request event, which the pump answers from the same bond.
    /// Refused while a pairing session is in flight (see
    /// [`SmpEncryptError::PairingInProgress`]).
    pub fn smp_start_encryption(&mut self, handle: u16) -> Result<(), SmpEncryptError> {
        let conn_idx = self
            .connections
            .iter()
            .position(|c| c.handle == handle)
            .ok_or(SmpEncryptError::UnknownHandle)?;
        if self.connections[conn_idx].smp.is_some() {
            return Err(SmpEncryptError::PairingInProgress);
        }
        let bond = self.bond_of(conn_idx).ok_or(SmpEncryptError::NoBond)?;
        let (ediv, rand, ltk) = (bond.ediv, bond.rand, bond.ltk);
        let mut params = Vec::with_capacity(26);
        params.extend_from_slice(&handle.to_le_bytes());
        params.extend_from_slice(&rand);
        params.extend_from_slice(&ediv.to_le_bytes());
        params.extend_from_slice(&ltk);
        self.send_command(op::HCI_LE_START_ENCRYPTION, &params)
            .map_err(|_| SmpEncryptError::Transport)
    }

    /// The bond whose key this side may encrypt the link with: one with
    /// its peer, for this side's role on it, that userspace has not
    /// blocked (Linux `hci_find_ltk`).
    fn bond_of(&self, conn_idx: usize) -> Option<&Bond> {
        let conn = &self.connections[conn_idx];
        let role = if self.central.is_link(conn.handle) {
            KeyRole::Central
        } else {
            KeyRole::Peripheral
        };
        self.bonds
            .lookup(&conn.peer_addr, role)
            .filter(|b| self.may_use(b))
    }

    /// Whether userspace lets the bond's LTK be used.
    fn may_use(&self, bond: &Bond) -> bool {
        !identity::is_blocked(self.index as u16, KeyKind::LongTerm, &bond.ltk)
    }
}

/// Errors cancelling an in-flight pairing on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmpCancelError {
    /// No connection with this handle.
    UnknownHandle,
    /// No pairing session is in flight on this connection.
    NotPairing,
}

impl PumpCore {
    /// Abort an in-flight pairing on an LE connection (issue
    /// #1528): clear the session — initiator or responder — and
    /// send the peer a Pairing Failed PDU, Unspecified Reason
    /// (Vol 3 Part H §3.5.5), so the peer also abandons the
    /// exchange instead of waiting on a dead session. A
    /// mgmt-started pairing completes as CANCELLED
    /// ([`crate::mgmt::pairing_complete`], which no-ops for
    /// responder pairings and direct `smp_initiate_pairing` calls
    /// that never created a pending entry). No bond forms and no
    /// LTK is recorded: cancellation happens before Done, so
    /// there is nothing to forget. The link itself is untouched
    /// — cancelling a pairing is not a disconnect.
    pub fn smp_cancel_pairing(&mut self, handle: u16) -> Result<(), SmpCancelError> {
        self.abort_pairing(handle, crate::mgmt::STATUS_CANCELLED)
    }

    /// [`Self::smp_cancel_pairing`], completing a mgmt-started pairing
    /// with `status`.
    fn abort_pairing(&mut self, handle: u16, status: u8) -> Result<(), SmpCancelError> {
        let (peer, le) = {
            let conn = self
                .connections
                .iter()
                .find(|c| c.handle == handle)
                .ok_or(SmpCancelError::UnknownHandle)?;
            if conn.smp.is_none() {
                return Err(SmpCancelError::NotPairing);
            }
            (conn.peer_addr, conn.le)
        };
        let conn = self
            .connection_mut(handle)
            .ok_or(SmpCancelError::UnknownHandle)?;
        conn.smp = None;
        let failed = smp::Pdu {
            code: smp::SMP_PAIRING_FAILED,
            payload: alloc::vec![smp::SMP_FAILED_UNSPECIFIED],
        };
        self.queue_frame(handle, le, &BFrame::new(CID_SMP, failed.encode()));
        self.link_security_settled(handle);
        crate::mgmt::auth_failed(self.index, &peer);
        crate::mgmt::pairing_complete(self.index, peer, status);
        Ok(())
    }

    /// Forget every key of an LE peer, its bond and its IRK, and end a
    /// pairing with it that is under way (Linux
    /// `smp_cancel_and_remove_pairing`). False when there was neither bond
    /// nor pairing.
    pub fn unpair(&mut self, peer_addr: &[u8; 7]) -> bool {
        let bonded = self.forget_bond(peer_addr);
        identity::remove(self.index as u16, peer_addr);
        let handle = self
            .smp_conn_for(peer_addr)
            .map(|conn_idx| self.connections[conn_idx].handle);
        let pairing = handle.is_some_and(|handle| {
            self.abort_pairing(handle, crate::mgmt::STATUS_AUTH_FAILED)
                .is_ok()
        });
        bonded || pairing
    }

    /// Forget a peer's bond. Returns true when one was removed.
    /// The sealed image is refreshed so a forgotten bond does
    /// not survive a reload.
    pub fn forget_bond(&mut self, peer_addr: &[u8; 7]) -> bool {
        let removed = self.bonds.forget(peer_addr);
        if removed {
            self.refresh_sealed_bonds();
        }
        removed
    }

    /// Number of bonds held for this controller.
    pub fn bond_count(&self) -> usize {
        self.bonds.len()
    }

    /// Answer a parked Numeric Comparison or Just Works question for
    /// `peer` (mgmt USER_CONFIRM_REPLY / NEG_REPLY). Returns false when
    /// no session for the peer is parked at the confirm — the mgmt
    /// layer reports that as NOT_CONNECTED. On acceptance the
    /// session resumes (the initiator's Random + DHKey Check go
    /// out); on rejection the session is cleared and a Pairing
    /// Failed 0x0C (Numeric Comparison Failed) is queued, and a
    /// mgmt-initiated initiator pairing completes AUTH_FAILED.
    pub fn smp_user_confirm(&mut self, peer: &[u8; 7], accepted: bool) -> bool {
        let Some(conn_idx) = self.smp_conn_for(peer) else {
            return false;
        };
        let outcome = match self.connections[conn_idx].smp.as_mut() {
            Some(session) if session.awaits_confirm() => session.confirm(accepted, *peer),
            _ => return false,
        };
        self.apply_smp_outcome(conn_idx, outcome);
        true
    }

    /// The LE link to `peer`: SMP runs on LE links only, and a BR/EDR
    /// peer can have the same address.
    fn smp_conn_for(&self, peer: &[u8; 7]) -> Option<usize> {
        self.connections
            .iter()
            .position(|c| c.le && &c.peer_addr == peer)
    }

    /// Supply the typed-in passkey for a session parked at
    /// Passkey Entry (mgmt USER_PASSKEY_REPLY). Returns false
    /// when no session for the peer is parked for a passkey.
    /// The initiator's first round confirm goes out on success;
    /// the responder simply resumes its rounds.
    pub fn smp_user_passkey(&mut self, peer: &[u8; 7], passkey: u32) -> bool {
        let Some(conn_idx) = self.smp_conn_for(peer) else {
            return false;
        };
        let handle = self.connections[conn_idx].handle;
        let le = self.connections[conn_idx].le;
        let outs = {
            let conn = &mut self.connections[conn_idx];
            let Some(session) = conn.smp.as_mut() else {
                return false;
            };
            match session {
                SmpSession::Initiator(i) => i.provide_passkey(passkey),
                SmpSession::Responder(r) => r.provide_passkey(passkey),
            }
        };
        match outs {
            Ok(outs) => {
                for out in outs {
                    self.queue_frame(handle, le, &BFrame::new(CID_SMP, out.encode()));
                }
                true
            }
            // No nonce to start the rounds with: the pairing is over.
            Err(err @ PairingError::NoEntropy) => {
                let initiator = matches!(
                    self.connections[conn_idx].smp,
                    Some(SmpSession::Initiator(_))
                );
                self.apply_smp_outcome(conn_idx, SmpFeedOutcome::failed(&err, initiator));
                true
            }
            Err(_) => false,
        }
    }

    /// Cancel a parked passkey entry for `peer` (mgmt
    /// USER_PASSKEY_NEG_REPLY). Only a session still waiting for
    /// the passkey can be cancelled — once the rounds are running
    /// the entry is committed. Returns false when nothing was
    /// parked. On success the session is cleared and a Pairing
    /// Failed 0x01 (Passkey Entry Failed) is queued.
    pub fn smp_user_passkey_cancel(&mut self, peer: &[u8; 7]) -> bool {
        let Some(conn_idx) = self.smp_conn_for(peer) else {
            return false;
        };
        let handle = self.connections[conn_idx].handle;
        let le = self.connections[conn_idx].le;
        let (parked, is_initiator) = {
            let conn = &self.connections[conn_idx];
            match &conn.smp {
                Some(SmpSession::Initiator(i)) => (i.state == smp::PairingState::WaitPasskey, true),
                Some(SmpSession::Responder(r)) => {
                    (r.state == smp::ResponderState::WaitPasskey, false)
                }
                None => (false, false),
            }
        };
        if !parked {
            return false;
        }
        self.connections[conn_idx].smp = None;
        crate::mgmt::auth_failed(self.index, peer);
        if is_initiator {
            crate::mgmt::pairing_complete(self.index, *peer, crate::mgmt::STATUS_AUTH_FAILED);
        }
        let failed = smp::Pdu {
            code: smp::SMP_PAIRING_FAILED,
            payload: alloc::vec![smp::SMP_FAILED_PASSKEY_ENTRY],
        };
        self.queue_frame(handle, le, &BFrame::new(CID_SMP, failed.encode()));
        self.link_security_settled(handle);
        true
    }

    /// Provision the bond sealing key (32 bytes). Until a key is
    /// set, sealing is disabled: `sealed_bonds_image` returns
    /// `None` and bonds stay in-memory only. The key must come
    /// from a key service — this slot is the hookup point, not a
    /// key service (key custody is the suspend programme's KEYS
    /// domain, #996–#1008). Provisioning re-seals the current
    /// store immediately.
    pub fn set_bond_sealing_key(&mut self, key: [u8; 32]) {
        self.bond_sealing_key = Some(key);
        self.refresh_sealed_bonds();
    }

    /// Latest sealed bond image, if sealing is enabled. The
    /// future disk layer persists this blob; it is
    /// `nonce ‖ ciphertext ‖ tag` over the versioned store
    /// encoding.
    pub fn sealed_bonds_image(&self) -> Option<Vec<u8>> {
        self.sealed_bonds.clone()
    }

    /// Restore bonds from a sealed image produced by
    /// `sealed_bonds_image` (same key + AAD). Returns false on a
    /// bad tag or a malformed image, leaving the store untouched
    /// — a tampered image never yields bonds. On success the
    /// sealed image is re-sealed under a fresh nonce.
    pub fn restore_sealed_bonds(&mut self, blob: &[u8]) -> bool {
        let Some(key) = self.bond_sealing_key else {
            return false;
        };
        match BondStore::unseal(&key, &self.bond_seal_aad(), blob) {
            Some(store) => {
                self.bonds = store;
                for bond in self.bonds.iter() {
                    let Some(key) = bond.peer_irk.filter(|_| is_identity(&bond.peer_addr)) else {
                        continue;
                    };
                    let irk = Irk {
                        identity: bond.peer_addr,
                        key,
                        rpa: [0; 6],
                    };
                    let _ = identity::add(self.index as u16, irk);
                }
                self.refresh_sealed_bonds();
                true
            }
            None => false,
        }
    }

    /// AAD for the sealed bond image: format tag + controller
    /// index, so an image sealed for one controller cannot be
    /// replayed onto another (and a future format bumps the tag).
    fn bond_seal_aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(16);
        aad.extend_from_slice(b"narf-bond-v1:");
        aad.extend_from_slice(&(self.index as u32).to_le_bytes());
        aad
    }

    /// Re-seal the current store into `sealed_bonds` when a key
    /// is provisioned, with a fresh nonce per seal; otherwise —
    /// or when there is no entropy for the nonce, which must never
    /// repeat under one key — clear the image. Called after every
    /// store mutation, so the image always matches the in-memory
    /// store.
    fn refresh_sealed_bonds(&mut self) {
        self.sealed_bonds = self.bond_sealing_key.and_then(|key| {
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&NarfSmpCrypto.rand128()?[..12]);
            Some(self.bonds.seal(&key, &nonce, &self.bond_seal_aad()))
        });
    }

    /// Replace all bonds with those userspace has kept (Linux
    /// `load_long_term_keys`). The peers' IRKs are loaded by themselves.
    pub fn load_bonds(&mut self, bonds: &[Bond]) {
        self.bonds.clear();
        for bond in bonds {
            let _ = self.bonds.store(bond.clone());
        }
        self.refresh_sealed_bonds();
    }

    /// Keep the bond a pairing on the link has completed, and hand the
    /// peer's identity and the keys to userspace (NEW_IRK, NEW_CSRK,
    /// NEW_LONG_TERM_KEY). A peer that has said who it is goes by its
    /// identity address from here on (Linux `smp_notify_keys`); an identity
    /// that cannot be one is forgotten with its key.
    fn store_paired_bond(&mut self, conn_idx: usize, paired: Paired) {
        let Paired { mut bond, own_csrk } = paired;
        let on_air = self.connections[conn_idx].on_air;
        let mut rpa = [0u8; 6];
        if identity::is_rpa(&on_air) {
            rpa.copy_from_slice(&on_air[1..]);
        }
        let named = bond.peer_identity_addr.filter(|_| bond.identity_valid());
        let known = match (named, bond.peer_irk) {
            (Some(identity), Some(key)) => {
                identity::add(self.index as u16, Irk { identity, key, rpa })
            }
            _ => false,
        };
        match named {
            Some(identity) if known => {
                crate::mgmt::new_irk(self.index, &bond);
                bond.peer_addr = identity;
                self.identify_peer(conn_idx, identity);
            }
            _ => {
                bond.peer_irk = None;
                bond.peer_identity_addr = None;
            }
        }
        if self.bonds.has_room_for(&bond.peer_addr) {
            crate::mgmt::new_csrks(self.index, &bond, own_csrk);
            crate::mgmt::new_long_term_key(self.index, &bond);
            let _ = self.bonds.store(bond);
            self.refresh_sealed_bonds();
        }
    }

    /// Have the link, and what waits on it, go by its peer's identity.
    fn identify_peer(&mut self, conn_idx: usize, identity: [u8; 7]) {
        let conn = &mut self.connections[conn_idx];
        let handle = conn.handle;
        let before = core::mem::replace(&mut conn.peer_addr, identity);
        for open in self.outbound.iter_mut().filter(|o| o.handle == handle) {
            open.peer = identity;
        }
        crate::mgmt::pairing_peer_identified(self.index, before, identity);
    }
}

// ── Event dispatch ──────────────────────────────────────────────────

/// GATT client issuance (issue #1313): ATT requests over a
/// central-role connection's outbound ACL path. The pump owns the
/// role check — a connection only has a client record when it was
/// initiated by this host — so these methods fail with
/// [`GattClientError::NotCentral`] on any other connection.
impl PumpCore {
    fn connection(&self, handle: u16) -> Option<&Connection> {
        self.connections.iter().find(|c| c.handle == handle)
    }

    /// Issue one client PDU on a central-role connection: resolve
    /// the connection, enforce the central role, run the client's
    /// lock-step issue, and queue the request for the next flush.
    /// The two lookups are sequential (never overlapping borrows);
    /// the second cannot miss because nothing mutates the table
    /// between them.
    fn gatt_client_issue(
        &mut self,
        handle: u16,
        f: impl FnOnce(&mut gatt_client::Client) -> Result<att::Pdu, GattClientError>,
    ) -> Result<(), GattClientError> {
        let Some(le) = self.connection(handle).map(|c| c.le) else {
            return Err(GattClientError::NoConnection);
        };
        if !self.central.is_link(handle) {
            return Err(GattClientError::NotCentral);
        }
        let pdu = {
            let conn = self.connection_mut(handle).unwrap();
            match conn.client.as_mut() {
                Some(client) => f(client)?,
                None => return Err(GattClientError::NotCentral),
            }
        };
        self.queue_frame(handle, le, &BFrame::new(CID_ATT, pdu.encode()));
        Ok(())
    }

    /// Discover all primary services in `[start, end]` on a
    /// central-role connection.
    pub fn gatt_client_discover_services(
        &mut self,
        handle: u16,
        start: u16,
        end: u16,
    ) -> Result<(), GattClientError> {
        self.gatt_client_issue(handle, |client| client.discover_services(start, end))
    }

    /// Discover all characteristics in `[start, end]` on a
    /// central-role connection.
    pub fn gatt_client_discover_characteristics(
        &mut self,
        handle: u16,
        start: u16,
        end: u16,
    ) -> Result<(), GattClientError> {
        self.gatt_client_issue(handle, |client| client.discover_characteristics(start, end))
    }

    /// Discover all descriptors in `[start, end]` on a
    /// central-role connection.
    pub fn gatt_client_discover_descriptors(
        &mut self,
        handle: u16,
        start: u16,
        end: u16,
    ) -> Result<(), GattClientError> {
        self.gatt_client_issue(handle, |client| client.discover_descriptors(start, end))
    }

    /// Read one characteristic value by handle on a central-role
    /// connection.
    pub fn gatt_client_read(
        &mut self,
        handle: u16,
        value_handle: u16,
    ) -> Result<(), GattClientError> {
        self.gatt_client_issue(handle, |client| client.read(value_handle))
    }

    /// Write one characteristic value by handle (Write Request,
    /// with response) on a central-role connection.
    pub fn gatt_client_write(
        &mut self,
        handle: u16,
        value_handle: u16,
        value: &[u8],
    ) -> Result<(), GattClientError> {
        self.gatt_client_issue(handle, |client| client.write(value_handle, value))
    }

    /// Subscribe to notifications (`notify == true`) or indications
    /// on a characteristic via its CCCD, on a central-role
    /// connection.
    pub fn gatt_client_subscribe(
        &mut self,
        handle: u16,
        cccd_handle: u16,
        notify: bool,
    ) -> Result<(), GattClientError> {
        self.gatt_client_issue(handle, |client| client.subscribe(cccd_handle, notify))
    }
}

impl PumpCore {
    /// Mirror a new connection into sysfs under this controller's
    /// `hci<N>` node (Linux `hci_conn_add_sysfs`). No-op when no
    /// controller kobject is published at this ordinal.
    fn sysfs_track_connect(&self, handle: u16, le: bool, peer: &[u8; 7]) {
        let mut bd_addr = [0u8; 6];
        bd_addr.copy_from_slice(&peer[1..7]);
        crate::sysfs_bridge::add_connection_for(
            self.index,
            &crate::sysfs_bridge::ConnInfo {
                handle,
                bd_addr,
                is_le: le,
                state: "connected",
            },
        );
    }

    /// Drop a connection's sysfs child on disconnect (Linux
    /// `hci_conn_del_sysfs`). No-op when nothing is published.
    fn sysfs_track_disconnect(&self, handle: u16) {
        let _ = crate::sysfs_bridge::remove_connection_for(self.index, handle);
    }

    /// Apply an LE (Enhanced) Connection Complete to the central
    /// state machine and the connection table. Shared by the legacy
    /// (§7.7.65.1) and enhanced (§7.7.65.10) subevents: the enhanced
    /// form is what an LE Extended Create Connection (§7.8.66)
    /// completes with.
    fn handle_le_connection_complete(&mut self, cc: &LeEnhancedConnectionComplete) {
        let (status, handle, role) = (cc.status, cc.handle, cc.role);
        // Initiator-role completions drive the central state
        // machine; inbound (peripheral-role) connections leave it
        // alone, also while an own create is in flight: a link with
        // Role 0x01 is not that create's outcome. A failure has no
        // role of its own. This is captured before the state machine
        // advances, and is the only sound test for whether THIS
        // completion is central-role (connected_handle alone could
        // match a stale handle reused by a peripheral connection).
        let central_completed =
            self.central.phase == CentralPhase::Connecting && (status != 0 || role == ROLE_CENTRAL);
        // A completion of the background accept-list create (or of
        // its cancel, status 0x02 Unknown Connection Identifier).
        let auto_completed = central_completed && self.autoconn.connecting;
        if central_completed {
            self.central.note_connection_complete(status, handle);
        }
        if auto_completed {
            let was_cancel = self.autoconn.cancelling;
            self.autoconn.connecting = false;
            self.autoconn.cancelling = false;
            if status == 0 {
                self.autoconn.failures = 0;
            } else if !(was_cancel && status == STATUS_UNKNOWN_CONNECTION_ID) {
                self.autoconn.note_failure();
            }
        }
        if status == 0 {
            // BLOCK_DEVICE enforcement: a blocked peer's link is
            // dropped at completion, never recorded — inbound
            // (peripheral-role) and paged alike, as Linux refuses
            // connections from the hdev blocked list. Whom userspace
            // has blocked, and the bond of the peer, are found under
            // its identity (Linux `le_conn_complete_evt`).
            let named = le_address(cc.peer_address_type, &cc.peer_address);
            let on_air = if cc.peer_address_type & 0x02 != 0 && cc.peer_rpa != [0; 6] {
                le_address(1, &cc.peer_rpa)
            } else {
                named
            };
            let peer = identity::resolve(self.index as u16, &named);
            let mut mgmt_peer = peer;
            mgmt_peer[0] += 1;
            // A peer that has connected to an advertisement ends it.
            let advertised = if central_completed {
                None
            } else {
                identity::set_advertised(self.index as u16, None)
            };
            if crate::mgmt::is_blocked(self.index as u16, &mgmt_peer) {
                let _ = self.send_command(
                    op::HCI_DISCONNECT,
                    &gap::build_disconnect(handle, gap::DISCONNECT_REASON_REMOTE_USER),
                );
                if central_completed && !auto_completed {
                    self.fail_outbound_acl_pending(true);
                }
                if auto_completed {
                    self.autoconnect_issue_deferred();
                }
                return;
            }
            if !central_completed {
                // A peripheral-role link reusing a handle is never
                // a central link.
                self.central.links.retain(|h| *h != handle);
            }
            // New-main (detach lane) behaviour: drop any stale
            // handle claims before recording the connection.
            self.release_handle_claims(handle);
            self.forget_link_packets(handle);
            self.connections.retain(|c| c.handle != handle);
            let mut conn = Connection::new(handle, true, peer);
            conn.on_air = on_air;
            // This side's address: the one it called or advertised from,
            // unless the controller made its own (Linux
            // `le_conn_update_addr`).
            let own = if central_completed {
                self.initiating_as
            } else {
                advertised.unwrap_or_else(|| self.local_addr())
            };
            conn.own_on_air = if cc.local_rpa == [0; 6] {
                own
            } else {
                le_address(1, &cc.local_rpa)
            };
            // Central-role connections gain a GATT client record
            // (#1313); peripheral-role connections keep
            // server-only dispatch.
            if central_completed {
                conn.client = Some(gatt_client::Client::new());
            }
            self.connections.push(conn);
            let advertised = self
                .central
                .peers
                .iter()
                .rfind(|p| central_completed && p.address_type == peer[0] && p.address == peer[1..])
                .map(|p| p.ad_data.as_slice())
                .unwrap_or_default();
            crate::mgmt::device_connected(self.index, true, &peer, central_completed, advertised);
            self.sysfs_track_connect(handle, true, &peer);
            // An outbound open waiting on this link sends its
            // channel-open request now (#1532).
            self.advance_outbound_on_acl(handle, peer, true);
        } else if central_completed && !auto_completed {
            // The central initiation failed: no link, no channel open.
            self.le_connect_failed(status);
        }
        if auto_completed {
            // A user scan or connect that waited behind the
            // background create runs now.
            self.autoconnect_issue_deferred();
        }
    }

    /// Handle one HCI event. Socket fan-out happens in `pump_once`;
    /// this is only the host-stack dispatch.
    fn dispatch_event(&mut self, event: &Event) {
        match event.code {
            code if code == EventCode::LeMeta as u8 => {
                if let Some(cc) = LeConnectionComplete::parse(event) {
                    self.handle_le_connection_complete(&cc.into());
                    return;
                }
                if let Some(cc) = LeEnhancedConnectionComplete::parse(event) {
                    self.handle_le_connection_complete(&cc);
                    return;
                }
                if let Some(csa) = LeChannelSelectionAlgorithm::parse(event) {
                    // §7.7.65.20: recorded on the connection it
                    // names. An event for an unknown handle (or a
                    // stale one) is dropped, never recorded
                    // against the wrong link.
                    if let Some(conn) = self.connections.iter_mut().find(|c| c.handle == csa.handle)
                    {
                        conn.channel_selection_algorithm = Some(csa.algorithm);
                    }
                }
                if let Some(req) = LeLongTermKeyRequest::parse(event) {
                    // Answer order (Vol 4 Part E §7.8.25, Part H
                    // §3.6): first an in-progress AuthComplete
                    // session on this connection — the peer is
                    // encrypting with the just-derived LTK, and the
                    // bond is not stored until distribution
                    // finishes. SC sessions store EDIV 0 / Rand 0,
                    // so a non-zero event pair cannot match one.
                    // Then a stored bond matching peer address +
                    // EDIV/Rand exactly. Anything else gets an
                    // explicit negative reply — never a guessed key.
                    let reply = {
                        let conn = self.connections.iter().find(|c| c.handle == req.handle);
                        match conn {
                            Some(conn) => {
                                let session_ltk = match &conn.smp {
                                    Some(SmpSession::Responder(r))
                                        if r.state == smp::ResponderState::AuthComplete =>
                                    {
                                        Some(r.ltk)
                                    }
                                    Some(SmpSession::Initiator(i))
                                        if i.state == smp::PairingState::AuthComplete =>
                                    {
                                        Some(i.ltk)
                                    }
                                    _ => None,
                                };
                                if let Some(ltk) =
                                    session_ltk.filter(|_| req.ediv == 0 && req.random_number == 0)
                                {
                                    Some(ltk)
                                } else {
                                    self.bonds
                                        .lookup_for_ltk_request(
                                            &conn.peer_addr,
                                            req.ediv,
                                            req.random_number,
                                        )
                                        .filter(|b| self.may_use(b))
                                        .map(|b| b.ltk)
                                }
                            }
                            None => None,
                        }
                    };
                    match reply {
                        Some(ltk) => {
                            let mut params = Vec::with_capacity(18);
                            params.extend_from_slice(&req.handle.to_le_bytes());
                            params.extend_from_slice(&ltk);
                            let _ = self.send_command(op::HCI_LE_LTK_REQUEST_REPLY, &params);
                        }
                        None => {
                            let _ = self.send_command(
                                op::HCI_LE_LTK_REQUEST_NEGATIVE_REPLY,
                                &req.handle.to_le_bytes(),
                            );
                        }
                    }
                }
                // Discovery reports feed the central peer table while
                // scanning (§7.7.65.2). Malformed reports parse to
                // None and are dropped, never recorded.
                if self.central.phase == CentralPhase::Scanning {
                    if let Some(reports) = parse_le_advertising_reports(event) {
                        for r in reports {
                            // Whoever is known here is reported under
                            // its identity (Linux `process_adv_report`).
                            let peer = identity::resolve(
                                self.index as u16,
                                &le_address(r.address_type, &r.address),
                            );
                            let mut address = [0u8; 6];
                            address.copy_from_slice(&peer[1..]);
                            self.central.report_advertisement(
                                peer[0],
                                address,
                                r.event_type,
                                &r.data,
                                r.rssi,
                            );
                            // mgmt DEVICE_FOUND, one per report
                            // (issue #815): published only while a
                            // mgmt discovery is active — the mgmt
                            // layer drops it otherwise.
                            crate::mgmt::publish_device_found(
                                self.index,
                                peer[0],
                                address,
                                r.rssi,
                                r.event_type,
                                &r.data,
                            );
                        }
                    }
                }
                // Periodic advertising sync subevents (§7.7.65.14..16,
                // .21, issues #1560 / #1575). Malformed subevents parse to None
                // and are dropped; the state machine itself ignores
                // reports for other handles and stale subevents, so
                // a residual report racing a Sync Lost / Terminate
                // can neither resurrect state nor panic.
                if let Some(est) = LePeriodicAdvSyncEstablished::parse(event) {
                    self.periodic_sync.note_sync_established(&est);
                }
                if let Some(report) = LePeriodicAdvReport::parse(event) {
                    self.periodic_sync.note_report(&report);
                }
                if let Some(lost) = LePeriodicAdvSyncLost::parse(event) {
                    self.periodic_sync.note_sync_lost(&lost);
                }
                // Periodic Advertising Sync Transfer Received
                // (§7.7.65.21, issue #1575): a sync that arrives
                // by transfer adopts into PeriodicSync with no
                // pending Create Sync; malformed transfers parse
                // to None and are dropped, and the state machine
                // ignores failed transfers and transfers racing a
                // pending Create Sync or an existing sync.
                if let Some(xfer) = LePeriodicAdvSyncTransferReceived::parse(event) {
                    self.periodic_sync.note_sync_transfer_received(&xfer);
                }
                // Extended discovery reports feed the extended scanner
                // peer table while extended scanning (§7.7.65.13),
                // with fragment reassembly in `gap::ExtendedScanner`.
                // Malformed reports parse to None and are dropped.
                if self.ext_central.phase == ExtendedScannerPhase::Scanning {
                    if let Some(reports) = parse_le_extended_advertising_reports(event) {
                        for r in reports {
                            self.ext_central.report(&r);
                        }
                    }
                }
                // LE Scan Timeout (§7.7.65.17): the scan duration
                // expired, so the controller stopped scanning on its
                // own.
                if LeScanTimeout::parse(event).is_some() {
                    self.ext_central.note_scan_timeout();
                }
                // LE Advertising Set Terminated (§7.7.65.18): the
                // controller ended the set (duration / max-events
                // reached, or a connection was created from it).
                if let Some(term) = LeAdvertisingSetTerminated::parse(event) {
                    if let Some(set) = self
                        .ext_adv_sets
                        .iter_mut()
                        .find(|s| s.handle == term.handle)
                    {
                        set.note_terminated(
                            term.status,
                            term.connection_handle,
                            term.num_completed_events,
                        );
                    }
                }
                // LE Scan Request Received (§7.7.65.19): a scanner
                // asked this set for a scan response. Recorded on
                // the set; the phase is unchanged.
                if let Some(req) = LeScanRequestReceived::parse(event) {
                    if let Some(set) = self
                        .ext_adv_sets
                        .iter_mut()
                        .find(|s| s.handle == req.handle)
                    {
                        set.note_scan_request_received(
                            req.scanner_address_type,
                            req.scanner_address,
                        );
                    }
                }
            }
            code if code == EventCode::InquiryResult as u8 => {
                // §7.7.2: results feed the classic peer table while
                // the inquiry window is open (Inquiring, or
                // InquiryStopping until Inquiry Complete lands).
                // Malformed results parse to None and are dropped,
                // never recorded.
                if self.classic.phase == ClassicPhase::Inquiring
                    || self.classic.phase == ClassicPhase::InquiryStopping
                {
                    if let Some(results) = parse_inquiry_results(event) {
                        for r in results {
                            self.classic.report_inquiry_result(&r);
                        }
                    }
                }
            }
            code if code == EventCode::InquiryResultWithRssi as u8 => {
                // §7.7.33: same window and fail-closed discipline
                // as the standard result, plus the RSSI lands on
                // the peer entry.
                if self.classic.phase == ClassicPhase::Inquiring
                    || self.classic.phase == ClassicPhase::InquiryStopping
                {
                    if let Some(results) = parse_inquiry_results_with_rssi(event) {
                        for r in results {
                            self.classic.report_inquiry_result_with_rssi(&r);
                        }
                    }
                }
            }
            code if code == EventCode::ExtendedInquiryResult as u8 => {
                // §7.7.38: same window and fail-closed discipline
                // as the standard result, plus RSSI and the EIR
                // local name (if the 240-byte block carries one)
                // land on the peer entry.
                if self.classic.phase == ClassicPhase::Inquiring
                    || self.classic.phase == ClassicPhase::InquiryStopping
                {
                    if let Some(results) = parse_extended_inquiry_results(event) {
                        for r in results {
                            self.classic.report_extended_inquiry_result(&r);
                        }
                    }
                }
            }
            code if code == EventCode::InquiryComplete as u8 => {
                // §7.7.1: Status(1). Ends the inquiry window: from
                // InquiryStopping a deferred page is issued on
                // success and dropped on failure; from Inquiring the
                // phase simply returns to Idle.
                let status = event.params.first().copied().unwrap_or(0xFF);
                match self.classic.phase {
                    ClassicPhase::InquiryStopping => match (status, self.pending_page.take()) {
                        (0, Some(page)) => {
                            if self.issue_page(page).is_err() {
                                self.classic.note_idle();
                                // The deferred page never went out:
                                // any outbound open waiting on it
                                // can never complete.
                                self.fail_outbound_acl_pending(false);
                            }
                        }
                        _ => {
                            self.classic.note_idle();
                            // The deferred page was dropped with the
                            // failed inquiry cancel/complete.
                            self.fail_outbound_acl_pending(false);
                        }
                    },
                    ClassicPhase::Inquiring => self.classic.note_idle(),
                    _ => {}
                }
            }
            code if code == EventCode::SyncConnectionComplete as u8 => {
                // §7.7.35: Status(1) Handle(2) BD_ADDR(6)
                // Link_Type(1) TX_Interval(1) ReTx_Window(1)
                // Rx_Len(2) Tx_Len(2) Air_Mode(1).
                if let Some(sc) = SyncConnectionComplete::parse(event) {
                    self.on_sync_connection_complete(sc);
                }
            }
            code if code == EventCode::ConnectionComplete as u8 => {
                // §7.7.3: Status(1) Handle(2) BD_ADDR(6) Link_Type(1)
                // Encryption_Enabled(1).
                if let Some(cc) = ClassicConnectionComplete::parse(event) {
                    // Paging-role completions drive the classic
                    // state machine; inbound connections while Idle
                    // leave it alone. The role is captured before
                    // the state machine advances: it is the only
                    // sound test for whether THIS completion is
                    // classic-central-role (a stale handle reused
                    // by a peripheral connection must not flip it).
                    let classic_completed = self.classic.phase == ClassicPhase::Paging;
                    if classic_completed {
                        self.classic.note_connection_complete(cc.status, cc.handle);
                    }
                    // BR/EDR addresses are public.
                    let peer = le_address(0, &cc.bd_addr);
                    if cc.status == 0 {
                        // BLOCK_DEVICE enforcement (see the LE
                        // completion path): drop, never record.
                        if crate::mgmt::is_blocked(self.index as u16, &peer) {
                            let _ = self.send_command(
                                op::HCI_DISCONNECT,
                                &gap::build_disconnect(
                                    cc.handle,
                                    gap::DISCONNECT_REASON_REMOTE_USER,
                                ),
                            );
                            if classic_completed {
                                self.fail_outbound_acl_pending(false);
                            }
                            self.classic_pairing_connection_complete(
                                cc.status,
                                cc.handle,
                                cc.bd_addr,
                                cc.link_type,
                            );
                            return;
                        }
                        self.release_handle_claims(cc.handle);
                        self.forget_link_packets(cc.handle);
                        self.connections.retain(|c| c.handle != cc.handle);
                        self.connections
                            .push(Connection::new(cc.handle, false, peer));
                        let known = self.classic_eir(&cc.bd_addr);
                        crate::mgmt::device_connected(
                            self.index,
                            false,
                            &peer,
                            classic_completed,
                            &known,
                        );
                        self.sysfs_track_connect(cc.handle, false, &peer);
                        self.read_peer_features(cc.handle);
                        // An outbound open waiting on this link
                        // sends its channel-open request now (#1532).
                        self.advance_outbound_on_acl(cc.handle, peer, false);
                        // SCO setup waiting on this page: the ACL is
                        // up — issue Setup Synchronous Connection now.
                        self.maybe_issue_pending_sco_setup(&cc.bd_addr, cc.handle);
                    } else {
                        crate::mgmt::connect_failed(self.index, false, &peer, cc.status);
                        if classic_completed {
                            // The page failed: no link, no channel open.
                            self.fail_outbound_acl_pending(false);
                        }
                    }
                    self.classic_pairing_connection_complete(
                        cc.status,
                        cc.handle,
                        cc.bd_addr,
                        cc.link_type,
                    );
                }
            }
            code if code == EventCode::DisconnectionComplete as u8 => {
                if let Some(dc) = DisconnectionComplete::parse(event) {
                    self.release_handle_claims(dc.handle);
                    // A pending outbound open on this link can never
                    // complete, and a completed one lost its
                    // channel (#1532).
                    self.fail_outbound_for_handle(dc.handle);
                    // A mgmt-initiated pairing dies with the link:
                    // complete it as DISCONNECTED before the
                    // connection (and its session) is dropped
                    // (issue #815). mgmt ignores it when no
                    // PAIR_DEVICE started the pairing.
                    let dropped_peer = self
                        .connections
                        .iter()
                        .find(|c| c.handle == dc.handle)
                        .and_then(|c| {
                            if matches!(c.smp, Some(SmpSession::Initiator(_))) {
                                Some(c.peer_addr)
                            } else {
                                None
                            }
                        });
                    // A host-initiated disconnect resolves here
                    // (issue #1527): drop the in-flight record
                    // wherever it sits in issue order and complete
                    // the mgmt DISCONNECT — SUCCESS when the
                    // controller tore the link down, FAILED when
                    // the event itself reports the disconnect
                    // failed. An UNPAIR-driven disconnect has no
                    // pending mgmt record and completes nothing.
                    let disconnecting = self
                        .disconnecting
                        .iter()
                        .position(|h| *h == dc.handle)
                        .and_then(|i| self.disconnecting.remove(i));
                    if let Some(conn) = self.connection(dc.handle) {
                        crate::mgmt::device_disconnected(
                            self.index,
                            conn.le,
                            &conn.peer_addr,
                            dc.reason,
                            conn.auth_failure,
                        );
                    }
                    self.forget_link_packets(dc.handle);
                    self.connections.retain(|c| c.handle != dc.handle);
                    // A socket that waits on one of the link's channels
                    // learns that they are gone.
                    narf_filesystem::bluetooth::publish_bt_channel_event();
                    // SCO links ride the ACL: a dead ACL takes its
                    // SCO links with it, and a setup waiting on
                    // this ACL fails with the disconnect reason.
                    self.drop_sco_links_for_handle(dc.handle);
                    if self
                        .pending_sco
                        .as_ref()
                        .is_some_and(|p| p.acl_handle == Some(dc.handle))
                    {
                        self.fail_pending_sco_status(dc.reason);
                    }
                    self.sysfs_track_disconnect(dc.handle);
                    if self.central.is_link(dc.handle) {
                        self.central.note_link_down(dc.handle);
                    }
                    if self.classic.connected_handle == Some(dc.handle) {
                        self.classic.note_disconnected();
                    }
                    self.classic_pairing_disconnected(dc.handle);
                    if let Some(peer) = dropped_peer {
                        crate::mgmt::pairing_complete(
                            self.index,
                            peer,
                            crate::mgmt::STATUS_DISCONNECTED,
                        );
                    }
                    if disconnecting.is_some() {
                        crate::mgmt::disconnect_complete(
                            self.index,
                            dc.handle,
                            if dc.status == 0 {
                                crate::mgmt::STATUS_SUCCESS
                            } else {
                                crate::mgmt::STATUS_FAILED
                            },
                        );
                    }
                }
            }
            code if code == EventCode::RemoteNameRequestComplete as u8 => {
                // §7.7.7: completes the one outstanding Remote Name
                // Request. A Complete for any other address is
                // ignored — the pending request is still owed its
                // own Complete. A failed Complete (non-zero status)
                // frees the slot but records no name.
                if let Some(rn) = RemoteNameRequestComplete::parse(event) {
                    if self.pending_name == Some(rn.bd_addr) {
                        self.pending_name = None;
                        if rn.status == 0 {
                            self.classic.note_remote_name(&rn.bd_addr, rn.name_bytes());
                        }
                    }
                }
            }
            code if code == EventCode::NumberOfCompletedPackets as u8 => {
                if let Some(nocp) = NumberOfCompletedPackets::parse(event) {
                    for (handle, count) in nocp.entries {
                        // Never more than the link has with the controller
                        // (Linux `hci_num_comp_pkts_evt`).
                        if let Some(conn) = self.connection_mut(handle) {
                            let done = u32::from(count).min(conn.tx_in_flight);
                            conn.tx_in_flight -= done;
                            self.acl_in_flight = self.acl_in_flight.saturating_sub(done);
                        }
                    }
                }
            }
            code if code == EventCode::CommandComplete as u8 => {
                // Scan/connect sequencing lives here: the central
                // state machine advances only on the controller's
                // own completion, never on host assumption.
                if let Some(cc) = CommandComplete::parse(event) {
                    if let Some(status) = cc.status() {
                        self.on_central_command_done(cc.opcode, status);
                        self.on_classic_command_done(cc.opcode, status);
                        self.on_periodic_command_done(cc.opcode, status, Some(cc.return_params));
                        self.on_ext_central_command_done(cc.opcode, status);
                        if cc.opcode == op::HCI_RESET && status == 0 {
                            self.on_controller_reset();
                        }
                        if cc.opcode == op::HCI_LE_SET_RANDOM_ADDRESS && status != 0 {
                            identity::set_programmed(self.index as u16, None);
                        }
                        self.on_key_size_read(cc.opcode, status, cc.return_params);
                        self.on_features_refused(cc.opcode, status);
                        self.on_ext_adv_command_done(
                            cc.opcode,
                            status,
                            parse_ext_adv_selected_tx_power(&cc),
                        );
                    }
                }
            }
            code if code == EventCode::CommandStatus as u8 => {
                if let Some(cs) = CommandStatus::parse(event) {
                    self.on_central_command_done(cs.opcode, cs.status);
                    self.on_classic_command_done(cs.opcode, cs.status);
                    self.on_periodic_command_done(cs.opcode, cs.status, None);
                    self.on_ext_central_command_done(cs.opcode, cs.status);
                    self.on_ext_adv_command_done(cs.opcode, cs.status, None);
                    self.on_disconnect_command_done(cs.opcode, cs.status);
                    self.on_security_command_refused(cs.opcode, cs.status);
                    self.on_features_refused(cs.opcode, cs.status);
                }
            }
            code if code == EventCode::EncryptionChange as u8 => {
                // §7.7.8: Status(1) Handle(2) Encryption_Enabled(1).
                if let &[status, lo, hi, enabled, ..] = event.params.as_slice() {
                    let handle = u16::from_le_bytes([lo, hi]) & 0x0FFF;
                    self.on_encryption_change(handle, status, enabled);
                }
            }
            code if code == EventCode::EncryptionKeyRefreshComplete as u8 => {
                if let Some(refresh) = EncryptionKeyRefreshComplete::parse(event) {
                    if self.connection(refresh.handle).is_some_and(|c| c.le) {
                        // How an LE link that is encrypted already changes
                        // to the key of another pairing or bond.
                        self.on_encryption_change(refresh.handle, refresh.status, 1);
                    } else if refresh.status == 0 {
                        self.on_link_key_refresh(refresh.handle);
                    }
                }
            }
            code if code == EventCode::ReadRemoteSupportedFeaturesComplete as u8
                || code == EventCode::ReadRemoteExtendedFeaturesComplete as u8 =>
            {
                if let Some(page) = RemoteFeatures::parse(event) {
                    self.on_peer_features(&page);
                }
            }
            // §7.7.16: `hci_hardware_error_evt` keeps the code for
            // debugfs `hardware_error`.
            code if code == EventCode::HardwareError as u8 => {
                if let Some(&hw_code) = event.params.first() {
                    crate::debugfs::note_hardware_error(self.index, hw_code);
                }
            }
            _ => {
                self.on_classic_security_event(event);
            }
        }
    }

    /// The encryption of the link `handle` was switched on or off
    /// (`enabled`, §7.7.8), or changed to another key, or `status` says
    /// why it could not be. A pairing that waited for it goes on to hand
    /// out its keys, or ends.
    fn on_encryption_change(&mut self, handle: u16, status: u8, enabled: u8) {
        let ok = status == 0;
        // A private address is not used past a link that did not get
        // encrypted under it (Linux `hci_encrypt_change_evt`).
        if !ok && self.connection(handle).is_some_and(|c| c.le) {
            identity::expire_own_rpa(self.index as u16);
        }
        if status == STATUS_KEY_MISSING {
            if let Some(conn) = self.connection_mut(handle) {
                conn.auth_failure = true;
            }
        }
        // A BR/EDR pairing waiting on encryption ends here (LE pairings
        // are SMP's, below).
        if self.connection(handle).is_some_and(|c| !c.le) {
            if let Some(conn) = self.connection_mut(handle) {
                if ok {
                    conn.encrypted = enabled != 0;
                }
            }
            self.classic_pairing_encryption_change(handle, status, enabled != 0);
        }
        // Capture distribution output before acting (the session borrow
        // must end first). The third element is the terminal outcome of a
        // mgmt-initiated pairing, if this event ended one: `Some(true)`
        // when an initiator session just completed (Done), `Some(false)`
        // when one just failed.
        let (outs, bond, initiator_done) = match self.connection_mut(handle) {
            None => (Vec::new(), None, None),
            Some(conn) => {
                if ok {
                    conn.encrypted = enabled != 0;
                }
                let is_auth_complete = match &conn.smp {
                    Some(SmpSession::Responder(r)) => r.state == smp::ResponderState::AuthComplete,
                    Some(SmpSession::Initiator(i)) => i.state == smp::PairingState::AuthComplete,
                    None => false,
                };
                if !is_auth_complete {
                    (Vec::new(), None, None)
                } else if ok && enabled != 0 {
                    // The link is encrypted: Phase 3 may start. On
                    // completion the bond is stored and the session
                    // cleared.
                    let (outs, bond, initiator_done) = match conn.smp.as_mut().unwrap() {
                        SmpSession::Responder(r) => {
                            let outs = r.begin_distribution();
                            let bond = (r.state == smp::ResponderState::Done && r.bonded)
                                .then(|| responder_bond(r, conn.peer_addr));
                            (outs, bond, None)
                        }
                        SmpSession::Initiator(i) => {
                            let outs = i.begin_distribution();
                            let bond = (i.state == smp::PairingState::Done && i.bonded)
                                .then(|| initiator_bond(i, conn.peer_addr));
                            // Done here is terminal (nothing was
                            // expected from the peer); a non-bonded
                            // Done is dropped once the link has taken
                            // its key. When the peer still owes keys
                            // the session parks in WaitDistribution
                            // and the pairing is NOT terminal yet —
                            // the feed path completes it when Done is
                            // reached, so report None here rather than
                            // a premature failure.
                            let done = i.state == smp::PairingState::Done;
                            (outs, bond, if done { Some(true) } else { None })
                        }
                    };
                    if bond.is_some() {
                        conn.smp = None;
                    }
                    (outs, bond, initiator_done)
                } else {
                    // Encryption failed or was switched off
                    // mid-pairing: no bond forms. The pairing already
                    // authenticated, so this is a silent clear, not a
                    // Pairing Failed — there is nothing left to fail.
                    let was_initiator = matches!(conn.smp, Some(SmpSession::Initiator(_)));
                    conn.smp = None;
                    (
                        Vec::new(),
                        None,
                        if was_initiator { Some(false) } else { None },
                    )
                }
            }
        };
        let conn_idx = self.connections.iter().position(|c| c.handle == handle);
        if let (Some(bond), Some(conn_idx)) = (bond, conn_idx) {
            self.store_paired_bond(conn_idx, bond);
        }
        // Terminal initiator outcome: complete a mgmt-initiated pairing
        // (issue #815). mgmt ignores it when no PAIR_DEVICE started this
        // pairing; a second fire is a no-op (the pending entry is already
        // gone).
        if let Some(done) = initiator_done {
            if let Some(conn) = self.connections.iter().find(|c| c.handle == handle) {
                let peer = conn.peer_addr;
                let status = if done {
                    crate::mgmt::STATUS_SUCCESS
                } else {
                    crate::mgmt::STATUS_AUTH_FAILED
                };
                crate::mgmt::pairing_complete(self.index, peer, status);
            }
        }
        let le = self
            .connections
            .iter()
            .find(|c| c.handle == handle)
            .map(|c| c.le)
            .unwrap_or(false);
        for out in outs {
            self.queue_frame(handle, le, &BFrame::new(CID_SMP, out.encode()));
        }
        self.on_link_encryption(handle, status, enabled);
    }
}

// ── ACL / L2CAP dispatch ────────────────────────────────────────────

impl PumpCore {
    fn route_acl(&mut self, acl: &AclData) {
        let Some(conn_idx) = self.connections.iter().position(|c| c.handle == acl.handle) else {
            self.stats.frames_dropped_unknown_handle += 1;
            return;
        };
        let frames = self.connections[conn_idx]
            .dispatcher
            .feed_acl(acl.pb_flag, &acl.data);
        for frame in frames {
            self.route_frame(conn_idx, &frame);
        }
    }

    fn route_frame(&mut self, conn_idx: usize, frame: &BFrame) {
        let handle = self.connections[conn_idx].handle;
        let le = self.connections[conn_idx].le;
        match l2cap::Dispatcher::classify_cid(frame.cid) {
            CidClass::Att => {
                let Some(pdu) = att::Pdu::decode(&frame.payload) else {
                    return;
                };
                if self.central.is_link(handle) {
                    // Central-role connection: inbound ATT PDUs are
                    // responses to this client's requests (or
                    // server-initiated notifications/indications).
                    // They must never reach the GATT server: a
                    // response opcode like Read By Group Type Rsp
                    // (0x11) has expects_response() == true, so the
                    // server arm below would answer it with a bogus
                    // response. A central connection without a
                    // client record drops the PDU instead of
                    // falling through to the server.
                    let outs = match self.connections[conn_idx].client.as_mut() {
                        Some(client) => client.feed(&pdu),
                        None => Vec::new(),
                    };
                    for out in outs {
                        self.queue_frame(handle, le, &BFrame::new(CID_ATT, out.encode()));
                    }
                } else if pdu.expects_response() {
                    let rsp = self.gatt.handle_request(&pdu);
                    self.queue_frame(handle, le, &BFrame::new(CID_ATT, rsp.encode()));
                }
            }
            CidClass::Smp => {
                let Some(pdu) = smp::Pdu::decode(&frame.payload) else {
                    return;
                };
                self.route_smp(conn_idx, &pdu);
            }
            CidClass::LeSignalling if le => {
                let mut out = Vec::new();
                for cmd in l2cap::iter_signalling(&frame.payload) {
                    self.answer_le_signalling(conn_idx, &cmd, &mut out);
                }
                if !out.is_empty() {
                    self.queue_frame(handle, le, &BFrame::new(CID_LE_SIGNALLING, out));
                }
            }
            CidClass::BrEdrSignalling if !le => {
                let mut out = Vec::new();
                for cmd in l2cap::iter_signalling(&frame.payload) {
                    self.answer_bredr_signalling(conn_idx, &cmd, &mut out);
                }
                if !out.is_empty() {
                    self.queue_frame(handle, le, &BFrame::new(CID_SIGNALLING, out));
                }
            }
            CidClass::Dynamic => {
                self.route_dynamic(conn_idx, frame);
            }
            _ => {
                self.stats.frames_dropped_unrouted_cid += 1;
            }
        }
    }

    /// Route one reassembled frame on a dynamic CID to its channel's
    /// service. Responses are collected first, then queued, so no
    /// borrow of the connection outlives the service call.
    fn route_dynamic(&mut self, conn_idx: usize, frame: &BFrame) {
        let handle = self.connections[conn_idx].handle;
        let le = self.connections[conn_idx].le;
        let Some(pos) = self.connections[conn_idx].channel_pos(frame.cid) else {
            self.stats.frames_dropped_unrouted_cid += 1;
            return;
        };
        // A channel that still waits for the link's security is not open.
        if matches!(
            &self.connections[conn_idx].channels[pos],
            Channel::BrEdr(ch) if ch.held.is_some()
        ) {
            self.stats.frames_dropped_unrouted_cid += 1;
            return;
        }
        // SDP's record database lives on the pump, not the
        // connection: answer it without holding the connection
        // borrow, then return.
        let is_sdp = matches!(
            &self.connections[conn_idx].channels[pos],
            Channel::BrEdr(ch) if matches!(ch.service, ChannelService::Sdp)
        );
        if is_sdp {
            // Replies go to the peer's endpoint: `frame.cid` is ours.
            let peer_cid = self.connections[conn_idx].channels[pos].peer_cid();
            let rsp = self.sdp.handle(&frame.payload);
            self.queue_frame(handle, le, &BFrame::new(peer_cid, rsp));
            return;
        }
        let mut responses: Vec<crate::rfcomm::Frame> = Vec::new();
        let mut top_up = 0u16;
        let mut no_credit = false;
        let mut rx_full = false;
        let mut drop_channel = false;
        // Set when the frame staged data (or opened a DLC) a socket
        // may be waiting on: the pump publishes a channel event so
        // parked poll/accept waiters re-run their readiness scan.
        let mut staged = false;
        // RFCOMM initiator interception (#1532): decode the payload
        // once, before the session borrow, and pull out any UA/DM
        // answering our SABM — the responder feed would swallow
        // them, and the outbound state machine needs them. The feed
        // loop below reuses the decoded remainder.
        let is_rfcomm = matches!(
            &self.connections[conn_idx].channels[pos],
            Channel::BrEdr(ch) if matches!(ch.service, ChannelService::Rfcomm(_))
        );
        let mut rfcomm_frames: Vec<crate::rfcomm::Frame> = Vec::new();
        let mut intercepted: Vec<crate::rfcomm::Frame> = Vec::new();
        if is_rfcomm {
            let mut buf = &frame.payload[..];
            while !buf.is_empty() {
                match crate::rfcomm::Frame::decode(buf) {
                    Ok((decoded, n)) => {
                        buf = &buf[n..];
                        // A UA/DM for a DLCI our outbound SABM
                        // named is the peer's answer to us, not
                        // responder traffic: intercept it.
                        let ours = (decoded.frame_type == crate::rfcomm::FRAME_UA
                            || decoded.frame_type == crate::rfcomm::FRAME_DM)
                            && self.outbound.iter().any(|o| {
                                o.handle == handle
                                    && o.local_cid == frame.cid
                                    && match o.state {
                                        OutboundState::MuxSabmSent => decoded.dlci == 0,
                                        OutboundState::DlcSabmSent => decoded.dlci == o.dlci,
                                        _ => false,
                                    }
                            });
                        if ours {
                            intercepted.push(decoded);
                        } else {
                            rfcomm_frames.push(decoded);
                        }
                    }
                    // Corrupt tail: drop the rest of this B-frame's
                    // payload.
                    Err(_) => break,
                }
            }
        }
        {
            let conn = &mut self.connections[conn_idx];
            match &mut conn.channels[pos] {
                Channel::Le(ch) => {
                    match ch.receive(&frame.payload) {
                        LeReceiveOutcome::Consumed => {}
                        LeReceiveOutcome::ConsumedSdu => staged = true,
                        LeReceiveOutcome::DroppedNoCredit => no_credit = true,
                        LeReceiveOutcome::Violation => drop_channel = true,
                    }
                    top_up = ch.take_top_up();
                }
                Channel::BrEdr(ch) => match &mut ch.service {
                    // Like Linux's basic mode, what the reader has no
                    // room for is dropped.
                    ChannelService::Generic { rx } => {
                        staged = rx.push(frame.payload.clone());
                        rx_full = !staged;
                    }
                    ChannelService::Rfcomm(_) => {} // fed below
                    ChannelService::Sdp => {}       // handled above
                },
            }
        }
        for decoded in &rfcomm_frames {
            if !self.admit_rfcomm(conn_idx, frame.cid, decoded, &mut responses) {
                continue;
            }
            if let Some(session) = self.connections[conn_idx].rfcomm_session_mut(frame.cid) {
                responses.extend(session.feed(decoded));
            }
            // A fed frame may have opened a DLC (accept wake) or staged
            // UIH data (recv wake); the waiter re-checks, so a spurious
            // publish on a mux-only frame is harmless.
            staged = true;
        }
        if staged {
            narf_filesystem::bluetooth::publish_bt_channel_event();
        }
        if no_credit {
            self.stats.frames_dropped_no_credit += 1;
        }
        if rx_full {
            self.stats.frames_dropped_rx_full += 1;
        }
        // Suppressed when the channel is being dropped below.
        if !drop_channel {
            self.grant_le_credits(handle, frame.cid, top_up);
        }
        if drop_channel {
            let (local_cid, peer_cid) = {
                let ch = &self.connections[conn_idx].channels[pos];
                (ch.local_cid(), ch.peer_cid())
            };
            self.connections[conn_idx].channels.remove(pos);
            self.release_claims(handle, local_cid);
            // Disconnection Request: Dest = the peer's CID for the
            // channel, Source = our local CID.
            let ident = self.next_signal_ident();
            let cmd = l2cap::build_disconnection_request(ident, peer_cid, local_cid);
            let mut payload = Vec::new();
            cmd.encode(&mut payload);
            self.queue_frame(handle, le, &BFrame::new(CID_LE_SIGNALLING, payload));
        }
        if !responses.is_empty() {
            // RFCOMM answers go to the peer's endpoint, not ours.
            let peer_cid = self.connections[conn_idx]
                .channel_pos(frame.cid)
                .map(|p| self.connections[conn_idx].channels[p].peer_cid());
            if let Some(peer_cid) = peer_cid {
                for rsp in responses {
                    self.queue_frame(handle, le, &BFrame::new(peer_cid, rsp.encode()));
                }
            }
        }
        // Intercepted RFCOMM answers to our SABM (#1532): drive the
        // outbound state machine now that the session borrow ended.
        for fr in intercepted {
            self.answer_outbound_rfcomm_frame(handle, le, fr);
        }
    }

    /// Parse a (Dest_CID, Source_CID) pair from signalling data;
    /// short data yields zeros (callers treat CID 0 as no match).
    fn parse_cid_pair(data: &[u8]) -> (u16, u16) {
        let a = if data.len() >= 2 {
            u16::from_le_bytes([data[0], data[1]])
        } else {
            0
        };
        let b = if data.len() >= 4 {
            u16::from_le_bytes([data[2], data[3]])
        } else {
            0
        };
        (a, b)
    }

    /// Feed one SMP PDU to the link's pairing session, starting one
    /// where the PDU may (Linux `smp_sig_channel`). SMP on CID 0x0006
    /// belongs to LE links; a BR/EDR link has its own channel for it,
    /// which this host does not offer.
    fn route_smp(&mut self, conn_idx: usize, pdu: &smp::Pdu) {
        if !self.connections[conn_idx].le {
            self.stats.frames_dropped_unrouted_cid += 1;
            return;
        }
        let running = self.connections[conn_idx].smp.is_some();
        if running && pdu.code == smp::SMP_SECURITY_REQUEST {
            // What the peer asks for is under way (Linux's
            // `smp_sig_channel` drops it too).
            self.stats.frames_dropped_unrouted_cid += 1;
            return;
        }
        if !running && !self.start_peer_pairing(conn_idx, pdu) {
            return;
        }
        // Feed the session; the outcome ends the session borrow
        // before any queue/store call.
        let refused = self.refuse_identity(conn_idx, pdu);
        let conn = &mut self.connections[conn_idx];
        let peer = conn.peer_addr;
        let Some(session) = conn.smp.as_mut() else {
            return;
        };
        let outcome = match refused {
            Some(err) => SmpFeedOutcome::failed(&err, matches!(session, SmpSession::Initiator(_))),
            None => session.feed(pdu, peer),
        };
        self.apply_smp_outcome(conn_idx, outcome);
    }

    /// Why the identity that a pairing hands out is not taken: its IRK is
    /// blocked (Linux `smp_cmd_ident_info`), or this controller holds keys of
    /// the peer it names. The sender, under a private address nobody here
    /// knows, is not shown to be that peer, whose keys stay as they are until
    /// userspace removes them. Asked for the PDU that names the identity and
    /// for those after it: the keys may have come from another link's pairing
    /// in between.
    fn refuse_identity(&self, conn_idx: usize, pdu: &smp::Pdu) -> Option<PairingError> {
        let index = self.index as u16;
        let conn = &self.connections[conn_idx];
        let session = conn.smp.as_ref().filter(|s| s.keys_the_link())?;
        if pdu.code == smp::SMP_IDENTITY_INFORMATION {
            let key = pdu.payload.first_chunk::<16>()?;
            return identity::is_blocked(index, KeyKind::Identity, key)
                .then_some(PairingError::BlockedKey);
        }
        let named = match pdu.code {
            smp::SMP_IDENTITY_ADDRESS_INFORMATION => pdu.payload.first_chunk::<7>().copied(),
            _ => session.peer_identity(),
        }
        .filter(|_| !is_identity(&conn.peer_addr))?;
        let held = self.bonds.lookup(&named, KeyRole::Both).is_some()
            || identity::by_address(index, &named).is_some();
        held.then_some(PairingError::KnownIdentity)
    }

    /// A PDU on a link with no pairing session. True when it opened a
    /// responder session and is to be fed to it. Only a Pairing Request
    /// (to the peripheral) and a Security Request (to the central) mean
    /// anything here; like Linux, everything else is ignored.
    fn start_peer_pairing(&mut self, conn_idx: usize, pdu: &smp::Pdu) -> bool {
        let handle = self.connections[conn_idx].handle;
        let central = self.central.is_link(handle);
        let refuse = match pdu.code {
            smp::SMP_PAIRING_REQUEST if central => Some(smp::SMP_FAILED_COMMAND_NOT_SUPPORTED),
            smp::SMP_SECURITY_REQUEST if !central => Some(smp::SMP_FAILED_COMMAND_NOT_SUPPORTED),
            smp::SMP_PAIRING_REQUEST => {
                self.refuse_unbondable(conn_idx, pdu.payload.get(2).copied().unwrap_or(0))
            }
            smp::SMP_SECURITY_REQUEST => {
                let auth_req = pdu.payload.first().copied().unwrap_or(0);
                if self.reuse_bond(conn_idx, auth_req) {
                    return false;
                }
                self.refuse_unbondable(conn_idx, auth_req)
            }
            smp::SMP_PAIRING_FAILED => {
                self.central_refused(conn_idx);
                return false;
            }
            _ => {
                self.stats.frames_dropped_unrouted_cid += 1;
                return false;
            }
        };
        if let Some(reason) = refuse {
            self.queue_pairing_failed(conn_idx, reason);
            crate::mgmt::auth_failed(self.index, &self.connections[conn_idx].peer_addr);
            self.central_refused(conn_idx);
            return false;
        }
        // Either role advertises the controller's SET_IO_CAPABILITY
        // value (not a hardcoded Just Works) and applies any remote
        // OOB data held for this peer (#818). The peer asked for this
        // pairing, so a Just Works one needs the user's yes.
        let peer = self.connections[conn_idx].peer_addr;
        let on_air = self.connections[conn_idx].on_air;
        let local = self.connections[conn_idx].own_on_air;
        let io = self.smp_io_capability();
        let oob = crate::mgmt::remote_oob(self.index as u16, &peer);
        if pdu.code == smp::SMP_SECURITY_REQUEST {
            // Part H §3.6.7: the Peripheral asks the Central to
            // initiate security. The Security Request itself is
            // consumed by starting the initiator — it is not fed into
            // the new machine.
            let mut initiator = Initiator::with_io_capability(NarfSmpCrypto, local, on_air, io);
            initiator.offer(self.key_offer());
            initiator.confirm_just_works = true;
            if let Some(oob) = oob {
                initiator.set_peer_oob(oob);
            }
            let req = initiator.start();
            self.connections[conn_idx].smp = Some(SmpSession::Initiator(initiator));
            self.queue_frame(handle, true, &BFrame::new(CID_SMP, req.encode()));
            return false;
        }
        let mut responder = Responder::with_io_capability(NarfSmpCrypto, on_air, local, io);
        responder.offer(self.key_offer());
        responder.confirm_just_works = true;
        responder.mitm_required = self
            .central_answered(conn_idx)
            .is_some_and(|level| level >= BT_SECURITY_HIGH);
        if let Some(oob) = oob {
            responder.set_peer_oob(oob);
        }
        self.connections[conn_idx].smp = Some(SmpSession::Responder(responder));
        true
    }

    /// The IO capability mgmt set for this controller.
    fn smp_io_capability(&self) -> smp::IoCapability {
        smp::IoCapability::from_u8(crate::mgmt::io_capability(self.index as u16))
            .unwrap_or(smp::IoCapability::NoInputNoOutput)
    }

    /// The reason to refuse a pairing that wants to bond while the
    /// controller is not bondable, or has no room for another bond.
    fn refuse_unbondable(&self, conn_idx: usize, auth_req: u8) -> Option<u8> {
        let bonding = auth_req & 0x03 == smp::AUTH_BONDING;
        let can = crate::mgmt::bondable(self.index as u16)
            && self
                .bonds
                .has_room_for(&self.connections[conn_idx].peer_addr);
        (bonding && !can).then_some(smp::SMP_FAILED_PAIRING_NOT_SUPPORTED)
    }

    /// Answer a Security Request from a bond already held (Linux
    /// `smp_ltk_encrypt`): encrypt with it rather than pair again. False
    /// when there is none, or when it is weaker than what is asked for.
    fn reuse_bond(&mut self, conn_idx: usize, auth_req: u8) -> bool {
        // Without IO this side can give no more than Just Works does.
        let mitm = auth_req & smp::AUTH_MITM != 0
            && self.smp_io_capability() != smp::IoCapability::NoInputNoOutput;
        let sufficient = self
            .bond_of(conn_idx)
            .is_some_and(|b| b.authenticated || !mitm);
        if !sufficient {
            return false;
        }
        self.encrypt_from_bond(conn_idx)
    }

    /// Queue a Pairing Failed PDU with `reason` (§3.5.5).
    fn queue_pairing_failed(&mut self, conn_idx: usize, reason: u8) {
        let handle = self.connections[conn_idx].handle;
        let le = self.connections[conn_idx].le;
        let failed = smp::Pdu {
            code: smp::SMP_PAIRING_FAILED,
            payload: alloc::vec![reason],
        };
        self.queue_frame(handle, le, &BFrame::new(CID_SMP, failed.encode()));
    }

    /// Do what one step of a pairing session asks for.
    fn apply_smp_outcome(&mut self, conn_idx: usize, outcome: SmpFeedOutcome) {
        let handle = self.connections[conn_idx].handle;
        let le = self.connections[conn_idx].le;
        if outcome.clear {
            self.connections[conn_idx].smp = None;
        }
        if let Some(bond) = outcome.bond {
            self.store_paired_bond(conn_idx, bond);
        }
        // User attention raised while feeding this PDU: publish
        // the matching mgmt event so userspace can answer it
        // (USER_CONFIRM_REPLY / USER_PASSKEY_REPLY). The session
        // raises it exactly once — the drain here is the only
        // path out of the park.
        if let Some(attention) = outcome.attention {
            let peer = self.connections[conn_idx].peer_addr;
            match attention {
                smp::SmpAttention::UserConfirm(value) => {
                    crate::mgmt::user_confirm_request(self.index, peer, value, false)
                }
                smp::SmpAttention::AuthorizePairing => {
                    crate::mgmt::user_confirm_request(self.index, peer, 0, true)
                }
                smp::SmpAttention::PasskeyRequest => {
                    crate::mgmt::user_passkey_request(self.index, peer)
                }
                smp::SmpAttention::PasskeyNotify(passkey) => {
                    crate::mgmt::passkey_notify(self.index, peer, passkey)
                }
            }
        }
        if outcome.failed {
            crate::mgmt::auth_failed(self.index, &self.connections[conn_idx].peer_addr);
        }
        // Terminal initiator outcome: complete a mgmt-initiated
        // pairing (issue #815). mgmt ignores it when no
        // PAIR_DEVICE started this pairing.
        if let Some(done) = outcome.initiator_terminal {
            let peer = self.connections[conn_idx].peer_addr;
            let status = if done {
                crate::mgmt::STATUS_SUCCESS
            } else {
                crate::mgmt::STATUS_AUTH_FAILED
            };
            crate::mgmt::pairing_complete(self.index, peer, status);
        }
        for out in outcome.outs {
            self.queue_frame(handle, le, &BFrame::new(CID_SMP, out.encode()));
        }
        if let Some(ltk) = outcome.auto_encrypt {
            // SC values: EDIV 0, Rand 0 (Part H §2.4.3.1). Without the
            // encryption the session has nowhere to go: it ends when the
            // command cannot be sent, or is refused.
            let mut params = Vec::with_capacity(26);
            params.extend_from_slice(&handle.to_le_bytes());
            params.extend_from_slice(&[0u8; 8]);
            params.extend_from_slice(&0u16.to_le_bytes());
            params.extend_from_slice(&ltk);
            self.connections[conn_idx].cipher.starting = true;
            if self
                .send_command(op::HCI_LE_START_ENCRYPTION, &params)
                .is_err()
            {
                self.le_encryption_refused(conn_idx);
            }
        }
        if let Some(reason) = outcome.fail_reason {
            self.queue_pairing_failed(conn_idx, reason);
        }
        if outcome.clear {
            // An open that waited for this pairing goes on or is refused.
            self.link_security_settled(handle);
        }
    }

    /// LE signalling answers (Vol 3 Part A §4). Connection
    /// Parameter Update is accepted; LE credit-based opens are
    /// answered from the server registry; Flow Control Credits add
    /// to our send budget; disconnections free the channel.
    fn answer_le_signalling(
        &mut self,
        conn_idx: usize,
        cmd: &l2cap::SignallingCommand,
        out: &mut Vec<u8>,
    ) {
        match SignallingCode::from_u8(cmd.code) {
            Some(SignallingCode::ConnectionParameterUpdateRequest) => {
                // §4.20 response: Result(2 LE). 0x0000 = accepted.
                l2cap::SignallingCommand {
                    code: SignallingCode::ConnectionParameterUpdateResponse as u8,
                    identifier: cmd.identifier,
                    data: 0x0000u16.to_le_bytes().to_vec(),
                }
                .encode(out);
            }
            Some(SignallingCode::LeCreditBasedConnectionRequest) => {
                self.answer_le_coc_request(conn_idx, cmd, out);
            }
            Some(SignallingCode::LeCreditBasedConnectionResponse) => {
                // Our outbound CoC request's answer (#1532); an
                // unmatched response is ignored, never answered.
                self.answer_le_coc_response(conn_idx, cmd);
            }
            Some(SignallingCode::ConnectionParameterUpdateResponse) => {
                // We never send update requests; ignore.
            }
            Some(SignallingCode::CommandReject) => {
                // A rejected outbound request fails the open; any
                // other reject is ignored (never answer a response
                // with a reject).
                let handle = self.connections[conn_idx].handle;
                if let Some(pos) = self.outbound.iter().position(|o| {
                    o.handle == handle
                        && o.ident == cmd.identifier
                        && o.state == OutboundState::RequestSent
                        && matches!(o.kind, OutboundKind::LeCoc { .. })
                }) {
                    self.outbound[pos].state = OutboundState::Failed;
                }
            }
            Some(SignallingCode::FlowControlCredit) => {
                if cmd.data.len() >= 4 {
                    let cid = u16::from_le_bytes([cmd.data[0], cmd.data[1]]);
                    let credits = u16::from_le_bytes([cmd.data[2], cmd.data[3]]);
                    // CID is the sender's local CID (see the
                    // l2cap_server credit convention): the peer's
                    // local CID, i.e. the CID we send data on.
                    let conn = &mut self.connections[conn_idx];
                    for ch in conn.channels.iter_mut() {
                        if let Channel::Le(lech) = ch {
                            if lech.peer_cid == cid {
                                lech.grant_credits(credits);
                            }
                        }
                    }
                }
                // No response is defined for Flow Control Credit.
            }
            Some(SignallingCode::DisconnectionRequest) => {
                let (dest, _source) = Self::parse_cid_pair(&cmd.data);
                let handle = self.connections[conn_idx].handle;
                self.connections[conn_idx]
                    .channels
                    .retain(|c| c.local_cid() != dest);
                // A socket-claimed channel the peer tore down must
                // not shadow a later channel reusing the CID.
                self.release_claims(handle, dest);
                l2cap::SignallingCommand {
                    code: SignallingCode::DisconnectionResponse as u8,
                    identifier: cmd.identifier,
                    data: cmd.data.clone(),
                }
                .encode(out);
            }
            Some(SignallingCode::DisconnectionResponse) => {
                let (dest, _source) = Self::parse_cid_pair(&cmd.data);
                let handle = self.connections[conn_idx].handle;
                self.connections[conn_idx]
                    .channels
                    .retain(|c| c.local_cid() != dest);
                self.release_claims(handle, dest);
            }
            _ => {
                // §4.1 Command Reject, reason 0x0000 (not understood).
                l2cap::SignallingCommand {
                    code: SignallingCode::CommandReject as u8,
                    identifier: cmd.identifier,
                    data: 0x0000u16.to_le_bytes().to_vec(),
                }
                .encode(out);
            }
        }
    }

    /// Answer one LE Credit-Based Connection Request (§4.22/§4.23).
    /// Check order: source-CID validity, duplicate source CID,
    /// parameters, registry, the listener's security level and
    /// backlog, allocation. Every refusal carries the
    /// §4.23 result code for the first failing check; the refusal
    /// shape (Dest 0, peer Source, result, zeros) matches the
    /// pre-server behaviour for unregistered PSMs.
    fn answer_le_coc_request(
        &mut self,
        conn_idx: usize,
        cmd: &l2cap::SignallingCommand,
        out: &mut Vec<u8>,
    ) {
        let (le_psm, source_cid, mtu, mps, initial_credits) = if cmd.data.len() >= 10 {
            (
                u16::from_le_bytes([cmd.data[0], cmd.data[1]]),
                u16::from_le_bytes([cmd.data[2], cmd.data[3]]),
                u16::from_le_bytes([cmd.data[4], cmd.data[5]]),
                u16::from_le_bytes([cmd.data[6], cmd.data[7]]),
                u16::from_le_bytes([cmd.data[8], cmd.data[9]]),
            )
        } else {
            (0, 0, 0, 0, 0)
        };
        let mut result = l2cap::LE_COC_RESULT_SUCCESS;
        let mut local_cid = 0u16;
        if !(l2cap::CID_DYNAMIC_LE_FIRST..=l2cap::CID_DYNAMIC_LE_LAST).contains(&source_cid) {
            result = l2cap::LE_COC_RESULT_INVALID_SOURCE_CID;
        } else if self.connections[conn_idx]
            .channels
            .iter()
            .any(|c| c.peer_cid() == source_cid)
        {
            result = l2cap::LE_COC_RESULT_SOURCE_CID_ALREADY_ALLOCATED;
        } else if mtu == 0 || mps == 0 {
            result = l2cap::LE_COC_RESULT_UNACCEPTABLE_PARAMETERS;
        } else {
            let listener = self.servers.lock().lookup(ServiceSpace::Le, le_psm);
            let refused = match &listener {
                None => Some(l2cap::LE_COC_RESULT_PSM_NOT_SUPPORTED),
                Some(l) => self.refuse_le_coc(conn_idx, le_psm, l),
            };
            match (listener, refused) {
                // LE channels stage SDUs regardless of kind today;
                // kinds exist so future LE profiles can attach
                // handlers to the registry.
                (Some(listener), None) => match self.alloc_cid(conn_idx) {
                    None => result = l2cap::LE_COC_RESULT_NO_RESOURCES,
                    Some(cid) => {
                        local_cid = cid;
                        let mut channel =
                            LeCocChannel::new(cid, source_cid, le_psm, mtu, mps, initial_credits);
                        channel.sec_level = listener.sec_level;
                        self.connections[conn_idx]
                            .channels
                            .push(Channel::Le(channel));
                        // A Generic channel is socket-claimable: wake
                        // a listener parked in accept.
                        if listener.kind == ServerKind::Generic {
                            narf_filesystem::bluetooth::publish_bt_channel_event();
                        }
                    }
                },
                (_, refused) => {
                    result = refused.unwrap_or(l2cap::LE_COC_RESULT_PSM_NOT_SUPPORTED);
                }
            }
        }
        let (dest, src, rmtu, rmps, rcredits) = if result == l2cap::LE_COC_RESULT_SUCCESS {
            (
                source_cid,
                local_cid,
                LE_COC_MTU,
                LE_COC_MPS,
                LE_COC_INITIAL_CREDITS,
            )
        } else {
            (0, source_cid, 0, 0, 0)
        };
        l2cap::build_le_credit_based_connection_response(
            cmd.identifier,
            dest,
            src,
            result,
            rmtu,
            rmps,
            rcredits,
        )
        .encode(out);
    }

    /// BR/EDR signalling answers (Vol 3 Part A §4). Connection
    /// Requests are answered from the server registry (SDP on PSM
    /// 0x0001, RFCOMM on PSM 0x0003, refused otherwise) and followed
    /// by our own Configure Request; Echo and Information are
    /// answered from the fixed-channel set this pump actually serves;
    /// a peer Configure Request is evaluated (Basic mode, MTU) and
    /// Disconnection is answered so peers do not wedge.
    fn answer_bredr_signalling(
        &mut self,
        conn_idx: usize,
        cmd: &l2cap::SignallingCommand,
        out: &mut Vec<u8>,
    ) {
        match SignallingCode::from_u8(cmd.code) {
            Some(SignallingCode::EchoRequest) => {
                l2cap::SignallingCommand {
                    code: SignallingCode::EchoResponse as u8,
                    identifier: cmd.identifier,
                    data: cmd.data.clone(),
                }
                .encode(out);
            }
            Some(SignallingCode::InformationRequest) => {
                let info_type = if cmd.data.len() >= 2 {
                    u16::from_le_bytes([cmd.data[0], cmd.data[1]])
                } else {
                    0
                };
                let mut data = Vec::new();
                data.extend_from_slice(&info_type.to_le_bytes());
                match info_type {
                    l2cap::INFO_TYPE_EXTENDED_FEATURES => {
                        data.extend_from_slice(&0x0000u16.to_le_bytes()); // success
                        data.extend_from_slice(&0u32.to_le_bytes()); // no features
                    }
                    l2cap::INFO_TYPE_FIXED_CHANNELS => {
                        data.extend_from_slice(&0x0000u16.to_le_bytes()); // success
                                                                          // Fixed channels served on a BR/EDR link:
                                                                          // 0x0001 signalling and 0x0004 ATT. LE
                                                                          // signalling and SMP are for LE links.
                        let mask: u64 = (1 << 1) | (1 << 4);
                        data.extend_from_slice(&mask.to_le_bytes());
                    }
                    _ => {
                        data.extend_from_slice(&0x0001u16.to_le_bytes()); // not supported
                    }
                }
                l2cap::SignallingCommand {
                    code: SignallingCode::InformationResponse as u8,
                    identifier: cmd.identifier,
                    data,
                }
                .encode(out);
            }
            Some(SignallingCode::ConnectionRequest) => {
                self.answer_bredr_connect(conn_idx, cmd, out);
            }
            Some(SignallingCode::ConnectionResponse) => {
                // Our outbound Connection Request's answer (#1532);
                // an unmatched response is ignored, never answered.
                self.answer_bredr_conn_response(conn_idx, cmd);
            }
            Some(SignallingCode::ConfigureResponse) => {
                // Our outbound Configure Request's answer (#1532);
                // an unmatched response is ignored, never answered.
                self.answer_bredr_config_response(conn_idx, cmd);
            }
            Some(SignallingCode::CommandReject) => {
                // A rejected outbound request (or configure) fails
                // the open and tears its channel down; any other
                // reject is ignored (never answer a response with
                // a reject).
                let handle = self.connections[conn_idx].handle;
                if let Some(pos) = self.outbound.iter().position(|o| {
                    o.handle == handle
                        && (o.ident == cmd.identifier || o.ident2 == cmd.identifier)
                        && matches!(
                            o.state,
                            OutboundState::RequestSent | OutboundState::Configuring
                        )
                        && matches!(
                            o.kind,
                            OutboundKind::BrEdr { .. } | OutboundKind::Rfcomm { .. }
                        )
                }) {
                    self.fail_outbound_open(pos, OutboundState::Failed);
                }
            }
            Some(SignallingCode::ConfigureRequest) => {
                self.answer_bredr_config_request(conn_idx, cmd, out);
            }
            Some(SignallingCode::DisconnectionRequest) => {
                let (dest, _source) = Self::parse_cid_pair(&cmd.data);
                let handle = self.connections[conn_idx].handle;
                self.connections[conn_idx]
                    .channels
                    .retain(|c| c.local_cid() != dest);
                // A socket-claimed channel the peer tore down must
                // not shadow a later channel reusing the CID.
                self.release_claims(handle, dest);
                l2cap::SignallingCommand {
                    code: SignallingCode::DisconnectionResponse as u8,
                    identifier: cmd.identifier,
                    data: cmd.data.clone(),
                }
                .encode(out);
            }
            Some(SignallingCode::DisconnectionResponse) => {
                let (dest, _source) = Self::parse_cid_pair(&cmd.data);
                let handle = self.connections[conn_idx].handle;
                self.connections[conn_idx]
                    .channels
                    .retain(|c| c.local_cid() != dest);
                self.release_claims(handle, dest);
            }
            _ => {
                l2cap::SignallingCommand {
                    code: SignallingCode::CommandReject as u8,
                    identifier: cmd.identifier,
                    data: 0x0000u16.to_le_bytes().to_vec(),
                }
                .encode(out);
            }
        }
    }
}

// ── Registry + lifecycle ────────────────────────────────────────────

/// Max events / ACL packets drained per `pump_once` step, so one
/// chatty controller cannot starve the task's other controllers.
const MAX_PACKETS_PER_STEP: usize = 64;
/// Cap on queued raw-socket event frames per controller; the oldest
/// are dropped (counted) when a socket consumer falls behind.
const SOCKET_EVENT_QUEUE_CAP: usize = 128;
/// HCI packet-type indicator for Event packets on the raw socket
/// wire (mirrors `hci_sock`'s private constant of the same name).
const HCI_EVENT_PKT: u8 = 0x04;

/// One [`secure_channel`] call that waits for the core.
#[derive(Debug)]
struct ChannelRaise {
    handle: u16,
    cid: u16,
    sec_level: u8,
    ask: bool,
}

#[derive(Debug)]
struct PumpSlot {
    index: usize,
    /// The core's service registry, for listeners that come and go while
    /// a step has the core out.
    servers: SharedServers,
    core: Option<PumpCore>,
    /// What sockets asked of their links while a step had the core.
    raises: SharedVec<ChannelRaise>,
    socket_events: VecDeque<SharedVec<u8>, SharedAlloc>,
    socket_iso: VecDeque<SharedVec<u8>, SharedAlloc>,
    /// The controller was reset while a step had the core.
    reset: bool,
    stats: PumpStats,
    stop: bool,
    task_running: bool,
    /// Set once a task is running or a step has run; tells
    /// `hci_sock::drain_event` the pump owns this controller's event
    /// stream (before that, sockets keep today's direct-transport
    /// behaviour and tests see no behaviour change).
    active: bool,
    /// The driver task, while it waits for work: woken by the transport's
    /// completions, by any API call that touches the slot (new outbound
    /// work) and by a stop or unpark.
    waker: Option<core::task::Waker>,
    /// What sockets told the pump while a step had the core.
    requests: SharedVec<SocketRequest>,
    /// A socket found the core gone: it is to look again once that is back.
    missed: bool,
}

static PUMPS: IrqSafeSpinLock<SharedVec<PumpSlot>> =
    IrqSafeSpinLock::new(SharedVec::new_in(SharedAlloc));
static SPAWN_ENABLED: AtomicBool = AtomicBool::new(false);

fn encode_socket_event(event: &Event) -> SharedVec<u8> {
    let mut out = shared_vec();
    out.push(HCI_EVENT_PKT);
    out.push(event.code);
    out.push(event.params.len() as u8);
    out.extend_from_slice(&event.params);
    out
}

/// Register a pump for controller `index` if one does not exist yet,
/// and start its driver task when spawning is enabled. Called from
/// the controller registry whenever a controller becomes ready.
/// Idempotent.
pub fn notify_controller_ready(index: usize) {
    {
        let mut pumps = PUMPS.lock();
        if pumps.iter().any(|s| s.index == index) {
            drop(pumps);
            start_task_if_enabled(index);
            return;
        }
        let Some(controller) = crate::controller::get_live(index) else {
            return;
        };
        let core = PumpCore::new(index, controller.transport(), controller.info());
        pumps.push(PumpSlot {
            index,
            servers: core.servers.clone(),
            core: Some(core),
            raises: shared_vec(),
            socket_events: VecDeque::new_in(SharedAlloc),
            socket_iso: VecDeque::new_in(SharedAlloc),
            reset: false,
            stats: PumpStats::default(),
            stop: false,
            task_running: false,
            active: false,
            waker: None,
            requests: shared_vec(),
            missed: false,
        });
    }
    start_task_if_enabled(index);
}

/// The slot of controller `index`, for a caller that may have queued work
/// for the pump or changed its state: the waiting driver task is woken to
/// run a step (it parks again if there was nothing to do).
fn find_slot_mut(pumps: &mut [PumpSlot], index: usize) -> Option<&mut PumpSlot> {
    let slot = find_slot_mut_quiet(pumps, index)?;
    if let Some(w) = slot.waker.as_ref() {
        w.wake_by_ref();
    }
    Some(slot)
}

/// [`find_slot_mut`] without the wake, for the driver task's own step.
fn find_slot_mut_quiet(pumps: &mut [PumpSlot], index: usize) -> Option<&mut PumpSlot> {
    pumps.iter_mut().find(|s| s.index == index)
}

/// Controller `index` was reset by a command that did not go through its
/// pump (mgmt SET_POWERED).
pub(crate) fn note_controller_reset(index: usize) {
    // The core is DRIVER_3 state; a mgmt caller touching it
    // directly nests the pump's domain for the touch.
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    if let Some(slot) = find_slot_mut_quiet(&mut PUMPS.lock(), index) {
        match slot.core.as_mut() {
            Some(core) => core.on_controller_reset(),
            None => slot.reset = true,
        }
    }
}

/// Whether [`note_controller_reset`] came while a step had the core.
fn take_controller_reset(index: usize) -> bool {
    find_slot_mut_quiet(&mut PUMPS.lock(), index)
        .is_some_and(|slot| core::mem::take(&mut slot.reset))
}

/// Wake controller `index`'s driver task (an unpark, a resume).
pub(crate) fn kick(index: usize) {
    let waker = PUMPS
        .lock()
        .iter()
        .find(|s| s.index == index)
        .and_then(|s| s.waker.clone());
    if let Some(w) = waker {
        w.wake();
    }
}

/// Enable pump task spawning (Stage::Late `bluetooth-pump` initcall)
/// and adopt every controller that is already ready.
pub fn enable_spawning() {
    SPAWN_ENABLED.store(true, Ordering::Release);
    for index in crate::controller::live_indices() {
        notify_controller_ready(index);
    }
}

fn start_task_if_enabled(index: usize) {
    if !SPAWN_ENABLED.load(Ordering::Acquire) {
        return;
    }
    {
        let mut pumps = PUMPS.lock();
        let Some(slot) = find_slot_mut(&mut pumps, index) else {
            return;
        };
        if slot.task_running || slot.stop {
            return;
        }
        slot.task_running = true;
        slot.active = true;
    }
    // Declared DRIVER_3 (#4011 S4): the core, connections and
    // channel state are input-family state. Socket fan-out
    // crosses through the shared queues above; mgmt/socket
    // callers nest DRIVER_3 in `with_core`; BNEP net delivery
    // nests DRIVER_0 around the copy seam in `bnep::service`;
    // `publish_bt_channel_event` is an atomic/by-value crossing.
    narf_scheduler::spawn_stackful_in_domain(
        async move {
            pump_task(index).await;
        },
        narf_lib::id::DomainId::DRIVER_3,
    );
}

fn stop_requested(index: usize) -> bool {
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)
        .map(|s| s.stop)
        .unwrap_or(true)
}

/// Resolves on its second poll: the task returns to the executor once and
/// runs again when something wakes it. A wake that lands between the
/// waker's registration and this park makes the executor poll again at
/// once, so none is lost.
struct Park(bool);

impl core::future::Future for Park {
    type Output = ();
    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        if self.0 {
            return core::task::Poll::Ready(());
        }
        self.0 = true;
        core::task::Poll::Pending
    }
}

/// The driver task: step the pump until [`stop_pump`] is requested.
///
/// Stackful (kernel thread) rather than an executor task because the
/// USB transport's `HciTransport` methods bridge through `block_on`.
///
/// Event-driven, as Linux btusb is: an idle task sleeps until the
/// transport reports a completion (`register_rx_waker`), an API call
/// queues outbound work or changes the slot (`find_slot_mut`), or a stop
/// or unpark wakes it. A transport that cannot report completions is
/// sampled every 2 ms on a timer instead (never by spinning).
async fn pump_task(index: usize) {
    let waker = core::future::poll_fn(|cx| core::task::Poll::Ready(cx.waker().clone())).await;
    let transport = {
        let mut pumps = PUMPS.lock();
        find_slot_mut_quiet(&mut pumps, index).and_then(|slot| {
            slot.waker = Some(waker.clone());
            slot.core.as_ref().map(|c| c.transport.clone())
        })
    };
    loop {
        if stop_requested(index) {
            break;
        }
        // Registered before the step, so a completion during or after it
        // wakes the park below. Re-registered every step: the transport
        // re-arms its pipes after a resume.
        let event_driven = transport
            .as_ref()
            .is_some_and(|t| t.register_rx_waker(&waker));
        let step = pump_once(index);
        if stop_requested(index) {
            break;
        }
        if step.is_idle() {
            if event_driven {
                match next_link_timeout(index) {
                    // Whichever comes first: the next step looks.
                    Some(at) => {
                        let _ = narf_time::timeout(at, Park(false)).await;
                    }
                    None => Park(false).await,
                }
            } else {
                narf_time::usleep_range(2_000, 2_500).await;
            }
        }
    }
    if let Some(t) = transport.as_ref() {
        t.clear_rx_waker();
    }
    let mut pumps = PUMPS.lock();
    if let Some(slot) = find_slot_mut_quiet(&mut pumps, index) {
        slot.task_running = false;
        slot.waker = None;
    }
}

/// When controller `index`'s pump has a timeout to act on. A parked
/// controller's wait until it is unparked, and one whose core is lent out
/// is asked again when that comes back, which wakes the task.
fn next_link_timeout(index: usize) -> Option<narf_time::Deadline> {
    if crate::pm::is_parked(index) {
        return None;
    }
    let pumps = PUMPS.lock();
    let slot = pumps.iter().find(|s| s.index == index)?;
    slot.core.as_ref()?.next_link_timeout()
}

/// Ask controller `index`'s pump task to stop at its next iteration.
/// The controller stays registered; this is the quiesce step the
/// detach path (`controller::unregister_controller`) performs
/// before unregistering anything.
pub fn stop_pump(index: usize) {
    let mut pumps = PUMPS.lock();
    if let Some(slot) = find_slot_mut(&mut pumps, index) {
        slot.stop = true;
    }
}

/// Remove controller `index`'s pump slot outright, dropping its core
/// (connection table, bonds, queued ACL) and its raw-socket fan-out
/// queue. The driver task, if running, observes the missing slot —
/// [`stop_requested`] is true when no slot exists — and exits at
/// its next iteration boundary; a step already in flight finishes
/// against the detached core and drops it when the slot is gone
/// (see [`pump_once`]'s restore), so no step can run on after this
/// returns. Returns `true` when a slot was removed.
///
/// Called by [`crate::controller::unregister_controller`] after
/// [`stop_pump`]; the flag is set again here so a task that reads
/// the slot between the two calls still sees the stop request.
pub fn remove_pump(index: usize) -> bool {
    let mut pumps = PUMPS.lock();
    let Some(pos) = pumps.iter().position(|s| s.index == index) else {
        return false;
    };
    pumps[pos].stop = true;
    let slot = pumps.swap_remove(pos);
    drop(pumps);
    // Its BNEP sessions' channels died with the controller.
    crate::bnep::controller_removed(index);
    // A waiting driver task observes the missing slot and exits.
    if let Some(w) = slot.waker {
        w.wake();
    }
    true
}

/// Whether a pump is actively draining controller `index`'s events.
pub fn is_attached(index: usize) -> bool {
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)
        .map(|s| s.active)
        .unwrap_or(false)
}

/// Prioritize HCI events over ISO without letting audio evict events.
pub fn take_socket_event(index: usize) -> Option<SharedVec<u8>> {
    let mut pumps = PUMPS.lock();
    let slot = find_slot_mut(&mut pumps, index)?;
    slot.socket_events
        .pop_front()
        .or_else(|| slot.socket_iso.pop_front())
}

/// Live connection count for controller `index`, if it has a pump.
pub fn connection_count(index: usize) -> Option<usize> {
    let pumps = PUMPS.lock();
    let slot = pumps.iter().find(|s| s.index == index)?;
    slot.core.as_ref().map(|c| c.connection_count())
}

/// Register an LE PSM on controller `index`'s pump (see
/// [`register_psm`]). No-op when no pump exists.
pub fn register_le_psm(index: usize, le_psm: u16) {
    let _ = register_psm(index as u16, le_psm, true);
}

// ── AF_BLUETOOTH channel-socket API (issue #814) ─────────────────────
//
// The socket layer reaches these through the filesystem broker
// (`narf_filesystem::bluetooth`), which the `bluetooth-mgmt`
// initcall wires up. `dev` is the controller index. Read-only calls
// hold the slot lock (no transport I/O); calls that flush ACL frames
// take the core out via `with_core`, so a transiently-busy pump
// reports `Busy` (retryable) instead of stalling the caller.

/// Register `psm` on controller `dev`'s pump at the default security
/// level and without a backlog of its own. See [`register_listener`].
pub fn register_psm(dev: u16, psm: u16, le: bool) -> BtRegisterStatus {
    register_listener(dev, default_listener(psm, le))
}

/// Release a PSM registered by [`register_psm`].
pub fn unregister_psm(dev: u16, psm: u16, le: bool) {
    unregister_listener(dev, default_listener(psm, le));
}

fn default_listener(psm: u16, le: bool) -> BtListener {
    BtListener {
        psm,
        le,
        rfcomm: false,
        sec_level: BT_SECURITY_LOW,
        backlog: u32::MAX,
    }
}

/// The service registry of controller `dev`, which is there also while
/// a pump step owns the core.
fn servers(dev: u16) -> Option<SharedServers> {
    PUMPS
        .lock()
        .iter()
        .find(|s| s.index == dev as usize)
        .map(|s| s.servers.clone())
}

/// Register a listening socket on controller `dev`'s pump. `NoPump` when
/// there is none, `InUse` when the PSM or server channel is taken.
pub fn register_listener(dev: u16, listener: BtListener) -> BtRegisterStatus {
    servers(dev).map_or(BtRegisterStatus::NoPump, |servers| {
        servers.lock().listen(&listener)
    })
}

/// Give a registered listening socket another security level or
/// backlog. Channels already open keep what they have.
pub fn update_listener(dev: u16, listener: BtListener) {
    if let Some(servers) = servers(dev) {
        servers.lock().update(&listener);
    }
}

/// Release a listening socket's registration. No-op when no pump
/// exists or the PSM is service-owned.
pub fn unregister_listener(dev: u16, listener: BtListener) {
    if let Some(servers) = servers(dev) {
        servers.lock().unlisten(&listener);
    }
}

/// The state of the link `handle` on controller `dev`, as a socket on
/// it may ask. `None` when it is gone, or a pump step owns the core.
pub fn link_state(dev: u16, handle: u16) -> Option<BtLinkState> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    let slot = pumps.iter().find(|s| s.index == dev as usize)?;
    slot.core.as_ref()?.link_state(handle)
}

/// [`link_state`] with the level of the socket's own channel `cid`.
/// `None` when that is gone, too. See [`PumpCore::channel_security`].
pub fn channel_security(dev: u16, handle: u16, cid: u16) -> Option<BtLinkState> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    let slot = pumps.iter().find(|s| s.index == dev as usize)?;
    slot.core.as_ref()?.channel_security(handle, cid)
}

/// The socket on channel (`handle`, `cid`) of controller `dev` asks for
/// security `level` from here on, and with `ask` for the link to be
/// secured now. See [`PumpCore::raise_channel`]. While a pump step has the
/// core this is left for the next one, the latest level alone.
pub fn secure_channel(dev: u16, handle: u16, cid: u16, level: u8, ask: bool) {
    let index = dev as usize;
    if with_core(index, |core| core.raise_channel(handle, cid, level, ask)).is_some() {
        return;
    }
    if let Some(slot) = find_slot_mut(&mut PUMPS.lock(), index) {
        let mut left = slot.raises.iter_mut();
        match left.find(|r| (r.handle, r.cid) == (handle, cid)) {
            Some(raise) => {
                raise.sec_level = level;
                raise.ask |= ask;
            }
            None => slot.raises.push(ChannelRaise {
                handle,
                cid,
                sec_level: level,
                ask,
            }),
        }
    }
}

/// Whether what a socket sends on (`handle`, `cid`, `dlci`) of controller
/// `dev` has to wait for the link's security. See
/// [`PumpCore::sends_wait`].
pub fn sends_wait(dev: u16, handle: u16, cid: u16, dlci: u8) -> bool {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    let Some(slot) = pumps.iter().find(|s| s.index == dev as usize) else {
        return false;
    };
    let asking = slot
        .raises
        .iter()
        .any(|r| r.ask && (r.handle, r.cid) == (handle, cid));
    asking
        || slot
            .core
            .as_ref()
            .is_some_and(|core| core.sends_wait(handle, cid, dlci))
}

/// Claim the oldest unclaimed channel opened by a peer to `psm` on
/// controller `dev`. `None` when nothing is pending or no pump
/// exists. See `PumpCore::take_pending_channel`.
pub fn take_pending_channel(dev: u16, psm: u16, le: bool) -> Option<(u16, u16, u16, [u8; 7])> {
    let mut pumps = PUMPS.lock();
    let slot = find_slot_mut(&mut pumps, dev as usize)?;
    slot.core.as_mut()?.take_pending_channel(psm, le)
}

/// Whether an unclaimed channel to `psm` is pending on controller
/// `dev` (non-consuming peek for poll/accept readiness).
pub fn pending_channel(dev: u16, psm: u16, le: bool) -> bool {
    buffers::reach(dev, |core| Some(core.pending_channel(psm, le))).unwrap_or(false)
}

/// Send one SDU on the open channel (`handle`, `cid`) of controller
/// `dev`. See `PumpCore::send_channel`.
pub fn send_channel(dev: u16, handle: u16, cid: u16, payload: &[u8]) -> Result<usize, BtSendError> {
    with_core(dev as usize, |core| core.send_channel(handle, cid, payload))
        .unwrap_or(Err(BtSendError::Busy))
}

/// Whether staged inbound data awaits on the open channel
/// (`handle`, `cid`) — non-consuming peek for poll.
pub fn channel_rx_pending(dev: u16, handle: u16, cid: u16) -> bool {
    let pumps = PUMPS.lock();
    let Some(slot) = pumps.iter().find(|s| s.index == dev as usize) else {
        return false;
    };
    slot.core
        .as_ref()
        .map(|c| c.channel_rx_pending(handle, cid))
        .unwrap_or(false)
}

/// Tear down the open channel (`handle`, `cid`) on controller `dev`
/// (see `PumpCore::disconnect_channel`). `false` when no such
/// channel exists, or the core is busy with a pump step: the channel
/// goes when that is over.
pub fn disconnect_channel(dev: u16, handle: u16, cid: u16) -> bool {
    buffers::ask(
        dev,
        SocketRequest::Close {
            handle,
            cid,
            dlci: 0,
        },
    )
}

// ── SCO socket backend (issue #814) ──────────────────────────────────

/// Start an outbound SCO setup to `peer` on controller `dev`
/// (see `PumpCore::sco_connect`). `NoPump` when no pump exists
/// for this controller index, `Busy` when a pump step currently
/// owns the core.
pub fn sco_connect(dev: u16, peer: [u8; 6], voice_setting: u16) -> BtScoConnectResult {
    match with_pump_core(dev as usize, |core| core.sco_connect(peer, voice_setting)) {
        Ok(r) => r,
        Err(CentralError::NoPump) => BtScoConnectResult::NoPump,
        Err(_) => BtScoConnectResult::Busy,
    }
}

/// Poll the outcome of an outbound SCO setup to `peer` started by
/// [`sco_connect`] (see `PumpCore::sco_connect_status`).
pub fn sco_connect_status(dev: u16, peer: [u8; 6]) -> BtScoConnectResult {
    match with_pump_core(dev as usize, |core| core.sco_connect_status(peer)) {
        Ok(r) => r,
        Err(CentralError::NoPump) => BtScoConnectResult::NoPump,
        Err(_) => BtScoConnectResult::Busy,
    }
}

/// Send one SCO frame on the open link (`handle`) of controller
/// `dev` (see `PumpCore::send_sco`).
pub fn send_sco(dev: u16, handle: u16, payload: &[u8]) -> Result<usize, BtSendError> {
    with_core(dev as usize, |core| core.send_sco(handle, payload)).unwrap_or(Err(BtSendError::Busy))
}

/// Drain staged inbound SCO payloads for the open link (`handle`)
/// (see `PumpCore::drain_sco_rx`).
pub fn drain_sco_rx(dev: u16, handle: u16) -> Option<Vec<Vec<u8>>> {
    let payloads = {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        let mut pumps = PUMPS.lock();
        let slot = find_slot_mut(&mut pumps, dev as usize)?;
        slot.core.as_mut()?.drain_sco_rx(handle)?
    };
    // Copy out of DRIVER_3-tagged core allocations.
    Some(payloads.iter().map(|p| p.to_vec()).collect())
}

/// Whether staged inbound SCO frames await on the open link
/// (`handle`) — non-consuming peek for poll.
pub fn sco_rx_pending(dev: u16, handle: u16) -> bool {
    buffers::reach(dev, |core| Some(core.sco_rx_pending(handle))).unwrap_or(false)
}

/// Tear down the open SCO link (`handle`) on controller `dev`
/// (see `PumpCore::disconnect_sco`). `false` when no such link
/// exists, or the core is busy with a pump step: the link goes when
/// that is over.
pub fn disconnect_sco(dev: u16, handle: u16) -> bool {
    buffers::ask(dev, SocketRequest::CloseSco { handle })
}

/// Cancel an in-flight outbound SCO setup to `peer` (see
/// `PumpCore::cancel_sco_connect`). No-op when no pump exists or
/// no setup is in flight for this peer.
pub fn cancel_sco_connect(dev: u16, peer: [u8; 6]) {
    buffers::ask(dev, SocketRequest::CancelScoConnect { peer });
}

/// Claim the oldest unclaimed SCO link on controller `dev` for a
/// listening socket's accept (see `PumpCore::take_pending_sco`).
/// `None` when nothing is pending or no pump exists.
pub fn take_pending_sco(dev: u16) -> Option<(u16, [u8; 6], u16, [u8; 3])> {
    let mut pumps = PUMPS.lock();
    let slot = find_slot_mut(&mut pumps, dev as usize)?;
    slot.core.as_mut()?.take_pending_sco()
}

/// Whether an accept-claimable SCO link is pending on controller
/// `dev` (non-consuming peek for poll/accept readiness).
pub fn pending_sco(dev: u16) -> bool {
    buffers::reach(dev, |core| Some(core.pending_sco())).unwrap_or(false)
}

/// Claim the oldest unclaimed RFCOMM DLC opened by a peer to server
/// `channel` on controller `dev`. `None` when nothing is pending or
/// no pump exists. See `PumpCore::take_pending_rfcomm`.
pub fn take_pending_rfcomm(dev: u16, channel: u8) -> Option<(u16, u16, u16, u8, [u8; 7])> {
    let mut pumps = PUMPS.lock();
    let slot = find_slot_mut(&mut pumps, dev as usize)?;
    slot.core.as_mut()?.take_pending_rfcomm(channel)
}

/// Whether an unclaimed RFCOMM DLC to server `channel` is pending on
/// controller `dev` (non-consuming peek for poll/accept readiness).
pub fn pending_rfcomm(dev: u16, channel: u8) -> bool {
    buffers::reach(dev, |core| Some(core.pending_rfcomm(channel))).unwrap_or(false)
}

/// Send one UIH frame on the open RFCOMM DLC (`handle`, `cid`,
/// `dlci`) of controller `dev`. See `PumpCore::send_rfcomm`.
pub fn send_rfcomm(
    dev: u16,
    handle: u16,
    cid: u16,
    dlci: u8,
    payload: &[u8],
) -> Result<usize, BtSendError> {
    with_core(dev as usize, |core| {
        core.send_rfcomm(handle, cid, dlci, payload)
    })
    .unwrap_or(Err(BtSendError::Busy))
}

/// Whether staged inbound data awaits on the open RFCOMM DLC
/// (`handle`, `cid`, `dlci`) — non-consuming peek for poll.
pub fn rfcomm_rx_pending(dev: u16, handle: u16, cid: u16, dlci: u8) -> bool {
    let pumps = PUMPS.lock();
    let Some(slot) = pumps.iter().find(|s| s.index == dev as usize) else {
        return false;
    };
    slot.core
        .as_ref()
        .map(|c| c.rfcomm_rx_pending(handle, cid, dlci))
        .unwrap_or(false)
}

/// Close the open RFCOMM DLC (`handle`, `cid`, `dlci`) on controller
/// `dev` (see `PumpCore::close_rfcomm_dlc`). `false` when no such
/// DLC exists, or the core is busy with a pump step: the DLC goes when
/// that is over.
pub fn close_rfcomm_dlc(dev: u16, handle: u16, cid: u16, dlci: u8) -> bool {
    buffers::ask(dev, SocketRequest::Close { handle, cid, dlci })
}

/// Drain staged channel payloads (see `PumpCore::drain_channel_rx`).
pub fn drain_channel_rx(dev: u16, handle: u16, cid: u16) -> Option<Vec<Vec<u8>>> {
    let payloads = {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        let mut pumps = PUMPS.lock();
        let slot = find_slot_mut(&mut pumps, dev as usize)?;
        slot.core.as_mut()?.drain_channel_rx(handle, cid)?
    };
    // Copy out of DRIVER_3-tagged core allocations.
    Some(payloads.iter().map(|p| p.to_vec()).collect())
}

/// Drain staged RFCOMM DLC payloads (see `PumpCore::drain_rfcomm_rx`).
pub fn drain_rfcomm_rx(dev: u16, handle: u16, cid: u16, dlci: u8) -> Option<Vec<Vec<u8>>> {
    let payloads = {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        let mut pumps = PUMPS.lock();
        let slot = find_slot_mut(&mut pumps, dev as usize)?;
        slot.core.as_mut()?.drain_rfcomm_rx(handle, cid, dlci)?
    };
    // Copy out of DRIVER_3-tagged core allocations.
    Some(payloads.iter().map(|p| p.to_vec()).collect())
}

// ── AF_BLUETOOTH outbound-connect API (issue #1532) ─────────────────
//
// The socket layer's `connect()` reaches the pump's outbound client
// through these, via the filesystem broker. `psm` is the LE/BR-EDR
// PSM, or the RFCOMM server channel when `rfcomm` is true.
//
// Address domains: peers arrive here in the Linux sockaddr domain
// (byte 0: 0 BR/EDR, 1 LE public, 2 LE random), but the pump
// tracks connections in the HCI domain (`Connection.peer_addr`:
// 0 public, 1 random — see `handle_le_connection_complete`).
// Outbound records store the HCI domain so the live-ACL lookup
// and `advance_outbound_on_acl` match; the `Open` tuples convert
// back, because the socket layer puts byte 0 verbatim into the
// sockaddr address-type byte.

/// Convert a socket-domain peer address to the HCI domain.
fn socket_peer_to_hci(peer: [u8; 7]) -> [u8; 7] {
    let mut hci = peer;
    hci[0] = match peer[0] {
        1 => 0, // LE public
        2 => 1, // LE random
        t => t, // BR/EDR (0) and anything else: unchanged
    };
    hci
}

/// Convert an HCI-domain peer address back to the socket domain.
/// `le` disambiguates HCI 0 (LE public vs BR/EDR).
fn hci_peer_to_socket(peer: [u8; 7], le: bool) -> [u8; 7] {
    let mut sock = peer;
    if le {
        sock[0] = match peer[0] {
            0 => 1, // LE public
            1 => 2, // LE random
            t => t,
        };
    }
    sock
}

/// Start (or poll) an outbound L2CAP/RFCOMM channel open on
/// controller `dev`. See [`PumpCore::connect_outbound`]. `NoPump`
/// when no pump is registered for the controller; a core busy with
/// a pump step reports `Busy`.
pub fn connect_secured(
    dev: u16,
    peer: [u8; 7],
    psm: u16,
    le: bool,
    rfcomm: bool,
    sec_level: u8,
) -> BtConnectStatus {
    if !pump_registered(dev) {
        return BtConnectStatus::NoPump;
    }
    with_core(dev as usize, |core| {
        core.connect_outbound(peer, psm, le, rfcomm, sec_level)
    })
    .unwrap_or(BtConnectStatus::Busy)
}

/// [`connect_secured`] at a socket's default security level.
pub fn connect(dev: u16, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> BtConnectStatus {
    connect_secured(dev, peer, psm, le, rfcomm, BT_SECURITY_LOW)
}

/// Whether an outbound open to `peer` has ended, well or not, and its
/// outcome is ready to take (non-consuming peek for poll writability).
pub fn connect_ready(dev: u16, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> bool {
    buffers::reach(dev, |core| {
        Some(core.connect_outbound_ready(peer, psm, le, rfcomm))
    })
    .unwrap_or(false)
}

/// Abandon an in-flight outbound open to `peer` (socket close).
/// See [`PumpCore::cancel_outbound`]. While a pump step has the core this
/// is left for when that is over.
pub fn cancel_connect(dev: u16, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> bool {
    buffers::ask(
        dev,
        SocketRequest::CancelConnect {
            peer,
            psm,
            le,
            rfcomm,
        },
    )
}

/// Whether a pump slot is registered for controller `dev` (a slot
/// with its core temporarily taken out by a pump step still
/// counts — it is registered, just busy).
fn pump_registered(dev: u16) -> bool {
    let pumps = PUMPS.lock();
    pumps.iter().any(|s| s.index == dev as usize)
}

/// Cumulative pump statistics for controller `index`.
pub fn stats(index: usize) -> Option<PumpStats> {
    let pumps = PUMPS.lock();
    let slot = pumps.iter().find(|s| s.index == index)?;
    Some(slot.stats)
}

// ── GAP central initiator API (issue #1312) ─────────────────────────

/// Run `f` against controller `index`'s core with the slot lock
/// released — the same take-out pattern as [`pump_once`], so no
/// `IrqSafeSpinLock` is ever held across transport I/O. The core is
/// restored even when `f` reports an error.
fn with_pump_core<T>(index: usize, f: impl FnOnce(&mut PumpCore) -> T) -> Result<T, CentralError> {
    // Core state is DRIVER_3 whoever called (#4011 S4), as in
    // `with_core`.
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let mut core = {
        let mut pumps = PUMPS.lock();
        let Some(slot) = find_slot_mut(&mut pumps, index) else {
            return Err(CentralError::NoPump);
        };
        match slot.core.take() {
            Some(core) => core,
            None => return Err(CentralError::Busy),
        }
    };
    let out = f(&mut core);
    give_back(index, core);
    Ok(out)
}

/// Begin LE discovery on controller `index`: issue LE Set Scan
/// Parameters; Set Scan Enable(1) follows on completion. Only from
/// Idle. This is the trigger mgmt START_DISCOVERY calls (issue
/// #815); it is also fixture-driven.
pub fn central_start_scan(index: usize, params: gap::ScanParameters) -> Result<(), CentralError> {
    with_pump_core(index, |core| core.central_start_scan(params))?
}

/// Stop LE discovery on controller `index`. Only from Scanning.
pub fn central_stop_scan(index: usize) -> Result<(), CentralError> {
    with_pump_core(index, |core| core.central_stop_scan())?
}

/// Connect to a discovered peer from controller `index`. From
/// Scanning the scan is disabled first and LE_Create_Connection
/// follows on the disable completion; from Idle the connection is
/// issued directly.
pub fn central_connect(
    index: usize,
    peer_address_type: gap::PeerAddressType,
    peer_address: [u8; 6],
) -> Result<(), CentralError> {
    with_pump_core(index, |core| {
        core.central_connect(peer_address_type, peer_address)
    })?
}

/// Connect to a discovered peer from controller `index` with LE
/// Extended Create Connection (§7.8.66). From Scanning the scan is
/// disabled first and the extended create follows on the disable
/// completion; from Idle it is issued directly. This is the trigger
/// surface a future mgmt/userspace lane will call; today it is
/// fixture-driven.
pub fn central_connect_ext(
    index: usize,
    params: gap::ExtendedCreateConnection,
) -> Result<(), CentralError> {
    with_pump_core(index, |core| core.central_connect_ext(params))?
}

/// Power-off hook for mgmt: cancel controller `index`'s background
/// auto-connect create, if one is pending. Best effort — a pump step
/// owning the core skips it, and the next power-on resets the
/// controller anyway.
pub fn autoconnect_quiesce(index: usize) {
    let _ = with_core(index, |core| core.autoconnect_quiesce());
}

/// Current GAP central phase for controller `index`, if its core is
/// not currently owned by a pump step.
pub fn central_phase(index: usize) -> Option<CentralPhase> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()
        .map(|c| c.central.phase)
}

/// Peers discovered by controller `index`'s scan, if its core is not
/// currently owned by a pump step.
pub fn central_peers(index: usize) -> Option<Vec<gap::DiscoveredPeer>> {
    let peers = {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        let pumps = PUMPS.lock();
        pumps
            .iter()
            .find(|s| s.index == index)?
            .core
            .as_ref()
            .map(|c| c.central.peers.clone())?
    };
    // Copy out of the DRIVER_3-tagged clone into the caller's domain.
    Some(peers.into_iter().collect())
}

// ── LE Periodic Advertising API (issue #1560) ───────────────────────

/// Run `f` against controller `index`'s core with the slot lock
/// released — the periodic counterpart of [`with_pump_core`].
fn with_pump_core_periodic<T>(
    index: usize,
    f: impl FnOnce(&mut PumpCore) -> T,
) -> Result<T, PeriodicError> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let mut core = {
        let mut pumps = PUMPS.lock();
        let Some(slot) = find_slot_mut(&mut pumps, index) else {
            return Err(PeriodicError::NoPump);
        };
        match slot.core.take() {
            Some(core) => core,
            None => return Err(PeriodicError::Busy),
        }
    };
    let out = f(&mut core);
    give_back(index, core);
    Ok(out)
}

/// Set periodic advertising parameters on controller `index`
/// (§7.8.61). This is the trigger surface a future mgmt/userspace
/// lane will call; today it is fixture-driven.
pub fn periodic_adv_set_parameters(
    index: usize,
    params: gap::PeriodicAdvertisingParameters,
) -> Result<(), PeriodicError> {
    with_pump_core_periodic(index, |core| core.periodic_adv_set_parameters(params))?
}

/// Set periodic advertising data on controller `index` (§7.8.62).
pub fn periodic_adv_set_data(
    index: usize,
    advertising_handle: u8,
    operation: gap::PeriodicAdvDataOperation,
    data: &[u8],
) -> Result<(), PeriodicError> {
    with_pump_core_periodic(index, |core| {
        core.periodic_adv_set_data(advertising_handle, operation, data)
    })?
}

/// Enable or disable the periodic advertising train on controller
/// `index` (§7.8.63).
pub fn periodic_adv_set_enable(index: usize, enable: bool) -> Result<(), PeriodicError> {
    with_pump_core_periodic(index, |core| core.periodic_adv_set_enable(enable))?
}

/// Synchronise to a periodic advertising train from controller
/// `index` (§7.8.67).
pub fn periodic_adv_create_sync(
    index: usize,
    req: gap::PeriodicAdvertisingCreateSync,
) -> Result<(), PeriodicError> {
    with_pump_core_periodic(index, |core| core.periodic_adv_create_sync(req))?
}

/// Cancel a pending Create Sync on controller `index` (§7.8.68).
pub fn periodic_adv_cancel_create_sync(index: usize) -> Result<(), PeriodicError> {
    with_pump_core_periodic(index, |core| core.periodic_adv_cancel_create_sync())?
}

/// Terminate an established sync on controller `index` (§7.8.69).
pub fn periodic_adv_terminate_sync(index: usize) -> Result<(), PeriodicError> {
    with_pump_core_periodic(index, |core| core.periodic_adv_terminate_sync())?
}

/// Transfer the established sync to a connected device on
/// controller `index` (§7.8.89, #1654). This is the trigger surface
/// a future mgmt/userspace lane will call; today it is
/// fixture-driven.
pub fn periodic_adv_sync_transfer(
    index: usize,
    connection_handle: u16,
    service_data: u16,
    sync_handle: u16,
) -> Result<(), PeriodicError> {
    with_pump_core_periodic(index, |core| {
        core.periodic_adv_sync_transfer(connection_handle, service_data, sync_handle)
    })?
}

/// Transfer our own periodic advertising set's sync information to
/// a connected device on controller `index` (§7.8.90, #1654).
pub fn periodic_adv_set_info_transfer(
    index: usize,
    connection_handle: u16,
    service_data: u16,
    advertising_handle: u8,
) -> Result<(), PeriodicError> {
    with_pump_core_periodic(index, |core| {
        core.periodic_adv_set_info_transfer(connection_handle, service_data, advertising_handle)
    })?
}

/// Set the per-connection transfer parameters on controller `index`
/// (§7.8.91, #1654).
pub fn periodic_adv_set_sync_transfer_parameters(
    index: usize,
    params: gap::PeriodicAdvertisingSyncTransferParameters,
) -> Result<(), PeriodicError> {
    with_pump_core_periodic(index, |core| {
        core.periodic_adv_set_sync_transfer_parameters(params)
    })?
}

/// Set the default transfer parameters on controller `index`
/// (§7.8.92, #1654).
pub fn periodic_adv_set_default_sync_transfer_parameters(
    index: usize,
    params: gap::PeriodicAdvertisingDefaultSyncTransferParameters,
) -> Result<(), PeriodicError> {
    with_pump_core_periodic(index, |core| {
        core.periodic_adv_set_default_sync_transfer_parameters(params)
    })?
}

/// Outcome of the most recent §7.8.89..92 sync-transfer command on
/// controller `index`, if its core is not currently owned by a pump
/// step.
pub fn periodic_sync_transfer_last_outcome(index: usize) -> Option<gap::SyncTransferOutcome> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()
        .and_then(|c| c.last_sync_transfer)
}

/// Current periodic advertiser phase for controller `index`, if its
/// core is not currently owned by a pump step.
pub fn periodic_adv_phase(index: usize) -> Option<PeriodicAdvertiserPhase> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()
        .map(|c| c.periodic_adv.phase)
}

/// Current periodic-sync state for controller `index`, if its core
/// is not currently owned by a pump step.
pub fn periodic_sync_snapshot(index: usize) -> Option<gap::PeriodicSyncSnapshot> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()
        .map(|c| c.periodic_sync.snapshot())
}

/// Channel Selection Algorithm recorded for `handle` on controller
/// `index` (see `PumpCore::connection_channel_selection`).
pub fn connection_channel_selection(index: usize, handle: u16) -> Option<Option<u8>> {
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()
        .and_then(|c| c.connection_channel_selection(handle))
}

// ── GAP extended advertising / scanning API (issue #823) ────────────

/// Begin extended LE discovery on controller `index`: issue LE Set
/// Extended Scan Parameters; Set Extended Scan Enable(1) follows on
/// completion. Only from Idle. This is the trigger surface a future
/// mgmt/userspace lane will call; today it is fixture-driven.
pub fn ext_central_start_scan(
    index: usize,
    params: gap::ExtendedScanParameters,
) -> Result<(), CentralError> {
    with_pump_core(index, |core| core.ext_central_start_scan(params))?
}

/// Stop extended LE discovery on controller `index`. Only from
/// Scanning.
pub fn ext_central_stop_scan(index: usize) -> Result<(), CentralError> {
    with_pump_core(index, |core| core.ext_central_stop_scan())?
}

/// Current GAP extended scanner phase for controller `index`, if its
/// core is not currently owned by a pump step.
pub fn ext_central_phase(index: usize) -> Option<gap::ExtendedScannerPhase> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()
        .map(|c| c.ext_central.phase)
}

/// Peers discovered by controller `index`'s extended scan, if its
/// core is not currently owned by a pump step.
pub fn ext_central_peers(index: usize) -> Option<Vec<gap::ExtendedDiscoveredPeer>> {
    let peers = {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        let pumps = PUMPS.lock();
        pumps
            .iter()
            .find(|s| s.index == index)?
            .core
            .as_ref()
            .map(|c| c.ext_central.peers.clone())?
    };
    Some(peers.into_iter().collect())
}

/// Begin advertising set `params.handle` on controller `index`:
/// parameters → data → (scan response) → enable, chained on Command
/// Completes. Only from Idle, and only one set may be mid-chain at a
/// time. This is the trigger surface a future mgmt/userspace lane
/// will call; today it is fixture-driven.
pub fn ext_adv_start(
    index: usize,
    params: gap::ExtendedAdvertisingParameters,
    data: &[u8],
    scan_response: Option<&[u8]>,
) -> Result<(), CentralError> {
    with_pump_core(index, |core| {
        core.ext_adv_start(params, data, scan_response)
    })?
}

/// Stop advertising set `handle` on controller `index`. Only from
/// Advertising.
pub fn ext_adv_stop(index: usize, handle: u8) -> Result<(), CentralError> {
    with_pump_core(index, |core| core.ext_adv_stop(handle))?
}

/// Current phase of advertising set `handle` on controller `index`,
/// if its core is not currently owned by a pump step.
pub fn ext_adv_phase(index: usize, handle: u8) -> Option<gap::AdvertisingSetPhase> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()?
        .ext_adv_sets
        .iter()
        .find(|s| s.handle == handle)
        .map(|s| s.phase)
}

/// Tx power the controller selected for advertising set `handle` on
/// controller `index` (§7.8.53 return params), once parameters
/// complete; `None` before that.
pub fn ext_adv_selected_tx_power(index: usize, handle: u8) -> Option<i8> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()?
        .ext_adv_sets
        .iter()
        .find(|s| s.handle == handle)?
        .selected_tx_power
}

// ── Classic BR/EDR central initiator API (issue #1315) ─────────────

/// Begin BR/EDR discovery on controller `index`: issue HCI_Inquiry
/// with `lap` (usually [`classic::GIAC`]). Only from Idle. This is
/// the trigger surface a future mgmt/userspace lane will call; today
/// it is fixture-driven.
pub fn classic_start_inquiry(
    index: usize,
    lap: [u8; 3],
    inquiry_length: u8,
    num_responses: u8,
) -> Result<(), ClassicError> {
    with_pump_core(index, |core| {
        core.classic_start_inquiry(lap, inquiry_length, num_responses)
    })?
}

/// Stop BR/EDR discovery early on controller `index`. Only from
/// Inquiring.
pub fn classic_cancel_inquiry(index: usize) -> Result<(), ClassicError> {
    with_pump_core(index, |core| core.classic_cancel_inquiry())?
}

/// Page a peer from controller `index`. From Inquiring
/// the inquiry is cancelled first and Create_Connection follows on
/// Inquiry Complete; from Idle the page is issued directly.
pub fn classic_connect(index: usize, bd_addr: [u8; 6]) -> Result<(), ClassicError> {
    with_pump_core(index, |core| core.classic_connect(bd_addr))?
}

/// Set controller `index`'s scan mode (0 = off, 1 = inquiry,
/// 2 = page, 3 = both). Callable any time; the mode is recorded
/// only once the controller accepts it.
pub fn classic_write_scan_enable(index: usize, mode: u8) -> Result<(), ClassicError> {
    with_pump_core(index, |core| core.classic_write_scan_enable(mode))?
}

/// Select controller `index`'s inquiry-result format (0 =
/// standard, 1 = with RSSI, 2 = with RSSI or EIR). Callable any
/// time; the mode is recorded only once the controller accepts
/// it.
pub fn classic_write_inquiry_mode(index: usize, mode: u8) -> Result<(), ClassicError> {
    with_pump_core(index, |core| core.classic_write_inquiry_mode(mode))?
}

/// Ask discovered peer `bd_addr` for its user-friendly name from
/// controller `index`. Only from Idle or Connected, and only one
/// name request at a time; the name lands in the peer table on
/// Remote Name Request Complete.
pub fn classic_request_remote_name(index: usize, bd_addr: [u8; 6]) -> Result<(), ClassicError> {
    with_pump_core(index, |core| core.classic_request_remote_name(bd_addr))?
}

/// Current Classic central phase for controller `index`, if its core
/// is not currently owned by a pump step.
pub fn classic_phase(index: usize) -> Option<ClassicPhase> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()
        .map(|c| c.classic.phase)
}

/// Peers discovered by controller `index`'s inquiry, if its core is
/// not currently owned by a pump step.
pub fn classic_peers(index: usize) -> Option<Vec<classic::ClassicPeer>> {
    let peers = {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_3,
        );
        let pumps = PUMPS.lock();
        pumps
            .iter()
            .find(|s| s.index == index)?
            .core
            .as_ref()
            .map(|c| c.classic.peers.clone())?
    };
    Some(peers.into_iter().collect())
}

/// Last Write_Scan_Enable mode controller `index` accepted, if its
/// core is not currently owned by a pump step.
pub fn classic_scan_mode(index: usize) -> Option<u8> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()
        .map(|c| c.classic.scan_mode)
}

/// Last Write_Inquiry_Mode mode controller `index` accepted, if its
/// core is not currently owned by a pump step.
pub fn classic_inquiry_mode(index: usize) -> Option<u8> {
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()
        .map(|c| c.classic.inquiry_mode)
}

/// Put controller `index`'s core back into its slot after a call. What
/// sockets asked for meanwhile is done first, so that nothing overtakes
/// it. The driver task looks for work that the call queued, and sockets
/// that found the core gone look again.
fn give_back(index: usize, mut core: PumpCore) {
    let missed = loop {
        let requests = match find_slot_mut(&mut PUMPS.lock(), index) {
            Some(slot) if slot.requests.is_empty() => {
                slot.core = Some(core);
                break core::mem::take(&mut slot.missed);
            }
            Some(slot) => core::mem::replace(&mut slot.requests, shared_vec()),
            None => return,
        };
        core.serve_all(requests);
    };
    if missed {
        narf_filesystem::bluetooth::publish_bt_channel_event();
    }
}

/// Run `f` against controller `index`'s core, taken out of its slot
/// for the call (same discipline as [`pump_once`]: no
/// `IrqSafeSpinLock` held across transport I/O). Returns `None`
/// when no pump exists for `index` or a step is currently running.
fn with_core<R>(index: usize, f: impl FnOnce(&mut PumpCore) -> R) -> Option<R> {
    // Mgmt/socket callers run the core nested in DRIVER_3: its
    // allocations are tagged with the pump's domain whoever
    // called, and results cross back by value.
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let (mut core, raises) = {
        let mut pumps = PUMPS.lock();
        let slot = find_slot_mut(&mut pumps, index)?;
        (
            slot.core.take()?,
            core::mem::replace(&mut slot.raises, shared_vec()),
        )
    };
    core.apply_raises(raises);
    let r = f(&mut core);
    give_back(index, core);
    Some(r)
}

/// Start an initiator pairing on controller `index`'s connection
/// `handle`. See [`PumpCore::smp_initiate_pairing`].
pub fn smp_initiate_pairing(index: usize, handle: u16) -> Option<Result<(), SmpInitiateError>> {
    with_core(index, |core| core.smp_initiate_pairing(handle))
}

/// Start an initiator pairing advertising `io_cap` (a §3.5.1 IO
/// capability byte). See
/// [`PumpCore::smp_initiate_pairing_with_io`].
pub fn smp_initiate_pairing_with_io(
    index: usize,
    handle: u16,
    io_cap: u8,
) -> Option<Result<(), SmpInitiateError>> {
    with_core(index, |core| {
        core.smp_initiate_pairing_with_io(handle, io_cap)
    })
}

/// Answer a parked Numeric Comparison for `peer` on controller
/// `index` (mgmt USER_CONFIRM_REPLY / NEG_REPLY). `None` when
/// there is no pump; `Some(false)` when no session for the peer
/// is parked at the confirm. See
/// [`PumpCore::smp_user_confirm`].
pub fn smp_user_confirm(index: usize, peer: &[u8; 7], accepted: bool) -> Option<bool> {
    with_core(index, |core| core.smp_user_confirm(peer, accepted))
}

/// Supply the typed-in passkey for a session parked at Passkey
/// Entry on controller `index` (mgmt USER_PASSKEY_REPLY).
/// `None` when there is no pump; `Some(false)` when no session
/// for the peer is parked for a passkey. See
/// [`PumpCore::smp_user_passkey`].
pub fn smp_user_passkey(index: usize, peer: &[u8; 7], passkey: u32) -> Option<bool> {
    with_core(index, |core| core.smp_user_passkey(peer, passkey))
}

/// Cancel a parked passkey entry for `peer` on controller
/// `index` (mgmt USER_PASSKEY_NEG_REPLY). `None` when there is
/// no pump; `Some(false)` when nothing was parked. See
/// [`PumpCore::smp_user_passkey_cancel`].
pub fn smp_user_passkey_cancel(index: usize, peer: &[u8; 7]) -> Option<bool> {
    with_core(index, |core| core.smp_user_passkey_cancel(peer))
}

/// Provision controller `index`'s bond sealing key. `None` when
/// there is no pump. See [`PumpCore::set_bond_sealing_key`].
pub fn set_bond_sealing_key(index: usize, key: [u8; 32]) -> Option<()> {
    with_core(index, |core| core.set_bond_sealing_key(key))
}

/// Latest sealed bond image for controller `index`, if sealing
/// is enabled. See [`PumpCore::sealed_bonds_image`].
pub fn sealed_bonds_image(index: usize) -> Option<Option<Vec<u8>>> {
    with_core(index, |core| core.sealed_bonds_image())
}

/// Restore controller `index`'s bonds from a sealed image.
/// `None` when there is no pump; `Some(false)` on a bad tag or
/// a malformed image. See [`PumpCore::restore_sealed_bonds`].
pub fn restore_sealed_bonds(index: usize, blob: &[u8]) -> Option<bool> {
    with_core(index, |core| core.restore_sealed_bonds(blob))
}

/// Re-encrypt controller `index`'s connection `handle` from its
/// stored bond. See [`PumpCore::smp_start_encryption`].
pub fn smp_start_encryption(index: usize, handle: u16) -> Option<Result<(), SmpEncryptError>> {
    with_core(index, |core| core.smp_start_encryption(handle))
}

/// Cancel an in-flight pairing on controller `index`'s connection
/// `handle`. See [`PumpCore::smp_cancel_pairing`].
pub fn smp_cancel_pairing(index: usize, handle: u16) -> Option<Result<(), SmpCancelError>> {
    with_core(index, |core| core.smp_cancel_pairing(handle))
}

/// Disconnect controller `index`'s connection `handle` by
/// issuing HCI Disconnect (issue #1527). See
/// [`PumpCore::disconnect`].
pub fn disconnect(index: usize, handle: u16) -> Option<Result<(), DisconnectError>> {
    with_core(index, |core| core.disconnect(handle))
}

/// Forget controller `index`'s bond for `peer_addr`.
pub fn forget_bond(index: usize, peer_addr: &[u8; 7]) -> Option<bool> {
    with_core(index, |core| core.forget_bond(peer_addr))
}

/// Forget controller `index`'s keys of an LE peer (mgmt
/// UNPAIR_DEVICE). See [`PumpCore::unpair`].
pub fn unpair(index: usize, peer_addr: &[u8; 7]) -> Option<bool> {
    with_core(index, |core| core.unpair(peer_addr))
}

/// Store a bond for controller `index`, replacing any bond for
/// the same peer. Returns `None` when the controller has no pump,
/// `Some(false)` when it has no room for another peer.
pub fn store_bond(index: usize, bond: Bond) -> Option<bool> {
    with_core(index, |core| core.bonds.store(bond))
}

/// Replace controller `index`'s bonds (mgmt LOAD_LONG_TERM_KEYS,
/// issue #815). Returns `None` when the controller has no pump.
pub fn load_bonds(index: usize, bonds: &[Bond]) -> Option<()> {
    with_core(index, |core| core.load_bonds(bonds))
}

/// Record the peer IRK for controller `index`'s existing bond
/// (mgmt LOAD_IRKS, issue #815). Returns `None` when the
/// controller has no pump, `Some(false)` when no bond exists
/// for the peer.
pub fn set_peer_irk(index: usize, peer_addr: &[u8; 7], irk: [u8; 16]) -> Option<bool> {
    with_core(index, |core| core.bonds.set_peer_irk(peer_addr, irk))
}

/// Bond count for controller `index`, if it has a pump.
pub fn bond_count(index: usize) -> Option<usize> {
    let pumps = PUMPS.lock();
    let slot = pumps.iter().find(|s| s.index == index)?;
    slot.core.as_ref().map(|c| c.bond_count())
}

/// One live ACL connection, as mgmt GET_CONNECTIONS reports it
/// (issue #815). `peer_addr` is `[address_type, bd_addr]`;
/// `le` distinguishes LE from BR/EDR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PumpConnectionInfo {
    pub handle: u16,
    pub peer_addr: [u8; 7],
    pub le: bool,
}

/// Live connections on controller `index`, if it has a pump.
/// Read-only snapshot (same discipline as [`central_peers`]).
pub fn connections(index: usize) -> Option<Vec<PumpConnectionInfo>> {
    let pumps = PUMPS.lock();
    pumps
        .iter()
        .find(|s| s.index == index)?
        .core
        .as_ref()
        .map(|c| {
            c.connections
                .iter()
                .map(|conn| PumpConnectionInfo {
                    handle: conn.handle,
                    peer_addr: conn.peer_addr,
                    le: conn.le,
                })
                .collect()
        })
}

/// Whether controller `index` holds a bond for `peer_addr`, if it
/// has a pump.
pub fn has_bond(index: usize, peer_addr: &[u8; 7]) -> Option<bool> {
    with_core(index, |core| {
        core.bonds.lookup(peer_addr, KeyRole::Both).is_some()
    })
}

/// Whether controller `index`'s bond for `peer_addr` is
/// MITM-authenticated (Numeric Comparison / Passkey Entry / OOB
/// rather than Just Works), if it has a pump and holds the bond.
pub fn bond_authenticated(index: usize, peer_addr: &[u8; 7]) -> Option<bool> {
    with_core(index, |core| {
        core.bonds
            .lookup(peer_addr, KeyRole::Both)
            .map(|b| b.authenticated)
    })
    .flatten()
}

// ── The step ────────────────────────────────────────────────────────

/// Slot-level core access for the GATT client free API. Mirrors
/// [`with_pump_core`] exactly, but reports
/// [`GattClientError`] instead of [`CentralError`]; keep the two
/// in sync.
fn with_client_core<T>(
    index: usize,
    f: impl FnOnce(&mut PumpCore) -> T,
) -> Result<T, GattClientError> {
    let mut core = {
        let mut pumps = PUMPS.lock();
        let Some(slot) = find_slot_mut(&mut pumps, index) else {
            return Err(GattClientError::NoPump);
        };
        match slot.core.take() {
            Some(core) => core,
            None => return Err(GattClientError::Busy),
        }
    };
    let out = f(&mut core);
    give_back(index, core);
    Ok(out)
}

/// Discover all primary services in `[start, end]` on controller
/// `index`'s central-role connection `handle`.
pub fn gatt_client_discover_services(
    index: usize,
    handle: u16,
    start: u16,
    end: u16,
) -> Result<(), GattClientError> {
    with_client_core(index, |core| {
        core.gatt_client_discover_services(handle, start, end)
    })?
}

/// Discover all characteristics in `[start, end]` on controller
/// `index`'s central-role connection `handle`.
pub fn gatt_client_discover_characteristics(
    index: usize,
    handle: u16,
    start: u16,
    end: u16,
) -> Result<(), GattClientError> {
    with_client_core(index, |core| {
        core.gatt_client_discover_characteristics(handle, start, end)
    })?
}

/// Discover all descriptors in `[start, end]` on controller
/// `index`'s central-role connection `handle`.
pub fn gatt_client_discover_descriptors(
    index: usize,
    handle: u16,
    start: u16,
    end: u16,
) -> Result<(), GattClientError> {
    with_client_core(index, |core| {
        core.gatt_client_discover_descriptors(handle, start, end)
    })?
}

/// Read one characteristic value by handle on controller `index`'s
/// central-role connection `handle`.
pub fn gatt_client_read(
    index: usize,
    handle: u16,
    value_handle: u16,
) -> Result<(), GattClientError> {
    with_client_core(index, |core| core.gatt_client_read(handle, value_handle))?
}

/// Write one characteristic value by handle (Write Request, with
/// response) on controller `index`'s central-role connection
/// `handle`.
pub fn gatt_client_write(
    index: usize,
    handle: u16,
    value_handle: u16,
    value: &[u8],
) -> Result<(), GattClientError> {
    with_client_core(index, |core| {
        core.gatt_client_write(handle, value_handle, value)
    })?
}

/// Subscribe to notifications (`notify == true`) or indications
/// on a characteristic via its CCCD, on controller `index`'s
/// central-role connection `handle`.
pub fn gatt_client_subscribe(
    index: usize,
    handle: u16,
    cccd_handle: u16,
    notify: bool,
) -> Result<(), GattClientError> {
    with_client_core(index, |core| {
        core.gatt_client_subscribe(handle, cccd_handle, notify)
    })?
}

fn gatt_client_records<T: Clone>(
    index: usize,
    handle: u16,
    f: impl FnOnce(&gatt_client::Client) -> &[T],
) -> Option<Vec<T>> {
    with_client_core(index, |core| {
        core.connection(handle)
            .and_then(|c| c.client.as_ref())
            .map(|client| f(client).to_vec())
    })
    .ok()
    .flatten()
}

/// Services from the last completed primary-service discovery on
/// controller `index`'s central-role connection `handle`.
pub fn gatt_client_services(index: usize, handle: u16) -> Option<Vec<crate::gatt::ServiceRecord>> {
    gatt_client_records(index, handle, |client| client.services())
}

/// Characteristics accumulated across completed characteristic
/// discoveries on controller `index`'s central-role connection
/// `handle`.
pub fn gatt_client_characteristics(
    index: usize,
    handle: u16,
) -> Option<Vec<crate::gatt::CharacteristicRecord>> {
    gatt_client_records(index, handle, |client| client.characteristics())
}

/// Descriptors accumulated across completed descriptor discoveries
/// on controller `index`'s central-role connection `handle`.
pub fn gatt_client_descriptors(
    index: usize,
    handle: u16,
) -> Option<Vec<crate::gatt::DescriptorRecord>> {
    gatt_client_records(index, handle, |client| client.descriptors())
}

/// CCCD handles with a live subscription from controller `index`'s
/// central-role connection `handle`.
pub fn gatt_client_subscribed(index: usize, handle: u16) -> Option<Vec<u16>> {
    gatt_client_records(index, handle, |client| client.subscribed())
}

/// Value from the last completed read on controller `index`'s
/// central-role connection `handle`, if any.
pub fn gatt_client_last_read(index: usize, handle: u16) -> Option<(u16, Vec<u8>)> {
    with_client_core(index, |core| {
        core.connection(handle)
            .and_then(|c| c.client.as_ref())
            .and_then(|client| client.last_read())
    })
    .ok()
    .flatten()
}

/// Failure that terminated the last client operation on controller
/// `index`'s central-role connection `handle`, if any.
pub fn gatt_client_last_error(index: usize, handle: u16) -> Option<gatt_client::ClientFailure> {
    with_client_core(index, |core| {
        core.connection(handle)
            .and_then(|c| c.client.as_ref())
            .and_then(|client| client.last_error())
    })
    .ok()
    .flatten()
}

/// Drain queued notifications (handle, value) on controller
/// `index`'s central-role connection `handle`.
pub fn gatt_client_take_notifications(index: usize, handle: u16) -> Option<Vec<(u16, Vec<u8>)>> {
    with_client_core(index, |core| {
        core.connection_mut(handle)
            .and_then(|c| c.client.as_mut())
            .map(|client| client.take_notifications())
    })
    .ok()
    .flatten()
}

// ── HOGP client free API (issue #1314) ─────────────────────────────
//
// Caller flow on a central-role connection, after GATT discovery:
// 1. `hogp_attach` builds the client from discovery records.
// 2. `gatt_client_read` the HID Information / Report Map / Report
//    Reference handles, then `hogp_note_last_read` after each.
// 3. `hogp_protocol_mode_write` + `gatt_client_write` to select
//    boot protocol (when Protocol Mode exists), then
//    `hogp_note_boot_mode` on the Write Response.
// 4. One `gatt_client_subscribe` per `hogp_subscribe_targets` entry.
// 5. `hogp_route_drained` whenever notifications arrive: it drains
//    the client queue and routes each payload to the input rings.
// 6. `hogp_take_undecoded` drains staged report-protocol payloads.
// All return `None` when the pump, connection, client, or HOGP
// record is absent; attach additionally returns `None` when the
// peer exposes no usable HID service.

/// Attach a HOGP client to controller `index`'s central-role
/// connection `handle`, from the GATT client's discovery records.
/// Returns the discovered handle layout.
pub fn hogp_attach(index: usize, handle: u16) -> Option<HogpHandles> {
    with_client_core(index, |core| {
        let conn = core.connection_mut(handle)?;
        let client = conn.client.as_ref()?;
        let hogp = HogpClient::from_records(
            client.services(),
            client.characteristics(),
            client.descriptors(),
        )?;
        conn.hogp = Some(hogp);
        conn.hogp.as_ref().map(|h| h.handles().clone())
    })
    .ok()
    .flatten()
}

/// Discovered HOGP handle layout for an attached connection.
pub fn hogp_handles(index: usize, handle: u16) -> Option<HogpHandles> {
    with_client_core(index, |core| {
        core.connection(handle)
            .and_then(|c| c.hogp.as_ref())
            .map(|h| h.handles().clone())
    })
    .ok()
    .flatten()
}

/// Feed the GATT client's last read into the HOGP record (HID
/// Information, Report Map, or a Report Reference descriptor).
/// Returns whether the value was consumed by the HOGP record.
pub fn hogp_note_last_read(index: usize, handle: u16) -> Option<bool> {
    with_client_core(index, |core| {
        let conn = core.connection_mut(handle)?;
        let (h, v) = conn.client.as_ref()?.last_read()?;
        conn.hogp.as_mut().map(|hogp| hogp.note_read(h, &v))
    })
    .ok()
    .flatten()
}

/// The Protocol Mode write selecting boot protocol, if the peer
/// exposes Protocol Mode: (value handle, `[BOOT 0x00]`).
pub fn hogp_protocol_mode_write(index: usize, handle: u16) -> Option<(u16, [u8; 1])> {
    with_client_core(index, |core| {
        core.connection(handle)
            .and_then(|c| c.hogp.as_ref())
            .and_then(|h| h.protocol_mode_write())
    })
    .ok()
    .flatten()
}

/// Record that the Protocol Mode write completed (boot protocol
/// selected).
pub fn hogp_note_boot_mode(index: usize, handle: u16) -> Option<()> {
    with_client_core(index, |core| {
        core.connection_mut(handle)
            .and_then(|c| c.hogp.as_mut())
            .map(|h| h.note_boot_mode())
    })
    .ok()
    .flatten()
}

/// CCCD subscription targets: (cccd handle, notify?).
pub fn hogp_subscribe_targets(index: usize, handle: u16) -> Option<Vec<(u16, bool)>> {
    with_client_core(index, |core| {
        core.connection(handle)
            .and_then(|c| c.hogp.as_ref())
            .map(|h| h.subscribe_targets().to_vec())
    })
    .ok()
    .flatten()
}

/// Drain the GATT client's notification queue and route each
/// payload through the HOGP record into the input rings.
/// Returns the number of input events pushed.
pub fn hogp_route_drained(index: usize, handle: u16) -> Option<usize> {
    with_client_core(index, |core| {
        let conn = core.connection_mut(handle)?;
        let notifs = conn.client.as_mut()?.take_notifications();
        let hogp = conn.hogp.as_mut()?;
        Some(notifs.iter().map(|(h, v)| hogp.route(*h, v)).sum())
    })
    .ok()
    .flatten()
}

/// Drain staged report-protocol input Reports: (report ID, raw value).
pub fn hogp_take_undecoded(index: usize, handle: u16) -> Option<Vec<(u8, Vec<u8>)>> {
    with_client_core(index, |core| {
        core.connection_mut(handle)
            .and_then(|c| c.hogp.as_mut())
            .map(|h| h.take_undecoded())
    })
    .ok()
    .flatten()
}

/// Last Report Map bytes read from the peer, if attached.
pub fn hogp_report_map(index: usize, handle: u16) -> Option<Vec<u8>> {
    with_client_core(index, |core| {
        core.connection(handle)
            .and_then(|c| c.hogp.as_ref())
            .map(|h| h.report_map().to_vec())
    })
    .ok()
    .flatten()
}

/// Last decoded HID Information value, once read.
pub fn hogp_hid_info(index: usize, handle: u16) -> Option<HidInformation> {
    with_client_core(index, |core| {
        core.connection(handle)
            .and_then(|c| c.hogp.as_ref())
            .and_then(|h| h.hid_info())
    })
    .ok()
    .flatten()
}

/// Whether boot protocol was selected on this connection.
pub fn hogp_boot_mode(index: usize, handle: u16) -> Option<bool> {
    with_client_core(index, |core| {
        core.connection(handle)
            .and_then(|c| c.hogp.as_ref())
            .map(|h| h.boot_mode())
    })
    .ok()
    .flatten()
}

/// Run one bounded pump step for controller `index`: drain events
/// (fanning them out to the raw-socket queue), dispatch them, drain
/// ACL, route L2CAP frames, and flush outbound ACL subject to flow
/// control. Returns zeros when no pump exists for `index`.
pub fn pump_once(index: usize) -> PumpStep {
    // One step in DRIVER_3 whoever drives it (the declared pump
    // task, or a fixture/caller): core state is DRIVER_3-tagged.
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let (mut core, raises) = {
        let mut pumps = PUMPS.lock();
        let Some(slot) = find_slot_mut_quiet(&mut pumps, index) else {
            return PumpStep::default();
        };
        slot.active = true;
        match slot.core.take() {
            Some(core) => (core, core::mem::replace(&mut slot.raises, shared_vec())),
            // A step is already running for this controller (only
            // possible if a second caller drives it concurrently).
            None => return PumpStep::default(),
        }
    };

    let commands_before = core.stats.commands_sent;
    let mut step = PumpStep::default();
    let mut socket_frames: SharedVec<SharedVec<u8>> = shared_vec();
    core.apply_raises(raises);

    // Parked (mgmt power-off, system suspend, or USB autosuspend):
    // do not poll the transport — a gated USB port fails every
    // poll and the pump would spin on transport errors. The
    // outbound flush below still runs: an empty queue returns
    // without touching the transport, and a queued packet wakes
    // the port through the transport's TX-demand resume instead
    // of stalling until a remote-wakeup edge (#820).
    let parked = crate::pm::is_parked(index);
    if take_controller_reset(index) {
        core.on_controller_reset();
    }

    for _ in 0..MAX_PACKETS_PER_STEP {
        if parked {
            break;
        }
        match core.transport.recv_event() {
            Ok(Some(event)) => {
                step.events += 1;
                core.stats.events_seen += 1;
                socket_frames.push(encode_socket_event(&event));
                core.dispatch_event(&event);
            }
            Ok(None) => break,
            Err(_) => {
                core.stats.transport_errors += 1;
                break;
            }
        }
    }
    step.acl_sent += core.flush_acl();

    for _ in 0..MAX_PACKETS_PER_STEP {
        if parked {
            break;
        }
        match core.transport.recv_acl() {
            Ok(Some(bytes)) => {
                step.acl_received += 1;
                core.stats.acl_received += 1;
                if let Some(acl) = AclData::decode(&bytes) {
                    core.route_acl(&acl);
                }
            }
            Ok(None) => break,
            Err(_) => {
                core.stats.transport_errors += 1;
                break;
            }
        }
    }
    step.acl_sent += core.flush_acl();

    // SCO: drain Synchronous Data frames into their links' staging.
    // A transport without SCO (no isoch endpoints) reports
    // Unsupported on every poll — that is an expected "no data",
    // not a transport error.
    for _ in 0..MAX_PACKETS_PER_STEP {
        if parked {
            break;
        }
        match core.transport.recv_sco() {
            Ok(Some(bytes)) => {
                if let Some(frame) = ScoData::decode(&bytes) {
                    if core.route_sco(frame) {
                        step.sco_received += 1;
                        core.stats.sco_received += 1;
                        narf_filesystem::bluetooth::publish_bt_channel_event();
                    }
                }
            }
            Ok(None) => break,
            Err(TransportError::Unsupported) => break,
            Err(_) => {
                core.stats.transport_errors += 1;
                break;
            }
        }
    }

    // 2026-12-14: extend NARF's bounded event fan-out (bluetooth/src/pump.rs,
    // https://github.com/hodgesds/narf/tree/b4c08b627) to HCI ISO, keeping
    // its backlog independent so bursts cannot evict command completions.
    let mut iso_frames: SharedVec<SharedVec<u8>> = shared_vec();
    if !parked {
        for _ in 0..MAX_PACKETS_PER_STEP {
            match core.transport.recv_iso() {
                Ok(Some(body)) => {
                    if let Some(frame) = crate::hci_sock::socket_iso(body) {
                        iso_frames.push(frame);
                        step.iso_received += 1;
                    }
                }
                Ok(None) | Err(TransportError::Unsupported) => break,
                Err(_) => {
                    core.stats.transport_errors += 1;
                    break;
                }
            }
        }
    }
    if !parked {
        core.run_link_timeouts();
    }
    // LE auto-connect (mgmt ADD_DEVICE): reconcile the accept list
    // and the background create with this step's connections.
    if !parked {
        core.autoconnect_service();
    }
    // BNEP (PAN) sessions: move frames between their channels and
    // net devices.
    if !parked {
        crate::bnep::service(index, &mut core);
    }
    if !parked {
        core.drop_overrun_links();
        step.acl_sent += core.release_held_sends();
    }
    // As in `give_back`.
    let mut pumps = loop {
        let mut pumps = PUMPS.lock();
        let requests = find_slot_mut_quiet(&mut pumps, index)
            .map(|slot| core::mem::replace(&mut slot.requests, shared_vec()))
            .unwrap_or_else(shared_vec);
        if requests.is_empty() {
            break pumps;
        }
        drop(pumps);
        core.serve_all(requests);
    };
    step.commands_sent = (core.stats.commands_sent - commands_before) as u32;

    let final_stats = core.stats;
    let mut missed = false;
    if let Some(slot) = find_slot_mut_quiet(&mut pumps, index) {
        slot.core = Some(core);
        missed = core::mem::take(&mut slot.missed);
        // Merge this step's fan-out drops into the cumulative total
        // before publishing the slot stats. `final_stats` comes from
        // the core, which never observes fan-out drops (the core's
        // own `socket_events_dropped` is always 0), so assigning it
        // after counting — or without carrying the slot's running
        // total over — would reset the counter on every step.
        let mut merged = final_stats;
        merged.socket_events_dropped = slot.stats.socket_events_dropped;
        for frame in iso_frames {
            if slot.socket_iso.len() >= SOCKET_EVENT_QUEUE_CAP {
                slot.socket_iso.pop_front();
                merged.socket_events_dropped += 1;
            }
            slot.socket_iso.push_back(frame);
        }
        for frame in socket_frames {
            if slot.socket_events.len() >= SOCKET_EVENT_QUEUE_CAP {
                slot.socket_events.pop_front();
                merged.socket_events_dropped += 1;
            }
            slot.socket_events.push_back(frame);
        }
        slot.stats = merged;
    }
    drop(pumps);
    if missed || !step.is_idle() {
        // Whoever a step woke before its core was back in the slot saw no
        // controller there: let them look again.
        narf_filesystem::bluetooth::publish_bt_channel_event();
    }
    step
}

#[doc(hidden)]
pub fn __test_reset() {
    PUMPS.lock().clear();
    crate::bnep::__test_reset();
    // Park flags outlive a test's controller: a test that powers
    // off through mgmt and resets would otherwise leave the next
    // test's pump parked on the same index.
    crate::pm::__reset_for_test();
    SPAWN_ENABLED.store(false, Ordering::Release);
    #[cfg(any(test, feature = "kernel-test"))]
    test_entropy::clear();
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "pump_wake_tests.rs"]
mod wake_tests;

// ── Fixtures: fake HCI controller conversations ─────────────────────

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_filesystem::bluetooth::{BT_SECURITY_FIPS, BT_SECURITY_MEDIUM};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Scripted fake HCI controller: the fixture half of #822. The
    /// test plays the controller — queuing Command Complete events
    /// for bring-up, connection events, and inbound ACL — and reads
    /// back every command / ACL packet the host stack emitted.
    #[derive(Debug)]
    struct ScriptedTransport {
        events: IrqSafeSpinLock<VecDeque<Event>>,
        acl_inbox: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
        sent_commands: IrqSafeSpinLock<Vec<Command>>,
        sent_acl: IrqSafeSpinLock<Vec<Vec<u8>>>,
        /// Raw SCO packets the scripted peer delivers.
        sco_inbox: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
        iso_inbox: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
        /// Raw SCO packets the host sent.
        sent_sco: IrqSafeSpinLock<Vec<Vec<u8>>>,
        /// When set, `send_sco` / `recv_sco` fail closed with
        /// `Unsupported` (a controller with no isoch endpoints).
        sco_unsupported: IrqSafeSpinLock<bool>,
    }

    impl ScriptedTransport {
        fn new() -> Self {
            Self {
                events: IrqSafeSpinLock::new(VecDeque::new()),
                acl_inbox: IrqSafeSpinLock::new(VecDeque::new()),
                sent_commands: IrqSafeSpinLock::new(Vec::new()),
                sent_acl: IrqSafeSpinLock::new(Vec::new()),
                sco_inbox: IrqSafeSpinLock::new(VecDeque::new()),
                iso_inbox: IrqSafeSpinLock::new(VecDeque::new()),
                sent_sco: IrqSafeSpinLock::new(Vec::new()),
                sco_unsupported: IrqSafeSpinLock::new(false),
            }
        }
    }

    impl ScriptedTransport {
        fn enqueue_event(&self, e: Event) {
            self.events.lock().push_back(e);
        }
        fn enqueue_acl(&self, bytes: Vec<u8>) {
            self.acl_inbox.lock().push_back(bytes);
        }
        fn enqueue_sco(&self, bytes: Vec<u8>) {
            self.sco_inbox.lock().push_back(bytes);
        }
        /// Fail closed on SCO I/O, like a controller with no isoch
        /// endpoints (#817).
        fn set_sco_unsupported(&self, unsupported: bool) {
            *self.sco_unsupported.lock() = unsupported;
        }
        fn sent_opcodes(&self) -> Vec<u16> {
            self.sent_commands.lock().iter().map(|c| c.opcode).collect()
        }
        fn sent_command_params(&self) -> Vec<(u16, Vec<u8>)> {
            self.sent_commands
                .lock()
                .iter()
                .map(|c| (c.opcode, c.params.clone()))
                .collect()
        }
        fn sent_commands(&self) -> Vec<Command> {
            self.sent_commands.lock().clone()
        }
        fn sent_acl_frames(&self) -> Vec<(u16, BFrame)> {
            self.sent_acl
                .lock()
                .iter()
                .filter_map(|bytes| AclData::decode(bytes))
                .filter_map(|acl| BFrame::decode(&acl.data).map(|f| (acl.handle, f)))
                .collect()
        }
        fn sent_sco_frames(&self) -> Vec<ScoData> {
            self.sent_sco
                .lock()
                .iter()
                .filter_map(|bytes| ScoData::decode(bytes))
                .collect()
        }
    }

    impl HciTransport for ScriptedTransport {
        fn send_command(&self, cmd: &Command) -> Result<(), TransportError> {
            self.sent_commands.lock().push(cmd.clone());
            Ok(())
        }
        fn recv_event(&self) -> Result<Option<Event>, TransportError> {
            Ok(self.events.lock().pop_front())
        }
        fn send_acl(&self, data: &[u8]) -> Result<(), TransportError> {
            self.sent_acl.lock().push(data.to_vec());
            Ok(())
        }
        fn recv_acl(&self) -> Result<Option<Vec<u8>>, TransportError> {
            Ok(self.acl_inbox.lock().pop_front())
        }
        fn send_sco(&self, data: &[u8]) -> Result<(), TransportError> {
            if *self.sco_unsupported.lock() {
                return Err(TransportError::Unsupported);
            }
            self.sent_sco.lock().push(data.to_vec());
            Ok(())
        }
        fn recv_sco(&self) -> Result<Option<Vec<u8>>, TransportError> {
            if *self.sco_unsupported.lock() {
                return Err(TransportError::Unsupported);
            }
            Ok(self.sco_inbox.lock().pop_front())
        }
        fn name(&self) -> &'static str {
            "fake-hci"
        }
        fn recv_iso(&self) -> Result<Option<Vec<u8>>, TransportError> {
            Ok(self.iso_inbox.lock().pop_front())
        }
    }

    /// Command Complete event for `opcode`; `ret` starts with the
    /// HCI status byte, as on the wire.
    fn cc(opcode: u16, ret: &[u8]) -> Event {
        let mut params = alloc::vec![1, (opcode & 0xFF) as u8, (opcode >> 8) as u8];
        params.extend_from_slice(ret);
        Event {
            code: EventCode::CommandComplete as u8,
            params,
        }
    }

    fn reset_all() {
        crate::transport::__test_reset();
        crate::controller::__test_reset_controllers();
        __test_reset();
        crate::mgmt::__test_reset();
    }

    /// Have pairings hand out this side's identity and ask for the peer's.
    fn exchange_identities() {
        crate::mgmt::__test_set_privacy(0, Some([0x5E; 16]));
    }

    /// Set whether controller 0 bonds (mgmt SET_BONDABLE), which it
    /// does not do until userspace asks for it.
    fn set_bondable(on: bool) {
        let _ = crate::mgmt::handle(&mgmt_frame(0x0009, 0, &[u8::from(on)]));
    }

    /// Encrypt the BR/EDR link `handle` as its controller reports it:
    /// Encryption Change, then the length of the key.
    fn encrypt_classic(fake: &ScriptedTransport, handle: u16, key_size: u8) {
        fake.enqueue_event(smp888_encryption_change_event(handle, 0, 1));
        fake.enqueue_event(key_size_read_event(handle, key_size));
        let _ = pump_once(0);
    }

    /// Command Complete for Read Encryption Key Size (§7.5.7).
    fn key_size_read_event(handle: u16, key_size: u8) -> Event {
        let [lo, hi] = handle.to_le_bytes();
        cc(op::HCI_READ_ENCRYPTION_KEY_SIZE, &[0, lo, hi, key_size])
    }

    /// Listen on RFCOMM server `channel` of controller 0.
    fn listen_rfcomm(channel: u16, sec_level: u8, backlog: u32) -> BtRegisterStatus {
        register_listener(
            0,
            BtListener {
                psm: channel,
                le: false,
                rfcomm: true,
                sec_level,
                backlog,
            },
        )
    }

    fn script_successful_bringup(fake: &ScriptedTransport) {
        fake.enqueue_event(cc(op::HCI_RESET, &[0]));
        // Status, HCI v5.3 (0x0B), rev 0x1234, LMP v5.3, mfr 0x0002
        // (Intel), subver 0x5678.
        fake.enqueue_event(cc(
            op::HCI_READ_LOCAL_VERSION,
            &[0, 0x0B, 0x34, 0x12, 0x0B, 0x02, 0x00, 0x78, 0x56],
        ));
        fake.enqueue_event(cc(
            op::HCI_READ_BD_ADDR,
            &[0, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5],
        ));
        // Status, ACL MTU 1022, SCO MTU 64, ACL total 8, SCO total 4.
        fake.enqueue_event(cc(
            op::HCI_READ_BUFFER_SIZE,
            &[0, 0xFE, 0x03, 64, 0x08, 0x00, 0x04, 0x00],
        ));
        fake.enqueue_event(cc(op::HCI_SET_EVENT_MASK, &[0]));
        // Identity reads (§7.3.12/§7.3.25): the name/class mgmt
        // READ_INFO reports (issue #815). `cc`'s `ret` starts with
        // the status byte, so the name payload is 1 + 248 bytes.
        let mut name_ret = alloc::vec![0u8; 249];
        name_ret[1..10].copy_from_slice(b"narf-pump");
        fake.enqueue_event(cc(op::HCI_READ_LOCAL_NAME, &name_ret));
        fake.enqueue_event(cc(op::HCI_READ_CLASS_OF_DEVICE, &[0, 0x04, 0x0C, 0x02]));
        // LE features (§7.8.3), the last bring-up read: an all-zero
        // bitmap, so the tests see the same controller as before the
        // read was added (no 2M / Coded PHY, no extended advertising).
        fake.enqueue_event(cc(
            op::HCI_LE_READ_LOCAL_SUPPORTED_FEATURES,
            &[0, 0, 0, 0, 0, 0, 0, 0, 0],
        ));
    }

    fn le_connection_complete(handle: u16, peer: [u8; 6]) -> Event {
        let mut params = alloc::vec![0x01, 0x00];
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(0x01); // role: Peripheral (we accepted)
        params.push(0x00); // peer address type: public
        params.extend_from_slice(&peer);
        params.extend_from_slice(&0x0028u16.to_le_bytes()); // interval 50 ms
        params.extend_from_slice(&0u16.to_le_bytes()); // latency
        params.extend_from_slice(&0x01F4u16.to_le_bytes()); // timeout 5 s
        params.push(0x00); // central clock accuracy
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    fn acl_packet(handle: u16, frame: &BFrame) -> Vec<u8> {
        AclData {
            handle,
            pb_flag: l2cap::PB_COMPLETE_LE,
            bc_flag: 0,
            data: frame.encode(),
        }
        .encode()
    }

    /// One signalling command with `code`, a legal (non-zero)
    /// identifier (§4), and `rest` = length + data.
    fn is_signal(payload: &[u8], code: u8, rest: &[u8]) -> bool {
        payload.len() == 2 + rest.len()
            && payload[0] == code
            && payload[1] != 0
            && &payload[2..] == rest
    }

    /// Every BR/EDR signalling command the pump sent on `handle`, in
    /// order (a C-frame may pack several).
    fn sent_bredr_signalling(
        fake: &ScriptedTransport,
        handle: u16,
    ) -> Vec<l2cap::SignallingCommand> {
        fake.sent_acl_frames()
            .iter()
            .filter(|(h, f)| *h == handle && f.cid == CID_SIGNALLING)
            .flat_map(|(_, f)| l2cap::iter_signalling(&f.payload).collect::<Vec<_>>())
            .collect()
    }

    /// The last Configure Request the pump sent for the peer CID
    /// `peer_cid` on `handle`.
    fn our_config_request(
        fake: &ScriptedTransport,
        handle: u16,
        peer_cid: u16,
    ) -> Option<l2cap::SignallingCommand> {
        sent_bredr_signalling(fake, handle)
            .into_iter()
            .rev()
            .find(|c| {
                c.code == l2cap::SignallingCode::ConfigureRequest as u8
                    && c.data.get(0..2) == Some(&peer_cid.to_le_bytes()[..])
            })
    }

    /// Finish BR/EDR configuration as a well-behaved peer (§4.4):
    /// accept the pump's Configure Request for (`local_cid`,
    /// `peer_cid`) — Source CID = the requester's, i.e. `local_cid`
    /// — and send our own request with MTU `peer_mtu`. Returns false
    /// when the pump never sent its request.
    fn peer_configure_bredr(
        fake: &ScriptedTransport,
        handle: u16,
        local_cid: u16,
        peer_cid: u16,
        peer_mtu: u16,
    ) -> bool {
        let Some(req) = our_config_request(fake, handle, peer_cid) else {
            return false;
        };
        let mut payload = Vec::new();
        l2cap::build_configure_response(req.identifier, local_cid, false, 0, &[])
            .encode(&mut payload);
        l2cap::build_configure_request(0x7E, local_cid, false, &l2cap::config_option_mtu(peer_mtu))
            .encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        true
    }

    /// The #822 conversation at the HCI seam: bring-up command order,
    /// then a connection whose ATT and SMP traffic the pump answers,
    /// with the raw-socket fan-out intact, then disconnect.
    fn smoke_pump_fake_controller_conversation() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);

        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        // Exact mandatory command order (Vol 4 Part E §3), plus the
        // identity reads (issue #815) and the LE features read.
        let expected = [
            op::HCI_RESET,
            op::HCI_READ_LOCAL_VERSION,
            op::HCI_READ_BD_ADDR,
            op::HCI_READ_BUFFER_SIZE,
            op::HCI_SET_EVENT_MASK,
            op::HCI_READ_LOCAL_NAME,
            op::HCI_READ_CLASS_OF_DEVICE,
            op::HCI_LE_READ_LOCAL_SUPPORTED_FEATURES,
        ];
        if fake.sent_opcodes() != expected {
            reset_all();
            return TestResult::Fail("bring-up command order mismatch");
        }
        set_bondable(true);
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);

        // Peer connects (LE), then speaks ATT and SMP.
        let handle = 0x0040;
        fake.enqueue_event(le_connection_complete(
            handle,
            [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
        ));
        // ATT Exchange MTU Request, client MTU 512.
        let mtu_req = att::Pdu {
            opcode: att::ATT_EXCHANGE_MTU_REQ,
            params: 512u16.to_le_bytes().to_vec(),
        };
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, mtu_req.encode())));
        // SMP Pairing Request (LE SC, bonding, NoInputNoOutput).
        let pairing_req = smp::PairingFeatureExchange {
            io_capability: smp::IoCapability::NoInputNoOutput as u8,
            oob_data_flag: 0,
            auth_req: smp::AUTH_BONDING | smp::AUTH_SC,
            max_encryption_key_size: 16,
            initiator_key_distribution: 0,
            responder_key_distribution: 0,
        }
        .encode(smp::SMP_PAIRING_REQUEST);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_SMP, pairing_req.encode()),
        ));

        let step = pump_once(0);
        if step.events != 1 || step.acl_received != 2 || step.acl_sent != 2 {
            reset_all();
            return TestResult::Fail("pump step counts mismatch");
        }
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("pump did not track the LE connection");
        }
        // Raw-socket fan-out carries the connection event verbatim.
        match crate::hci_sock::drain_event(0) {
            Some(pkt) if pkt.len() > 3 && pkt[0] == HCI_EVENT_PKT && pkt[1] == 0x3E => {}
            _ => {
                reset_all();
                return TestResult::Fail("socket fan-out lost the connection event");
            }
        }
        // Host -> controller bytes: ATT MTU response then SMP Pairing
        // Response, both on the connection's handle.
        let frames = fake.sent_acl_frames();
        let ok = frames.len() == 2
            && frames[0].0 == handle
            && frames[0].1.cid == CID_ATT
            && frames[0].1.payload.first() == Some(&att::ATT_EXCHANGE_MTU_RSP)
            && frames[1].0 == handle
            && frames[1].1.cid == CID_SMP
            && frames[1].1.payload.first() == Some(&smp::SMP_PAIRING_RESPONSE);
        if !ok {
            reset_all();
            return TestResult::Fail("pump responses missing or misrouted");
        }

        // Disconnect tears the connection state down.
        fake.enqueue_event(Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, 0x40, 0x00, 0x13],
        });
        let _ = pump_once(0);
        let gone = connection_count(0) == Some(0);
        reset_all();
        if !gone {
            return TestResult::Fail("connection state survived disconnect");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_fake_controller_conversation);

    /// #820: a parked controller's pump step does not poll the
    /// transport — queued events/ACL sit untouched until the park
    /// clears, then flow on the next step. Covers the mgmt-off
    /// and autosuspend parks through the same gate.
    fn smoke_pump_parked_step_skips_transport() -> TestResult {
        reset_all();
        crate::pm::__reset_for_test();
        let fail = |msg: &'static str| -> TestResult {
            reset_all();
            crate::pm::__reset_for_test();
            TestResult::Fail(msg)
        };

        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);

        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            return fail("bring-up against fake controller failed");
        }

        // Queue one event + one ACL blob, then park (autosuspend).
        fake.enqueue_event(le_connection_complete(
            0x0040,
            [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
        ));
        // Minimal ACL blob (handle 0x0040, 4 payload bytes); the
        // pump counts it on receipt even though no connection
        // exists to route it to.
        fake.enqueue_acl(alloc::vec![0x40, 0x00, 0x04, 0x00, 0x01, 0x02, 0x03]);
        crate::pm::park_autosuspend(0);

        let step = pump_once(0);
        if !step.is_idle() || step.events != 0 || step.acl_received != 0 {
            return fail("parked pump step polled the transport");
        }
        if connection_count(0) != Some(0) {
            return fail("parked pump step dispatched the queued event");
        }
        // Unpark: the queued event + ACL flow on the next step.
        crate::pm::unpark_autosuspend(0);
        let step = pump_once(0);
        if step.events != 1 || step.acl_received != 1 {
            return fail("unparked pump step did not drain the queued traffic");
        }
        if connection_count(0) != Some(1) {
            return fail("pump did not track the connection after unpark");
        }
        reset_all();
        crate::pm::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_parked_step_skips_transport);

    /// #891: the pump mirrors its connection table into sysfs — LE
    /// connect gains the `hci<N>:<handle>` child, disconnect removes
    /// it again.
    fn smoke_pump_sysfs_connection_child_lifecycle() -> TestResult {
        use narf_filesystem::sysfs::__reset_for_test as sysfs_reset;
        sysfs_reset();
        reset_all();
        let fail = |msg: &'static str| -> TestResult {
            reset_all();
            sysfs_reset();
            TestResult::Fail(msg)
        };

        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);

        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            return fail("bring-up against fake controller failed");
        }

        // LE connect on handle 0x0040 (decimal 64 in the child name).
        let handle = 0x0040;
        fake.enqueue_event(le_connection_complete(
            handle,
            [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
        ));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            return fail("pump did not track the LE connection");
        }
        let hci_kobj = match crate::sysfs_bridge::hci_kobject(0) {
            Some(k) => k,
            None => return fail("no controller kobject published for hci0"),
        };
        let child = match hci_kobj.get_child("hci0:64") {
            Some(c) => c,
            None => return fail("hci0:64 child missing after LE connect"),
        };
        match child.attr_show("address") {
            Some(v) if v.contains("B5:B4:B3:B2:B1:B0") => {}
            _ => return fail("conn address attr missing or mismatched"),
        }
        match child.attr_show("type") {
            Some(v) if v.contains("LE") => {}
            _ => return fail("conn type attr should be LE"),
        }

        // Disconnect removes the child again.
        fake.enqueue_event(Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, 0x40, 0x00, 0x13],
        });
        let _ = pump_once(0);
        if connection_count(0) != Some(0) {
            return fail("connection state survived disconnect");
        }
        if hci_kobj.get_child("hci0:64").is_some() {
            return fail("sysfs child survived disconnect");
        }
        reset_all();
        sysfs_reset();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_sysfs_connection_child_lifecycle
    );

    /// #890: detach composition — attach → bring-up → pump → USB
    /// removal tears everything down: the pump slot is gone, the
    /// controller is unregistered, the transport is unregistered,
    /// the sysfs `hci<N>` node is gone, mgmt `INDEX_REMOVED` is
    /// published, and `READ_INDEX_LIST` is empty. A Disconnection
    /// Complete arriving during teardown must not resurrect the
    /// controller, and re-registering the same transport afterwards
    /// is a fresh controller reusing the ordinal — never the
    /// detached state coming back.
    fn smoke_pump_detach_teardown_publishes_index_removed() -> TestResult {
        use narf_filesystem::sysfs::__reset_for_test as sysfs_reset;

        // mgmt event opcodes (mgmt.h MGMT_EV_*); the constants are
        // private to the mgmt module.
        const EV_INDEX_ADDED: u16 = 0x0004;
        const EV_INDEX_REMOVED: u16 = 0x0005;
        const OP_READ_INDEX_LIST: u16 = 0x0003;
        const MGMT_INDEX_NONE: u16 = 0xffff;

        static CAPTURED: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
        fn capture_sink(event: &[u8]) {
            CAPTURED.lock().push(event.to_vec());
        }
        fn is_mgmt_event(frame: &[u8], opcode: u16, index: u16) -> bool {
            frame.len() >= 6
                && u16::from_le_bytes([frame[0], frame[1]]) == opcode
                && u16::from_le_bytes([frame[2], frame[3]]) == index
        }

        sysfs_reset();
        reset_all();
        CAPTURED.lock().clear();
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(capture_sink);
        let fail = |msg: &'static str| -> TestResult {
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            reset_all();
            sysfs_reset();
            TestResult::Fail(msg)
        };

        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport.clone());
        script_successful_bringup(&fake);

        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            return fail("bring-up against fake controller failed");
        }
        // Attach published the sysfs node and INDEX_ADDED.
        if crate::sysfs_bridge::hci_kobject(0).is_none() {
            return fail("no controller kobject published for hci0");
        }
        if !CAPTURED
            .lock()
            .iter()
            .any(|e| is_mgmt_event(e, EV_INDEX_ADDED, 0))
        {
            return fail("INDEX_ADDED was not published on registration");
        }

        // Pump a live LE connection, mirrored into sysfs.
        let handle = 0x0040;
        fake.enqueue_event(le_connection_complete(
            handle,
            [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
        ));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            return fail("pump did not track the LE connection");
        }
        let hci_kobj = match crate::sysfs_bridge::hci_kobject(0) {
            Some(k) => k,
            None => return fail("controller kobject vanished before detach"),
        };
        if hci_kobj.get_child("hci0:64").is_none() {
            return fail("hci0:64 child missing before detach");
        }

        // ── USB removal ──────────────────────────────────────────
        CAPTURED.lock().clear();
        if !crate::controller::unregister_controller(0) {
            return fail("unregister_controller refused a live controller");
        }
        if crate::controller::controller_count() != 0 {
            return fail("controller registry not empty after detach");
        }
        if crate::transport::transport_count() != 0 {
            return fail("transport registry not empty after detach");
        }
        if crate::controller::is_live(0) {
            return fail("detached controller still reports live");
        }
        if connection_count(0).is_some() || !pump_once(0).is_idle() {
            return fail("pump slot survived detach");
        }
        if crate::sysfs_bridge::hci_kobject(0).is_some() {
            return fail("sysfs hci0 node survived detach");
        }
        // INDEX_REMOVED exactly once, and no INDEX_ADDED after the
        // removal point.
        let removed = CAPTURED
            .lock()
            .iter()
            .filter(|e| is_mgmt_event(e, EV_INDEX_REMOVED, 0))
            .count();
        if removed != 1 {
            return fail("INDEX_REMOVED was not published exactly once");
        }
        if CAPTURED
            .lock()
            .iter()
            .any(|e| is_mgmt_event(e, EV_INDEX_ADDED, 0))
        {
            return fail("INDEX_ADDED published after detach");
        }
        // READ_INDEX_LIST is empty now.
        let list = crate::mgmt::handle(&[
            (OP_READ_INDEX_LIST & 0xFF) as u8,
            (OP_READ_INDEX_LIST >> 8) as u8,
            (MGMT_INDEX_NONE & 0xFF) as u8,
            (MGMT_INDEX_NONE >> 8) as u8,
            0,
            0,
        ]);
        let count = list
            .first()
            .filter(|r| r.len() >= 11)
            .map(|r| u16::from_le_bytes([r[9], r[10]]));
        if count != Some(0) {
            return fail("READ_INDEX_LIST not empty after detach");
        }
        // Detaching again is an idempotent no-op.
        if crate::controller::unregister_controller(0) {
            return fail("second detach reported success");
        }

        // ── Race: disconnect arriving during teardown ───────────
        // The event sits in the dead transport's queue; nothing
        // drains it into a resurrected controller.
        fake.enqueue_event(Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, 0x40, 0x00, 0x13],
        });
        if !pump_once(0).is_idle() {
            return fail("pump step ran on a detached controller");
        }
        if crate::controller::controller_count() != 0
            || crate::transport::transport_count() != 0
            || crate::sysfs_bridge::hci_kobject(0).is_some()
        {
            return fail("late disconnect resurrected detached state");
        }
        if CAPTURED
            .lock()
            .iter()
            .any(|e| is_mgmt_event(e, EV_INDEX_ADDED, 0))
        {
            return fail("late disconnect published INDEX_ADDED");
        }

        // ── Replug: same transport, fresh controller ─────────────
        // The detached slot is reused (ordinal 0 again) with fresh
        // state: no connections, no stale pump core.
        let index = crate::controller::register_ready_transport(
            transport,
            crate::controller::ControllerInfo::default(),
        );
        if index != 0 || crate::controller::controller_count() != 1 {
            return fail("re-registration did not reuse the detached slot");
        }
        if !crate::controller::is_live(0) || connection_count(0) != Some(0) {
            return fail("re-registered controller is not fresh and live");
        }
        if crate::sysfs_bridge::hci_kobject(0).is_none() {
            return fail("re-registered controller published no sysfs node");
        }

        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        reset_all();
        sysfs_reset();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_detach_teardown_publishes_index_removed
    );

    /// Init failure: the controller NAKs HCI_Reset (status 0x0C,
    /// Command Disallowed). Bring-up must fail closed, no controller
    /// is registered, and no pump ever attaches.
    fn smoke_pump_reset_nak_fails_closed() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        fake.enqueue_event(cc(op::HCI_RESET, &[0x0C]));

        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        let failed = outcomes.len() == 1
            && matches!(
                outcomes[0].result,
                Err(crate::controller::BringupError::BadStatus { status: 0x0C, .. })
            );
        let no_controller = crate::controller::controller_count() == 0;
        let no_pump = !is_attached(0) && pump_once(0).is_idle();
        reset_all();
        if !failed || !no_controller || !no_pump {
            return TestResult::Fail("reset NAK did not fail closed");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_reset_nak_fails_closed);

    // ── Independent peer model for the production SMP crypto ─────
    //
    // The fixtures below drive the PRODUCTION construction
    // `Responder<NarfSmpCrypto>` through complete LE Secure
    // Connections exchanges and assert the cryptographic results
    // byte-for-byte. The expected values are computed by this peer
    // model, which re-implements — from the public specifications
    // only — everything a real peer performs: P-256 field/curve
    // arithmetic (FIPS 186-4 / SEC 2), AES-128 (FIPS 197), AES-CMAC
    // (RFC 4493), and the SMP f4 / f5 / f6 / g2 derivations (Core
    // 5.3 Vol 3 Part H §2.2). `spec_*` are the formulas in the octet
    // order of the specification, most significant first, pinned
    // against its sample data; `peer_*` give a peer's values as they
    // cross the air, in SMP wire (little-endian) order.
    //
    // INDEPENDENCE: the model shares no code with narf-crypto, with
    // the `NarfSmpCrypto` adapter, or with the SMP state machine —
    // nothing is fed back. If the adapter's LE↔BE reversal (or its
    // CMAC passthrough) is wrong, the model's DHKey / LTK / g2
    // values disagree with the responder's and the assertions fail;
    // the error cannot cancel out. The model anchors itself with
    // self-checks against universally published constants (the
    // P-256 generator and group order, the FIPS-197 AES vector, the
    // RFC 4493 CMAC vectors) and reports those failures with a
    // distinct message, so a model bug cannot masquerade as a
    // production failure.
    //
    // NOTE: the Just-Works flow runs the full §2.3.5.6 sequence —
    // the responder commits with its Pairing Confirm (f4, §2.2.6) in
    // stage 1, before the nonces are revealed, and the DHKey
    // Check values (f6, §2.2.8) are computed from the f5 MacKey
    // and verified in stage 2 before the exchange completes. A
    // mismatch aborts with BadConfirm / BadDhKeyCheck (Pairing
    // Failed 0x04 / 0x0B on the wire — see route_smp). The
    // byte-exact assertions therefore cover the ECDH DHKey, the
    // f5 MacKey + LTK, the responder's confirm Cb, its DHKey
    // check Eb, and the g2 numeric-comparison value; the f4/f5/f6
    // helpers are additionally pinned against the published
    // Appendix D sample data (smoke_pump_smp_spec_appendix_vectors),
    // and the tampered-value fixtures prove the verifications
    // actually reject.

    /// Field element mod the P-256 prime, little-endian limbs.
    type Fe = [u64; 4];

    const FE_P: Fe = [
        0xFFFF_FFFF_FFFF_FFFF,
        0x0000_0000_FFFF_FFFF,
        0x0000_0000_0000_0000,
        0xFFFF_FFFF_0000_0001,
    ];
    const FE_P_MINUS_2: Fe = [
        0xFFFF_FFFF_FFFF_FFFD,
        0x0000_0000_FFFF_FFFF,
        0x0000_0000_0000_0000,
        0xFFFF_FFFF_0000_0001,
    ];
    const FE_B: Fe = [
        0x3BCE_3C3E_27D2_604B,
        0x651D_06B0_CC53_B0F6,
        0xB3EB_BD55_7698_86BC,
        0x5AC6_35D8_AA3A_93E7,
    ];
    const ORDER_N: Fe = [
        0xF3B9_CAC2_FC63_2551,
        0xBCE6_FAAD_A717_9E84,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_0000_0000,
    ];
    const GEN_X: Fe = [
        0xF4A1_3945_D898_C296,
        0x7703_7D81_2DEB_33A0,
        0xF8BC_E6E5_63A4_40F2,
        0x6B17_D1F2_E12C_4247,
    ];
    const GEN_Y: Fe = [
        0xCBB6_4068_37BF_51F5,
        0x2BCE_3357_6B31_5ECE,
        0x8EE7_EB4A_7C0F_9E16,
        0x4FE3_42E2_FE1A_7F9B,
    ];

    fn fe_adc(a: &Fe, b: &Fe) -> (Fe, u64) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
            let t = u128::from(*x) + u128::from(*y) + carry;
            *o = t as u64;
            carry = t >> 64;
        }
        (out, carry as u64)
    }

    fn fe_sbb(a: &Fe, b: &Fe) -> (Fe, u64) {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
            let (d1, b1) = x.overflowing_sub(*y);
            let (d2, b2) = d1.overflowing_sub(borrow);
            *o = d2;
            borrow = u64::from(b1 || b2);
        }
        (out, borrow)
    }

    fn fe_add(a: &Fe, b: &Fe) -> Fe {
        let (s, carry) = fe_adc(a, b);
        let (d, borrow) = fe_sbb(&s, &FE_P);
        // a + b < 2p always; subtract p exactly when the sum
        // reached it (borrow == 0) or overflowed 256 bits (carry).
        if carry == 1 || borrow == 0 {
            d
        } else {
            s
        }
    }

    fn fe_sub(a: &Fe, b: &Fe) -> Fe {
        let (d, borrow) = fe_sbb(a, b);
        if borrow == 1 {
            fe_adc(&d, &FE_P).0
        } else {
            d
        }
    }

    fn fe_is_zero(a: &Fe) -> bool {
        a.iter().all(|x| *x == 0)
    }

    /// Bit-serial double-and-add multiply: slow, and correct by
    /// construction — the right trade for a fixture model.
    fn fe_mul(a: &Fe, b: &Fe) -> Fe {
        let mut r: Fe = [0; 4];
        for i in (0..256).rev() {
            r = fe_add(&r, &r);
            if (b[i >> 6] >> (i & 63)) & 1 == 1 {
                r = fe_add(&r, a);
            }
        }
        r
    }

    /// Fermat inversion: a^(p-2) mod p.
    fn fe_inv(a: &Fe) -> Fe {
        let mut r: Fe = [1, 0, 0, 0];
        for i in (0..256).rev() {
            r = fe_mul(&r, &r);
            if (FE_P_MINUS_2[i >> 6] >> (i & 63)) & 1 == 1 {
                r = fe_mul(&r, a);
            }
        }
        r
    }

    fn fe_from_be(bytes: &[u8; 32]) -> Fe {
        let mut out = [0u64; 4];
        for (i, limb) in out.iter_mut().enumerate() {
            let mut w = [0u8; 8];
            w.copy_from_slice(&bytes[8 * (3 - i)..8 * (3 - i) + 8]);
            *limb = u64::from_be_bytes(w);
        }
        out
    }

    fn fe_to_be(a: &Fe) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in a.iter().enumerate() {
            out[8 * (3 - i)..8 * (3 - i) + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    /// SMP wire order is little-endian: reverse the FIPS form.
    fn fe_from_wire(wire: &[u8; 32]) -> Fe {
        let mut be = *wire;
        be.reverse();
        fe_from_be(&be)
    }

    fn fe_to_wire(a: &Fe) -> [u8; 32] {
        let mut b = fe_to_be(a);
        b.reverse();
        b
    }

    /// Jacobian point; the point at infinity is any with z == 0.
    #[derive(Copy, Clone, Debug)]
    struct Jac {
        x: Fe,
        y: Fe,
        z: Fe,
    }

    const JAC_INF: Jac = Jac {
        x: [0; 4],
        y: [0; 4],
        z: [0; 4],
    };

    /// Doubling for a = -3 (the "dbl-2001-b" shape).
    fn jac_double(p: &Jac) -> Jac {
        let delta = fe_mul(&p.z, &p.z);
        let gamma = fe_mul(&p.y, &p.y);
        let beta = fe_mul(&p.x, &gamma);
        let t = fe_mul(&fe_sub(&p.x, &delta), &fe_add(&p.x, &delta));
        let alpha = fe_add(&fe_add(&t, &t), &t);
        let beta2 = fe_add(&beta, &beta);
        let beta4 = fe_add(&beta2, &beta2);
        let beta8 = fe_add(&beta4, &beta4);
        let x3 = fe_sub(&fe_mul(&alpha, &alpha), &beta8);
        let yz = fe_add(&p.y, &p.z);
        let z3 = fe_sub(&fe_sub(&fe_mul(&yz, &yz), &gamma), &delta);
        let gamma2 = fe_mul(&gamma, &gamma);
        let g2x = fe_add(&gamma2, &gamma2);
        let g4x = fe_add(&g2x, &g2x);
        let g8x = fe_add(&g4x, &g4x);
        let y3 = fe_sub(&fe_mul(&alpha, &fe_sub(&beta4, &x3)), &g8x);
        Jac {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// General addition ("add-2007-bl" shape).
    fn jac_add(p: &Jac, q: &Jac) -> Jac {
        if fe_is_zero(&p.z) {
            return *q;
        }
        if fe_is_zero(&q.z) {
            return *p;
        }
        let z1z1 = fe_mul(&p.z, &p.z);
        let z2z2 = fe_mul(&q.z, &q.z);
        let u1 = fe_mul(&p.x, &z2z2);
        let u2 = fe_mul(&q.x, &z1z1);
        let s1 = fe_mul(&fe_mul(&p.y, &q.z), &z2z2);
        let s2 = fe_mul(&fe_mul(&q.y, &p.z), &z1z1);
        if u1 == u2 {
            if s1 != s2 {
                return JAC_INF;
            }
            return jac_double(p);
        }
        let h = fe_sub(&u2, &u1);
        let hh = fe_add(&h, &h);
        let i = fe_mul(&hh, &hh);
        let j = fe_mul(&h, &i);
        let r0 = fe_sub(&s2, &s1);
        let r = fe_add(&r0, &r0);
        let v = fe_mul(&u1, &i);
        let x3 = fe_sub(&fe_sub(&fe_mul(&r, &r), &j), &fe_add(&v, &v));
        let s1j = fe_mul(&s1, &j);
        let y3 = fe_sub(&fe_mul(&r, &fe_sub(&v, &x3)), &fe_add(&s1j, &s1j));
        let zz = fe_add(&p.z, &q.z);
        let z3 = fe_mul(&fe_sub(&fe_sub(&fe_mul(&zz, &zz), &z1z1), &z2z2), &h);
        Jac {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn jac_to_affine(p: &Jac) -> Option<(Fe, Fe)> {
        if fe_is_zero(&p.z) {
            return None;
        }
        let zinv = fe_inv(&p.z);
        let zinv2 = fe_mul(&zinv, &zinv);
        let zinv3 = fe_mul(&zinv2, &zinv);
        Some((fe_mul(&p.x, &zinv2), fe_mul(&p.y, &zinv3)))
    }

    fn jac_scalar_mul(k: &Fe, px: &Fe, py: &Fe) -> Jac {
        let base = Jac {
            x: *px,
            y: *py,
            z: [1, 0, 0, 0],
        };
        let mut top = 256usize;
        while top > 0 && (k[(top - 1) >> 6] >> ((top - 1) & 63)) & 1 == 0 {
            top -= 1;
        }
        let mut r = JAC_INF;
        for i in (0..top).rev() {
            r = jac_double(&r);
            if (k[i >> 6] >> (i & 63)) & 1 == 1 {
                r = jac_add(&r, &base);
            }
        }
        r
    }

    fn peer_on_curve(x: &Fe, y: &Fe) -> bool {
        let lhs = fe_mul(y, y);
        let x2 = fe_mul(x, x);
        let x3 = fe_mul(&x2, x);
        let three_x = fe_add(&fe_add(x, x), x);
        let rhs = fe_add(&fe_sub(&x3, &three_x), &FE_B);
        lhs == rhs
    }

    fn peer_public(priv_scalar: &Fe) -> (Fe, Fe) {
        jac_to_affine(&jac_scalar_mul(priv_scalar, &GEN_X, &GEN_Y))
            .expect("a nonzero scalar yields a point")
    }

    /// The peer's DHKey, in SMP wire order, from its own scalar and
    /// the responder's wire public key.
    fn peer_dhkey_wire(priv_scalar: &Fe, pub_wire_x: &[u8; 32], pub_wire_y: &[u8; 32]) -> [u8; 32] {
        let x = fe_from_wire(pub_wire_x);
        let y = fe_from_wire(pub_wire_y);
        let shared = jac_scalar_mul(priv_scalar, &x, &y);
        let (sx, _) = jac_to_affine(&shared).expect("ECDH yields a point");
        fe_to_wire(&sx)
    }

    // ── Fixture AES-128 (FIPS 197) ───────────────────────────────

    fn gf_mul8(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1B;
            }
            b >>= 1;
        }
        p
    }

    /// The S-box is generated, not tabulated: affine transform of
    /// the GF(2^8) inverse, so no 256-entry table can be mistyped.
    fn build_sbox() -> [u8; 256] {
        let mut s = [0u8; 256];
        for (i, v) in s.iter_mut().enumerate() {
            let x = i as u8;
            let inv = if x == 0 {
                0
            } else {
                let mut r = 1u8;
                let mut base = x;
                let mut e = 254u16;
                while e > 0 {
                    if e & 1 == 1 {
                        r = gf_mul8(r, base);
                    }
                    base = gf_mul8(base, base);
                    e >>= 1;
                }
                r
            };
            *v = inv
                ^ inv.rotate_left(1)
                ^ inv.rotate_left(2)
                ^ inv.rotate_left(3)
                ^ inv.rotate_left(4)
                ^ 0x63;
        }
        s
    }

    fn aes_sub_bytes(sbox: &[u8; 256], state: &mut [u8; 16]) {
        for b in state.iter_mut() {
            *b = sbox[usize::from(*b)];
        }
    }

    fn aes_shift_rows(state: &mut [u8; 16]) {
        let old = *state;
        for r in 0..4 {
            for c in 0..4 {
                state[r + 4 * c] = old[r + 4 * ((c + r) % 4)];
            }
        }
    }

    fn aes_mix_columns(state: &mut [u8; 16]) {
        for c in 0..4 {
            let a0 = state[4 * c];
            let a1 = state[4 * c + 1];
            let a2 = state[4 * c + 2];
            let a3 = state[4 * c + 3];
            state[4 * c] = gf_mul8(a0, 2) ^ gf_mul8(a1, 3) ^ a2 ^ a3;
            state[4 * c + 1] = a0 ^ gf_mul8(a1, 2) ^ gf_mul8(a2, 3) ^ a3;
            state[4 * c + 2] = a0 ^ a1 ^ gf_mul8(a2, 2) ^ gf_mul8(a3, 3);
            state[4 * c + 3] = gf_mul8(a0, 3) ^ a1 ^ a2 ^ gf_mul8(a3, 2);
        }
    }

    fn aes128_encrypt(sbox: &[u8; 256], key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
        // Key expansion (FIPS 197 §5.2), 11 round keys.
        let mut w = [0u8; 176];
        w[..16].copy_from_slice(key);
        let mut rcon = 1u8;
        for i in 4..44 {
            let mut t = [
                w[4 * (i - 1)],
                w[4 * (i - 1) + 1],
                w[4 * (i - 1) + 2],
                w[4 * (i - 1) + 3],
            ];
            if i % 4 == 0 {
                t = [
                    sbox[usize::from(t[1])] ^ rcon,
                    sbox[usize::from(t[2])],
                    sbox[usize::from(t[3])],
                    sbox[usize::from(t[0])],
                ];
                rcon = gf_mul8(rcon, 2);
            }
            for j in 0..4 {
                w[4 * i + j] = w[4 * (i - 4) + j] ^ t[j];
            }
        }
        let mut state = *input;
        for i in 0..16 {
            state[i] ^= w[i];
        }
        for round in 1..10 {
            aes_sub_bytes(sbox, &mut state);
            aes_shift_rows(&mut state);
            aes_mix_columns(&mut state);
            for i in 0..16 {
                state[i] ^= w[16 * round + i];
            }
        }
        aes_sub_bytes(sbox, &mut state);
        aes_shift_rows(&mut state);
        for i in 0..16 {
            state[i] ^= w[160 + i];
        }
        state
    }

    // ── Fixture AES-CMAC (RFC 4493) ──────────────────────────────

    fn cmac_dbl(b: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        let mut carry = 0u8;
        for i in (0..16).rev() {
            let c = b[i] >> 7;
            out[i] = (b[i] << 1) | carry;
            carry = c;
        }
        if b[0] >> 7 == 1 {
            out[15] ^= 0x87;
        }
        out
    }

    fn peer_cmac(sbox: &[u8; 256], key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
        let l = aes128_encrypt(sbox, key, &[0u8; 16]);
        let k1 = cmac_dbl(&l);
        let k2 = cmac_dbl(&k1);
        let block_count = if msg.is_empty() {
            1
        } else {
            msg.len().div_ceil(16)
        };
        let complete = !msg.is_empty() && msg.len() % 16 == 0;
        let mut last = [0u8; 16];
        if complete {
            last.copy_from_slice(&msg[16 * (block_count - 1)..16 * block_count]);
            for (lb, kb) in last.iter_mut().zip(k1.iter()) {
                *lb ^= kb;
            }
        } else {
            let rem: &[u8] = if msg.is_empty() {
                &[]
            } else {
                &msg[16 * (block_count - 1)..]
            };
            last[..rem.len()].copy_from_slice(rem);
            last[rem.len()] = 0x80;
            for (lb, kb) in last.iter_mut().zip(k2.iter()) {
                *lb ^= kb;
            }
        }
        let mut x = [0u8; 16];
        for n in 0..block_count - 1 {
            for (xb, mb) in x.iter_mut().zip(msg[16 * n..16 * n + 16].iter()) {
                *xb ^= mb;
            }
            x = aes128_encrypt(sbox, key, &x);
        }
        for (xb, lb) in x.iter_mut().zip(last.iter()) {
            *xb ^= lb;
        }
        aes128_encrypt(sbox, key, &x)
    }

    /// f4 (Core 5.3 Vol 3 Part H §2.2.6): AES-CMAC keyed on the
    /// nonce `x` over `u ‖ v ‖ z`, computed with the fixture
    /// CMAC. The caller supplies u/v in the table 2.1 orientation
    /// for the side being modelled (each side's own key first).
    fn spec_f4(sbox: &[u8; 256], u: &[u8; 32], v: &[u8; 32], x: &[u8; 16], z: u8) -> [u8; 16] {
        let mut msg = [0u8; 65];
        msg[0..32].copy_from_slice(u);
        msg[32..64].copy_from_slice(v);
        msg[64] = z;
        peer_cmac(sbox, x, &msg)
    }

    /// Between SMP wire order and the specification's.
    fn turned<const N: usize>(v: &[u8; N]) -> [u8; N] {
        let mut out = [0u8; N];
        for (o, b) in out.iter_mut().zip(v.iter().rev()) {
            *o = *b;
        }
        out
    }

    /// An address of the fixtures (type, then BD_ADDR in wire order)
    /// as f5 and f6 take it.
    fn turned_addr(a: &[u8; 7]) -> [u8; 7] {
        [a[0], a[6], a[5], a[4], a[3], a[2], a[1]]
    }

    /// [`spec_f4`] on wire-order values.
    fn peer_f4(sbox: &[u8; 256], u: &[u8; 32], v: &[u8; 32], x: &[u8; 16], z: u8) -> [u8; 16] {
        turned(&spec_f4(sbox, &turned(u), &turned(v), &turned(x), z))
    }

    /// f5 (Core 5.3 Vol 3 Part H §2.2.7) at one counter value:
    /// counter 0 yields the MacKey, counter 1 the LTK, computed with
    /// the fixture CMAC.
    fn spec_f5_half(
        sbox: &[u8; 256],
        dhkey: &[u8; 32],
        counter: u8,
        na: &[u8; 16],
        nb: &[u8; 16],
        a1: &[u8; 7],
        a2: &[u8; 7],
    ) -> [u8; 16] {
        const SALT: [u8; 16] = [
            0x6C, 0x88, 0x83, 0x91, 0xAA, 0xF5, 0xA5, 0x38, 0x60, 0x37, 0x0B, 0xDB, 0x5A, 0x60,
            0x83, 0xBE,
        ];
        let t = peer_cmac(sbox, &SALT, dhkey);
        let mut buf = [0u8; 53];
        buf[0] = counter;
        buf[1..5].copy_from_slice(b"btle");
        buf[5..21].copy_from_slice(na);
        buf[21..37].copy_from_slice(nb);
        buf[37..44].copy_from_slice(a1);
        buf[44..51].copy_from_slice(a2);
        buf[51] = 0x01;
        buf[52] = 0x00;
        peer_cmac(sbox, &t, &buf)
    }

    /// [`spec_f5_half`] on wire-order values.
    fn peer_f5_half(
        sbox: &[u8; 256],
        dhkey_wire: &[u8; 32],
        counter: u8,
        na: &[u8; 16],
        nb: &[u8; 16],
        a1: &[u8; 7],
        a2: &[u8; 7],
    ) -> [u8; 16] {
        turned(&spec_f5_half(
            sbox,
            &turned(dhkey_wire),
            counter,
            &turned(na),
            &turned(nb),
            &turned_addr(a1),
            &turned_addr(a2),
        ))
    }

    /// f5 MacKey half (counter 0).
    fn peer_f5_mac_key(
        sbox: &[u8; 256],
        dhkey_wire: &[u8; 32],
        na: &[u8; 16],
        nb: &[u8; 16],
        a1: &[u8; 7],
        a2: &[u8; 7],
    ) -> [u8; 16] {
        peer_f5_half(sbox, dhkey_wire, 0, na, nb, a1, a2)
    }

    /// f5 LTK half (counter 1).
    fn peer_f5_ltk(
        sbox: &[u8; 256],
        dhkey_wire: &[u8; 32],
        na: &[u8; 16],
        nb: &[u8; 16],
        a1: &[u8; 7],
        a2: &[u8; 7],
    ) -> [u8; 16] {
        peer_f5_half(sbox, dhkey_wire, 1, na, nb, a1, a2)
    }

    /// The §2.2.8 f6 message block, in formula order — the
    /// peer-model mirror of production's DhKeyCheckInputs.
    /// Deliberately a separate type, not the production struct:
    /// the peer model shares no code with the SMP state machine,
    /// so a production-side field change cannot silently move
    /// the model's message layout. The caller picks the table
    /// 2.2 orientation by which values it places in `n1`/`n2`
    /// and `a1`/`a2`.
    #[derive(Debug)]
    struct F6Inputs<'a> {
        /// First nonce (Na for Ea, Nb for Eb).
        n1: &'a [u8; 16],
        /// Second nonce (Nb for Ea, Na for Eb).
        n2: &'a [u8; 16],
        /// The 128-bit random (zero for Just Works / Numeric
        /// Comparison).
        r: &'a [u8; 16],
        /// IO capabilities.
        iocap: &'a [u8; 3],
        /// First address (A for Ea, B for Eb): type byte + BD_ADDR.
        a1: &'a [u8; 7],
        /// Second address (B for Ea, A for Eb).
        a2: &'a [u8; 7],
    }

    /// f6 (Core 5.3 Vol 3 Part H §2.2.8): AES-CMAC keyed on the
    /// MacKey over `n1 ‖ n2 ‖ r ‖ iocap ‖ a1 ‖ a2`, computed with
    /// the fixture CMAC. `inputs` carries the message block in
    /// formula order; the caller supplies the table 2.2
    /// orientation for the side being modelled — the responder's
    /// check swaps both the nonce order and the address order.
    fn spec_f6(sbox: &[u8; 256], mac_key: &[u8; 16], inputs: &F6Inputs<'_>) -> [u8; 16] {
        let mut msg = [0u8; 65];
        msg[0..16].copy_from_slice(inputs.n1);
        msg[16..32].copy_from_slice(inputs.n2);
        msg[32..48].copy_from_slice(inputs.r);
        msg[48..51].copy_from_slice(inputs.iocap);
        msg[51..58].copy_from_slice(inputs.a1);
        msg[58..65].copy_from_slice(inputs.a2);
        peer_cmac(sbox, mac_key, &msg)
    }

    /// [`spec_f6`] on wire-order values. `iocap` alone is most
    /// significant octet first here too: AuthReq, OOB, IO capability.
    fn peer_f6(sbox: &[u8; 256], mac_key: &[u8; 16], inputs: &F6Inputs<'_>) -> [u8; 16] {
        turned(&spec_f6(
            sbox,
            &turned(mac_key),
            &F6Inputs {
                n1: &turned(inputs.n1),
                n2: &turned(inputs.n2),
                r: &turned(inputs.r),
                iocap: inputs.iocap,
                a1: &turned_addr(inputs.a1),
                a2: &turned_addr(inputs.a2),
            },
        ))
    }

    /// g2 (Core 5.3 Vol 3 Part H §2.2.9), with the fixture CMAC.
    fn spec_g2(sbox: &[u8; 256], u: &[u8; 32], v: &[u8; 32], x: &[u8; 16], y: &[u8; 16]) -> u32 {
        let mut data = [0u8; 80];
        data[0..32].copy_from_slice(u);
        data[32..64].copy_from_slice(v);
        data[64..80].copy_from_slice(y);
        let mac = peer_cmac(sbox, x, &data);
        u32::from_be_bytes([mac[12], mac[13], mac[14], mac[15]])
    }

    /// The six digits of [`spec_g2`] on wire-order values.
    fn peer_g2(
        sbox: &[u8; 256],
        initiator_pk_x_wire: &[u8; 32],
        responder_pk_x_wire: &[u8; 32],
        na: &[u8; 16],
        nb: &[u8; 16],
    ) -> u32 {
        spec_g2(
            sbox,
            &turned(initiator_pk_x_wire),
            &turned(responder_pk_x_wire),
            &turned(na),
            &turned(nb),
        ) % 1_000_000
    }

    /// Anchor the model against published constants. A failure
    /// here indicts the fixture, never the production code — the
    /// messages say so.
    fn peer_model_self_check(sbox: &[u8; 256]) -> Result<(), &'static str> {
        // AES-128: FIPS 197 worked example.
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let want: [u8; 16] = [
            0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30, 0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4,
            0xC5, 0x5A,
        ];
        if aes128_encrypt(sbox, &key, &pt) != want {
            return Err("peer model self-check failed: AES-128 FIPS-197 vector");
        }
        // AES-CMAC: RFC 4493 examples 1 (empty) and 2 (one block).
        let ck: [u8; 16] = [
            0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF,
            0x4F, 0x3C,
        ];
        if peer_cmac(sbox, &ck, &[])
            != [
                0xBB, 0x1D, 0x69, 0x29, 0xE9, 0x59, 0x37, 0x28, 0x7F, 0xA3, 0x7D, 0x12, 0x9B, 0x75,
                0x67, 0x46,
            ]
        {
            return Err("peer model self-check failed: CMAC RFC 4493 empty-message vector");
        }
        let m2: [u8; 16] = [
            0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96, 0xE9, 0x3D, 0x7E, 0x11, 0x73, 0x93,
            0x17, 0x2A,
        ];
        if peer_cmac(sbox, &ck, &m2)
            != [
                0x07, 0x0A, 0x16, 0xB4, 0x6B, 0x4D, 0x41, 0x44, 0xF7, 0x9B, 0xDD, 0x9D, 0xD0, 0x4A,
                0x28, 0x7C,
            ]
        {
            return Err("peer model self-check failed: CMAC RFC 4493 one-block vector");
        }
        // P-256 anchors. G on the curve comes first: a wrong
        // field prime fails this one check and names the modulus
        // as the defect, instead of surfacing later as an n·G
        // scalar failure.
        if !peer_on_curve(&GEN_X, &GEN_Y) {
            return Err("peer model self-check failed: generator is not on the curve");
        }
        // 1·G = G, n·G = O, (n−1)·G = −G.
        let one: Fe = [1, 0, 0, 0];
        if jac_to_affine(&jac_scalar_mul(&one, &GEN_X, &GEN_Y)) != Some((GEN_X, GEN_Y)) {
            return Err("peer model self-check failed: 1*G is not the generator");
        }
        if jac_to_affine(&jac_scalar_mul(&ORDER_N, &GEN_X, &GEN_Y)).is_some() {
            return Err("peer model self-check failed: n*G is not infinity");
        }
        let n_minus_1: Fe = [ORDER_N[0] - 1, ORDER_N[1], ORDER_N[2], ORDER_N[3]];
        let neg_g = (GEN_X, fe_sub(&[0, 0, 0, 0], &GEN_Y));
        if jac_to_affine(&jac_scalar_mul(&n_minus_1, &GEN_X, &GEN_Y)) != Some(neg_g) {
            return Err("peer model self-check failed: (n-1)*G is not -G");
        }
        Ok(())
    }

    const SMP_IAT: [u8; 7] = [0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    const SMP_RAT: [u8; 7] = [0, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    const SMP_NA: [u8; 16] = [
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE,
        0xAF,
    ];

    /// What one driven exchange produced: the responder (DHKey,
    /// MacKey and LTK already asserted against the peer model
    /// inside `run_production_exchange`), the two public-key X
    /// coordinates as they crossed the wire, the responder's
    /// nonce, and the peer-model MacKey (for the stage-2 f6
    /// values the fixtures compute).
    struct ExchangeOutcome {
        responder: Responder<NarfSmpCrypto>,
        peer_pk_x: [u8; 32],
        resp_pk_x: [u8; 32],
        nb: [u8; 16],
        mac_key: [u8; 16],
    }

    /// (responder, initiator wire X, responder wire X): the
    /// drive_to_public_key outcome, aliased so the return type
    /// stays under clippy's type-complexity threshold.
    type PublicKeyOutcome = (Responder<NarfSmpCrypto>, [u8; 32], [u8; 32]);

    /// Drive the production responder through the feature
    /// exchange and the public-key exchange, asserting the ECDH
    /// DHKey and the responder's commitment Cb against the peer
    /// model. Returns the responder in WaitRandom plus the two wire
    /// public-key X coordinates.
    /// Negative fixtures take the exchange off-script from here.
    fn drive_to_public_key(
        initiator_io: u8,
        initiator_auth: u8,
        peer_priv: &Fe,
    ) -> Result<PublicKeyOutcome, &'static str> {
        let mut r = Responder::new(NarfSmpCrypto, SMP_IAT, SMP_RAT);
        let req = smp::PairingFeatureExchange {
            io_capability: initiator_io,
            oob_data_flag: 0,
            auth_req: initiator_auth,
            max_encryption_key_size: 16,
            initiator_key_distribution: 0,
            responder_key_distribution: 0,
        }
        .encode(smp::SMP_PAIRING_REQUEST);
        let out = r
            .feed(&req)
            .map_err(|_| "responder rejected the pairing request")?;
        if out.len() != 1
            || out[0].code != smp::SMP_PAIRING_RESPONSE
            || out[0].payload != [0x01, 0x00, 0x0D, 16, 0x00, 0x00]
        {
            return Err("pairing response payload is not the responder feature set");
        }
        // Public Key exchange: the peer's key comes from the
        // independent model; the responder's must be a real point
        // whose ECDH agrees with the model bit-for-bit.
        let (ppx, ppy) = peer_public(peer_priv);
        let peer_pk_x_wire = fe_to_wire(&ppx);
        let mut pk_payload = Vec::with_capacity(64);
        pk_payload.extend_from_slice(&peer_pk_x_wire);
        pk_payload.extend_from_slice(&fe_to_wire(&ppy));
        let out = r
            .feed(&smp::Pdu {
                code: smp::SMP_PAIRING_PUBLIC_KEY,
                payload: pk_payload,
            })
            .map_err(|_| "responder rejected the peer public key")?;
        // The confirm value Cb follows the key (§2.3.5.6.2).
        if out.len() != 2
            || out[0].code != smp::SMP_PAIRING_PUBLIC_KEY
            || out[0].payload.len() != 64
            || out[1].code != smp::SMP_PAIRING_CONFIRM
        {
            return Err("responder public key and confirm PDU shape wrong");
        }
        let our_pk = &out[0];
        let mut resp_pk_x = [0u8; 32];
        let mut resp_pk_y = [0u8; 32];
        resp_pk_x.copy_from_slice(&our_pk.payload[0..32]);
        resp_pk_y.copy_from_slice(&our_pk.payload[32..64]);
        if resp_pk_x == [0u8; 32] && resp_pk_y == [0u8; 32] {
            return Err("responder emitted a zero public key (entropy seam not live)");
        }
        if resp_pk_x != r.pub_x || resp_pk_y != r.pub_y {
            return Err("public key PDU does not carry the responder keypair");
        }
        if !peer_on_curve(&fe_from_wire(&resp_pk_x), &fe_from_wire(&resp_pk_y)) {
            return Err("responder public key is not a P-256 point");
        }
        let peer_dh = peer_dhkey_wire(peer_priv, &resp_pk_x, &resp_pk_y);
        if r.dh_key != peer_dh {
            return Err("DHKey mismatch: production ECDH disagrees with the independent peer");
        }
        if r.state != smp::ResponderState::WaitRandom {
            return Err("responder did not advance to WaitRandom");
        }
        // Cb is pinned byte-for-byte against the model — note the
        // table 2.1 orientation: the responder's key first.
        let want_cb = peer_f4(&build_sbox(), &resp_pk_x, &peer_pk_x_wire, &r.nb, 0);
        if out[1].payload != want_cb {
            return Err("Cb mismatch: production f4 disagrees with the independent peer");
        }
        if r.nb == [0u8; 16] {
            return Err("responder nonce is zero (entropy seam not live)");
        }
        Ok((r, peer_pk_x_wire, resp_pk_x))
    }

    /// Drive one full exchange against `Responder<NarfSmpCrypto>`
    /// (the production construction `route_smp` uses) with the
    /// deterministic entropy stream installed: feature exchange,
    /// public keys with the f4 confirm commitment, and the nonce
    /// exchange that derives MacKey + LTK. Returns the responder in
    /// WaitDhKeyCheck plus the wire values each fixture asserts
    /// its own phase against.
    fn run_production_exchange(
        sbox: &[u8; 256],
        initiator_io: u8,
        initiator_auth: u8,
        peer_priv: &Fe,
    ) -> Result<ExchangeOutcome, &'static str> {
        let (mut r, peer_pk_x_wire, resp_pk_x) =
            drive_to_public_key(initiator_io, initiator_auth, peer_priv)?;
        // Pairing Random (§2.3.5.6.2): the peer reveals Na, having
        // Cb; the responder answers with Nb and derives MacKey + LTK
        // via f5.
        let out = r
            .feed(&smp::Pdu {
                code: smp::SMP_PAIRING_RANDOM,
                payload: SMP_NA.to_vec(),
            })
            .map_err(|_| "responder rejected the pairing random")?;
        if out.len() != 1 || out[0].code != smp::SMP_PAIRING_RANDOM || out[0].payload.len() != 16 {
            return Err("responder did not answer Na with Nb");
        }
        let mut nb = [0u8; 16];
        nb.copy_from_slice(&out[0].payload);
        if nb != r.nb {
            return Err("pairing random PDU does not carry the responder nonce");
        }
        let peer_dh = r.dh_key;
        let mac_key = peer_f5_mac_key(sbox, &peer_dh, &SMP_NA, &nb, &SMP_IAT, &SMP_RAT);
        if r.mac_key != mac_key {
            return Err("MacKey mismatch: production f5 disagrees with the independent peer");
        }
        let want_ltk = peer_f5_ltk(sbox, &peer_dh, &SMP_NA, &nb, &SMP_IAT, &SMP_RAT);
        if r.ltk != want_ltk {
            return Err("LTK mismatch: production f5/CMAC disagrees with the independent peer");
        }
        if r.ltk == [0u8; 16] {
            return Err("derived LTK is zero");
        }
        // Numeric Comparison parks here (§2.3.5.6.2 steps 7–8):
        // the user confirms the g2 value before the DHKey Check
        // is answered. Every other method proceeds straight to
        // WaitDhKeyCheck.
        if r.method == smp::PairingMethod::NumericComparison {
            if r.state != smp::ResponderState::WaitUserConfirm {
                return Err("responder did not park at WaitUserConfirm");
            }
            if r.take_attention()
                != Some(smp::SmpAttention::UserConfirm(
                    r.numeric_comparison.unwrap_or(0),
                ))
            {
                return Err("responder did not raise the UserConfirm attention");
            }
        } else if r.state != smp::ResponderState::WaitDhKeyCheck {
            return Err("responder did not advance to WaitDhKeyCheck");
        }
        Ok(ExchangeOutcome {
            responder: r,
            peer_pk_x: peer_pk_x_wire,
            resp_pk_x,
            nb,
            mac_key,
        })
    }

    /// Complete Just-Works exchange against the production SMP
    /// crypto, byte-exact on the DHKey and the f5 LTK via the
    /// independent peer model.
    fn smoke_pump_smp_production_crypto_full_exchange() -> TestResult {
        reset_all();
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let result = run_production_exchange(
            &sbox,
            smp::IoCapability::NoInputNoOutput as u8,
            smp::AUTH_BONDING | smp::AUTH_SC,
            &[0x5A5A_5A5A_5A5A_5A5A; 4],
        )
        .and_then(|mut out| {
            let mac_key = out.mac_key;
            let nb = out.nb;
            let r = &mut out.responder;
            if r.method != smp::PairingMethod::JustWorks {
                return Err("negotiated method is not Just Works");
            }
            // Authentication stage 2 (§2.3.5.6.5): the peer's
            // DHKey Check Ea = f6(MacKey, Na, Nb, 0, IOcapA, A, B)
            // (§2.2.8 table 2.2), with IOcapA in §2.2.8 octet
            // order [AuthReq, OOB, IO capability] taken from this
            // fixture's Pairing Request.
            let iocap_a: [u8; 3] = [
                smp::AUTH_BONDING | smp::AUTH_SC,
                0,
                smp::IoCapability::NoInputNoOutput as u8,
            ];
            let ea = peer_f6(
                &sbox,
                &mac_key,
                &F6Inputs {
                    n1: &SMP_NA,
                    n2: &nb,
                    r: &[0u8; 16],
                    iocap: &iocap_a,
                    a1: &SMP_IAT,
                    a2: &SMP_RAT,
                },
            );
            let check = r
                .feed(&smp::Pdu {
                    code: smp::SMP_PAIRING_DHKEY_CHECK,
                    payload: ea.to_vec(),
                })
                .map_err(|_| "responder rejected the DHKey check")?;
            if check.len() != 1 || check[0].code != smp::SMP_PAIRING_DHKEY_CHECK {
                return Err("responder did not answer with its DHKey check");
            }
            // Eb pinned byte-for-byte: the table 2.2 responder
            // form swaps the nonce order and the address order
            // and uses IOcapB (the responder's own feature set:
            // AuthReq 0x0D, OOB 0, DisplayYesNo).
            let iocap_b: [u8; 3] = [0x0D, 0, smp::IoCapability::DisplayYesNo as u8];
            let want_eb = peer_f6(
                &sbox,
                &mac_key,
                &F6Inputs {
                    n1: &nb,
                    n2: &SMP_NA,
                    r: &[0u8; 16],
                    iocap: &iocap_b,
                    a1: &SMP_RAT,
                    a2: &SMP_IAT,
                },
            );
            if check[0].payload != want_eb {
                return Err("Eb mismatch: production f6 disagrees with the independent peer");
            }
            if r.state != smp::ResponderState::AuthComplete {
                return Err("responder does not wait for encryption");
            }
            Ok(())
        });
        test_entropy::clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(m) => TestResult::Fail(m),
        }
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_smp_production_crypto_full_exchange
    );

    /// Published sample data (Core 5.4 Vol 3 Part H Appendix D):
    /// the production f4/f5/f6 helpers and the independent peer
    /// model must both reproduce D.2 / D.3 / D.4 byte-for-byte.
    /// This pins the helpers against the specification itself,
    /// not merely against each other — including the f6 IOcap
    /// octet order (D.4's IOcap is 01 01 02 = AuthReq ‖ OOB ‖ IO
    /// capability, §2.2.8).
    fn smoke_pump_smp_spec_appendix_vectors() -> TestResult {
        reset_all();
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            return TestResult::Fail(m);
        }
        // D.2 — f4(U, V, X, Z = 0).
        let u: [u8; 32] = [
            0x20, 0xB0, 0x03, 0xD2, 0xF2, 0x97, 0xBE, 0x2C, 0x5E, 0x2C, 0x83, 0xA7, 0xE9, 0xF9,
            0xA5, 0xB9, 0xEF, 0xF4, 0x91, 0x11, 0xAC, 0xF4, 0xFD, 0xDB, 0xCC, 0x03, 0x01, 0x48,
            0x0E, 0x35, 0x9D, 0xE6,
        ];
        let v: [u8; 32] = [
            0x55, 0x18, 0x8B, 0x3D, 0x32, 0xF6, 0xBB, 0x9A, 0x90, 0x0A, 0xFC, 0xFB, 0xEE, 0xD4,
            0xE7, 0x2A, 0x59, 0xCB, 0x9A, 0xC2, 0xF1, 0x9D, 0x7C, 0xFB, 0x6B, 0x4F, 0xDD, 0x49,
            0xF4, 0x7F, 0xC5, 0xFD,
        ];
        let n1: [u8; 16] = [
            0xD5, 0xCB, 0x84, 0x54, 0xD1, 0x77, 0x73, 0x3E, 0xFF, 0xFF, 0xB2, 0xEC, 0x71, 0x2B,
            0xAE, 0xAB,
        ];
        let want_f4: [u8; 16] = [
            0xF2, 0xC9, 0x16, 0xF1, 0x07, 0xA9, 0xBD, 0x1C, 0xF1, 0xED, 0xA1, 0xBE, 0xA9, 0x74,
            0x87, 0x2D,
        ];
        if spec_f4(&sbox, &u, &v, &n1, 0) != want_f4 {
            return TestResult::Fail("peer model f4 disagrees with Appendix D.2");
        }
        if smp::f4(&NarfSmpCrypto, &u, &v, &n1, 0) != want_f4 {
            return TestResult::Fail("production f4 disagrees with Appendix D.2");
        }
        // What crosses the air is the same value, last octet first.
        if smp::confirm_value(&NarfSmpCrypto, &turned(&u), &turned(&v), &turned(&n1), 0)
            != turned(&want_f4)
        {
            return TestResult::Fail("the confirm value is not f4 in wire order");
        }
        // D.3 — f5(W = DHKey, N1, N2, A1, A2) → MacKey ‖ LTK.
        let w: [u8; 32] = [
            0xEC, 0x02, 0x34, 0xA3, 0x57, 0xC8, 0xAD, 0x05, 0x34, 0x10, 0x10, 0xA6, 0x0A, 0x39,
            0x7D, 0x9B, 0x99, 0x79, 0x6B, 0x13, 0xB4, 0xF8, 0x66, 0xF1, 0x86, 0x8D, 0x34, 0xF3,
            0x73, 0xBF, 0xA6, 0x98,
        ];
        let n2: [u8; 16] = [
            0xA6, 0xE8, 0xE7, 0xCC, 0x25, 0xA7, 0x5F, 0x6E, 0x21, 0x65, 0x83, 0xF7, 0xFF, 0x3D,
            0xC4, 0xCF,
        ];
        let a1: [u8; 7] = [0x00, 0x56, 0x12, 0x37, 0x37, 0xBF, 0xCE];
        let a2: [u8; 7] = [0x00, 0xA7, 0x13, 0x70, 0x2D, 0xCF, 0xC1];
        let want_mac_key: [u8; 16] = [
            0x29, 0x65, 0xF1, 0x76, 0xA1, 0x08, 0x4A, 0x02, 0xFD, 0x3F, 0x6A, 0x20, 0xCE, 0x63,
            0x6E, 0x20,
        ];
        let want_ltk: [u8; 16] = [
            0x69, 0x86, 0x79, 0x11, 0x69, 0xD7, 0xCD, 0x23, 0x98, 0x05, 0x22, 0xB5, 0x94, 0x75,
            0x0A, 0x38,
        ];
        let (mac_key, ltk) = smp::f5(&NarfSmpCrypto, &w, &n1, &n2, &a1, &a2);
        if mac_key != want_mac_key || ltk != want_ltk {
            return TestResult::Fail("production f5 disagrees with Appendix D.3");
        }
        let wire = smp::derive_mac_key_and_ltk(
            &NarfSmpCrypto,
            &turned(&w),
            &turned(&n1),
            &turned(&n2),
            &turned_addr(&a1),
            &turned_addr(&a2),
        );
        if wire != (turned(&want_mac_key), turned(&want_ltk)) {
            return TestResult::Fail("the MacKey and LTK are not f5 in wire order");
        }
        if spec_f5_half(&sbox, &w, 0, &n1, &n2, &a1, &a2) != want_mac_key
            || spec_f5_half(&sbox, &w, 1, &n1, &n2, &a1, &a2) != want_ltk
        {
            return TestResult::Fail("peer model f5 disagrees with Appendix D.3");
        }
        // The key pairs of the DHKey above (the P-256 sample data of Vol 2
        // Part G §7.1.2.1). A coordinate crosses the air, and the DHKey is
        // held, last octet first.
        let private_a: [u8; 32] = [
            0x3F, 0x49, 0xF6, 0xD4, 0xA3, 0xC5, 0x5F, 0x38, 0x74, 0xC9, 0xB3, 0xE3, 0xD2, 0x10,
            0x3F, 0x50, 0x4A, 0xFF, 0x60, 0x7B, 0xEB, 0x40, 0xB7, 0x99, 0x58, 0x99, 0xB8, 0xA6,
            0xCD, 0x3C, 0x1A, 0xBD,
        ];
        let public_b_x: [u8; 32] = [
            0x1E, 0xA1, 0xF0, 0xF0, 0x1F, 0xAF, 0x1D, 0x96, 0x09, 0x59, 0x22, 0x84, 0xF1, 0x9E,
            0x4C, 0x00, 0x47, 0xB5, 0x8A, 0xFD, 0x86, 0x15, 0xA6, 0x9F, 0x55, 0x90, 0x77, 0xB2,
            0x2F, 0xAA, 0xA1, 0x90,
        ];
        let public_b_y: [u8; 32] = [
            0x4C, 0x55, 0xF3, 0x3E, 0x42, 0x9D, 0xAD, 0x37, 0x73, 0x56, 0x70, 0x3A, 0x9A, 0xB8,
            0x51, 0x60, 0x47, 0x2D, 0x11, 0x30, 0xE2, 0x8E, 0x36, 0x76, 0x5F, 0x89, 0xAF, 0xF9,
            0x15, 0xB1, 0x21, 0x4A,
        ];
        if NarfSmpCrypto.p256_dh(&private_a, &turned(&public_b_x), &turned(&public_b_y))
            != Some(turned(&w))
        {
            return TestResult::Fail("production ECDH disagrees with the P-256 sample data");
        }
        // D.4 — f6(MacKey, N1, N2, R, IOcap, A1, A2).
        let r: [u8; 16] = [
            0x12, 0xA3, 0x34, 0x3B, 0xB4, 0x53, 0xBB, 0x54, 0x08, 0xDA, 0x42, 0xD2, 0x0C, 0x2D,
            0x0F, 0xC8,
        ];
        let iocap: [u8; 3] = [0x01, 0x01, 0x02];
        let want_f6: [u8; 16] = [
            0xE3, 0xC4, 0x73, 0x98, 0x9C, 0xD0, 0xE8, 0xC5, 0xD2, 0x6C, 0x0B, 0x09, 0xDA, 0x95,
            0x8F, 0x61,
        ];
        if spec_f6(
            &sbox,
            &want_mac_key,
            &F6Inputs {
                n1: &n1,
                n2: &n2,
                r: &r,
                iocap: &iocap,
                a1: &a1,
                a2: &a2,
            },
        ) != want_f6
        {
            return TestResult::Fail("peer model f6 disagrees with Appendix D.4");
        }
        if smp::f6(
            &NarfSmpCrypto,
            &want_mac_key,
            &smp::DhKeyCheckInputs {
                n1: &n1,
                n2: &n2,
                r: &r,
                iocap: &iocap,
                a1: &a1,
                a2: &a2,
            },
        ) != want_f6
        {
            return TestResult::Fail("production f6 disagrees with Appendix D.4");
        }
        let wire = smp::dhkey_check_value(
            &NarfSmpCrypto,
            &turned(&want_mac_key),
            &smp::DhKeyCheckInputs {
                n1: &turned(&n1),
                n2: &turned(&n2),
                r: &turned(&r),
                iocap: &iocap,
                a1: &turned_addr(&a1),
                a2: &turned_addr(&a2),
            },
        );
        if wire != turned(&want_f6) {
            return TestResult::Fail("the DHKey check is not f6 in wire order");
        }
        // D.5 — g2(U, V, X, Y) = AES-CMAC_X(U ‖ V ‖ Y) mod 2^32,
        // displayed mod 10^6 (§2.2.9). The D.5 inputs reuse the
        // D.2 public keys and nonces: U = initiator PKx, V =
        // responder PKx, X = Na, Y = Nb; the published g2 is
        // 0x2f9ed5ba = 798938554, so the compare value is 938554.
        if spec_g2(&sbox, &u, &v, &n1, &n2) != 0x2F9E_D5BA {
            return TestResult::Fail("peer model g2 disagrees with Appendix D.5");
        }
        if smp::g2(&NarfSmpCrypto, &u, &v, &n1, &n2) != 0x2F9E_D5BA
            || smp::numeric_comparison_value(
                &NarfSmpCrypto,
                &turned(&u),
                &turned(&v),
                &turned(&n1),
                &turned(&n2),
            ) != 938_554
        {
            return TestResult::Fail("production g2 disagrees with Appendix D.5");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_smp_spec_appendix_vectors);

    /// (initiator, peer wire X, own wire X), aliased like
    /// [`PublicKeyOutcome`].
    type InitiatorOutcome = (Initiator<NarfSmpCrypto>, [u8; 32], [u8; 32]);

    /// The production initiator, having the peer's public key: it and
    /// the two public-key X coordinates, the peer's first.
    fn initiator_at_confirm() -> Result<InitiatorOutcome, &'static str> {
        let mut i = Initiator::new(NarfSmpCrypto, SMP_IAT, SMP_RAT);
        let _ = i.start();
        let rsp = smp::PairingFeatureExchange {
            io_capability: smp::IoCapability::NoInputNoOutput as u8,
            oob_data_flag: 0,
            auth_req: smp::AUTH_BONDING | smp::AUTH_SC,
            max_encryption_key_size: 16,
            initiator_key_distribution: 0,
            responder_key_distribution: 0,
        }
        .encode(smp::SMP_PAIRING_RESPONSE);
        i.feed(&rsp)
            .map_err(|_| "initiator rejected the pairing response")?;
        let (x, y) = peer_public(&[0x5A5A_5A5A_5A5A_5A5A; 4]);
        let peer_pk_x = fe_to_wire(&x);
        let mut payload = peer_pk_x.to_vec();
        payload.extend_from_slice(&fe_to_wire(&y));
        let quiet = i
            .feed(&smp::Pdu {
                code: smp::SMP_PAIRING_PUBLIC_KEY,
                payload,
            })
            .map_err(|_| "initiator rejected the peer public key")?;
        if !quiet.is_empty() || i.state != smp::PairingState::WaitConfirm {
            return Err("initiator did not wait for Cb");
        }
        let own = i.pub_x;
        Ok((i, peer_pk_x, own))
    }

    /// The responder's nonce in the two fixtures below.
    const SMP_NB: [u8; 16] = [0xB7; 16];

    /// Give `i` a confirm value that does not commit to [`SMP_NB`]: Na
    /// still leaves, and the pairing ends when Nb is revealed.
    fn bad_confirm_ends(mut i: Initiator<NarfSmpCrypto>, cb: [u8; 16]) -> Result<(), &'static str> {
        let na = i
            .feed(&smp::Pdu {
                code: smp::SMP_PAIRING_CONFIRM,
                payload: cb.to_vec(),
            })
            .map_err(|_| "initiator failed before the Nb reveal")?;
        if na.len() != 1 || na[0].code != smp::SMP_PAIRING_RANDOM || na[0].payload != i.na {
            return Err("initiator did not answer Cb with Na");
        }
        match i.feed(&smp::Pdu {
            code: smp::SMP_PAIRING_RANDOM,
            payload: SMP_NB.to_vec(),
        }) {
            Err(PairingError::BadConfirm) => {}
            _ => return Err("a wrong Cb was not rejected with BadConfirm"),
        }
        if i.state != smp::PairingState::Failed {
            return Err("initiator not in Failed after a bad confirm");
        }
        Ok(())
    }

    /// Tampered confirm: one flipped bit in Cb must abort the
    /// exchange with BadConfirm when Nb is revealed. The
    /// commitment is verified, not merely carried — a build that
    /// accepts any confirm value fails this fixture.
    fn smoke_pump_smp_tampered_confirm_rejected() -> TestResult {
        reset_all();
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x1111_2222_3333_4444);
        let result = initiator_at_confirm().and_then(|(i, peer_pk_x, own_pk_x)| {
            let mut cb = peer_f4(&sbox, &peer_pk_x, &own_pk_x, &SMP_NB, 0);
            cb[0] ^= 0x01;
            bad_confirm_ends(i, cb)
        });
        test_entropy::clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(m) => TestResult::Fail(m),
        }
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_smp_tampered_confirm_rejected);

    /// Wrong-nonce confirm: a Cb honestly computed over a
    /// *different* nonce than the Nb the peer then reveals must
    /// fail verification — the confirm binds the exact nonce.
    fn smoke_pump_smp_wrong_nonce_confirm_rejected() -> TestResult {
        reset_all();
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x2222_3333_4444_5555);
        let result = initiator_at_confirm().and_then(|(i, peer_pk_x, own_pk_x)| {
            let cb = peer_f4(&sbox, &peer_pk_x, &own_pk_x, &SMP_NA, 0);
            bad_confirm_ends(i, cb)
        });
        test_entropy::clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(m) => TestResult::Fail(m),
        }
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_smp_wrong_nonce_confirm_rejected
    );

    /// Tampered DHKey check: one flipped bit in Ea must abort
    /// the completed stage-1 exchange with BadDhKeyCheck — the
    /// responder emits no Eb and never reaches Done.
    fn smoke_pump_smp_tampered_dhkey_check_rejected() -> TestResult {
        reset_all();
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x3333_4444_5555_6666);
        let result = run_production_exchange(
            &sbox,
            smp::IoCapability::NoInputNoOutput as u8,
            smp::AUTH_BONDING | smp::AUTH_SC,
            &[0x5A5A_5A5A_5A5A_5A5A; 4],
        )
        .and_then(|mut out| {
            let iocap_a: [u8; 3] = [
                smp::AUTH_BONDING | smp::AUTH_SC,
                0,
                smp::IoCapability::NoInputNoOutput as u8,
            ];
            let mut ea = peer_f6(
                &sbox,
                &out.mac_key,
                &F6Inputs {
                    n1: &SMP_NA,
                    n2: &out.nb,
                    r: &[0u8; 16],
                    iocap: &iocap_a,
                    a1: &SMP_IAT,
                    a2: &SMP_RAT,
                },
            );
            ea[15] ^= 0x80;
            match out.responder.feed(&smp::Pdu {
                code: smp::SMP_PAIRING_DHKEY_CHECK,
                payload: ea.to_vec(),
            }) {
                Err(PairingError::BadDhKeyCheck) => {}
                _ => return Err("tampered Ea was not rejected with BadDhKeyCheck"),
            }
            if out.responder.state != smp::ResponderState::Failed {
                return Err("responder not in Failed after a bad DHKey check");
            }
            Ok(())
        });
        test_entropy::clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(m) => TestResult::Fail(m),
        }
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_smp_tampered_dhkey_check_rejected
    );

    /// Numeric Comparison run: the responder computes the g2 value
    /// with the production CMAC during the random exchange; assert
    /// it byte-exact against the independent model.
    fn smoke_pump_smp_production_crypto_numeric_comparison() -> TestResult {
        reset_all();
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0FED_CBA9_8765_4321);
        let result = run_production_exchange(
            &sbox,
            smp::IoCapability::KeyboardDisplay as u8,
            smp::AUTH_BONDING | smp::AUTH_SC | smp::AUTH_MITM,
            &[0x3C3C_3C3C_3C3C_3C3C; 4],
        )
        .and_then(|mut out| {
            let r = &mut out.responder;
            if r.method != smp::PairingMethod::NumericComparison {
                return Err("negotiated method is not Numeric Comparison");
            }
            let want = peer_g2(&sbox, &out.peer_pk_x, &out.resp_pk_x, &SMP_NA, &out.nb);
            if r.numeric_comparison != Some(want) {
                return Err("g2 mismatch: production CMAC disagrees with the independent peer");
            }
            // The user confirms the values match: the responder
            // resumes to WaitDhKeyCheck with no PDU out, and
            // stage 2 (§2.3.5.6.5) completes exactly as Just
            // Works does.
            if r.confirm_numeric_comparison(true).is_err() {
                return Err("responder rejected the numeric comparison confirm");
            }
            if r.state != smp::ResponderState::WaitDhKeyCheck {
                return Err("responder did not resume to WaitDhKeyCheck after confirm");
            }
            let mac_key = out.mac_key;
            let nb = out.nb;
            // Ea = f6(MacKey, Na, Nb, 0, IOcapA, A, B) (§2.2.8
            // table 2.2), with IOcapA in §2.2.8 octet order
            // [AuthReq, OOB, IO capability] taken from this
            // fixture's Pairing Request (KeyboardDisplay + MITM).
            let iocap_a: [u8; 3] = [
                smp::AUTH_BONDING | smp::AUTH_SC | smp::AUTH_MITM,
                0,
                smp::IoCapability::KeyboardDisplay as u8,
            ];
            let ea = peer_f6(
                &sbox,
                &mac_key,
                &F6Inputs {
                    n1: &SMP_NA,
                    n2: &nb,
                    r: &[0u8; 16],
                    iocap: &iocap_a,
                    a1: &SMP_IAT,
                    a2: &SMP_RAT,
                },
            );
            let check = r
                .feed(&smp::Pdu {
                    code: smp::SMP_PAIRING_DHKEY_CHECK,
                    payload: ea.to_vec(),
                })
                .map_err(|_| "responder rejected the DHKey check")?;
            if check.len() != 1 || check[0].code != smp::SMP_PAIRING_DHKEY_CHECK {
                return Err("responder did not answer with its DHKey check");
            }
            let iocap_b: [u8; 3] = [0x0D, 0, smp::IoCapability::DisplayYesNo as u8];
            let want_eb = peer_f6(
                &sbox,
                &mac_key,
                &F6Inputs {
                    n1: &nb,
                    n2: &SMP_NA,
                    r: &[0u8; 16],
                    iocap: &iocap_b,
                    a1: &SMP_RAT,
                    a2: &SMP_IAT,
                },
            );
            if check[0].payload != want_eb {
                return Err("Eb mismatch: production f6 disagrees with the independent peer");
            }
            if r.state != smp::ResponderState::AuthComplete {
                return Err("responder does not wait for encryption after the confirmed exchange");
            }
            Ok(())
        });
        test_entropy::clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(m) => TestResult::Fail(m),
        }
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_smp_production_crypto_numeric_comparison
    );

    /// With the entropy source dead the adapter gives out no key and
    /// no nonce, and a responder built on it answers a Pairing Request
    /// with a failure instead of a public key.
    fn smoke_pump_smp_entropy_failure_emits_no_key_material() -> TestResult {
        reset_all();
        test_entropy::install_fail();
        let result = run_entropy_failure();
        test_entropy::clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(m) => TestResult::Fail(m),
        }
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_smp_entropy_failure_emits_no_key_material
    );

    fn run_entropy_failure() -> Result<(), &'static str> {
        let crypto = NarfSmpCrypto;
        if crypto.p256_keygen().is_some() || crypto.rand128().is_some() {
            return Err("dead entropy produced a key or a nonce");
        }
        let mut r = Responder::new(NarfSmpCrypto, SMP_IAT, SMP_RAT);
        let req = smp::PairingFeatureExchange {
            io_capability: smp::IoCapability::NoInputNoOutput as u8,
            oob_data_flag: 0,
            auth_req: smp::AUTH_BONDING | smp::AUTH_SC,
            max_encryption_key_size: 16,
            initiator_key_distribution: 0,
            responder_key_distribution: 0,
        }
        .encode(smp::SMP_PAIRING_REQUEST);
        if r.feed(&req) != Err(PairingError::NoEntropy) {
            return Err("responder went on pairing with a dead entropy source");
        }
        Ok(())
    }

    /// The production curve code takes a peer key that is on P-256 and
    /// refuses one that is not, before our own key is sent.
    fn smoke_pump_smp_off_curve_key_refused() -> TestResult {
        reset_all();
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let result = run_off_curve_key();
        test_entropy::clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(m) => TestResult::Fail(m),
        }
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_smp_off_curve_key_refused);

    fn run_off_curve_key() -> Result<(), &'static str> {
        for (flip, refused) in [(0u8, false), (1, true)] {
            let mut r = Responder::new(NarfSmpCrypto, SMP_IAT, SMP_RAT);
            let req = smp::PairingFeatureExchange {
                io_capability: smp::IoCapability::NoInputNoOutput as u8,
                oob_data_flag: 0,
                auth_req: smp::AUTH_BONDING | smp::AUTH_SC,
                max_encryption_key_size: 16,
                initiator_key_distribution: 0,
                responder_key_distribution: 0,
            }
            .encode(smp::SMP_PAIRING_REQUEST);
            if r.feed(&req).is_err() {
                return Err("responder rejected the pairing request");
            }
            let mut payload = Vec::with_capacity(64);
            payload.extend_from_slice(&fe_to_wire(&GEN_X));
            payload.extend_from_slice(&fe_to_wire(&GEN_Y));
            payload[32] ^= flip;
            let answer = r.feed(&smp::Pdu {
                code: smp::SMP_PAIRING_PUBLIC_KEY,
                payload,
            });
            if refused && answer != Err(PairingError::InvalidPublicKey) {
                return Err("a point off the curve was not refused");
            }
            if !refused && !matches!(&answer, Ok(out) if out.len() == 1) {
                return Err("a point on the curve was refused");
            }
        }
        Ok(())
    }

    fn smoke_pump_iso_raw_socket() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        crate::transport::register(fake.clone());
        script_successful_bringup(&fake);
        let outcomes = crate::controller::bring_up_all(&crate::bootstrap_bluetooth_authority());
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("ISO fixture bringup");
        }
        fake.iso_inbox
            .lock()
            .push_back(alloc::vec![1, 0x10, 2, 0, 7]);
        fake.iso_inbox
            .lock()
            .push_back(alloc::vec![1, 0x10, 2, 0, 7, 8]);
        let step = pump_once(0);
        let packet = crate::hci_sock::drain_event(0);
        reset_all();
        if step.iso_received != 1
            || step.sco_received != 0
            || step.is_idle()
            || packet != Some(alloc::vec![5, 1, 0x10, 2, 0, 7, 8])
        {
            return TestResult::Fail("ISO not delivered as one raw type-5 packet");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_iso_raw_socket);

    /// `socket_events_dropped` must accumulate across steps: four
    /// undrained steps of 64 events fill the 128-deep fan-out queue
    /// in two steps, then drop 64 per step — 128 total, held
    /// cumulatively in the published stats (not last-step-only).
    /// Kept separate from the conversation smoke because that one
    /// pins its exact step counts and drains the queue.
    fn smoke_pump_socket_event_drops_accumulate() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);

        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let peer = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        for _ in 0..4 {
            for _ in 0..64 {
                fake.enqueue_event(le_connection_complete(0x0040, peer));
            }
            if pump_once(0).events != 64 {
                reset_all();
                return TestResult::Fail("pump step did not drain its 64 events");
            }
        }
        let st = stats(0);
        let totals_ok = st.map(|s| s.events_seen) == Some(256)
            && st.map(|s| s.socket_events_dropped) == Some(128);
        let mut drained = 0usize;
        while take_socket_event(0).is_some() {
            drained += 1;
        }
        reset_all();
        if !totals_ok {
            return TestResult::Fail("socket_events_dropped did not accumulate across steps");
        }
        if drained != SOCKET_EVENT_QUEUE_CAP {
            return TestResult::Fail("socket queue did not hold exactly the cap");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_socket_event_drops_accumulate);

    /// #889 LE fixture: open → data → disconnect on a credit-based
    /// channel, against the scripted-controller harness. The test LE
    /// PSM 0x0080 is an arbitrary fixture value, not an assigned
    /// SPSM — the registry is value-agnostic and both sides are
    /// fixtures.
    fn smoke_pump_le_coc_open_data_disconnect() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0040;
        fake.enqueue_event(le_connection_complete(
            handle,
            [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
        ));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("LE connection not tracked");
        }
        register_le_psm(0, 0x0080);

        // Open: COC Request (id 0x07, PSM 0x0080, peer CID 0x0041,
        // MTU 1024, MPS 256, 8 initial credits).
        let open =
            l2cap::build_le_credit_based_connection_request(0x07, 0x0080, 0x0041, 1024, 256, 8);
        let mut payload = Vec::new();
        open.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_LE_SIGNALLING, payload)));
        let _ = pump_once(0);
        // Exact response bytes: code 0x15, id 0x07, len 12, Dest
        // 0x0041 (peer CID), Source 0x0040 (first LE alloc), result
        // 0, MTU 1024, MPS 256, credits 16.
        let expected_rsp: Vec<u8> = alloc::vec![
            0x15, 0x07, 0x0C, 0x00, 0x41, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01,
            0x10, 0x00,
        ];
        let frames = fake.sent_acl_frames();
        let rsp_ok = frames
            .iter()
            .any(|(_, f)| f.cid == CID_LE_SIGNALLING && f.payload == expected_rsp);
        if !rsp_ok {
            reset_all();
            return TestResult::Fail("LE COC open response bytes mismatch");
        }

        // Data: single-K-frame SDU "hi" on our local CID 0x0040.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, alloc::vec![0x02, 0x00, b'h', b'i']),
        ));
        let _ = pump_once(0);
        if drain_channel_rx(0, handle, 0x0040) != Some(alloc::vec![alloc::vec![b'h', b'i']]) {
            reset_all();
            return TestResult::Fail("LE COC SDU not staged");
        }
        // Spend the grant down to the top-up threshold: 11 more
        // single-K-frame SDUs (12 spent of 16 -> 4 left -> top-up).
        for _ in 0..11 {
            fake.enqueue_acl(acl_packet(
                handle,
                &BFrame::new(0x0040, alloc::vec![0x01, 0x00, b'x']),
            ));
        }
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let credit_ok = frames.iter().any(|(_, f)| {
            f.cid == CID_LE_SIGNALLING
                && is_signal(&f.payload, 0x16, &[0x04, 0x00, 0x40, 0x00, 0x0C, 0x00])
        });
        if !credit_ok {
            reset_all();
            return TestResult::Fail("LE COC top-up Flow Control Credit missing");
        }
        if drain_channel_rx(0, handle, 0x0040).map(|v| v.len()) != Some(11) {
            reset_all();
            return TestResult::Fail("LE COC staged SDU count mismatch");
        }

        // Disconnect: request on LE signalling, Dest = our CID.
        let disc = l2cap::build_disconnection_request(0x09, 0x0040, 0x0041);
        let mut payload = Vec::new();
        disc.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_LE_SIGNALLING, payload)));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let disc_ok = frames.iter().any(|(_, f)| {
            f.cid == CID_LE_SIGNALLING
                && f.payload == alloc::vec![0x07, 0x09, 0x04, 0x00, 0x40, 0x00, 0x41, 0x00]
        });
        if !disc_ok {
            reset_all();
            return TestResult::Fail("LE COC disconnection response missing");
        }
        if drain_channel_rx(0, handle, 0x0040).is_some() {
            reset_all();
            return TestResult::Fail("LE COC channel survived disconnect");
        }
        // Data on the freed CID is dropped and counted.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, alloc::vec![0x01, 0x00, b'z']),
        ));
        let _ = pump_once(0);
        let dropped = stats(0).map(|s| s.frames_dropped_unrouted_cid) == Some(1);
        reset_all();
        if !dropped {
            return TestResult::Fail("data on freed CID not counted as dropped");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_le_coc_open_data_disconnect);

    /// #814: the AF_BLUETOOTH socket path over a scripted LE CoC
    /// conversation — register → peer open → accept-claim → recv →
    /// send → disconnect, all through the top-level pump API the
    /// socket layer calls via the filesystem broker.
    fn smoke_pump_bt_socket_le_coc_path() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0040;
        let peer = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        fake.enqueue_event(le_connection_complete(handle, peer));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("LE connection not tracked");
        }
        // Register: first call wins, second reports InUse.
        if register_psm(0, 0x0080, true) != BtRegisterStatus::Registered {
            reset_all();
            return TestResult::Fail("LE PSM registration should succeed");
        }
        if register_psm(0, 0x0080, true) != BtRegisterStatus::InUse {
            reset_all();
            return TestResult::Fail("second LE PSM registration should report InUse");
        }
        if pending_channel(0, 0x0080, true) {
            reset_all();
            return TestResult::Fail("no channel should be pending before the peer opens");
        }
        // Peer opens the CoC (id 0x07, PSM 0x0080, peer CID 0x0041,
        // MTU 1024, MPS 256, 8 initial credits).
        let open =
            l2cap::build_le_credit_based_connection_request(0x07, 0x0080, 0x0041, 1024, 256, 8);
        let mut payload = Vec::new();
        open.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_LE_SIGNALLING, payload)));
        let _ = pump_once(0);
        if !pending_channel(0, 0x0080, true) {
            reset_all();
            return TestResult::Fail("opened channel should be pending for accept");
        }
        let claimed = match take_pending_channel(0, 0x0080, true) {
            Some(c) => c,
            None => {
                reset_all();
                return TestResult::Fail("accept-claim should return the opened channel");
            }
        };
        if claimed.0 != handle || claimed.1 != 0x0040 || claimed.2 != 0x0041 {
            reset_all();
            return TestResult::Fail("claimed channel handle/CID mismatch");
        }
        if claimed.3[1..7] != peer {
            reset_all();
            return TestResult::Fail("claimed channel peer address mismatch");
        }
        // A claim is single-use: the same channel never accepts twice.
        if take_pending_channel(0, 0x0080, true).is_some() || pending_channel(0, 0x0080, true) {
            reset_all();
            return TestResult::Fail("claimed channel must not be pending again");
        }
        // Peer data: single-K-frame SDU "hi" on our local CID.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, alloc::vec![0x02, 0x00, b'h', b'i']),
        ));
        let _ = pump_once(0);
        if !channel_rx_pending(0, handle, 0x0040) {
            reset_all();
            return TestResult::Fail("staged SDU should read pending");
        }
        if drain_channel_rx(0, handle, 0x0040) != Some(alloc::vec![alloc::vec![b'h', b'i']]) {
            reset_all();
            return TestResult::Fail("LE COC SDU not staged for the socket");
        }
        if channel_rx_pending(0, handle, 0x0040) {
            reset_all();
            return TestResult::Fail("drained channel should not read pending");
        }
        // Socket send: one K-frame ("pong" + length prefix) on the
        // peer CID 0x0041, credits deducted (8 granted - 1 spent).
        match send_channel(0, handle, 0x0040, b"pong") {
            Ok(4) => {}
            _ => {
                reset_all();
                return TestResult::Fail("LE COC send should report 4 bytes");
            }
        }
        let frames = fake.sent_acl_frames();
        let send_ok = frames.iter().any(|(h, f)| {
            *h == handle
                && f.cid == 0x0041
                && f.payload == alloc::vec![0x04, 0x00, b'p', b'o', b'n', b'g']
        });
        if !send_ok {
            reset_all();
            return TestResult::Fail("LE COC send K-frame missing from the wire");
        }
        // Socket close: Disconnection Request on LE signalling, then
        // the channel is gone for good.
        if !disconnect_channel(0, handle, 0x0040) {
            reset_all();
            return TestResult::Fail("disconnect should tear the channel down");
        }
        let frames = fake.sent_acl_frames();
        let disc_ok = frames.iter().any(|(_, f)| {
            f.cid == CID_LE_SIGNALLING
                && is_signal(&f.payload, 0x06, &[0x04, 0x00, 0x41, 0x00, 0x40, 0x00])
        });
        if !disc_ok {
            reset_all();
            return TestResult::Fail("disconnect request missing from the wire");
        }
        if drain_channel_rx(0, handle, 0x0040).is_some()
            || channel_rx_pending(0, handle, 0x0040)
            || send_channel(0, handle, 0x0040, b"x").is_ok()
        {
            reset_all();
            return TestResult::Fail("disconnected channel must be gone");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bt_socket_le_coc_path);

    /// #1532: outbound LE CoC connect — HCI create, CoC Request,
    /// peer response, data round-trip, disconnect — against the
    /// scripted-controller harness. Fixture PSM 0x0080 is an
    /// arbitrary value, not an assigned SPSM.
    fn smoke_pump_bt_connect_le_coc() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0040;
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut peer = [0u8; 7];
        peer[0] = 1; // LE public
        peer[1..7].copy_from_slice(&peer6);
        // Start: LE_Create_Connection goes out, open is pending.
        if connect(0, peer, 0x0080, true, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("first connect should report Pending");
        }
        if !fake.sent_opcodes().contains(&op::HCI_LE_CREATE_CONNECTION) {
            reset_all();
            return TestResult::Fail("LE_Create_Connection not issued");
        }
        // Command Status (accepted) + LE Connection Complete
        // (central role).
        fake.enqueue_event(cs(op::HCI_LE_CREATE_CONNECTION, 0x00));
        fake.enqueue_event(le_connection_complete_central(handle, peer6));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("LE connection not tracked");
        }
        // Exact CoC Request bytes: code 0x14, id 0x01, len 10, PSM
        // 0x0080, source CID 0x0040 (first LE alloc), MTU 1024,
        // MPS 256, 16 initial credits.
        let expected_req: Vec<u8> = alloc::vec![
            0x14, 0x01, 0x0A, 0x00, 0x80, 0x00, 0x40, 0x00, 0x00, 0x04, 0x00, 0x01, 0x10, 0x00,
        ];
        let frames = fake.sent_acl_frames();
        let req_ok = frames
            .iter()
            .any(|(_, f)| f.cid == CID_LE_SIGNALLING && f.payload == expected_req);
        if !req_ok {
            reset_all();
            return TestResult::Fail("LE CoC request bytes mismatch");
        }
        // Still pending until the peer answers.
        if connect(0, peer, 0x0080, true, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("connect should stay Pending before the response");
        }
        // Peer answers: success, peer CID 0x0041, MTU 1024, MPS
        // 256, 8 credits. Per §4.23 the response carries DCID =
        // the responder's CID (0x0041) first, SCID = our CID
        // (0x0040) second.
        let rsp =
            l2cap::build_le_credit_based_connection_response(0x01, 0x0041, 0x0040, 0, 1024, 256, 8);
        let mut payload = Vec::new();
        rsp.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_LE_SIGNALLING, payload)));
        let _ = pump_once(0);
        if !connect_ready(0, peer, 0x0080, true, false) {
            reset_all();
            return TestResult::Fail("completed open should read ready");
        }
        match connect(0, peer, 0x0080, true, false) {
            BtConnectStatus::Open((h, local, peer_cid, addr)) => {
                if h != handle || local != 0x0040 || peer_cid != 0x0041 || addr != peer {
                    reset_all();
                    return TestResult::Fail("opened channel handle/CID/peer mismatch");
                }
            }
            _ => {
                reset_all();
                return TestResult::Fail("connect should report Open after the response");
            }
        }
        // The open is consumed: the readiness peek clears.
        if connect_ready(0, peer, 0x0080, true, false) {
            reset_all();
            return TestResult::Fail("taken open must not read ready again");
        }
        // Socket send: one K-frame ("pong" + length prefix) on the
        // peer CID 0x0041, credits deducted (8 granted - 1 spent).
        match send_channel(0, handle, 0x0040, b"pong") {
            Ok(4) => {}
            _ => {
                reset_all();
                return TestResult::Fail("LE COC send should report 4 bytes");
            }
        }
        let frames = fake.sent_acl_frames();
        let send_ok = frames.iter().any(|(h, f)| {
            *h == handle
                && f.cid == 0x0041
                && f.payload == alloc::vec![0x04, 0x00, b'p', b'o', b'n', b'g']
        });
        if !send_ok {
            reset_all();
            return TestResult::Fail("LE COC send K-frame missing from the wire");
        }
        // Peer data: single-K-frame SDU "hi" on our local CID.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, alloc::vec![0x02, 0x00, b'h', b'i']),
        ));
        let _ = pump_once(0);
        if drain_channel_rx(0, handle, 0x0040) != Some(alloc::vec![alloc::vec![b'h', b'i']]) {
            reset_all();
            return TestResult::Fail("LE COC SDU not staged for the socket");
        }
        // Socket close: Disconnection Request on LE signalling,
        // then the channel is gone for good.
        if !disconnect_channel(0, handle, 0x0040) {
            reset_all();
            return TestResult::Fail("disconnect should tear the channel down");
        }
        let frames = fake.sent_acl_frames();
        let disc_ok = frames.iter().any(|(_, f)| {
            f.cid == CID_LE_SIGNALLING
                && is_signal(&f.payload, 0x06, &[0x04, 0x00, 0x41, 0x00, 0x40, 0x00])
        });
        if !disc_ok {
            reset_all();
            return TestResult::Fail("disconnect request missing from the wire");
        }
        if drain_channel_rx(0, handle, 0x0040).is_some() {
            reset_all();
            return TestResult::Fail("disconnected channel must be gone");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bt_connect_le_coc);

    /// #1532: outbound LE CoC connect against a link that already
    /// exists (peripheral-role ACL) — no HCI create is issued and
    /// the CoC Request goes out on the first call.
    fn smoke_pump_bt_connect_le_coc_existing_acl() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0040;
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut peer = [0u8; 7];
        peer[0] = 1;
        peer[1..7].copy_from_slice(&peer6);
        // Peripheral-role link already up (peer connected to us).
        fake.enqueue_event(le_connection_complete(handle, peer6));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("LE connection not tracked");
        }
        if connect(0, peer, 0x0080, true, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("connect on a live ACL should report Pending");
        }
        // No HCI create: the link already exists.
        if fake.sent_opcodes().contains(&op::HCI_LE_CREATE_CONNECTION) {
            reset_all();
            return TestResult::Fail("connect on a live ACL must not create a link");
        }
        // The CoC Request went out synchronously with the call
        // (queue_frame + the pump's own flush in send paths is not
        // involved — check via a pump step's flush).
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let req_ok = frames
            .iter()
            .any(|(_, f)| f.cid == CID_LE_SIGNALLING && f.payload.first() == Some(&0x14));
        if !req_ok {
            reset_all();
            return TestResult::Fail("CoC Request missing on a live ACL");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bt_connect_le_coc_existing_acl);

    /// #1532: outbound LE CoC refusal + link failure. A peer
    /// refusal carries its §4.23 result code; a failed HCI link
    /// reports Failed.
    fn smoke_pump_bt_connect_le_coc_refused_and_failed() -> TestResult {
        // Refusal: peer answers PSM-not-supported (0x0002).
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0040;
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut peer = [0u8; 7];
        peer[0] = 1;
        peer[1..7].copy_from_slice(&peer6);
        if connect(0, peer, 0x0080, true, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("first connect should report Pending");
        }
        fake.enqueue_event(cs(op::HCI_LE_CREATE_CONNECTION, 0x00));
        fake.enqueue_event(le_connection_complete_central(handle, peer6));
        let _ = pump_once(0);
        let rsp = l2cap::build_le_credit_based_connection_response(
            0x01,
            0,
            0x0040,
            l2cap::LE_COC_RESULT_PSM_NOT_SUPPORTED,
            0,
            0,
            0,
        );
        let mut payload = Vec::new();
        rsp.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_LE_SIGNALLING, payload)));
        let _ = pump_once(0);
        if !connect_ready(0, peer, 0x0080, true, false) {
            reset_all();
            return TestResult::Fail("a refused connect should be ready to report");
        }
        if connect(0, peer, 0x0080, true, false)
            != BtConnectStatus::Refused(l2cap::LE_COC_RESULT_PSM_NOT_SUPPORTED)
        {
            reset_all();
            return TestResult::Fail("refused CoC should report Refused(0x0002)");
        }
        // Link failure: the create completes with status 0x3C
        // (Connection Failed to be Established).
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        if connect(0, peer, 0x0080, true, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("first connect should report Pending");
        }
        fake.enqueue_event(cs(op::HCI_LE_CREATE_CONNECTION, 0x00));
        let mut params = alloc::vec![0x01, 0x3C];
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(0x00); // role: Central
        params.push(0x00); // peer address type: public
        params.extend_from_slice(&peer6);
        params.extend_from_slice(&0x0028u16.to_le_bytes());
        params.extend_from_slice(&0u16.to_le_bytes());
        params.extend_from_slice(&0x01F4u16.to_le_bytes());
        params.push(0x00);
        fake.enqueue_event(Event {
            code: EventCode::LeMeta as u8,
            params,
        });
        let _ = pump_once(0);
        if !connect_ready(0, peer, 0x0080, true, false) {
            reset_all();
            return TestResult::Fail("a failed connect should be ready to report");
        }
        if connect(0, peer, 0x0080, true, false) != BtConnectStatus::Failed {
            reset_all();
            return TestResult::Fail("failed LE link should report Failed");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_bt_connect_le_coc_refused_and_failed
    );

    /// #1532: cancelling an in-flight LE connect drops the record
    /// — the link still comes up, but no CoC Request is ever sent
    /// on it.
    fn smoke_pump_bt_connect_cancel() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0040;
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut peer = [0u8; 7];
        peer[0] = 1;
        peer[1..7].copy_from_slice(&peer6);
        if connect(0, peer, 0x0080, true, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("first connect should report Pending");
        }
        if !cancel_connect(0, peer, 0x0080, true, false) {
            reset_all();
            return TestResult::Fail("cancel should drop the in-flight open");
        }
        if cancel_connect(0, peer, 0x0080, true, false) {
            reset_all();
            return TestResult::Fail("second cancel should find nothing in flight");
        }
        fake.enqueue_event(cs(op::HCI_LE_CREATE_CONNECTION, 0x00));
        fake.enqueue_event(le_connection_complete_central(handle, peer6));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("LE connection not tracked");
        }
        let frames = fake.sent_acl_frames();
        if frames.iter().any(|(_, f)| f.cid == CID_LE_SIGNALLING) {
            reset_all();
            return TestResult::Fail("cancelled connect must send no CoC Request");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bt_connect_cancel);

    /// #1532: outbound BR/EDR connect — inquiry, page, Connection
    /// Request (with a pending-then-success response), Configure
    /// Request/Response, data round-trip, disconnect — against the
    /// scripted-controller harness. Fixture PSM 0x1001 is an
    /// arbitrary dynamic PSM (odd, >= 0x1001).
    fn smoke_pump_bt_connect_bredr() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0040;
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut peer = [0u8; 7];
        peer[0] = 0; // BR/EDR public
        peer[1..7].copy_from_slice(&peer6);
        // Discover the peer: GIAC inquiry, one result, complete.
        if classic_start_inquiry(0, [0x33, 0x8B, 0x9E], 8, 0).is_err() {
            reset_all();
            return TestResult::Fail("inquiry start failed");
        }
        fake.enqueue_event(inquiry_result_event(peer6, 1, [0x04, 0x0C, 0x02], 0x1234));
        let _ = pump_once(0);
        fake.enqueue_event(inquiry_complete_event(0));
        let _ = pump_once(0);
        // Start: HCI_Create_Connection goes out, open is pending.
        if connect(0, peer, 0x1001, false, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("first connect should report Pending");
        }
        if !fake.sent_opcodes().contains(&op::HCI_CREATE_CONNECTION) {
            reset_all();
            return TestResult::Fail("HCI_Create_Connection not issued");
        }
        fake.enqueue_event(cs(op::HCI_CREATE_CONNECTION, 0x00));
        fake.enqueue_event(classic_connection_complete(handle, peer6));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("BR/EDR connection not tracked");
        }
        // Exact Connection Request bytes: code 0x02, id 0x01, len
        // 4, PSM 0x1001, source CID 0x0040 (first BR/EDR alloc).
        let expected_req: Vec<u8> = alloc::vec![0x02, 0x01, 0x04, 0x00, 0x01, 0x10, 0x40, 0x00];
        let frames = fake.sent_acl_frames();
        let req_ok = frames
            .iter()
            .any(|(_, f)| f.cid == CID_SIGNALLING && f.payload == expected_req);
        if !req_ok {
            reset_all();
            return TestResult::Fail("BR/EDR Connection Request bytes mismatch");
        }
        // Peer answers pending first (§4.3 result 1): still
        // pending, no Configure Request yet. DCID is the
        // responder's CID (0x0041), SCID ours (0x0040).
        let pending =
            l2cap::build_connection_response(0x01, 0x0041, 0x0040, l2cap::CONN_RESULT_PENDING, 0);
        let mut payload = Vec::new();
        pending.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        if connect(0, peer, 0x1001, false, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("pending response should keep the open Pending");
        }
        let frames = fake.sent_acl_frames();
        if frames
            .iter()
            .any(|(_, f)| f.cid == CID_SIGNALLING && f.payload.first() == Some(&0x04))
        {
            reset_all();
            return TestResult::Fail("Configure Request must wait for the final response");
        }
        // Final response: success, peer CID 0x0041 (DCID first,
        // our SCID second — §4.3).
        let rsp = l2cap::build_connection_response(
            0x01,
            0x0041,
            0x0040,
            l2cap::CONN_RESULT_SUCCESS,
            l2cap::CONN_STATUS_NO_INFORMATION,
        );
        let mut payload = Vec::new();
        rsp.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        // Exact Configure Request bytes: code 0x04, id 0x02, len
        // 8, dest CID 0x0041, flags 0, MTU option 1691 (0x069B).
        let expected_cfg: Vec<u8> =
            alloc::vec![0x04, 0x02, 0x08, 0x00, 0x41, 0x00, 0x00, 0x00, 0x01, 0x02, 0x9B, 0x06];
        let frames = fake.sent_acl_frames();
        let cfg_ok = frames
            .iter()
            .any(|(_, f)| f.cid == CID_SIGNALLING && f.payload == expected_cfg);
        if !cfg_ok {
            reset_all();
            return TestResult::Fail("Configure Request bytes mismatch");
        }
        // Still pending until the peer accepts the configuration.
        if connect(0, peer, 0x1001, false, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("connect should stay Pending before Configure Response");
        }
        // Peer accepts: Source CID is the requester's (ours,
        // 0x0040), flags 0, result 0.
        let cfg_rsp = l2cap::SignallingCommand {
            code: l2cap::SignallingCode::ConfigureResponse as u8,
            identifier: 0x02,
            data: alloc::vec![0x40, 0x00, 0x00, 0x00, 0x00, 0x00],
        };
        let mut payload = Vec::new();
        cfg_rsp.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        // Half configured is not open (§6.1.1): the peer's own
        // request is still outstanding.
        if connect(0, peer, 0x1001, false, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("connect should stay Pending until the peer configures");
        }
        // Peer's request: dest = our CID, MTU 100. Answer: Source =
        // the peer's CID 0x0041, success.
        let peer_cfg =
            l2cap::build_configure_request(0x09, 0x0040, false, &l2cap::config_option_mtu(100));
        let mut payload = Vec::new();
        peer_cfg.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        let expected_rsp: Vec<u8> =
            alloc::vec![0x05, 0x09, 0x06, 0x00, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00];
        let rsp_ok = fake
            .sent_acl_frames()
            .iter()
            .any(|(_, f)| f.cid == CID_SIGNALLING && f.payload == expected_rsp);
        if !rsp_ok {
            reset_all();
            return TestResult::Fail("Configure Response to the peer bytes mismatch");
        }
        match connect(0, peer, 0x1001, false, false) {
            BtConnectStatus::Open((h, local, peer_cid, addr)) => {
                if h != handle || local != 0x0040 || peer_cid != 0x0041 || addr != peer {
                    reset_all();
                    return TestResult::Fail("opened channel handle/CID/peer mismatch");
                }
            }
            _ => {
                reset_all();
                return TestResult::Fail("connect should report Open once both sides configured");
            }
        }
        // The peer's MTU (100) bounds one SDU.
        if send_channel(0, handle, 0x0040, &[0u8; 101]) != Err(BtSendError::TooBig) {
            reset_all();
            return TestResult::Fail("an SDU over the peer's MTU should be TooBig");
        }
        // Data round-trip on the generic channel.
        match send_channel(0, handle, 0x0040, b"ping") {
            Ok(4) => {}
            _ => {
                reset_all();
                return TestResult::Fail("BR/EDR send should report 4 bytes");
            }
        }
        let frames = fake.sent_acl_frames();
        let send_ok = frames.iter().any(|(h, f)| {
            *h == handle && f.cid == 0x0041 && f.payload == alloc::vec![b'p', b'i', b'n', b'g']
        });
        if !send_ok {
            reset_all();
            return TestResult::Fail("BR/EDR send B-frame missing from the wire");
        }
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, alloc::vec![b'p', b'o', b'n', b'g']),
        ));
        let _ = pump_once(0);
        if drain_channel_rx(0, handle, 0x0040)
            != Some(alloc::vec![alloc::vec![b'p', b'o', b'n', b'g']])
        {
            reset_all();
            return TestResult::Fail("BR/EDR SDU not staged for the socket");
        }
        // Socket close: Disconnection Request on signalling, then
        // the channel is gone for good.
        if !disconnect_channel(0, handle, 0x0040) {
            reset_all();
            return TestResult::Fail("disconnect should tear the channel down");
        }
        let frames = fake.sent_acl_frames();
        let disc_ok = frames.iter().any(|(_, f)| {
            f.cid == CID_SIGNALLING
                && is_signal(&f.payload, 0x06, &[0x04, 0x00, 0x41, 0x00, 0x40, 0x00])
        });
        if !disc_ok {
            reset_all();
            return TestResult::Fail("disconnect request missing from the wire");
        }
        if drain_channel_rx(0, handle, 0x0040).is_some() {
            reset_all();
            return TestResult::Fail("disconnected channel must be gone");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bt_connect_bredr);

    /// #1532: outbound BR/EDR refusal — the peer refuses the PSM
    /// and the open reports its §4.3 result code.
    fn smoke_pump_bt_connect_bredr_refused() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0040;
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut peer = [0u8; 7];
        peer[0] = 0;
        peer[1..7].copy_from_slice(&peer6);
        // Live ACL (peripheral-role link) so no paging is needed.
        fake.enqueue_event(classic_connection_complete(handle, peer6));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("BR/EDR connection not tracked");
        }
        if connect(0, peer, 0x1001, false, false) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("connect on a live ACL should report Pending");
        }
        let rsp = l2cap::build_connection_response(
            0x01,
            0,
            0x0040,
            l2cap::CONN_RESULT_REFUSED_PSM_NOT_SUPPORTED,
            l2cap::CONN_STATUS_NO_INFORMATION,
        );
        let mut payload = Vec::new();
        rsp.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        if connect(0, peer, 0x1001, false, false)
            != BtConnectStatus::Refused(l2cap::CONN_RESULT_REFUSED_PSM_NOT_SUPPORTED)
        {
            reset_all();
            return TestResult::Fail("refused BR/EDR open should report Refused(0x0002)");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bt_connect_bredr_refused);

    /// #1532: outbound RFCOMM connect — page, mux open, SABM on
    /// DLCI 0, SABM on the target DLCI, data round-trip with
    /// initiator C/R=1, DISC — against the scripted-controller
    /// harness. Fixture server channel 5 → DLCI 11 (2*5+1).
    fn smoke_pump_bt_connect_rfcomm() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0040;
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut peer = [0u8; 7];
        peer[0] = 0; // BR/EDR public
        peer[1..7].copy_from_slice(&peer6);
        // Discover the peer first (paging needs inquiry data).
        if classic_start_inquiry(0, [0x33, 0x8B, 0x9E], 8, 0).is_err() {
            reset_all();
            return TestResult::Fail("inquiry start failed");
        }
        fake.enqueue_event(inquiry_result_event(peer6, 1, [0x04, 0x0C, 0x02], 0x1234));
        let _ = pump_once(0);
        fake.enqueue_event(inquiry_complete_event(0));
        let _ = pump_once(0);
        if connect(0, peer, 5, false, true) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("first connect should report Pending");
        }
        fake.enqueue_event(cs(op::HCI_CREATE_CONNECTION, 0x00));
        fake.enqueue_event(classic_connection_complete(handle, peer6));
        let _ = pump_once(0);
        // Exact mux Connection Request bytes: code 0x02, id 0x01,
        // len 4, PSM 0x0003 (RFCOMM), source CID 0x0040.
        let expected_req: Vec<u8> = alloc::vec![0x02, 0x01, 0x04, 0x00, 0x03, 0x00, 0x40, 0x00];
        let frames = fake.sent_acl_frames();
        let req_ok = frames
            .iter()
            .any(|(_, f)| f.cid == CID_SIGNALLING && f.payload == expected_req);
        if !req_ok {
            reset_all();
            return TestResult::Fail("RFCOMM mux Connection Request bytes mismatch");
        }
        // Peer accepts the mux (DCID = peer's 0x0041, SCID =
        // ours 0x0040 — §4.3).
        let rsp = l2cap::build_connection_response(
            0x01,
            0x0041,
            0x0040,
            l2cap::CONN_RESULT_SUCCESS,
            l2cap::CONN_STATUS_NO_INFORMATION,
        );
        let mut payload = Vec::new();
        rsp.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        // The mux channel configures before any RFCOMM frame: no
        // SABM while configuration is outstanding.
        let early_sabm = fake.sent_acl_frames().iter().any(|(_, f)| f.cid == 0x0041);
        if early_sabm {
            reset_all();
            return TestResult::Fail("SABM must wait until the mux channel is configured");
        }
        if !peer_configure_bredr(&fake, handle, 0x0040, 0x0041, 1691) {
            reset_all();
            return TestResult::Fail("mux channel Configure Request missing");
        }
        // SABM on DLCI 0, initiator C/R=1, on the peer CID.
        let frames = fake.sent_acl_frames();
        let sabm0_ok = frames.iter().any(|(_, f)| {
            f.cid == 0x0041
                && crate::rfcomm::Frame::decode(&f.payload)
                    .map(|(fr, _)| {
                        fr.dlci == 0 && fr.frame_type == crate::rfcomm::FRAME_SABM && fr.cr
                    })
                    .unwrap_or(false)
        });
        if !sabm0_ok {
            reset_all();
            return TestResult::Fail("mux SABM(DLCI 0, C/R=1) missing from the wire");
        }
        if connect(0, peer, 5, false, true) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("connect should stay Pending before the mux UA");
        }
        // Peer answers the mux SABM with UA.
        let ua0 = crate::rfcomm::Frame::ua(0, false);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, ua0.encode())));
        let _ = pump_once(0);
        // SABM on DLCI 11 (2*5+1), initiator C/R=1.
        let frames = fake.sent_acl_frames();
        let sabm_ok = frames.iter().any(|(_, f)| {
            f.cid == 0x0041
                && crate::rfcomm::Frame::decode(&f.payload)
                    .map(|(fr, _)| {
                        fr.dlci == 11 && fr.frame_type == crate::rfcomm::FRAME_SABM && fr.cr
                    })
                    .unwrap_or(false)
        });
        if !sabm_ok {
            reset_all();
            return TestResult::Fail("DLC SABM(DLCI 11, C/R=1) missing from the wire");
        }
        // Peer answers the DLC SABM with UA: the DLC is open.
        let ua = crate::rfcomm::Frame::ua(11, false);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, ua.encode())));
        let _ = pump_once(0);
        if !connect_ready(0, peer, 5, false, true) {
            reset_all();
            return TestResult::Fail("completed RFCOMM open should read ready");
        }
        match connect(0, peer, 5, false, true) {
            BtConnectStatus::OpenRfcomm((h, local, peer_cid, dlci, addr)) => {
                if h != handle
                    || local != 0x0040
                    || peer_cid != 0x0041
                    || dlci != 11
                    || addr != peer
                {
                    reset_all();
                    return TestResult::Fail("opened DLC handle/CID/DLCI/peer mismatch");
                }
            }
            _ => {
                reset_all();
                return TestResult::Fail("connect should report OpenRfcomm after the DLC UA");
            }
        }
        // Data: our UIH carries C/R=1 (initiator).
        match send_rfcomm(0, handle, 0x0040, 11, b"hi") {
            Ok(2) => {}
            _ => {
                reset_all();
                return TestResult::Fail("RFCOMM send should report 2 bytes");
            }
        }
        let frames = fake.sent_acl_frames();
        let uih_ok = frames.iter().any(|(_, f)| {
            f.cid == 0x0041
                && crate::rfcomm::Frame::decode(&f.payload)
                    .map(|(fr, _)| {
                        fr.dlci == 11
                            && fr.frame_type == crate::rfcomm::FRAME_UIH
                            && fr.cr
                            && fr.info == alloc::vec![b'h', b'i']
                    })
                    .unwrap_or(false)
        });
        if !uih_ok {
            reset_all();
            return TestResult::Fail("RFCOMM UIH(DLCI 11, C/R=1, 'hi') missing");
        }
        // Peer data stages on the DLC.
        let peer_uih = crate::rfcomm::Frame::uih(11, false, alloc::vec![b'y', b'o']);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, peer_uih.encode())));
        let _ = pump_once(0);
        if drain_rfcomm_rx(0, handle, 0x0040, 11) != Some(alloc::vec![alloc::vec![b'y', b'o']]) {
            reset_all();
            return TestResult::Fail("RFCOMM payload not staged for the socket");
        }
        // Socket close: DISC on DLCI 11 with C/R=1 (initiator).
        if !close_rfcomm_dlc(0, handle, 0x0040, 11) {
            reset_all();
            return TestResult::Fail("RFCOMM close should succeed");
        }
        let frames = fake.sent_acl_frames();
        let disc_ok = frames.iter().any(|(_, f)| {
            f.cid == 0x0041
                && crate::rfcomm::Frame::decode(&f.payload)
                    .map(|(fr, _)| {
                        fr.dlci == 11 && fr.frame_type == crate::rfcomm::FRAME_DISC && fr.cr
                    })
                    .unwrap_or(false)
        });
        if !disc_ok {
            reset_all();
            return TestResult::Fail("RFCOMM DISC(DLCI 11, C/R=1) missing");
        }
        if drain_rfcomm_rx(0, handle, 0x0040, 11) != Some(alloc::vec![]) {
            reset_all();
            return TestResult::Fail("closed DLC must drain empty");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bt_connect_rfcomm);

    /// #1532: outbound RFCOMM refusal — the peer answers DM to the
    /// mux SABM and the open reports Failed.
    fn smoke_pump_bt_connect_rfcomm_dm() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0040;
        let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let mut peer = [0u8; 7];
        peer[0] = 0;
        peer[1..7].copy_from_slice(&peer6);
        // Live ACL so no paging is needed.
        fake.enqueue_event(classic_connection_complete(handle, peer6));
        let _ = pump_once(0);
        if connect(0, peer, 5, false, true) != BtConnectStatus::Pending {
            reset_all();
            return TestResult::Fail("connect on a live ACL should report Pending");
        }
        // DCID = the peer's 0x0041, SCID = ours 0x0040 (§4.3).
        let rsp = l2cap::build_connection_response(
            0x01,
            0x0041,
            0x0040,
            l2cap::CONN_RESULT_SUCCESS,
            l2cap::CONN_STATUS_NO_INFORMATION,
        );
        let mut payload = Vec::new();
        rsp.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        if !peer_configure_bredr(&fake, handle, 0x0040, 0x0041, 1691) {
            reset_all();
            return TestResult::Fail("mux channel Configure Request missing");
        }
        let sabm_sent = fake.sent_acl_frames().iter().any(|(_, f)| {
            f.cid == 0x0041
                && crate::rfcomm::Frame::decode(&f.payload)
                    .map(|(fr, _)| fr.dlci == 0 && fr.frame_type == crate::rfcomm::FRAME_SABM)
                    .unwrap_or(false)
        });
        if !sabm_sent {
            reset_all();
            return TestResult::Fail("mux SABM missing once configured");
        }
        // Peer refuses the mux with DM.
        let dm = crate::rfcomm::Frame::dm(0, false);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, dm.encode())));
        let _ = pump_once(0);
        if connect(0, peer, 5, false, true) != BtConnectStatus::Failed {
            reset_all();
            return TestResult::Fail("DM to the mux SABM should report Failed");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bt_connect_rfcomm_dm);

    /// #814: the AF_BLUETOOTH socket path over a scripted BR/EDR
    /// generic-PSM conversation — service PSMs refuse registration,
    /// a peer open to a listener PSM claims, data round-trips, and
    /// disconnect tears down.
    fn smoke_pump_bt_socket_bredr_generic_path() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0041;
        let peer = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        fake.enqueue_event(Event {
            code: EventCode::ConnectionComplete as u8,
            params: alloc::vec![0x00, 0x41, 0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0x01, 0x00],
        });
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("BR/EDR connection not tracked");
        }
        // Service PSMs are owned by the pump's own services.
        if register_psm(0, l2cap::PSM_SDP, false) != BtRegisterStatus::InUse {
            reset_all();
            return TestResult::Fail("SDP PSM registration should report InUse");
        }
        if register_psm(0, l2cap::PSM_RFCOMM, false) != BtRegisterStatus::InUse {
            reset_all();
            return TestResult::Fail("RFCOMM PSM registration should report InUse");
        }
        if register_psm(0, 0x0101, false) != BtRegisterStatus::Registered {
            reset_all();
            return TestResult::Fail("generic BR/EDR PSM registration should succeed");
        }
        encrypt_classic(&fake, handle, 16);
        // Peer opens PSM 0x0101 (peer CID 0x0040) -> local CID 0x0040.
        let open = l2cap::build_connection_request(0x05, 0x0101, 0x0040);
        let mut payload = Vec::new();
        open.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        // Not claimable while configuring (§6.1.1): accept returns
        // only an open channel.
        if pending_channel(0, 0x0101, false) || take_pending_channel(0, 0x0101, false).is_some() {
            reset_all();
            return TestResult::Fail("a configuring channel must not be claimable");
        }
        if !peer_configure_bredr(&fake, handle, 0x0040, 0x0040, 1691) {
            reset_all();
            return TestResult::Fail("inbound channel Configure Request missing");
        }
        // Our answer to the peer's request: Source = the peer's CID.
        let answered = sent_bredr_signalling(&fake, handle).iter().any(|c| {
            c.code == l2cap::SignallingCode::ConfigureResponse as u8
                && c.identifier == 0x7E
                && c.data == alloc::vec![0x40, 0x00, 0x00, 0x00, 0x00, 0x00]
        });
        if !answered {
            reset_all();
            return TestResult::Fail("peer Configure Request not answered with success");
        }
        let claimed = match take_pending_channel(0, 0x0101, false) {
            Some(c) => c,
            None => {
                reset_all();
                return TestResult::Fail("accept-claim should return the BR/EDR channel");
            }
        };
        if claimed.0 != handle || claimed.1 != 0x0040 || claimed.2 != 0x0040 {
            reset_all();
            return TestResult::Fail("claimed BR/EDR channel handle/CID mismatch");
        }
        if claimed.3[1..7] != peer {
            reset_all();
            return TestResult::Fail("claimed BR/EDR channel peer address mismatch");
        }
        // Peer data on our local CID stages for the socket.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, alloc::vec![b'h', b'i']),
        ));
        let _ = pump_once(0);
        if drain_channel_rx(0, handle, 0x0040) != Some(alloc::vec![alloc::vec![b'h', b'i']]) {
            reset_all();
            return TestResult::Fail("BR/EDR payload not staged for the socket");
        }
        // Socket send: one B-frame on the peer CID.
        match send_channel(0, handle, 0x0040, b"yo") {
            Ok(2) => {}
            _ => {
                reset_all();
                return TestResult::Fail("BR/EDR send should report 2 bytes");
            }
        }
        let frames = fake.sent_acl_frames();
        let send_ok = frames
            .iter()
            .any(|(h, f)| *h == handle && f.cid == 0x0040 && f.payload == alloc::vec![b'y', b'o']);
        if !send_ok {
            reset_all();
            return TestResult::Fail("BR/EDR send B-frame missing from the wire");
        }
        // Unregister releases the PSM; a later listener can claim it.
        unregister_psm(0, 0x0101, false);
        if register_psm(0, 0x0101, false) != BtRegisterStatus::Registered {
            reset_all();
            return TestResult::Fail("unregistered PSM should be claimable again");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bt_socket_bredr_generic_path);

    /// BNEP (PAN) end to end: a peer opens PSM 0x000F, userspace
    /// hands the channel to a session (BNEPCONNADD), and the session
    /// answers the peer's control traffic, carries frames both ways
    /// with header compression and the peer's filters, and tears the
    /// channel and its net device down on BNEPCONNDEL.
    fn smoke_pump_bnep_session() -> TestResult {
        use crate::bnep;
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0041;
        fake.enqueue_event(Event {
            code: EventCode::ConnectionComplete as u8,
            params: alloc::vec![0x00, 0x41, 0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0x01, 0x00],
        });
        let _ = pump_once(0);
        if register_psm(0, bnep::PSM_BNEP, false) != BtRegisterStatus::Registered {
            reset_all();
            return TestResult::Fail("BNEP PSM registration should succeed");
        }
        encrypt_classic(&fake, handle, 16);
        let open = l2cap::build_connection_request(0x05, bnep::PSM_BNEP, 0x0040);
        let mut payload = Vec::new();
        open.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        // The channel is claimable once both directions are
        // configured (§6.1.1); BNEP needs the 1691-byte MTU.
        if !peer_configure_bredr(&fake, handle, 0x0040, 0x0040, 1691) {
            reset_all();
            return TestResult::Fail("BNEP channel Configure Request missing");
        }
        let Some((h, cid, _, peer)) = take_pending_channel(0, bnep::PSM_BNEP, false) else {
            reset_all();
            return TestResult::Fail("BNEP channel should be claimable");
        };
        // The peer's Setup Connection Request (PANU -> NAP, 16-bit
        // UUIDs) arrives before userspace hands the channel over.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(
                0x0040,
                alloc::vec![0x01, 0x01, 0x02, 0x11, 0x16, 0x11, 0x15],
            ),
        ));
        let _ = pump_once(0);
        let mut peer_bdaddr = [0u8; 6];
        peer_bdaddr.copy_from_slice(&peer[1..7]);
        let name = match bnep::add_connection(
            0,
            h,
            cid,
            peer_bdaddr,
            bnep::BNEP_SVC_NAP,
            bnep::VALID_ADD_FLAGS,
            "",
            Vec::new(),
        ) {
            Ok(n) => n,
            Err(_) => {
                reset_all();
                return TestResult::Fail("BNEPCONNADD should create a session");
            }
        };
        let local = [0xA5, 0xA4, 0xA3, 0xA2, 0xA1, 0xA0];
        let remote = [0xB5, 0xB4, 0xB3, 0xB2, 0xB1, 0xB0];
        if !name.starts_with("bnep") || narf_net::iface::lookup(&name).map(|e| e.mac) != Some(local)
        {
            reset_all();
            return TestResult::Fail("session net device should be bnepN with the local MAC");
        }
        if bnep::add_connection(0, h, cid, peer_bdaddr, 0, 0, "", Vec::new())
            != Err(bnep::BnepError::Exists)
        {
            reset_all();
            return TestResult::Fail("a second session to the same peer should be EEXIST");
        }
        // The queued request is still answered: success, once.
        let _ = pump_once(0);
        let on_channel = |fake: &ScriptedTransport| -> Vec<Vec<u8>> {
            fake.sent_acl_frames()
                .into_iter()
                .filter(|(hh, f)| *hh == handle && f.cid == 0x0040)
                .map(|(_, f)| f.payload)
                .collect()
        };
        if on_channel(&fake) != alloc::vec![alloc::vec![0x01, 0x02, 0x00, 0x00]] {
            reset_all();
            return TestResult::Fail("setup request should get exactly one success response");
        }
        smp888_replenish(&fake, handle);
        // A repeated request is refused; an unknown control type is
        // reported; a net type filter is acknowledged.
        for pkt in [
            alloc::vec![0x01, 0x01, 0x02, 0x11, 0x16, 0x11, 0x15],
            alloc::vec![0x01, 0x7F],
            alloc::vec![0x01, 0x03, 0x00, 0x04, 0x08, 0x00, 0x08, 0x00],
        ] {
            fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, pkt)));
        }
        let _ = pump_once(0);
        let sent = on_channel(&fake);
        if sent.get(1..)
            != Some(
                &[
                    alloc::vec![0x01, 0x02, 0x00, 0x04],
                    alloc::vec![0x01, 0x00, 0x7F],
                    alloc::vec![0x01, 0x04, 0x00, 0x00],
                ][..],
            )
        {
            reset_all();
            return TestResult::Fail("control replies wrong");
        }
        // Peer data (compressed: both addresses implied) reaches the
        // net device as a full Ethernet frame.
        let rx_before = narf_net::iface::lookup(&name)
            .map(|e| e.stats.rx_packets)
            .unwrap_or(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, alloc::vec![0x02, 0x08, 0x00, 0x45, 0x00]),
        ));
        let _ = pump_once(0);
        let rx_after = narf_net::iface::lookup(&name)
            .map(|e| e.stats.rx_packets)
            .unwrap_or(0);
        if rx_after != rx_before + 1 {
            reset_all();
            return TestResult::Fail("peer data should be delivered to the net device");
        }
        // Transmit: IPv4 to the peer goes out fully compressed; ARP
        // is outside the peer's filter (IPv4 only) and is dropped.
        let mut ipv4 = Vec::new();
        ipv4.extend_from_slice(&remote);
        ipv4.extend_from_slice(&local);
        ipv4.extend_from_slice(&[0x08, 0x00, 0x45, 0x01]);
        let mut arp = ipv4.clone();
        arp[12..14].copy_from_slice(&[0x08, 0x06]);
        if narf_net::iface::send_on(&name, &arp).is_err()
            || narf_net::iface::send_on(&name, &ipv4).is_err()
        {
            reset_all();
            return TestResult::Fail("net device transmit should accept the frames");
        }
        let _ = pump_once(0);
        let sent = on_channel(&fake);
        if sent.last() != Some(&alloc::vec![0x02, 0x08, 0x00, 0x45, 0x01]) || sent.len() != 5 {
            reset_all();
            return TestResult::Fail("IPv4 should go out compressed and ARP be filtered");
        }
        if bnep::conn_info(remote).map(|c| (c.role, c.state, c.device))
            != Some((bnep::BNEP_SVC_NAP, bnep::BT_CONNECTED, name.clone()))
            || bnep::conn_list().len() != 1
        {
            reset_all();
            return TestResult::Fail("connection info should describe the session");
        }
        // BNEPCONNDEL disconnects the channel and removes the device.
        if bnep::del_connection(1, remote) != Err(bnep::BnepError::InvalidFlags)
            || bnep::del_connection(0, local) != Err(bnep::BnepError::NotFound)
            || bnep::del_connection(0, remote).is_err()
        {
            reset_all();
            return TestResult::Fail("BNEPCONNDEL flag and peer checks wrong");
        }
        let _ = pump_once(0);
        let disconnected = fake.sent_acl_frames().iter().any(|(hh, f)| {
            *hh == handle && f.cid == CID_SIGNALLING && f.payload.first() == Some(&0x06)
        });
        let ok = disconnected
            && bnep::__test_session_count() == 0
            && narf_net::iface::lookup(&name).is_none();
        reset_all();
        if !ok {
            return TestResult::Fail("BNEPCONNDEL should disconnect and unregister");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bnep_session);

    /// A BNEP session whose channel the peer closes is torn down with
    /// its net device; a request userspace already consumed is
    /// answered when the kernel was asked to answer it.
    fn smoke_pump_bnep_peer_close() -> TestResult {
        use crate::bnep;
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0041;
        fake.enqueue_event(Event {
            code: EventCode::ConnectionComplete as u8,
            params: alloc::vec![0x00, 0x41, 0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0x01, 0x00],
        });
        let _ = pump_once(0);
        let _ = register_psm(0, bnep::PSM_BNEP, false);
        encrypt_classic(&fake, handle, 16);
        let open = l2cap::build_connection_request(0x05, bnep::PSM_BNEP, 0x0040);
        let mut payload = Vec::new();
        open.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        // The channel is claimable once both directions are
        // configured (§6.1.1); BNEP needs the 1691-byte MTU.
        if !peer_configure_bredr(&fake, handle, 0x0040, 0x0040, 1691) {
            reset_all();
            return TestResult::Fail("BNEP channel Configure Request missing");
        }
        let Some((h, cid, _, peer)) = take_pending_channel(0, bnep::PSM_BNEP, false) else {
            reset_all();
            return TestResult::Fail("BNEP channel should be claimable");
        };
        let mut peer_bdaddr = [0u8; 6];
        peer_bdaddr.copy_from_slice(&peer[1..7]);
        let Ok(name) = bnep::add_connection(
            0,
            h,
            cid,
            peer_bdaddr,
            bnep::BNEP_SVC_NAP,
            bnep::VALID_ADD_FLAGS,
            "pan%d",
            Vec::new(),
        ) else {
            reset_all();
            return TestResult::Fail("BNEPCONNADD should create a session");
        };
        let _ = pump_once(0);
        let answered = fake
            .sent_acl_frames()
            .iter()
            .any(|(_, f)| f.cid == 0x0040 && f.payload == alloc::vec![0x01, 0x02, 0x00, 0x00]);
        if !name.starts_with("pan") || !answered {
            reset_all();
            return TestResult::Fail("a consumed setup request should be answered on add");
        }
        let disc = l2cap::build_disconnection_request(0x08, 0x0040, 0x0040);
        let mut payload = Vec::new();
        disc.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        let ok = bnep::__test_session_count() == 0 && narf_net::iface::lookup(&name).is_none();
        reset_all();
        if !ok {
            return TestResult::Fail("peer close should end the session and its device");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bnep_peer_close);

    /// #814: the AF_BLUETOOTH RFCOMM socket path over a scripted
    /// conversation — peer opens the PSM 0x0003 mux + DLCI 3 (server
    /// channel 1), accept claims the DLC, UIH data round-trips, and
    /// close sends DISC.
    fn smoke_pump_bt_socket_rfcomm_path() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0041;
        let peer = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        fake.enqueue_event(Event {
            code: EventCode::ConnectionComplete as u8,
            params: alloc::vec![0x00, 0x41, 0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0x01, 0x00],
        });
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("BR/EDR connection not tracked");
        }
        if pending_rfcomm(0, 1) {
            reset_all();
            return TestResult::Fail("no DLC should be pending before the peer opens");
        }
        encrypt_classic(&fake, handle, 16);
        if listen_rfcomm(1, BT_SECURITY_LOW, 0) != BtRegisterStatus::Registered {
            reset_all();
            return TestResult::Fail("RFCOMM server channel registration should succeed");
        }
        // Peer opens PSM 0x0003 (peer CID 0x0040) -> local CID 0x0040.
        let open = l2cap::build_connection_request(0x05, l2cap::PSM_RFCOMM, 0x0040);
        let mut payload = Vec::new();
        open.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        // Mux SABM (DLCI 0, C/R 1) then DLC SABM (DLCI 3 = server
        // channel 1, C/R 1) on the new channel.
        let mux_sabm = crate::rfcomm::Frame::sabm(0, true);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, mux_sabm.encode())));
        let dlc_sabm = crate::rfcomm::Frame::sabm(3, true);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, dlc_sabm.encode())));
        let _ = pump_once(0);
        if !pending_rfcomm(0, 1) {
            reset_all();
            return TestResult::Fail("opened DLC should be pending for accept");
        }
        let claimed = match take_pending_rfcomm(0, 1) {
            Some(c) => c,
            None => {
                reset_all();
                return TestResult::Fail("accept-claim should return the opened DLC");
            }
        };
        if claimed.0 != handle || claimed.1 != 0x0040 || claimed.2 != 0x0040 || claimed.3 != 3 {
            reset_all();
            return TestResult::Fail("claimed DLC handle/CID/DLCI mismatch");
        }
        if claimed.4[1..7] != peer {
            reset_all();
            return TestResult::Fail("claimed DLC peer address mismatch");
        }
        if take_pending_rfcomm(0, 1).is_some() || pending_rfcomm(0, 1) {
            reset_all();
            return TestResult::Fail("claimed DLC must not be pending again");
        }
        // Peer UIH data on DLCI 3 stages for the socket.
        let data = crate::rfcomm::Frame::uih(3, true, alloc::vec![b'h', b'i']);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, data.encode())));
        let _ = pump_once(0);
        if !rfcomm_rx_pending(0, handle, 0x0040, 3) {
            reset_all();
            return TestResult::Fail("staged UIH should read pending");
        }
        if drain_rfcomm_rx(0, handle, 0x0040, 3) != Some(alloc::vec![alloc::vec![b'h', b'i']]) {
            reset_all();
            return TestResult::Fail("UIH payload not staged for the socket");
        }
        // Socket send: one UIH frame on DLCI 3, C/R 0 (responder).
        match send_rfcomm(0, handle, 0x0040, 3, b"yo") {
            Ok(2) => {}
            _ => {
                reset_all();
                return TestResult::Fail("RFCOMM send should report 2 bytes");
            }
        }
        let frames = fake.sent_acl_frames();
        let expected_uih = crate::rfcomm::Frame::uih(3, false, alloc::vec![b'y', b'o']).encode();
        let send_ok = frames
            .iter()
            .any(|(h, f)| *h == handle && f.cid == 0x0040 && f.payload == expected_uih);
        if !send_ok {
            reset_all();
            return TestResult::Fail("RFCOMM send UIH frame missing from the wire");
        }
        // Socket close: DISC on DLCI 3, C/R 0; the DLC is forgotten.
        if !close_rfcomm_dlc(0, handle, 0x0040, 3) {
            reset_all();
            return TestResult::Fail("RFCOMM close should send DISC");
        }
        let frames = fake.sent_acl_frames();
        let expected_disc = crate::rfcomm::Frame::disc(3, false).encode();
        let disc_ok = frames
            .iter()
            .any(|(h, f)| *h == handle && f.cid == 0x0040 && f.payload == expected_disc);
        if !disc_ok {
            reset_all();
            return TestResult::Fail("RFCOMM DISC missing from the wire");
        }
        if drain_rfcomm_rx(0, handle, 0x0040, 3).map(|v| v.len()) != Some(0)
            || send_rfcomm(0, handle, 0x0040, 3, b"x").is_ok()
        {
            reset_all();
            return TestResult::Fail("closed DLC must be gone");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bt_socket_rfcomm_path);

    /// #889 BR/EDR fixture: open → SDP search/attribute → disconnect.
    fn smoke_pump_sdp_open_search_disconnect() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0041;
        fake.enqueue_event(Event {
            code: EventCode::ConnectionComplete as u8,
            params: alloc::vec![0x00, 0x41, 0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0x01, 0x00],
        });
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("BR/EDR connection not tracked");
        }

        // Open: Connection Request (id 0x05, PSM 0x0001 SDP, peer
        // CID 0x0040) -> success, local CID 0x0040 (first BR/EDR
        // alloc).
        let open = l2cap::build_connection_request(0x05, 0x0001, 0x0040);
        let mut payload = Vec::new();
        open.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let open_ok = frames.iter().any(|(_, f)| {
            f.cid == CID_SIGNALLING
                && f.payload
                    == alloc::vec![
                        0x03, 0x05, 0x08, 0x00, 0x40, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00
                    ]
        });
        if !open_ok {
            reset_all();
            return TestResult::Fail("SDP channel open response mismatch");
        }
        // Configure -> accept.
        let cfg = l2cap::build_configure_request(0x06, 0x0040, false, &[]);
        let mut payload = Vec::new();
        cfg.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let cfg_ok = frames.iter().any(|(_, f)| {
            f.cid == CID_SIGNALLING
                && f.payload
                    == alloc::vec![0x05, 0x06, 0x06, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00]
        });
        if !cfg_ok {
            reset_all();
            return TestResult::Fail("SDP channel configure response mismatch");
        }

        // SDP Service Search for Serial Port (0x1101) -> exact
        // response bytes (total 1, current 1, handle 0x00010000).
        let spp_uuid = 0x1101u16.to_be_bytes();
        let search = crate::sdp::build_service_search_request(0x1234, &[&spp_uuid], 0xFFFF);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, search)));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let search_ok = frames.iter().any(|(_, f)| {
            f.cid == 0x0040
                && f.payload
                    == alloc::vec![
                        0x03, 0x12, 0x34, 0x00, 0x09, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00,
                        0x00, 0x00,
                    ]
        });
        if !search_ok {
            reset_all();
            return TestResult::Fail("SDP search response bytes mismatch");
        }
        // SDP Service Attribute for the service name.
        let attr = crate::sdp::build_service_attribute_request(
            0x0007,
            0x00010000,
            0xFFFF,
            &[0x0100],
            false,
        );
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, attr)));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let attr_ok = frames.iter().any(|(_, f)| {
            f.cid == 0x0040
                && f.payload.len() >= 6
                && f.payload[0] == 0x05
                && f.payload[1..3] == [0x00, 0x07]
                && f.payload.windows(8).any(|w| w == b"NARF SPP")
                && f.payload.last() == Some(&0)
        });
        if !attr_ok {
            reset_all();
            return TestResult::Fail("SDP attribute response missing service name");
        }

        // Disconnect -> response, then data on the freed CID drops.
        let disc = l2cap::build_disconnection_request(0x08, 0x0040, 0x0040);
        let mut payload = Vec::new();
        disc.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let disc_ok = frames.iter().any(|(_, f)| {
            f.cid == CID_SIGNALLING
                && f.payload == alloc::vec![0x07, 0x08, 0x04, 0x00, 0x40, 0x00, 0x40, 0x00]
        });
        if !disc_ok {
            reset_all();
            return TestResult::Fail("SDP channel disconnection response missing");
        }
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, alloc::vec![0x01, 0x02, 0x03]),
        ));
        let _ = pump_once(0);
        let dropped = stats(0).map(|s| s.frames_dropped_unrouted_cid) == Some(1);
        reset_all();
        if !dropped {
            return TestResult::Fail("data on freed SDP CID not counted as dropped");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_sdp_open_search_disconnect);

    /// Inbound BR/EDR configuration (Vol 3 Part A §4.4/§4.5) against
    /// a peer whose CID differs from ours: our Configure Request goes
    /// to the peer's CID with MTU 1691, an ERTM request is countered
    /// with Basic mode, the Basic retry is accepted, SDP answers go to
    /// the peer's CID (not ours), and a request naming an unknown CID
    /// is rejected as an invalid CID.
    fn smoke_pump_bredr_inbound_configuration() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0041;
        fake.enqueue_event(Event {
            code: EventCode::ConnectionComplete as u8,
            params: alloc::vec![0x00, 0x41, 0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0x01, 0x00],
        });
        let _ = pump_once(0);
        // Peer opens SDP from its CID 0x0070; ours is 0x0040.
        let mut payload = Vec::new();
        l2cap::build_connection_request(0x05, l2cap::PSM_SDP, 0x0070).encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        let ours = match our_config_request(&fake, handle, 0x0070) {
            Some(c) => c,
            None => {
                reset_all();
                return TestResult::Fail("no Configure Request toward the peer's CID");
            }
        };
        if ours.identifier == 0
            || ours.data != alloc::vec![0x70, 0x00, 0x00, 0x00, 0x01, 0x02, 0x9B, 0x06]
        {
            reset_all();
            return TestResult::Fail("our Configure Request should carry MTU 1691");
        }
        // Peer asks for ERTM: Unacceptable, Basic mode proposed,
        // Source CID = the peer's 0x0070.
        let ertm = [0x04, 9, 0x03, 1, 0, 0xD0, 0x07, 0xE0, 0x2E, 0x00, 0x04];
        let mut payload = Vec::new();
        l2cap::build_configure_request(0x21, 0x0040, false, &ertm).encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        let countered = sent_bredr_signalling(&fake, handle).iter().any(|c| {
            c.code == l2cap::SignallingCode::ConfigureResponse as u8
                && c.identifier == 0x21
                && c.data
                    == alloc::vec![
                        0x70, 0x00, 0x00, 0x00, 0x01, 0x00, 0x04, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0
                    ]
        });
        if !countered {
            reset_all();
            return TestResult::Fail("ERTM request should be countered with Basic mode");
        }
        // Peer accepts ours and retries in Basic mode with MTU 672.
        if !peer_configure_bredr(&fake, handle, 0x0040, 0x0070, 672) {
            reset_all();
            return TestResult::Fail("peer could not answer our Configure Request");
        }
        let accepted = sent_bredr_signalling(&fake, handle).iter().any(|c| {
            c.code == l2cap::SignallingCode::ConfigureResponse as u8
                && c.identifier == 0x7E
                && c.data == alloc::vec![0x70, 0x00, 0x00, 0x00, 0x00, 0x00]
        });
        if !accepted {
            reset_all();
            return TestResult::Fail("Basic-mode retry should be accepted");
        }
        // SDP search on our CID: the answer goes to the peer's CID.
        let spp_uuid = 0x1101u16.to_be_bytes();
        let search = crate::sdp::build_service_search_request(0x1234, &[&spp_uuid], 0xFFFF);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(0x0040, search)));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        if !frames.iter().any(|(_, f)| f.cid == 0x0070) {
            reset_all();
            return TestResult::Fail("SDP answer should go to the peer's CID");
        }
        if frames.iter().any(|(_, f)| f.cid == 0x0040) {
            reset_all();
            return TestResult::Fail("SDP answer must not go to our own CID");
        }
        // A Configure Request for a CID we do not have: Command
        // Reject, reason 0x0002 (invalid CID), CIDs echoed.
        let mut payload = Vec::new();
        l2cap::build_configure_request(0x22, 0x0055, false, &[]).encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        let rejected = sent_bredr_signalling(&fake, handle).iter().any(|c| {
            c.code == l2cap::SignallingCode::CommandReject as u8
                && c.identifier == 0x22
                && c.data == alloc::vec![0x02, 0x00, 0x55, 0x00, 0x00, 0x00]
        });
        if !rejected {
            reset_all();
            return TestResult::Fail("unknown-CID Configure Request should be rejected");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_bredr_inbound_configuration);

    /// #889 BR/EDR fixture: open → RFCOMM mux + DLC → data →
    /// disconnect. The peer's DLCIs (mux 0, DLC 2) are the peer's
    /// choice, mirrored by the session — no server-channel → DLCI
    /// mapping is computed here.
    fn smoke_pump_rfcomm_open_data_disconnect() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            reset_all();
            return TestResult::Fail("bring-up against fake controller failed");
        }
        let handle = 0x0041;
        fake.enqueue_event(Event {
            code: EventCode::ConnectionComplete as u8,
            params: alloc::vec![0x00, 0x41, 0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0x01, 0x00],
        });
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("BR/EDR connection not tracked");
        }

        encrypt_classic(&fake, handle, 16);
        if listen_rfcomm(1, BT_SECURITY_LOW, 0) != BtRegisterStatus::Registered {
            reset_all();
            return TestResult::Fail("RFCOMM server channel registration should succeed");
        }

        // Open: Connection Request (id 0x05, PSM 0x0003 RFCOMM,
        // peer CID 0x0040) -> success, local CID 0x0040.
        let open = l2cap::build_connection_request(0x05, 0x0003, 0x0040);
        let mut payload = Vec::new();
        open.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let open_ok = frames.iter().any(|(_, f)| {
            f.cid == CID_SIGNALLING
                && f.payload
                    == alloc::vec![
                        0x03, 0x05, 0x08, 0x00, 0x40, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00
                    ]
        });
        if !open_ok {
            reset_all();
            return TestResult::Fail("RFCOMM channel open response mismatch");
        }
        // Configure -> accept.
        let cfg = l2cap::build_configure_request(0x06, 0x0040, false, &[]);
        let mut payload = Vec::new();
        cfg.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);

        // Helper: last payload sent on a CID.
        let last_on = |frames: &Vec<(u16, BFrame)>, cid: u16| -> Option<Vec<u8>> {
            frames
                .iter()
                .rev()
                .find(|(_, f)| f.cid == cid)
                .map(|(_, f)| f.payload.clone())
        };

        // Mux SABM -> UA, pinned bytes (address 0x01, control
        // 0x73, length 0x01, FCS 0xB6).
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, crate::rfcomm::Frame::sabm(0, true).encode()),
        ));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        if last_on(&frames, 0x0040) != Some(alloc::vec![0x01, 0x73, 0x01, 0xB6]) {
            reset_all();
            return TestResult::Fail("RFCOMM mux SABM response bytes mismatch");
        }
        // DLC SABM -> UA, pinned bytes.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, crate::rfcomm::Frame::sabm(2, true).encode()),
        ));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let ua = alloc::vec![0x09, 0x73, 0x01, 0xF3];
        // Our MSC follows it: DLCI 2 may send (TS 07.10 §5.4.6.3.7).
        let msc = crate::rfcomm::Frame::uih(0, false, alloc::vec![0xE3, 0x05, 0x0B, 0x8D]);
        if !frames
            .iter()
            .any(|(_, f)| f.cid == 0x0040 && f.payload == ua)
            || last_on(&frames, 0x0040) != Some(msc.encode())
        {
            reset_all();
            return TestResult::Fail("RFCOMM DLC SABM response bytes mismatch");
        }
        replenish(&fake, handle);
        // UIH data -> staged, no response frame.
        let before = fake
            .sent_acl_frames()
            .iter()
            .filter(|(_, f)| f.cid == 0x0040)
            .count();
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(
                0x0040,
                crate::rfcomm::Frame::uih(2, true, alloc::vec![b'h', b'e', b'l', b'l', b'o'])
                    .encode(),
            ),
        ));
        let _ = pump_once(0);
        let after = fake
            .sent_acl_frames()
            .iter()
            .filter(|(_, f)| f.cid == 0x0040)
            .count();
        if before != after {
            reset_all();
            return TestResult::Fail("RFCOMM UIH data must not be answered");
        }
        if drain_rfcomm_rx(0, handle, 0x0040, 2)
            != Some(alloc::vec![alloc::vec![b'h', b'e', b'l', b'l', b'o']])
        {
            reset_all();
            return TestResult::Fail("RFCOMM UIH payload not staged");
        }
        // DLC DISC -> UA; UIH after close -> DM, pinned bytes.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, crate::rfcomm::Frame::disc(2, true).encode()),
        ));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        if last_on(&frames, 0x0040) != Some(alloc::vec![0x09, 0x73, 0x01, 0xF3]) {
            reset_all();
            return TestResult::Fail("RFCOMM DLC DISC response bytes mismatch");
        }
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(
                0x0040,
                crate::rfcomm::Frame::uih(2, true, alloc::vec![b'x']).encode(),
            ),
        ));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        if last_on(&frames, 0x0040) != Some(alloc::vec![0x09, 0x1F, 0x01, 0x12]) {
            reset_all();
            return TestResult::Fail("RFCOMM UIH on closed DLC should get DM");
        }

        // L2CAP disconnect -> response, then data on the freed CID
        // drops.
        let disc = l2cap::build_disconnection_request(0x08, 0x0040, 0x0040);
        let mut payload = Vec::new();
        disc.encode(&mut payload);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_SIGNALLING, payload)));
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let disc_ok = frames.iter().any(|(_, f)| {
            f.cid == CID_SIGNALLING
                && f.payload == alloc::vec![0x07, 0x08, 0x04, 0x00, 0x40, 0x00, 0x40, 0x00]
        });
        if !disc_ok {
            reset_all();
            return TestResult::Fail("RFCOMM channel disconnection response missing");
        }
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(0x0040, alloc::vec![0x01, 0x02, 0x03]),
        ));
        let _ = pump_once(0);
        let dropped = stats(0).map(|s| s.frames_dropped_unrouted_cid) == Some(1);
        reset_all();
        if !dropped {
            return TestResult::Fail("data on freed RFCOMM CID not counted as dropped");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_rfcomm_open_data_disconnect);

    /// Command Status event for `opcode` with `status` (§7.7.15).
    fn cs(opcode: u16, status: u8) -> Event {
        Event {
            code: EventCode::CommandStatus as u8,
            params: alloc::vec![status, 1, (opcode & 0xFF) as u8, (opcode >> 8) as u8],
        }
    }

    /// One LE Advertising Report subevent (§7.7.65.2): subevent,
    /// Num_Reports=1, event type, address type, address, data, RSSI.
    fn le_advertising_report(
        event_type: u8,
        address_type: u8,
        address: [u8; 6],
        data: &[u8],
        rssi: i8,
    ) -> Event {
        let mut params = alloc::vec![0x02, 0x01, event_type, address_type];
        params.extend_from_slice(&address);
        params.push(data.len() as u8);
        params.extend_from_slice(data);
        params.push(rssi as u8);
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// One LE Extended Advertising Report subevent (§7.7.65.13) with a
    /// single report: subevent, Num_Reports=1, then the 24-byte fixed
    /// header + data. Bytes pinned against the spec layout, not
    /// against `parse_le_extended_advertising_reports`.
    #[allow(clippy::too_many_arguments)]
    fn le_ext_advertising_report(
        event_type: u16,
        address_type: u8,
        address: [u8; 6],
        primary_phy: u8,
        secondary_phy: u8,
        sid: u8,
        tx_power: i8,
        rssi: i8,
        data: &[u8],
    ) -> Event {
        let mut params = alloc::vec![0x0D, 0x01];
        params.extend_from_slice(&event_type.to_le_bytes());
        params.push(address_type);
        params.extend_from_slice(&address);
        params.push(primary_phy);
        params.push(secondary_phy);
        params.push(sid);
        params.push(tx_power as u8);
        params.push(rssi as u8);
        params.extend_from_slice(&0x0000u16.to_le_bytes()); // periodic interval: none
        params.push(0xFF); // direct address type: none
        params.extend_from_slice(&[0x00; 6]); // direct address
        params.push(data.len() as u8);
        params.extend_from_slice(data);
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// LE Connection Complete as seen by the Central role (§7.7.65.1):
    /// same layout as the peripheral helper, but role byte 0x00.
    fn le_connection_complete_central(handle: u16, peer: [u8; 6]) -> Event {
        let mut params = alloc::vec![0x01, 0x00];
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(0x00); // role: Central (we initiated)
        params.push(0x00); // peer address type: public
        params.extend_from_slice(&peer);
        params.extend_from_slice(&0x0028u16.to_le_bytes()); // interval 50 ms
        params.extend_from_slice(&0u16.to_le_bytes()); // latency
        params.extend_from_slice(&0x01F4u16.to_le_bytes()); // timeout 5 s
        params.push(0x00); // central clock accuracy
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// One HCI_Inquiry_Result event (§7.7.2) with a single entry:
    /// Num_Responses, BD_ADDR, PSRM, 2 reserved bytes, Class of
    /// Device, Clock Offset. Bytes pinned against the spec layout,
    /// not against `parse_inquiry_results`.
    fn inquiry_result_event(bd_addr: [u8; 6], psrm: u8, cod: [u8; 3], clock_offset: u16) -> Event {
        let mut params = alloc::vec![0x01];
        params.extend_from_slice(&bd_addr);
        params.push(psrm);
        params.extend_from_slice(&[0x00, 0x00]); // reserved
        params.extend_from_slice(&cod);
        params.extend_from_slice(&clock_offset.to_le_bytes());
        Event {
            code: EventCode::InquiryResult as u8,
            params,
        }
    }

    /// HCI_Inquiry_Complete event (§7.7.1): Status(1).
    fn inquiry_complete_event(status: u8) -> Event {
        Event {
            code: EventCode::InquiryComplete as u8,
            params: alloc::vec![status],
        }
    }

    /// HCI_Connection_Complete event (§7.7.3) for a BR/EDR ACL link:
    /// Status, Handle, BD_ADDR, Link_Type 0x01 (ACL),
    /// Encryption_Enabled 0.
    fn classic_connection_complete(handle: u16, bd_addr: [u8; 6]) -> Event {
        let mut params = alloc::vec![0x00];
        params.extend_from_slice(&handle.to_le_bytes());
        params.extend_from_slice(&bd_addr);
        params.extend_from_slice(&[0x01, 0x00]);
        Event {
            code: EventCode::ConnectionComplete as u8,
            params,
        }
    }

    // ── #888: SMP initiator + bonding fixtures ────────────────────

    const SMP888_HANDLE: u16 = 0x0040;
    const SMP888_PEER6: [u8; 6] = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
    const SMP888_PEER_ADDR: [u8; 7] = [0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
    const SMP888_LOCAL_ADDR: [u8; 7] = [0x00, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
    const SMP888_PEER_PRIV: &Fe = &[0x5A5A_5A5A_5A5A_5A5A; 4];

    /// One SMP PDU wrapped as a single LE ACL packet.
    fn smp888_acl(handle: u16, code: u8, payload: &[u8]) -> Vec<u8> {
        acl_packet(
            handle,
            &BFrame::new(
                CID_SMP,
                smp::Pdu {
                    code,
                    payload: payload.to_vec(),
                }
                .encode(),
            ),
        )
    }

    /// Peer Pairing Request (NoInputNoOutput, bonding|SC) as one
    /// LE ACL packet, with the given distribution bytes.
    fn smp888_request_acl(handle: u16, dist_init: u8, dist_resp: u8) -> Vec<u8> {
        acl_packet(
            handle,
            &BFrame::new(
                CID_SMP,
                smp::PairingFeatureExchange {
                    io_capability: smp::IoCapability::NoInputNoOutput as u8,
                    oob_data_flag: 0,
                    auth_req: smp::AUTH_BONDING | smp::AUTH_SC,
                    max_encryption_key_size: 16,
                    initiator_key_distribution: dist_init,
                    responder_key_distribution: dist_resp,
                }
                .encode(smp::SMP_PAIRING_REQUEST)
                .encode(),
            ),
        )
    }

    /// LE LTK Request event (LeMeta subevent 0x05).
    fn smp888_ltk_request_event(handle: u16, rand: u64, ediv: u16) -> Event {
        let mut params = alloc::vec![0x05u8];
        params.extend_from_slice(&handle.to_le_bytes());
        params.extend_from_slice(&rand.to_le_bytes());
        params.extend_from_slice(&ediv.to_le_bytes());
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    fn central_bring_up(fake: Arc<ScriptedTransport>) -> Result<(), &'static str> {
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(&fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            return Err("bring-up against fake controller failed");
        }
        Ok(())
    }
    /// Encryption Change event (§7.7.8: Status, Handle, Enabled).
    fn smp888_encryption_change_event(handle: u16, status: u8, enabled: u8) -> Event {
        Event {
            code: EventCode::EncryptionChange as u8,
            params: alloc::vec![status, (handle & 0xFF) as u8, (handle >> 8) as u8, enabled],
        }
    }

    /// Credit back 8 ACL packets (the bring-up MTU total) so a
    /// later flush is never credit-starved mid-fixture.
    fn smp888_replenish(fake: &ScriptedTransport, handle: u16) {
        fake.enqueue_event(Event {
            code: EventCode::NumberOfCompletedPackets as u8,
            params: alloc::vec![1, (handle & 0xFF) as u8, (handle >> 8) as u8, 8, 0],
        });
    }

    /// Enqueue `acls`, run one pump step, return the new SMP
    /// payloads sent on `handle`.
    fn smp888_step_acls(fake: &ScriptedTransport, acls: &[Vec<u8>], handle: u16) -> Vec<Vec<u8>> {
        let before = fake.sent_acl_frames().len();
        for a in acls {
            fake.enqueue_acl(a.clone());
        }
        let _ = pump_once(0);
        fake.sent_acl_frames()
            .into_iter()
            .skip(before)
            .filter(|(h, f)| *h == handle && f.cid == CID_SMP)
            .map(|(_, f)| f.payload)
            .collect()
    }

    /// Enqueue one event, run one pump step, return the new SMP
    /// payloads sent on `handle`.
    fn smp888_step_event(fake: &ScriptedTransport, ev: Event, handle: u16) -> Vec<Vec<u8>> {
        let before = fake.sent_acl_frames().len();
        fake.enqueue_event(ev);
        let _ = pump_once(0);
        fake.sent_acl_frames()
            .into_iter()
            .skip(before)
            .filter(|(h, f)| *h == handle && f.cid == CID_SMP)
            .map(|(_, f)| f.payload)
            .collect()
    }

    /// Bring up the fake controller and open one LE connection.
    fn smp888_bring_up_connect(fake: &Arc<ScriptedTransport>) -> Result<(), &'static str> {
        let transport: Arc<dyn HciTransport> = fake.clone();
        crate::transport::register(transport);
        script_successful_bringup(fake);
        let cap = crate::bootstrap_bluetooth_authority();
        let outcomes = crate::controller::bring_up_all(&cap);
        if outcomes.len() != 1 || outcomes[0].result.is_err() {
            return Err("bring-up against fake controller failed");
        }
        set_bondable(true);
        exchange_identities();
        fake.enqueue_event(le_connection_complete(SMP888_HANDLE, SMP888_PEER6));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            return Err("pump did not track the LE connection");
        }
        Ok(())
    }

    /// #1312: the full central sequence against a scripted
    /// controller — scan parameters → enable → reports → disable →
    /// create connection → complete → disconnect — with the outbound
    /// command bytes pinned against the Core Specification field
    /// order, not against the encoders under test.
    fn smoke_pump_central_scan_connect_sequence() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        // 1. Start scan: LE Set Scan Parameters, pinned byte-for-byte
        // against Vol 4 Part E §7.8.10 (passive, 30 ms / 30 ms,
        // public address, accept-all).
        if central_start_scan(0, crate::gap::ScanParameters::default()).is_err() {
            reset_all();
            return TestResult::Fail("central_start_scan rejected from Idle");
        }
        let sent = fake.sent_command_params();
        let expect_params: [u8; 7] = [0x00, 0x30, 0x00, 0x30, 0x00, 0x00, 0x00];
        // Bring-up is 8 commands (#815, #4064), so the first post-bring-up
        // command sits at index 8.
        if sent.len() != 9
            || sent[8].0 != op::HCI_LE_SET_SCAN_PARAMETERS
            || sent[8].1 != expect_params
        {
            reset_all();
            return TestResult::Fail("Set Scan Parameters bytes mismatch");
        }
        if central_phase(0) != Some(crate::gap::CentralPhase::ParametersSent) {
            reset_all();
            return TestResult::Fail("phase not ParametersSent after start_scan");
        }
        // 2. Parameters complete -> Enable(1) issued by the pump.
        fake.enqueue_event(cc(op::HCI_LE_SET_SCAN_PARAMETERS, &[0]));
        let _ = pump_once(0);
        let sent = fake.sent_command_params();
        if sent.len() != 10 || sent[9].0 != op::HCI_LE_SET_SCAN_ENABLE || sent[9].1 != [0x01, 0x00]
        {
            reset_all();
            return TestResult::Fail("Set Scan Enable(1) not issued on parameters complete");
        }
        if central_phase(0) != Some(crate::gap::CentralPhase::Scanning) {
            reset_all();
            return TestResult::Fail("phase not Scanning after enable");
        }
        // Enable complete itself changes nothing.
        fake.enqueue_event(cc(op::HCI_LE_SET_SCAN_ENABLE, &[0]));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Scanning) {
            reset_all();
            return TestResult::Fail("enable complete moved phase out of Scanning");
        }
        // 3. Advertising reports: peer recorded, refresh dedups.
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        let ad: [u8; 3] = [0x02, 0x01, 0x06]; // Flags: LE General Discoverable + BR/EDR not supported
        fake.enqueue_event(le_advertising_report(0x00, 0x00, peer, &ad, -60));
        let _ = pump_once(0);
        let peers = central_peers(0).unwrap_or_default();
        if peers.len() != 1
            || peers[0].address != peer
            || peers[0].last_rssi != -60
            || peers[0].ad_data != ad
        {
            reset_all();
            return TestResult::Fail("advertising report not recorded as peer");
        }
        // Same peer, stronger signal: refresh, not duplicate. A
        // count-only assertion would pass a duplicate bug, so the
        // length check here is load-bearing.
        fake.enqueue_event(le_advertising_report(0x00, 0x00, peer, &ad, -50));
        let _ = pump_once(0);
        let peers = central_peers(0).unwrap_or_default();
        if peers.len() != 1 || peers[0].last_rssi != -50 {
            reset_all();
            return TestResult::Fail("peer refresh duplicated instead of updating RSSI");
        }
        // Same address, random address type: a distinct peer.
        fake.enqueue_event(le_advertising_report(0x00, 0x01, peer, &ad, -70));
        let _ = pump_once(0);
        if central_peers(0).map(|p| p.len()) != Some(2) {
            reset_all();
            return TestResult::Fail("same address with random type not a distinct peer");
        }
        // 4. Connect: scan disabled first, create follows on completion.
        if central_connect(0, crate::gap::PeerAddressType::Public, peer).is_err() {
            reset_all();
            return TestResult::Fail("central_connect rejected from Scanning");
        }
        let sent = fake.sent_command_params();
        if sent.len() != 11
            || sent[10].0 != op::HCI_LE_SET_SCAN_ENABLE
            || sent[10].1 != [0x00, 0x00]
        {
            reset_all();
            return TestResult::Fail("connect did not disable scan first");
        }
        if central_phase(0) != Some(crate::gap::CentralPhase::ScanStopping) {
            reset_all();
            return TestResult::Fail("phase not ScanStopping after connect");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_SCAN_ENABLE, &[0]));
        let _ = pump_once(0);
        let sent = fake.sent_command_params();
        // LE Create Connection, pinned byte-for-byte against Vol 4
        // Part E §7.8.12: scan interval/window 30 ms, peer-address
        // policy, public peer, 30..50 ms interval, 4 s timeout.
        let expect_create: [u8; 25] = [
            0x30, 0x00, 0x30, 0x00, 0x00, 0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0x00, 0x18,
            0x00, 0x28, 0x00, 0x00, 0x00, 0x90, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        if sent.len() != 12
            || sent[11].0 != op::HCI_LE_CREATE_CONNECTION
            || sent[11].1 != expect_create
        {
            reset_all();
            return TestResult::Fail("LE Create Connection bytes mismatch");
        }
        if central_phase(0) != Some(crate::gap::CentralPhase::Connecting) {
            reset_all();
            return TestResult::Fail("phase not Connecting after create");
        }
        // 5. Command Status (accepted) keeps Connecting; Connection
        // Complete lands the connection.
        fake.enqueue_event(cs(op::HCI_LE_CREATE_CONNECTION, 0));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Connecting) {
            reset_all();
            return TestResult::Fail("accepted Command Status moved phase out of Connecting");
        }
        let handle = 0x0041;
        fake.enqueue_event(le_connection_complete_central(handle, peer));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Connected)
            || connection_count(0) != Some(1)
        {
            reset_all();
            return TestResult::Fail("connection complete did not land central connection");
        }
        // 6. Disconnect returns to Idle.
        fake.enqueue_event(Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, 0x41, 0x00, 0x13],
        });
        let _ = pump_once(0);
        let ok = connection_count(0) == Some(0)
            && central_phase(0) == Some(crate::gap::CentralPhase::Idle);
        reset_all();
        if !ok {
            return TestResult::Fail("disconnect did not return central to Idle");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_central_scan_connect_sequence);

    /// #1312: failure paths fail closed — a refused scan command
    /// returns to Idle without issuing Enable (and a retry works),
    /// malformed reports record nothing, stop-then-connect from Idle
    /// issues Create directly, and a rejected Create returns to
    /// Idle with no connection.
    fn smoke_pump_central_failure_and_malformed() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        if central_start_scan(0, crate::gap::ScanParameters::default()).is_err() {
            reset_all();
            return TestResult::Fail("central_start_scan rejected from Idle");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_SCAN_PARAMETERS, &[0x0C]));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Idle) {
            reset_all();
            return TestResult::Fail("refused scan parameters did not return to Idle");
        }
        if fake
            .sent_command_params()
            .iter()
            .any(|(o, _)| *o == op::HCI_LE_SET_SCAN_ENABLE)
        {
            reset_all();
            return TestResult::Fail("Enable issued after refused scan parameters");
        }
        // Retry works: no wedge from the failure.
        if central_start_scan(0, crate::gap::ScanParameters::default()).is_err() {
            reset_all();
            return TestResult::Fail("retry start_scan rejected after failure");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_SCAN_PARAMETERS, &[0]));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Scanning) {
            reset_all();
            return TestResult::Fail("retry scan did not reach Scanning");
        }
        // Malformed report (claims 1 report, truncated) records
        // nothing and panics nothing.
        fake.enqueue_event(Event {
            code: EventCode::LeMeta as u8,
            params: alloc::vec![0x02, 0x01, 0x00, 0x00],
        });
        let _ = pump_once(0);
        if central_peers(0).map(|p| p.len()) != Some(0) {
            reset_all();
            return TestResult::Fail("malformed advertising report recorded a peer");
        }
        // Zero-report subevent likewise records nothing.
        fake.enqueue_event(Event {
            code: EventCode::LeMeta as u8,
            params: alloc::vec![0x02, 0x00],
        });
        let _ = pump_once(0);
        if central_peers(0).map(|p| p.len()) != Some(0) {
            reset_all();
            return TestResult::Fail("zero-report subevent recorded a peer");
        }
        // Stop the scan, then connect from Idle: Create directly.
        if central_stop_scan(0).is_err() {
            reset_all();
            return TestResult::Fail("central_stop_scan rejected from Scanning");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_SCAN_ENABLE, &[0]));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Idle) {
            reset_all();
            return TestResult::Fail("scan disable did not return to Idle");
        }
        let peer = [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5];
        if central_connect(0, crate::gap::PeerAddressType::Public, peer).is_err() {
            reset_all();
            return TestResult::Fail("central_connect rejected from Idle");
        }
        let sent = fake.sent_command_params();
        if sent.last().map(|(o, _)| *o) != Some(op::HCI_LE_CREATE_CONNECTION)
            || central_phase(0) != Some(crate::gap::CentralPhase::Connecting)
        {
            reset_all();
            return TestResult::Fail("connect from Idle did not issue Create directly");
        }
        // Create rejected by Command Status: Idle, no connection.
        fake.enqueue_event(cs(op::HCI_LE_CREATE_CONNECTION, 0x0C));
        let _ = pump_once(0);
        let ok = central_phase(0) == Some(crate::gap::CentralPhase::Idle)
            && connection_count(0) == Some(0);
        reset_all();
        if !ok {
            return TestResult::Fail("rejected Create did not return to Idle");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_central_failure_and_malformed);

    /// LE Enhanced Connection Complete as seen by the Central role
    /// (§7.7.65.10, v1 subevent 0x0A): Status, Handle, Role 0x00,
    /// Peer_Address_Type, Peer_Address, Local_RPA, Peer_RPA,
    /// Connection_Interval, Peripheral_Latency,
    /// Supervision_Timeout, Central_Clock_Accuracy.
    fn le_enhanced_connection_complete_central(status: u8, handle: u16, peer: [u8; 6]) -> Event {
        let mut params = alloc::vec![0x0A, status];
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(0x00); // role: Central (we initiated)
        params.push(0x00); // peer address type: public
        params.extend_from_slice(&peer);
        params.extend_from_slice(&[0u8; 6]); // local RPA (public own address)
        params.extend_from_slice(&[0u8; 6]); // peer RPA
        params.extend_from_slice(&0x0028u16.to_le_bytes()); // interval 50 ms
        params.extend_from_slice(&0u16.to_le_bytes()); // latency
        params.extend_from_slice(&0x01F4u16.to_le_bytes()); // timeout 5 s
        params.push(0x00); // central clock accuracy
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// LE Channel Selection Algorithm event (§7.7.65.20, subevent
    /// 0x14): Handle + algorithm (0x00 = #1, 0x01 = #2).
    fn le_channel_selection_event(handle: u16, algorithm: u8) -> Event {
        let mut params = alloc::vec![0x14];
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(algorithm);
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// #1561: the extended-create encoder and the two new event
    /// parsers, pinned byte-for-byte against Vol 4 Part E §7.8.66 /
    /// §7.7.65.10 / §7.7.65.20. Malformed variants are rejected:
    /// no scanning PHY, a 2M/reserved PHY bit, a missing per-PHY
    /// block, inverted interval/CE ranges, truncated events, and a
    /// reserved channel-selection algorithm.
    fn smoke_gap_ext_create_connection_encode() -> TestResult {
        // Opcode: OGF 0x08, OCF 0x0043 → 0x2043.
        if op::HCI_LE_EXTENDED_CREATE_CONNECTION != 0x2043 {
            return TestResult::Fail("LE Extended Create Connection opcode is not 0x2043");
        }
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        // 1M only: 10-byte header + one 16-byte PHY block = 26.
        let expect_1m: [u8; 26] = [
            0x00, 0x00, 0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0x01, 0x30, 0x00, 0x30, 0x00,
            0x18, 0x00, 0x28, 0x00, 0x00, 0x00, 0x90, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        let one_m = crate::gap::ExtendedCreateConnection::to_peer(
            crate::gap::PeerAddressType::Public,
            peer,
        );
        if one_m.encode().as_deref() != Some(&expect_1m[..]) {
            return TestResult::Fail("1M extended-create bytes mismatch");
        }
        // Coded only: same block, phys 0x04.
        let mut expect_coded = expect_1m;
        expect_coded[9] = 0x04;
        let coded = crate::gap::ExtendedCreateConnection::to_peer_coded(
            crate::gap::PeerAddressType::Public,
            peer,
        );
        if coded.encode().as_deref() != Some(&expect_coded[..]) {
            return TestResult::Fail("Coded extended-create bytes mismatch");
        }
        // Dual PHY with distinct Coded parameters: the 1M block
        // comes first (§7.8.66: blocks in ascending bit order).
        let mut dual = crate::gap::ExtendedCreateConnection::to_peer_dual_phy(
            crate::gap::PeerAddressType::Public,
            peer,
        );
        dual.phy_coded = Some(crate::gap::ExtConnPhyParams {
            scan_interval: 0x0040,
            scan_window: 0x0020,
            conn_interval_min: 0x0020,
            conn_interval_max: 0x0030,
            max_latency: 0x0001,
            supervision_timeout: 0x0200,
            min_ce_length: 0x0010,
            max_ce_length: 0x0020,
        });
        let expect_dual: [u8; 42] = [
            0x00, 0x00, 0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0x05, 0x30, 0x00, 0x30, 0x00,
            0x18, 0x00, 0x28, 0x00, 0x00, 0x00, 0x90, 0x01, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00,
            0x20, 0x00, 0x20, 0x00, 0x30, 0x00, 0x01, 0x00, 0x00, 0x02, 0x10, 0x00, 0x20, 0x00,
        ];
        if dual.encode().as_deref() != Some(&expect_dual[..]) {
            return TestResult::Fail("dual-PHY extended-create bytes mismatch");
        }
        // Malformed encoder inputs are all rejected.
        let mut bad = one_m.clone();
        bad.phys = 0x00;
        if bad.encode().is_some() {
            return TestResult::Fail("phys=0 accepted");
        }
        bad = one_m.clone();
        bad.phys = 0x02; // LE 2M: parameters only, no scanning PHY
        if bad.encode().is_some() {
            return TestResult::Fail("phys=0x02 (LE 2M) accepted");
        }
        bad = one_m.clone();
        bad.phys = 0x08; // reserved bit
        if bad.encode().is_some() {
            return TestResult::Fail("phys with reserved bit accepted");
        }
        bad = one_m.clone();
        bad.phys = 0x05;
        bad.phy_coded = None;
        if bad.encode().is_some() {
            return TestResult::Fail("dual PHY with missing Coded block accepted");
        }
        bad = one_m.clone();
        bad.phy_1m = None;
        if bad.encode().is_some() {
            return TestResult::Fail("1M PHY with missing block accepted");
        }
        bad = one_m.clone();
        bad.phy_1m = Some(crate::gap::ExtConnPhyParams {
            conn_interval_min: 0x0028,
            conn_interval_max: 0x0018,
            ..crate::gap::ExtConnPhyParams::default()
        });
        if bad.encode().is_some() {
            return TestResult::Fail("inverted connection interval accepted");
        }
        bad = one_m.clone();
        bad.phy_1m = Some(crate::gap::ExtConnPhyParams {
            min_ce_length: 0x0010,
            max_ce_length: 0x0000,
            ..crate::gap::ExtConnPhyParams::default()
        });
        if bad.encode().is_some() {
            return TestResult::Fail("inverted CE length accepted");
        }
        // Enhanced Connection Complete: full field decode.
        let ev = le_enhanced_connection_complete_central(0x00, 0x0041, peer);
        let Some(cc) = LeEnhancedConnectionComplete::parse(&ev) else {
            return TestResult::Fail("valid Enhanced Connection Complete did not parse");
        };
        if cc.status != 0x00
            || cc.handle != 0x0041
            || cc.role != 0x00
            || cc.peer_address_type != 0x00
            || cc.peer_address != peer
            || cc.local_rpa != [0u8; 6]
            || cc.peer_rpa != [0u8; 6]
            || cc.connection_interval != 0x0028
            || cc.peripheral_latency != 0x0000
            || cc.supervision_timeout != 0x01F4
            || cc.central_clock_accuracy != 0x00
        {
            return TestResult::Fail("Enhanced Connection Complete fields mismatch");
        }
        // Truncated enhanced event (30 bytes) is rejected.
        let mut truncated = ev.clone();
        truncated.params.truncate(30);
        if LeEnhancedConnectionComplete::parse(&truncated).is_some() {
            return TestResult::Fail("truncated Enhanced Connection Complete parsed");
        }
        // Legacy subevent byte in a 31-byte body is not enhanced.
        let mut wrong = ev.clone();
        wrong.params[0] = 0x01;
        if LeEnhancedConnectionComplete::parse(&wrong).is_some() {
            return TestResult::Fail("legacy subevent parsed as Enhanced Complete");
        }
        // Channel Selection Algorithm: valid, truncated, reserved.
        let csa = le_channel_selection_event(0x0041, 0x01);
        let Some(parsed) = LeChannelSelectionAlgorithm::parse(&csa) else {
            return TestResult::Fail("valid Channel Selection Algorithm did not parse");
        };
        if parsed.handle != 0x0041 || parsed.algorithm != 0x01 {
            return TestResult::Fail("Channel Selection Algorithm fields mismatch");
        }
        let mut short = csa.clone();
        short.params.truncate(3);
        if LeChannelSelectionAlgorithm::parse(&short).is_some() {
            return TestResult::Fail("truncated Channel Selection Algorithm parsed");
        }
        let reserved = le_channel_selection_event(0x0041, 0x02);
        if LeChannelSelectionAlgorithm::parse(&reserved).is_some() {
            return TestResult::Fail("reserved CSA algorithm value parsed");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_gap_ext_create_connection_encode);

    /// #1561: end-to-end extended connect on the LE 1M PHY from
    /// Idle — opcode + 26-byte parameters pinned, Command Status
    /// accepted, LE Enhanced Connection Complete lands the
    /// connection, and the immediately-following Channel Selection
    /// Algorithm event (§7.8.66) is recorded on the link.
    fn smoke_pump_ext_create_connection_1m() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        if central_connect_ext(
            0,
            crate::gap::ExtendedCreateConnection::to_peer(
                crate::gap::PeerAddressType::Public,
                peer,
            ),
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("central_connect_ext rejected from Idle");
        }
        let sent = fake.sent_command_params();
        let expect_params: [u8; 26] = [
            0x00, 0x00, 0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0x01, 0x30, 0x00, 0x30, 0x00,
            0x18, 0x00, 0x28, 0x00, 0x00, 0x00, 0x90, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        // Bring-up is 8 commands (#815, #4064): the extended create is
        // the 9th command sent.
        if sent.len() != 9
            || sent[8].0 != op::HCI_LE_EXTENDED_CREATE_CONNECTION
            || sent[8].1 != expect_params
        {
            reset_all();
            return TestResult::Fail("LE Extended Create Connection bytes mismatch");
        }
        if central_phase(0) != Some(crate::gap::CentralPhase::Connecting) {
            reset_all();
            return TestResult::Fail("phase not Connecting after extended create");
        }
        // Command Status (accepted) keeps Connecting; the Enhanced
        // Connection Complete lands the connection.
        fake.enqueue_event(cs(op::HCI_LE_EXTENDED_CREATE_CONNECTION, 0));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Connecting) {
            reset_all();
            return TestResult::Fail("accepted Command Status moved phase out of Connecting");
        }
        let handle = 0x0041;
        fake.enqueue_event(le_enhanced_connection_complete_central(0x00, handle, peer));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Connected)
            || connection_count(0) != Some(1)
        {
            reset_all();
            return TestResult::Fail("Enhanced Connection Complete did not land connection");
        }
        // No CSA event yet: nothing recorded for the handle.
        if connection_channel_selection(0, handle) != Some(None) {
            reset_all();
            return TestResult::Fail("CSA recorded before any CSA event");
        }
        // CSA #2 follows the completion (§7.8.66); a CSA for an
        // unknown handle is dropped, never mis-recorded.
        fake.enqueue_event(le_channel_selection_event(handle, 0x01));
        let _ = pump_once(0);
        fake.enqueue_event(le_channel_selection_event(0x0042, 0x00));
        let _ = pump_once(0);
        if connection_channel_selection(0, handle) != Some(Some(0x01))
            || connection_channel_selection(0, 0x0042).is_some()
        {
            reset_all();
            return TestResult::Fail("Channel Selection Algorithm not recorded correctly");
        }
        // Disconnect returns to Idle.
        fake.enqueue_event(Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, 0x41, 0x00, 0x13],
        });
        let _ = pump_once(0);
        let ok = connection_count(0) == Some(0)
            && central_phase(0) == Some(crate::gap::CentralPhase::Idle);
        reset_all();
        if !ok {
            return TestResult::Fail("disconnect did not return central to Idle");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_ext_create_connection_1m);

    /// #1561: deferred extended connect from Scanning (scan
    /// disabled first, dual-PHY create follows on completion),
    /// Command Status refusal and Enhanced Complete failure
    /// (0x3E) both fail closed with a working retry, and the
    /// Coded-PHY retry completes with CSA #1 recorded.
    fn smoke_pump_ext_create_connection_deferred_coded() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        // A malformed request is rejected before anything is sent.
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        let mut bad = crate::gap::ExtendedCreateConnection::to_peer(
            crate::gap::PeerAddressType::Public,
            peer,
        );
        bad.phys = 0x02;
        let sent_before = fake.sent_command_params().len();
        if central_connect_ext(0, bad) != Err(CentralError::BadParams)
            || central_phase(0) != Some(crate::gap::CentralPhase::Idle)
            || fake.sent_command_params().len() != sent_before
        {
            reset_all();
            return TestResult::Fail("malformed extended create not rejected cleanly");
        }
        // Scan, discover the peer, then connect dual-PHY.
        if central_start_scan(0, crate::gap::ScanParameters::default()).is_err() {
            reset_all();
            return TestResult::Fail("central_start_scan rejected from Idle");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_SCAN_PARAMETERS, &[0]));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Scanning) {
            reset_all();
            return TestResult::Fail("phase not Scanning after enable");
        }
        let ad: [u8; 3] = [0x02, 0x01, 0x06];
        fake.enqueue_event(le_advertising_report(0x00, 0x00, peer, &ad, -60));
        let _ = pump_once(0);
        if central_peers(0).map(|p| p.len()) != Some(1) {
            reset_all();
            return TestResult::Fail("peer not recorded before extended connect");
        }
        if central_connect_ext(
            0,
            crate::gap::ExtendedCreateConnection::to_peer_dual_phy(
                crate::gap::PeerAddressType::Public,
                peer,
            ),
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("central_connect_ext rejected from Scanning");
        }
        let sent = fake.sent_command_params();
        if sent.last().map(|(o, _)| *o) != Some(op::HCI_LE_SET_SCAN_ENABLE)
            || central_phase(0) != Some(crate::gap::CentralPhase::ScanStopping)
        {
            reset_all();
            return TestResult::Fail("extended connect did not disable scan first");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_SCAN_ENABLE, &[0]));
        let _ = pump_once(0);
        let sent = fake.sent_command_params();
        // Dual-PHY create: 10-byte header + two identical default
        // 16-byte blocks = 42 bytes, phys 0x05.
        let expect_dual: [u8; 42] = [
            0x00, 0x00, 0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0x05, 0x30, 0x00, 0x30, 0x00,
            0x18, 0x00, 0x28, 0x00, 0x00, 0x00, 0x90, 0x01, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00,
            0x30, 0x00, 0x18, 0x00, 0x28, 0x00, 0x00, 0x00, 0x90, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        if sent.last().map(|(o, _)| *o) != Some(op::HCI_LE_EXTENDED_CREATE_CONNECTION)
            || sent.last().map(|(_, p)| p.as_slice()) != Some(&expect_dual[..])
            || central_phase(0) != Some(crate::gap::CentralPhase::Connecting)
        {
            reset_all();
            return TestResult::Fail("dual-PHY extended create bytes mismatch");
        }
        // A second initiation while Connecting is a phase error.
        if central_connect_ext(
            0,
            crate::gap::ExtendedCreateConnection::to_peer_coded(
                crate::gap::PeerAddressType::Public,
                peer,
            ),
        ) != Err(CentralError::WrongPhase)
        {
            reset_all();
            return TestResult::Fail("second extended connect accepted while Connecting");
        }
        // Command Status refusal (0x0C) returns to Idle, no link.
        fake.enqueue_event(cs(op::HCI_LE_EXTENDED_CREATE_CONNECTION, 0x0C));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Idle)
            || connection_count(0) != Some(0)
        {
            reset_all();
            return TestResult::Fail("refused extended create did not return to Idle");
        }
        // Retry on Coded only, from Idle: 26 bytes, phys 0x04.
        if central_connect_ext(
            0,
            crate::gap::ExtendedCreateConnection::to_peer_coded(
                crate::gap::PeerAddressType::Public,
                peer,
            ),
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("Coded retry rejected from Idle");
        }
        let sent = fake.sent_command_params();
        let expect_coded: [u8; 26] = [
            0x00, 0x00, 0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0x04, 0x30, 0x00, 0x30, 0x00,
            0x18, 0x00, 0x28, 0x00, 0x00, 0x00, 0x90, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        if sent.last().map(|(o, _)| *o) != Some(op::HCI_LE_EXTENDED_CREATE_CONNECTION)
            || sent.last().map(|(_, p)| p.as_slice()) != Some(&expect_coded[..])
        {
            reset_all();
            return TestResult::Fail("Coded extended-create bytes mismatch");
        }
        // Enhanced Complete failure (0x3E, Connection Failed to
        // be Established) returns to Idle with no connection.
        fake.enqueue_event(cs(op::HCI_LE_EXTENDED_CREATE_CONNECTION, 0));
        let _ = pump_once(0);
        let handle = 0x0041;
        fake.enqueue_event(le_enhanced_connection_complete_central(0x3E, handle, peer));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Idle)
            || connection_count(0) != Some(0)
        {
            reset_all();
            return TestResult::Fail("failed Enhanced Complete did not return to Idle");
        }
        // Retry again: success, CSA #1 recorded.
        if central_connect_ext(
            0,
            crate::gap::ExtendedCreateConnection::to_peer_coded(
                crate::gap::PeerAddressType::Public,
                peer,
            ),
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("second Coded retry rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_LE_EXTENDED_CREATE_CONNECTION, 0));
        let _ = pump_once(0);
        fake.enqueue_event(le_enhanced_connection_complete_central(0x00, handle, peer));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Connected)
            || connection_count(0) != Some(1)
        {
            reset_all();
            return TestResult::Fail("Coded retry Enhanced Complete did not land connection");
        }
        fake.enqueue_event(le_channel_selection_event(handle, 0x00));
        let _ = pump_once(0);
        let ok = connection_channel_selection(0, handle) == Some(Some(0x00));
        reset_all();
        if !ok {
            return TestResult::Fail("CSA #1 not recorded on Coded connection");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_ext_create_connection_deferred_coded
    );

    /// #1312: phase guards reject out-of-order API calls instead of
    /// issuing commands the controller cannot honour.
    fn smoke_pump_central_wrong_phase() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let mut ok = central_stop_scan(0) == Err(CentralError::WrongPhase);
        let peer = [0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5];
        ok &= central_connect(0, crate::gap::PeerAddressType::Public, peer).is_ok();
        ok &= central_phase(0) == Some(crate::gap::CentralPhase::Connecting);
        ok &= central_start_scan(0, crate::gap::ScanParameters::default())
            == Err(CentralError::WrongPhase);
        ok &= central_connect(0, crate::gap::PeerAddressType::Public, peer)
            == Err(CentralError::WrongPhase);
        ok &= central_stop_scan(0) == Err(CentralError::WrongPhase);
        ok &= central_phase(99).is_none() && central_peers(99).is_none();
        // No extra commands beyond bring-up (8) + the one direct Create.
        ok &= fake.sent_command_params().len() == 9;
        reset_all();
        if !ok {
            return TestResult::Fail("wrong-phase call issued a command or wrong error");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_central_wrong_phase);

    /// The LE central holds several links (as a controller does):
    /// a second create is allowed once the first link is up, and the
    /// phase stays Connected until the last central link drops.
    fn smoke_pump_central_two_links() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let a = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        let b = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let down = |h: u16| Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, (h & 0xFF) as u8, (h >> 8) as u8, 0x13],
        };
        let mut ok = central_connect(0, crate::gap::PeerAddressType::Public, a).is_ok();
        fake.enqueue_event(le_connection_complete_central(0x0041, a));
        let _ = pump_once(0);
        ok &= central_phase(0) == Some(crate::gap::CentralPhase::Connected);
        ok &= central_connect(0, crate::gap::PeerAddressType::Public, b).is_ok();
        ok &= fake.sent_opcodes().last() == Some(&op::HCI_LE_CREATE_CONNECTION);
        ok &= central_phase(0) == Some(crate::gap::CentralPhase::Connecting);
        fake.enqueue_event(le_connection_complete_central(0x0042, b));
        let _ = pump_once(0);
        ok &= central_phase(0) == Some(crate::gap::CentralPhase::Connected)
            && connection_count(0) == Some(2);
        // Both links route ATT to their GATT clients: each is a
        // central link, not only the most recent one.
        ok &= gatt_client_discover_services(0, 0x0041, 0x0001, 0xFFFF).is_ok();
        fake.enqueue_event(down(0x0042));
        let _ = pump_once(0);
        ok &= central_phase(0) == Some(crate::gap::CentralPhase::Connected)
            && connection_count(0) == Some(1);
        fake.enqueue_event(down(0x0041));
        let _ = pump_once(0);
        ok &= central_phase(0) == Some(crate::gap::CentralPhase::Idle)
            && connection_count(0) == Some(0);
        reset_all();
        if !ok {
            return TestResult::Fail("two central links not tracked independently");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_central_two_links);

    /// #823: the full extended-scan sequence against a scripted
    /// controller — parameters → enable → fragmented extended
    /// reports (reassembled) → second peer → scan timeout → stop —
    /// with the outbound command bytes pinned against the Core
    /// Specification field order, not against the encoders under test.
    fn smoke_pump_ext_central_scan_reports() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        // 1. Start extended scan: LE Set Extended Scan Parameters,
        // pinned byte-for-byte against Vol 4 Part E §7.8.64 (1M
        // only, passive, 30 ms / 30 ms, public, accept-all).
        if ext_central_start_scan(0, crate::gap::ExtendedScanParameters::default()).is_err() {
            reset_all();
            return TestResult::Fail("ext_central_start_scan rejected from Idle");
        }
        let sent = fake.sent_command_params();
        let expect_params: [u8; 8] = [0x00, 0x00, 0x01, 0x00, 0x30, 0x00, 0x30, 0x00];
        // Bring-up is 8 commands (#815, #4064): parameters are the 9th.
        if sent.len() != 9
            || sent[8].0 != op::HCI_LE_SET_EXTENDED_SCAN_PARAMETERS
            || sent[8].1 != expect_params
        {
            reset_all();
            return TestResult::Fail("Set Extended Scan Parameters bytes mismatch");
        }
        if ext_central_phase(0) != Some(crate::gap::ExtendedScannerPhase::ParametersSent) {
            reset_all();
            return TestResult::Fail("phase not ParametersSent after ext start_scan");
        }
        // 2. Parameters complete -> Enable(1) issued by the pump.
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_SCAN_PARAMETERS, &[0]));
        let _ = pump_once(0);
        let sent = fake.sent_command_params();
        if sent.len() != 10
            || sent[9].0 != op::HCI_LE_SET_EXTENDED_SCAN_ENABLE
            || sent[9].1 != [0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
        {
            reset_all();
            return TestResult::Fail(
                "Set Extended Scan Enable(1) not issued on parameters complete",
            );
        }
        if ext_central_phase(0) != Some(crate::gap::ExtendedScannerPhase::Scanning) {
            reset_all();
            return TestResult::Fail("phase not Scanning after ext enable");
        }
        // Enable complete itself changes nothing.
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_SCAN_ENABLE, &[0]));
        let _ = pump_once(0);
        if ext_central_phase(0) != Some(crate::gap::ExtendedScannerPhase::Scanning) {
            reset_all();
            return TestResult::Fail("ext enable complete moved phase out of Scanning");
        }
        // 3. Fragmented extended report: first fragment (more to
        // come) pends, second (complete) publishes reassembled data.
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        fake.enqueue_event(le_ext_advertising_report(
            0x0021,
            0x00,
            peer,
            0x01,
            0x02,
            0x03,
            -10,
            -60,
            &[0x02, 0x01, 0x06],
        ));
        let _ = pump_once(0);
        let peers = ext_central_peers(0).unwrap_or_default();
        if peers.len() != 1 || !peers[0].ad_data.is_empty() || !peers[0].reassembling {
            reset_all();
            return TestResult::Fail("first fragment should pend, not publish");
        }
        fake.enqueue_event(le_ext_advertising_report(
            0x0001,
            0x00,
            peer,
            0x01,
            0x02,
            0x03,
            -10,
            -55,
            &[0x05, 0x09, b'N', b'A', b'R', b'F'],
        ));
        let _ = pump_once(0);
        let peers = ext_central_peers(0).unwrap_or_default();
        if peers.len() != 1
            || peers[0].ad_data != [0x02, 0x01, 0x06, 0x05, 0x09, b'N', b'A', b'R', b'F']
            || peers[0].last_rssi != -55
            || peers[0].primary_phy != 0x01
            || peers[0].secondary_phy != 0x02
            || peers[0].sid != 0x03
            || peers[0].tx_power != -10
            || peers[0].reassembling
        {
            reset_all();
            return TestResult::Fail("complete fragment did not publish reassembled peer");
        }
        // Second peer (legacy extended report, SID 0xFF): distinct.
        fake.enqueue_event(le_ext_advertising_report(
            0x0010,
            0x01,
            [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5],
            0x01,
            0x00,
            0xFF,
            0x7F,
            -70,
            &[0x02, 0x01, 0x06],
        ));
        let _ = pump_once(0);
        if ext_central_peers(0).map(|p| p.len()) != Some(2) {
            reset_all();
            return TestResult::Fail("second extended peer not recorded");
        }
        // 4. Scan timeout ends the scan on its own.
        fake.enqueue_event(Event {
            code: EventCode::LeMeta as u8,
            params: alloc::vec![0x11],
        });
        let _ = pump_once(0);
        if ext_central_phase(0) != Some(crate::gap::ExtendedScannerPhase::Idle) {
            reset_all();
            return TestResult::Fail("scan timeout should return to Idle");
        }
        // 5. Restart, then stop: disable issued, completion to Idle.
        if ext_central_start_scan(0, crate::gap::ExtendedScanParameters::default()).is_err() {
            reset_all();
            return TestResult::Fail("ext restart rejected from Idle");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_SCAN_PARAMETERS, &[0]));
        let _ = pump_once(0);
        if ext_central_phase(0) != Some(crate::gap::ExtendedScannerPhase::Scanning) {
            reset_all();
            return TestResult::Fail("ext restart did not reach Scanning");
        }
        if ext_central_stop_scan(0).is_err() {
            reset_all();
            return TestResult::Fail("ext_central_stop_scan rejected from Scanning");
        }
        let sent = fake.sent_command_params();
        let last = sent.last().cloned();
        if last
            != Some((
                op::HCI_LE_SET_EXTENDED_SCAN_ENABLE,
                alloc::vec![0, 0, 0, 0, 0, 0],
            ))
        {
            reset_all();
            return TestResult::Fail("stop did not issue Set Extended Scan Enable(0)");
        }
        if ext_central_phase(0) != Some(crate::gap::ExtendedScannerPhase::ScanStopping) {
            reset_all();
            return TestResult::Fail("phase not ScanStopping after ext stop");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_SCAN_ENABLE, &[0]));
        let _ = pump_once(0);
        if ext_central_phase(0) != Some(crate::gap::ExtendedScannerPhase::Idle) {
            reset_all();
            return TestResult::Fail("disable complete should return to Idle");
        }
        // 6. A rejected enable(1) leaves the scanner Idle — scanning
        // never started — instead of stranding it in Scanning.
        if ext_central_start_scan(0, crate::gap::ExtendedScanParameters::default()).is_err() {
            reset_all();
            return TestResult::Fail("ext restart rejected from Idle");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_SCAN_PARAMETERS, &[0]));
        let _ = pump_once(0);
        if ext_central_phase(0) != Some(crate::gap::ExtendedScannerPhase::Scanning) {
            reset_all();
            return TestResult::Fail("ext restart did not reach Scanning");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_SCAN_ENABLE, &[0x0C]));
        let _ = pump_once(0);
        if ext_central_phase(0) != Some(crate::gap::ExtendedScannerPhase::Idle) {
            reset_all();
            return TestResult::Fail("rejected ext enable should return to Idle");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_ext_central_scan_reports);

    /// #823: the full advertising-set chain against a scripted
    /// controller — parameters → data → scan response → enable →
    /// terminated → restart (no scan response) → stop — with the
    /// outbound command bytes pinned against the Core Specification
    /// field order, not against the encoders under test.
    fn smoke_pump_ext_adv_start_chain() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let data: [u8; 9] = [0x02, 0x01, 0x06, 0x05, 0x09, b'N', b'A', b'R', b'F'];
        let scan_rsp: [u8; 3] = [0x02, 0x01, 0x06];
        // 1. Start set 0: LE Set Extended Advertising Parameters,
        // pinned byte-for-byte against Vol 4 Part E §7.8.53
        // (default: legacy connectable, 100 ms, all channels,
        // controller-chosen Tx power).
        if ext_adv_start(
            0,
            crate::gap::ExtendedAdvertisingParameters::default(),
            &data,
            Some(&scan_rsp),
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("ext_adv_start rejected from Idle");
        }
        let sent = fake.sent_command_params();
        let expect_params: [u8; 25] = [
            0x00, 0x13, 0x00, 0xA0, 0x00, 0x00, 0xA0, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x7F, 0x01, 0x00, 0x01, 0x00, 0x00,
        ];
        // Bring-up is 8 commands (#815, #4064): parameters are the 9th.
        if sent.len() != 9
            || sent[8].0 != op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS
            || sent[8].1 != expect_params
        {
            reset_all();
            return TestResult::Fail("Set Extended Advertising Parameters bytes mismatch");
        }
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::ParametersSent) {
            reset_all();
            return TestResult::Fail("phase not ParametersSent after ext_adv_start");
        }
        if ext_adv_selected_tx_power(0, 0).is_some() {
            reset_all();
            return TestResult::Fail("Tx power must be None before parameters complete");
        }
        // 2. Parameters complete (selected Tx power -10) -> data.
        fake.enqueue_event(cc(
            op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS,
            &[0, 0xF6],
        ));
        let _ = pump_once(0);
        let sent = fake.sent_command_params();
        let expect_data: [u8; 13] = [
            0x00, 0x03, 0x01, 0x09, 0x02, 0x01, 0x06, 0x05, 0x09, b'N', b'A', b'R', b'F',
        ];
        if sent.len() != 10
            || sent[9].0 != op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA
            || sent[9].1 != expect_data
        {
            reset_all();
            return TestResult::Fail(
                "Set Extended Advertising Data not issued on parameters complete",
            );
        }
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::Configuring)
            || ext_adv_selected_tx_power(0, 0) != Some(-10)
        {
            reset_all();
            return TestResult::Fail("phase not Configuring / Tx power not recorded");
        }
        // 3. Data complete -> scan response data.
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA, &[0]));
        let _ = pump_once(0);
        let sent = fake.sent_command_params();
        if sent.len() != 11
            || sent[10].0 != op::HCI_LE_SET_EXTENDED_SCAN_RESPONSE_DATA
            || sent[10].1 != [0x00, 0x03, 0x01, 0x03, 0x02, 0x01, 0x06]
        {
            reset_all();
            return TestResult::Fail("Set Extended Scan Response Data not issued on data complete");
        }
        // 4. Scan response complete -> enable.
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_SCAN_RESPONSE_DATA, &[0]));
        let _ = pump_once(0);
        let sent = fake.sent_command_params();
        if sent.len() != 12
            || sent[11].0 != op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE
            || sent[11].1 != [0x01, 0x01, 0x00, 0x00, 0x00, 0x00]
        {
            reset_all();
            return TestResult::Fail(
                "Set Extended Advertising Enable not issued on scan-response complete",
            );
        }
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::Enabling) {
            reset_all();
            return TestResult::Fail("phase not Enabling after enable issued");
        }
        // 5. Enable complete -> Advertising. A scan request received
        // while advertising leaves the phase alone.
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE, &[0]));
        let _ = pump_once(0);
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::Advertising) {
            reset_all();
            return TestResult::Fail("enable complete should reach Advertising");
        }
        fake.enqueue_event(Event {
            code: EventCode::LeMeta as u8,
            params: alloc::vec![0x13, 0x00, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        });
        let _ = pump_once(0);
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::Advertising) {
            reset_all();
            return TestResult::Fail("scan request must not move the advertising phase");
        }
        // 6. Set terminated (duration/max-events reached) -> Idle.
        fake.enqueue_event(Event {
            code: EventCode::LeMeta as u8,
            params: alloc::vec![0x12, 0x00, 0x00, 0x00, 0x00, 0x03],
        });
        let _ = pump_once(0);
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::Idle) {
            reset_all();
            return TestResult::Fail("set terminated should return to Idle");
        }
        // 7. Restart without scan response: data complete goes
        // straight to enable.
        if ext_adv_start(
            0,
            crate::gap::ExtendedAdvertisingParameters::default(),
            &data,
            None,
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("ext_adv_start restart rejected from Idle");
        }
        fake.enqueue_event(cc(
            op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS,
            &[0, 0x00],
        ));
        let _ = pump_once(0);
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA, &[0]));
        let _ = pump_once(0);
        let sent = fake.sent_command_params();
        let last = sent.last().cloned();
        if last
            != Some((
                op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE,
                alloc::vec![0x01, 0x01, 0x00, 0x00, 0x00, 0x00],
            ))
        {
            reset_all();
            return TestResult::Fail("restart without scan response should enable after data");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE, &[0]));
        let _ = pump_once(0);
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::Advertising) {
            reset_all();
            return TestResult::Fail("restart enable complete should reach Advertising");
        }
        // 8. Stop: disable issued, completion to Idle.
        if ext_adv_stop(0, 0).is_err() {
            reset_all();
            return TestResult::Fail("ext_adv_stop rejected from Advertising");
        }
        let sent = fake.sent_command_params();
        let last = sent.last().cloned();
        if last
            != Some((
                op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE,
                alloc::vec![0x00, 0x01, 0x00, 0x00, 0x00, 0x00],
            ))
        {
            reset_all();
            return TestResult::Fail("stop did not issue disable-one for the set");
        }
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::Disabling) {
            reset_all();
            return TestResult::Fail("phase not Disabling after ext_adv_stop");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE, &[0]));
        let _ = pump_once(0);
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::Idle) {
            reset_all();
            return TestResult::Fail("disable complete should return to Idle");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_ext_adv_start_chain);

    /// #823: extended failure + wrong-phase handling — oversize data
    /// is refused before any command, a second start mid-chain is
    /// refused, and a failed parameters completion drops the set so
    /// a later start can retry.
    fn smoke_pump_ext_adv_failure_and_wrong_phase() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        if ext_central_stop_scan(0) != Err(CentralError::WrongPhase) {
            reset_all();
            return TestResult::Fail("ext stop from Idle must be WrongPhase");
        }
        if ext_adv_stop(0, 0) != Err(CentralError::WrongPhase) {
            reset_all();
            return TestResult::Fail("ext_adv_stop with no set must be WrongPhase");
        }
        // 252-byte payload exceeds the 251-byte extended maximum.
        let big = [0u8; 252];
        if ext_adv_start(
            0,
            crate::gap::ExtendedAdvertisingParameters::default(),
            &big,
            None,
        ) != Err(CentralError::BadData)
        {
            reset_all();
            return TestResult::Fail("oversize advertising data must be BadData");
        }
        // Bring-up is 8 commands (#815, #4064): nothing else sent yet.
        if fake.sent_command_params().len() != 8 {
            reset_all();
            return TestResult::Fail("BadData start must not issue a command");
        }
        // Start set 0; a second start (any handle) mid-chain is
        // refused, as is a stop while still configuring.
        let data: [u8; 3] = [0x02, 0x01, 0x06];
        if ext_adv_start(
            0,
            crate::gap::ExtendedAdvertisingParameters::default(),
            &data,
            None,
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("ext_adv_start rejected from Idle");
        }
        let params1 = crate::gap::ExtendedAdvertisingParameters {
            handle: 0x01,
            ..Default::default()
        };
        if ext_adv_start(0, params1, &data, None) != Err(CentralError::WrongPhase) {
            reset_all();
            return TestResult::Fail("second start mid-chain must be WrongPhase");
        }
        if ext_adv_stop(0, 0) != Err(CentralError::WrongPhase) {
            reset_all();
            return TestResult::Fail("stop while configuring must be WrongPhase");
        }
        // Failed parameters completion drops the set to Idle and
        // clears the chain, so a retry works.
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS, &[0x05]));
        let _ = pump_once(0);
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::Idle) {
            reset_all();
            return TestResult::Fail("failed parameters should return to Idle");
        }
        if ext_adv_start(
            0,
            crate::gap::ExtendedAdvertisingParameters::default(),
            &data,
            None,
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("retry after failed parameters rejected");
        }
        // Extended scan failure: refused parameters drop to Idle.
        fake.enqueue_event(cc(
            op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS,
            &[0, 0x00],
        ));
        let _ = pump_once(0);
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA, &[0]));
        let _ = pump_once(0);
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_ADVERTISING_ENABLE, &[0]));
        let _ = pump_once(0);
        if ext_adv_phase(0, 0) != Some(crate::gap::AdvertisingSetPhase::Advertising) {
            reset_all();
            return TestResult::Fail("retry chain should reach Advertising");
        }
        if ext_central_start_scan(0, crate::gap::ExtendedScanParameters::default()).is_err() {
            reset_all();
            return TestResult::Fail("ext scan start rejected from Idle");
        }
        if ext_central_start_scan(0, crate::gap::ExtendedScanParameters::default())
            != Err(CentralError::WrongPhase)
        {
            reset_all();
            return TestResult::Fail("second ext scan start must be WrongPhase");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_EXTENDED_SCAN_PARAMETERS, &[0x0C]));
        let _ = pump_once(0);
        if ext_central_phase(0) != Some(crate::gap::ExtendedScannerPhase::Idle) {
            reset_all();
            return TestResult::Fail("failed ext scan parameters should return to Idle");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_ext_adv_failure_and_wrong_phase);

    /// #1315: the full Classic sequence against a scripted
    /// controller — inquiry → result → complete → scan-enable →
    /// page/create-connection → complete → disconnect — with the
    /// outbound command bytes pinned against the Core Specification
    /// field order, not against the builders under test.
    fn smoke_pump_classic_inquiry_page_sequence() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        // 1. Start inquiry: HCI_Inquiry, pinned byte-for-byte
        // against Vol 4 Part E §7.1.1 (GIAC, 8 x 1.28 s, unlimited
        // responses).
        if classic_start_inquiry(0, crate::classic::GIAC, 8, 0).is_err() {
            reset_all();
            return TestResult::Fail("classic_start_inquiry rejected from Idle");
        }
        let sent = fake.sent_command_params();
        let expect_inquiry: [u8; 5] = [0x33, 0x8B, 0x9E, 0x08, 0x00];
        // Bring-up is 8 commands (#815, #4064): the inquiry is the 9th.
        if sent.len() != 9 || sent[8].0 != op::HCI_INQUIRY || sent[8].1 != expect_inquiry {
            reset_all();
            return TestResult::Fail("HCI_Inquiry bytes mismatch");
        }
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Inquiring) {
            reset_all();
            return TestResult::Fail("phase not Inquiring after start_inquiry");
        }
        // Command Status (accepted) keeps Inquiring.
        fake.enqueue_event(cs(op::HCI_INQUIRY, 0));
        let _ = pump_once(0);
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Inquiring) {
            reset_all();
            return TestResult::Fail("accepted Command Status moved phase out of Inquiring");
        }
        // 2. Inquiry Result: peer recorded with its paging
        // parameters; a re-report refreshes instead of duplicating.
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        let cod = [0x10, 0x01, 0x00];
        fake.enqueue_event(inquiry_result_event(peer, 0x01, cod, 0x1234));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        if peers.len() != 1
            || peers[0].bd_addr != peer
            || peers[0].page_scan_repetition_mode != 0x01
            || peers[0].class_of_device != cod
            || peers[0].clock_offset != 0x1234
        {
            reset_all();
            return TestResult::Fail("inquiry result not recorded as peer");
        }
        fake.enqueue_event(inquiry_result_event(peer, 0x02, cod, 0x5678));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        if peers.len() != 1
            || peers[0].page_scan_repetition_mode != 0x02
            || peers[0].clock_offset != 0x5678
        {
            reset_all();
            return TestResult::Fail("peer re-report duplicated instead of refreshing");
        }
        // 3. Inquiry Complete ends the scan.
        fake.enqueue_event(inquiry_complete_event(0));
        let _ = pump_once(0);
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Idle) {
            reset_all();
            return TestResult::Fail("inquiry complete did not return to Idle");
        }
        // 4. Scan enable (both): accepted on Command Complete.
        if classic_write_scan_enable(0, 3).is_err() {
            reset_all();
            return TestResult::Fail("classic_write_scan_enable rejected");
        }
        let sent = fake.sent_command_params();
        if sent.last().map(|(o, p)| (*o, p.as_slice()))
            != Some((op::HCI_WRITE_SCAN_ENABLE, [0x03].as_slice()))
        {
            reset_all();
            return TestResult::Fail("Write Scan Enable bytes mismatch");
        }
        fake.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, &[0]));
        let _ = pump_once(0);
        if classic_scan_mode(0) != Some(3) {
            reset_all();
            return TestResult::Fail("accepted scan enable did not record mode 3");
        }
        // 5. Page the discovered peer: Create Connection, pinned
        // byte-for-byte against Vol 4 Part E §7.1.5 (BD_ADDR,
        // packet types 0xCC18, PSRM 0x02, reserved 0, clock offset
        // 0x5678, allow role switch).
        if classic_connect(0, peer).is_err() {
            reset_all();
            return TestResult::Fail("classic_connect rejected from Idle");
        }
        let sent = fake.sent_command_params();
        let expect_create: [u8; 13] = [
            0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0x18, 0xCC, 0x02, 0x00, 0x78, 0x56, 0x01,
        ];
        if sent.last().map(|(o, p)| (*o, p.as_slice()))
            != Some((op::HCI_CREATE_CONNECTION, expect_create.as_slice()))
        {
            reset_all();
            return TestResult::Fail("HCI_Create_Connection bytes mismatch");
        }
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Paging) {
            reset_all();
            return TestResult::Fail("phase not Paging after connect");
        }
        // Command Status (accepted) keeps Paging; Connection
        // Complete lands the connection.
        fake.enqueue_event(cs(op::HCI_CREATE_CONNECTION, 0));
        let _ = pump_once(0);
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Paging) {
            reset_all();
            return TestResult::Fail("accepted Command Status moved phase out of Paging");
        }
        let handle = 0x0042;
        fake.enqueue_event(classic_connection_complete(handle, peer));
        let _ = pump_once(0);
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Connected)
            || connection_count(0) != Some(1)
        {
            reset_all();
            return TestResult::Fail("connection complete did not land classic connection");
        }
        // 6. Disconnect returns to Idle.
        fake.enqueue_event(Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, 0x42, 0x00, 0x13],
        });
        let _ = pump_once(0);
        let ok = connection_count(0) == Some(0)
            && classic_phase(0) == Some(crate::classic::ClassicPhase::Idle);
        reset_all();
        if !ok {
            return TestResult::Fail("disconnect did not return classic to Idle");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_classic_inquiry_page_sequence);

    /// #1315: connecting while inquiring cancels the inquiry and
    /// defers the page until Inquiry Complete — the controller is
    /// never asked to page while it is still inquiring. A rejected
    /// page returns to Idle with no connection, and an undiscovered
    /// address is paged with the default parameters.
    fn smoke_pump_classic_inquiry_cancel_deferred_page() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        if classic_start_inquiry(0, crate::classic::GIAC, 8, 0).is_err() {
            reset_all();
            return TestResult::Fail("classic_start_inquiry rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_INQUIRY, 0));
        let _ = pump_once(0);
        let peer = [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5];
        fake.enqueue_event(inquiry_result_event(peer, 0x01, [0x10, 0x01, 0x00], 0x0ABC));
        let _ = pump_once(0);
        // Connect from Inquiring: Inquiry_Cancel issued, page deferred.
        if classic_connect(0, peer).is_err() {
            reset_all();
            return TestResult::Fail("classic_connect rejected from Inquiring");
        }
        let sent = fake.sent_command_params();
        if sent.last().map(|(o, _)| *o) != Some(op::HCI_INQUIRY_CANCEL)
            || classic_phase(0) != Some(crate::classic::ClassicPhase::InquiryStopping)
        {
            reset_all();
            return TestResult::Fail("connect did not cancel inquiry first");
        }
        // Cancel accepted: still InquiryStopping, no Create yet.
        fake.enqueue_event(cc(op::HCI_INQUIRY_CANCEL, &[0]));
        let _ = pump_once(0);
        if classic_phase(0) != Some(crate::classic::ClassicPhase::InquiryStopping)
            || fake
                .sent_command_params()
                .iter()
                .any(|(o, _)| *o == op::HCI_CREATE_CONNECTION)
        {
            reset_all();
            return TestResult::Fail("Create issued before Inquiry Complete");
        }
        // Inquiry Complete issues the deferred page with the
        // discovered paging parameters.
        fake.enqueue_event(inquiry_complete_event(0));
        let _ = pump_once(0);
        let sent = fake.sent_command_params();
        let expect_create: [u8; 13] = [
            0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0x18, 0xCC, 0x01, 0x00, 0xBC, 0x0A, 0x01,
        ];
        if sent.last().map(|(o, p)| (*o, p.as_slice()))
            != Some((op::HCI_CREATE_CONNECTION, expect_create.as_slice()))
            || classic_phase(0) != Some(crate::classic::ClassicPhase::Paging)
        {
            reset_all();
            return TestResult::Fail("deferred page not issued on Inquiry Complete");
        }
        // Page rejected by Command Status: Idle, no connection.
        fake.enqueue_event(cs(op::HCI_CREATE_CONNECTION, 0x0C));
        let _ = pump_once(0);
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Idle)
            || connection_count(0) != Some(0)
        {
            reset_all();
            return TestResult::Fail("rejected page did not return to Idle");
        }
        // Undiscovered address: repetition mode R2, no clock offset.
        let expect_create: [u8; 13] = [
            0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0x18, 0xCC, 0x02, 0x00, 0x00, 0x00, 0x01,
        ];
        if classic_connect(0, [0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5]) != Ok(())
            || fake
                .sent_command_params()
                .last()
                .map(|(o, p)| (*o, p.as_slice()))
                != Some((op::HCI_CREATE_CONNECTION, expect_create.as_slice()))
        {
            reset_all();
            return TestResult::Fail("an undiscovered peer was not paged with the defaults");
        }
        // Cancel while paging is a wrong-phase call.
        let ok = classic_cancel_inquiry(0) == Err(ClassicError::WrongPhase);
        reset_all();
        if !ok {
            return TestResult::Fail("cancel from Idle did not fail WrongPhase");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_classic_inquiry_cancel_deferred_page
    );

    /// #1315: failure paths fail closed — a refused inquiry returns
    /// to Idle without recording anything (and a retry works),
    /// malformed inquiry results record nothing, a failed inquiry
    /// drops a deferred page, a refused scan enable records no
    /// mode, and an out-of-range scan mode is rejected outright.
    fn smoke_pump_classic_failure_and_malformed() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        if classic_start_inquiry(0, crate::classic::GIAC, 8, 0).is_err() {
            reset_all();
            return TestResult::Fail("classic_start_inquiry rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_INQUIRY, 0x0C));
        let _ = pump_once(0);
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Idle) {
            reset_all();
            return TestResult::Fail("refused inquiry did not return to Idle");
        }
        // Retry works: no wedge from the failure.
        if classic_start_inquiry(0, crate::classic::GIAC, 8, 0).is_err() {
            reset_all();
            return TestResult::Fail("retry start_inquiry rejected after failure");
        }
        fake.enqueue_event(cs(op::HCI_INQUIRY, 0));
        let _ = pump_once(0);
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Inquiring) {
            reset_all();
            return TestResult::Fail("retry inquiry did not reach Inquiring");
        }
        // Malformed result (claims 2 entries, carries 1) records
        // nothing and panics nothing.
        let mut bad = alloc::vec![0x02];
        bad.extend_from_slice(&[0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5]);
        bad.extend_from_slice(&[0x01, 0x00, 0x00, 0x10, 0x01, 0x00, 0x34, 0x12]);
        fake.enqueue_event(Event {
            code: EventCode::InquiryResult as u8,
            params: bad,
        });
        let _ = pump_once(0);
        if classic_peers(0).map(|p| p.len()) != Some(0) {
            reset_all();
            return TestResult::Fail("malformed inquiry result recorded a peer");
        }
        // Zero-response result likewise records nothing.
        fake.enqueue_event(Event {
            code: EventCode::InquiryResult as u8,
            params: alloc::vec![0x00],
        });
        let _ = pump_once(0);
        if classic_peers(0).map(|p| p.len()) != Some(0) {
            reset_all();
            return TestResult::Fail("zero-response result recorded a peer");
        }
        // Deferred page dropped when the inquiry itself fails.
        let peer = [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5];
        fake.enqueue_event(inquiry_result_event(peer, 0x01, [0x10, 0x01, 0x00], 0x0ABC));
        let _ = pump_once(0);
        if classic_connect(0, peer).is_err() {
            reset_all();
            return TestResult::Fail("classic_connect rejected from Inquiring");
        }
        fake.enqueue_event(cc(op::HCI_INQUIRY_CANCEL, &[0]));
        let _ = pump_once(0);
        fake.enqueue_event(inquiry_complete_event(0x0C));
        let _ = pump_once(0);
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Idle)
            || fake
                .sent_command_params()
                .iter()
                .any(|(o, _)| *o == op::HCI_CREATE_CONNECTION)
        {
            reset_all();
            return TestResult::Fail("failed inquiry issued the deferred page");
        }
        // Refused scan enable records no mode.
        if classic_write_scan_enable(0, 2).is_err() {
            reset_all();
            return TestResult::Fail("classic_write_scan_enable rejected");
        }
        fake.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, &[0x0C]));
        let _ = pump_once(0);
        if classic_scan_mode(0) != Some(0) {
            reset_all();
            return TestResult::Fail("refused scan enable recorded a mode");
        }
        // Out-of-range mode rejected without issuing a command.
        let before = fake.sent_command_params().len();
        let ok = classic_write_scan_enable(0, 4) == Err(ClassicError::BadScanMode)
            && fake.sent_command_params().len() == before;
        reset_all();
        if !ok {
            return TestResult::Fail("scan mode 4 did not fail BadScanMode");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_classic_failure_and_malformed);

    /// HCI_Inquiry_Result_with_RSSI event (§7.7.33): Num_Responses
    /// and one 14-byte entry (BD_ADDR, PSRM, Reserved, CoD,
    /// Clock_Offset, RSSI).
    fn inquiry_result_with_rssi_event(
        bd_addr: [u8; 6],
        psrm: u8,
        cod: [u8; 3],
        clock_offset: u16,
        rssi: i8,
    ) -> Event {
        let mut params = alloc::vec![0x01];
        params.extend_from_slice(&bd_addr);
        params.push(psrm);
        params.push(0x00); // reserved
        params.extend_from_slice(&cod);
        params.extend_from_slice(&clock_offset.to_le_bytes());
        params.push(rssi as u8);
        Event {
            code: EventCode::InquiryResultWithRssi as u8,
            params,
        }
    }

    /// HCI_Extended_Inquiry_Result event (§7.7.38):
    /// Num_Responses + one 254-byte entry (14-byte RSSI entry +
    /// 240-byte EIR).
    fn extended_inquiry_result_event(
        bd_addr: [u8; 6],
        psrm: u8,
        cod: [u8; 3],
        clock_offset: u16,
        rssi: i8,
        eir: &[u8; 240],
    ) -> Event {
        let mut params = alloc::vec![0x01];
        params.extend_from_slice(&bd_addr);
        params.push(psrm);
        params.push(0x00); // reserved
        params.extend_from_slice(&cod);
        params.extend_from_slice(&clock_offset.to_le_bytes());
        params.push(rssi as u8);
        params.extend_from_slice(eir);
        Event {
            code: EventCode::ExtendedInquiryResult as u8,
            params,
        }
    }

    /// HCI_Remote_Name_Request_Complete event (§7.7.7): Status(1)
    /// + BD_ADDR(6) + Remote_Name(248, NUL-padded).
    fn remote_name_complete_event(status: u8, bd_addr: [u8; 6], name: &[u8]) -> Event {
        let mut params = alloc::vec![status];
        params.extend_from_slice(&bd_addr);
        let mut field = [0u8; 248];
        let n = name.len().min(248);
        field[..n].copy_from_slice(&name[..n]);
        params.extend_from_slice(&field);
        Event {
            code: EventCode::RemoteNameRequestComplete as u8,
            params,
        }
    }

    /// Build a 240-byte EIR block from (AD type, payload) records,
    /// zero-padded like a controller that sends no further records.
    fn eir_block(records: &[(u8, &[u8])]) -> [u8; 240] {
        let mut buf = alloc::vec::Vec::new();
        for (ad_type, payload) in records {
            crate::gap::append_record(&mut buf, *ad_type, payload);
        }
        let mut eir = [0u8; 240];
        eir[..buf.len()].copy_from_slice(&buf);
        eir
    }

    /// #1315 remainder: EIR + RSSI + Remote Name Request. Inquiry
    /// mode 2 arms the 0x22/0x2F results; an RSSI result records
    /// the signal strength, an EIR result records RSSI + the local
    /// name (Complete wins over Shortened, a nameless re-report
    /// keeps the old name, a malformed EIR records the peer but no
    /// name, and a standard re-report keeps the RSSI); the name
    /// request is pinned byte-for-byte against §7.1.19, is
    /// single-flight, and delivers the name on Complete.
    fn smoke_pump_classic_eir_rssi_remote_name() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        // 1. Write Inquiry Mode 2 (RSSI or EIR): accepted on
        // Command Complete.
        if classic_write_inquiry_mode(0, 2).is_err() {
            reset_all();
            return TestResult::Fail("classic_write_inquiry_mode rejected");
        }
        let sent = fake.sent_command_params();
        if sent.last().map(|(o, p)| (*o, p.as_slice()))
            != Some((op::HCI_WRITE_INQUIRY_MODE, [0x02].as_slice()))
        {
            reset_all();
            return TestResult::Fail("Write Inquiry Mode bytes mismatch");
        }
        fake.enqueue_event(cc(op::HCI_WRITE_INQUIRY_MODE, &[0]));
        let _ = pump_once(0);
        if classic_inquiry_mode(0) != Some(2) {
            reset_all();
            return TestResult::Fail("accepted inquiry mode did not record mode 2");
        }
        // 2. Start inquiry.
        if classic_start_inquiry(0, crate::classic::GIAC, 8, 0).is_err() {
            reset_all();
            return TestResult::Fail("classic_start_inquiry rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_INQUIRY, 0));
        let _ = pump_once(0);
        // 3. RSSI result: peer A recorded with its signal strength
        // and no name yet.
        let peer_a = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        let cod = [0x10, 0x01, 0x00];
        fake.enqueue_event(inquiry_result_with_rssi_event(
            peer_a, 0x01, cod, 0x1234, -52,
        ));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        if peers.len() != 1
            || peers[0].bd_addr != peer_a
            || peers[0].rssi != Some(-52)
            || peers[0].name_len != 0
        {
            reset_all();
            return TestResult::Fail("RSSI result not recorded with RSSI");
        }
        // 4. EIR result: peer B recorded with RSSI + the Complete
        // Local Name (a TX Power record in the same block is
        // skipped by the AD walker).
        let peer_b = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        let eir = eir_block(&[
            (crate::gap::AD_COMPLETE_LOCAL_NAME, b"Headset-X"),
            (crate::gap::AD_TX_POWER_LEVEL, &[17]),
        ]);
        fake.enqueue_event(extended_inquiry_result_event(
            peer_b, 0x02, cod, 0x5678, -70, &eir,
        ));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        if peers.len() != 2
            || peers[1].bd_addr != peer_b
            || peers[1].rssi != Some(-70)
            || peers[1].name_bytes() != b"Headset-X"
        {
            reset_all();
            return TestResult::Fail("EIR result not recorded with RSSI + name");
        }
        // 5. EIR re-report with a Shortened name refreshes the
        // name and RSSI; a nameless re-report keeps the name.
        let eir_short = eir_block(&[(crate::gap::AD_SHORTENED_LOCAL_NAME, b"HS-X")]);
        fake.enqueue_event(extended_inquiry_result_event(
            peer_b, 0x02, cod, 0x5678, -65, &eir_short,
        ));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        if peers[1].rssi != Some(-65) || peers[1].name_bytes() != b"HS-X" {
            reset_all();
            return TestResult::Fail("EIR re-report did not refresh name + RSSI");
        }
        let eir_noname = eir_block(&[(crate::gap::AD_TX_POWER_LEVEL, &[12])]);
        fake.enqueue_event(extended_inquiry_result_event(
            peer_b,
            0x02,
            cod,
            0x5678,
            -60,
            &eir_noname,
        ));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        if peers[1].rssi != Some(-60) || peers[1].name_bytes() != b"HS-X" {
            reset_all();
            return TestResult::Fail("nameless EIR re-report cleared the name");
        }
        // 6. Malformed EIR (first record claims 255 bytes in a
        // 240-byte block): peer recorded with RSSI, no name.
        let peer_c = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        let mut bad_eir = [0u8; 240];
        bad_eir[0] = 0xFF;
        bad_eir[1] = crate::gap::AD_COMPLETE_LOCAL_NAME;
        fake.enqueue_event(extended_inquiry_result_event(
            peer_c, 0x01, cod, 0x1111, -80, &bad_eir,
        ));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        if peers.len() != 3
            || peers[2].bd_addr != peer_c
            || peers[2].rssi != Some(-80)
            || peers[2].name_len != 0
        {
            reset_all();
            return TestResult::Fail("malformed EIR recorded a name or dropped the peer");
        }
        // 7. Standard re-report of peer A keeps its RSSI.
        fake.enqueue_event(inquiry_result_event(peer_a, 0x03, cod, 0x4321));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        if peers[0].page_scan_repetition_mode != 0x03
            || peers[0].clock_offset != 0x4321
            || peers[0].rssi != Some(-52)
        {
            reset_all();
            return TestResult::Fail("standard re-report cleared the RSSI");
        }
        // 8. Inquiry Complete ends the scan.
        fake.enqueue_event(inquiry_complete_event(0));
        let _ = pump_once(0);
        if classic_phase(0) != Some(crate::classic::ClassicPhase::Idle) {
            reset_all();
            return TestResult::Fail("inquiry complete did not return to Idle");
        }
        // 9. Remote Name Request for peer A: pinned byte-for-byte
        // against Vol 4 Part E §7.1.19 (BD_ADDR, PSRM 0x03,
        // reserved 0, clock offset 0x4321).
        if classic_request_remote_name(0, peer_a).is_err() {
            reset_all();
            return TestResult::Fail("classic_request_remote_name rejected from Idle");
        }
        let sent = fake.sent_command_params();
        let expect_name_req: [u8; 10] =
            [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x03, 0x00, 0x21, 0x43];
        if sent.last().map(|(o, p)| (*o, p.as_slice()))
            != Some((op::HCI_REMOTE_NAME_REQUEST, expect_name_req.as_slice()))
        {
            reset_all();
            return TestResult::Fail("HCI_Remote_Name_Request bytes mismatch");
        }
        // Accepted Command Status keeps the request in flight: a
        // second request is refused without issuing a command.
        fake.enqueue_event(cs(op::HCI_REMOTE_NAME_REQUEST, 0));
        let _ = pump_once(0);
        let before = fake.sent_command_params().len();
        if classic_request_remote_name(0, peer_b) != Err(ClassicError::NameRequestPending)
            || fake.sent_command_params().len() != before
        {
            reset_all();
            return TestResult::Fail("second name request did not fail NameRequestPending");
        }
        // 10. Remote Name Request Complete delivers the name.
        fake.enqueue_event(remote_name_complete_event(0, peer_a, b"Speaker One"));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        if peers[0].name_bytes() != b"Speaker One" {
            reset_all();
            return TestResult::Fail("remote name not delivered to peer table");
        }
        // 11. A refused name request frees the slot (retry works),
        // and a failed Complete records no name.
        if classic_request_remote_name(0, peer_b).is_err() {
            reset_all();
            return TestResult::Fail("name request rejected after previous completed");
        }
        fake.enqueue_event(cs(op::HCI_REMOTE_NAME_REQUEST, 0x0C));
        let _ = pump_once(0);
        if classic_request_remote_name(0, peer_b).is_err() {
            reset_all();
            return TestResult::Fail("refused name request did not free the slot");
        }
        fake.enqueue_event(cs(op::HCI_REMOTE_NAME_REQUEST, 0));
        let _ = pump_once(0);
        fake.enqueue_event(remote_name_complete_event(0x04, peer_b, b"Should Not Land"));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        let ok = peers[1].name_bytes() == b"HS-X";
        reset_all();
        if !ok {
            return TestResult::Fail("failed name complete overwrote the EIR name");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_classic_eir_rssi_remote_name);

    /// #1315 remainder: name-request guards fail closed — an
    /// out-of-range inquiry mode is rejected, a refused inquiry
    /// mode records nothing, an undiscovered peer is refused, a
    /// request during inquiry is refused, malformed/zero-response
    /// RSSI/EIR results record nothing, and a Remote Name Request
    /// Complete for any address other than the pending one is
    /// ignored without freeing the slot.
    fn smoke_pump_classic_remote_name_guards() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        // Out-of-range inquiry mode rejected without a command.
        let before = fake.sent_command_params().len();
        let ok = classic_write_inquiry_mode(0, 3) == Err(ClassicError::BadInquiryMode)
            && fake.sent_command_params().len() == before;
        if !ok {
            reset_all();
            return TestResult::Fail("inquiry mode 3 did not fail BadInquiryMode");
        }
        // Refused inquiry mode records nothing.
        if classic_write_inquiry_mode(0, 1).is_err() {
            reset_all();
            return TestResult::Fail("classic_write_inquiry_mode rejected");
        }
        fake.enqueue_event(cc(op::HCI_WRITE_INQUIRY_MODE, &[0x0C]));
        let _ = pump_once(0);
        if classic_inquiry_mode(0) != Some(0) {
            reset_all();
            return TestResult::Fail("refused inquiry mode recorded a mode");
        }
        // Undiscovered peer: refused, no command issued.
        let peer = [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5];
        let before = fake.sent_command_params().len();
        if classic_request_remote_name(0, peer) != Err(ClassicError::UnknownPeer)
            || fake.sent_command_params().len() != before
        {
            reset_all();
            return TestResult::Fail("name request for undiscovered peer did not fail UnknownPeer");
        }
        // Start inquiry and discover the peer.
        if classic_start_inquiry(0, crate::classic::GIAC, 8, 0).is_err() {
            reset_all();
            return TestResult::Fail("classic_start_inquiry rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_INQUIRY, 0));
        let _ = pump_once(0);
        let cod = [0x10, 0x01, 0x00];
        fake.enqueue_event(inquiry_result_with_rssi_event(peer, 0x01, cod, 0x0ABC, -40));
        let _ = pump_once(0);
        if classic_peers(0).map(|p| p.len()) != Some(1) {
            reset_all();
            return TestResult::Fail("RSSI result did not record the peer");
        }
        // Name request during inquiry: refused, no command issued.
        let before = fake.sent_command_params().len();
        if classic_request_remote_name(0, peer) != Err(ClassicError::WrongPhase)
            || fake.sent_command_params().len() != before
        {
            reset_all();
            return TestResult::Fail("name request during inquiry did not fail WrongPhase");
        }
        // Malformed RSSI result (claims 2 entries, carries 1)
        // records nothing new.
        let mut bad = alloc::vec![0x02];
        bad.extend_from_slice(&[0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5]);
        bad.extend_from_slice(&[0x01, 0x00, 0x10, 0x01, 0x00, 0x34, 0x12, 0xD0]);
        fake.enqueue_event(Event {
            code: EventCode::InquiryResultWithRssi as u8,
            params: bad,
        });
        let _ = pump_once(0);
        if classic_peers(0).map(|p| p.len()) != Some(1) {
            reset_all();
            return TestResult::Fail("malformed RSSI result recorded a peer");
        }
        // Malformed EIR result (claims 1 entry, carries 100 bytes
        // of one) records nothing new.
        let mut bad_eir = alloc::vec![0x01];
        bad_eir.extend_from_slice(&[0u8; 100]);
        fake.enqueue_event(Event {
            code: EventCode::ExtendedInquiryResult as u8,
            params: bad_eir,
        });
        let _ = pump_once(0);
        if classic_peers(0).map(|p| p.len()) != Some(1) {
            reset_all();
            return TestResult::Fail("malformed EIR result recorded a peer");
        }
        // Zero-response RSSI/EIR results record nothing.
        fake.enqueue_event(Event {
            code: EventCode::InquiryResultWithRssi as u8,
            params: alloc::vec![0x00],
        });
        let _ = pump_once(0);
        fake.enqueue_event(Event {
            code: EventCode::ExtendedInquiryResult as u8,
            params: alloc::vec![0x00],
        });
        let _ = pump_once(0);
        if classic_peers(0).map(|p| p.len()) != Some(1) {
            reset_all();
            return TestResult::Fail("zero-response RSSI/EIR result recorded a peer");
        }
        // Inquiry Complete ends the scan.
        fake.enqueue_event(inquiry_complete_event(0));
        let _ = pump_once(0);
        // A Complete for an address nobody requested is ignored.
        let stranger = [0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5];
        fake.enqueue_event(remote_name_complete_event(0, stranger, b"Stranger"));
        let _ = pump_once(0);
        if classic_peers(0).map(|p| p.len()) != Some(1) {
            reset_all();
            return TestResult::Fail("stray name complete recorded a peer");
        }
        // Request the real peer's name; a Complete for a different
        // address is ignored and does NOT free the slot.
        if classic_request_remote_name(0, peer).is_err() {
            reset_all();
            return TestResult::Fail("classic_request_remote_name rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_REMOTE_NAME_REQUEST, 0));
        let _ = pump_once(0);
        fake.enqueue_event(remote_name_complete_event(0, stranger, b"Stranger"));
        let _ = pump_once(0);
        if classic_request_remote_name(0, peer) != Err(ClassicError::NameRequestPending) {
            reset_all();
            return TestResult::Fail("stray name complete freed the pending slot");
        }
        // The matching Complete delivers the name.
        fake.enqueue_event(remote_name_complete_event(0, peer, b"Guard Peer"));
        let _ = pump_once(0);
        let peers = classic_peers(0).unwrap_or_default();
        let ok = peers.len() == 1 && peers[0].name_bytes() == b"Guard Peer";
        reset_all();
        if !ok {
            return TestResult::Fail("matching name complete did not deliver the name");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_classic_remote_name_guards);

    // ── #814: SCO socket backend fixtures ────────────────────────

    /// HCI_Synchronous_Connection_Complete event (§7.7.35): Status,
    /// Handle, BD_ADDR, Link_Type, TX_Interval, ReTx_Window,
    /// Rx_Len, Tx_Len, Air_Mode. Bytes pinned against the spec
    /// layout, not against `SyncConnectionComplete::parse`.
    fn sync_connection_complete_event(
        status: u8,
        handle: u16,
        bd_addr: [u8; 6],
        rx_len: u16,
        tx_len: u16,
    ) -> Event {
        let mut params = alloc::vec![status];
        params.extend_from_slice(&handle.to_le_bytes());
        params.extend_from_slice(&bd_addr);
        params.extend_from_slice(&[0x00, 0x07, 0x00]); // SCO link, TX interval 7, retx window 0
        params.extend_from_slice(&rx_len.to_le_bytes());
        params.extend_from_slice(&tx_len.to_le_bytes());
        params.push(0x02); // air mode CVSD
        Event {
            code: EventCode::SyncConnectionComplete as u8,
            params,
        }
    }

    /// Expected Setup Synchronous Connection params for `handle`
    /// with the socket's CVSD defaults (§7.1.26): 8 kHz TX/RX,
    /// 0xFFFF max latency, voice 0x0060, retransmission effort
    /// 0x02, all eSCO packet types 0x003F.
    fn expected_setup_sync_params(handle: u16) -> Vec<u8> {
        alloc::vec![
            (handle & 0xFF) as u8,
            (handle >> 8) as u8,
            0x40,
            0x1F,
            0x00,
            0x00, // TX 8000
            0x40,
            0x1F,
            0x00,
            0x00, // RX 8000
            0xFF,
            0xFF, // max latency
            0x60,
            0x00, // voice CVSD
            0x02, // retransmission effort
            0x3F,
            0x00, // packet types
        ]
    }

    /// #814: SCO connect over a live ACL — Setup Sync with the
    /// pinned CVSD params, Synchronous Connection Complete lands
    /// the link, then send/recv move SCO frames through the
    /// scripted peer and disconnect tears the link down.
    fn smoke_pump_sco_connect_send_recv() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        let acl_handle = 0x0042;
        let sco_handle = 0x0043;
        // 1. Seed the ACL link directly (the paging half is covered
        // by the classic fixtures).
        fake.enqueue_event(classic_connection_complete(acl_handle, peer));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("ACL seed did not land a connection");
        }
        // 2. SCO connect over the live ACL issues Setup Synchronous
        // Connection with the pinned CVSD params.
        if sco_connect(0, peer, crate::classic::SCO_VOICE_SETTING_CVSD)
            != BtScoConnectResult::Pending
        {
            reset_all();
            return TestResult::Fail("sco_connect over live ACL did not go Pending");
        }
        let sent = fake.sent_command_params();
        if sent.last()
            != Some(&(
                op::HCI_SETUP_SYNCHRONOUS_CONNECTION,
                expected_setup_sync_params(acl_handle),
            ))
        {
            reset_all();
            return TestResult::Fail("sco_connect did not issue the pinned Setup Sync command");
        }
        if sco_connect_status(0, peer) != BtScoConnectResult::Pending {
            reset_all();
            return TestResult::Fail("sco_connect_status did not stay Pending before completion");
        }
        // 3. Synchronous Connection Complete lands the link with
        // the controller's SCO MTU (64 from the scripted bring-up).
        fake.enqueue_event(sync_connection_complete_event(0, sco_handle, peer, 60, 60));
        let _ = pump_once(0);
        match sco_connect_status(0, peer) {
            BtScoConnectResult::Connected {
                handle,
                mtu,
                dev_class,
            } if handle == sco_handle && mtu == 64 && dev_class == [0, 0, 0] => {}
            _ => {
                reset_all();
                return TestResult::Fail("sync complete did not land the link");
            }
        }
        // 4. Send one SCO frame; the scripted peer sees the exact
        // §5.4.3 packet.
        if send_sco(0, sco_handle, b"hello") != Ok(5) {
            reset_all();
            return TestResult::Fail("send_sco rejected a frame on the live link");
        }
        let frames = fake.sent_sco_frames();
        if frames.len() != 1
            || frames[0].handle != sco_handle
            || frames[0].packet_status != 0
            || frames[0].data != b"hello"
        {
            reset_all();
            return TestResult::Fail("sent SCO frame bytes mismatch");
        }
        // 5. An inbound SCO frame is staged by the pump drain and
        // comes back out of drain_sco_rx.
        fake.enqueue_sco(
            ScoData {
                handle: sco_handle,
                packet_status: 0,
                data: b"world".to_vec(),
            }
            .encode(),
        );
        let _ = pump_once(0);
        if !sco_rx_pending(0, sco_handle) {
            reset_all();
            return TestResult::Fail("inbound SCO frame did not stage");
        }
        if drain_sco_rx(0, sco_handle) != Some(alloc::vec![b"world".to_vec()]) {
            reset_all();
            return TestResult::Fail("drain_sco_rx did not return the staged frame");
        }
        if sco_rx_pending(0, sco_handle) {
            reset_all();
            return TestResult::Fail("drain_sco_rx left the link pending");
        }
        // 6. Disconnect issues HCI_Disconnect (reason 0x13) and the
        // link is gone: send and drain both refuse.
        if !disconnect_sco(0, sco_handle) {
            reset_all();
            return TestResult::Fail("disconnect_sco rejected the live link");
        }
        let sent = fake.sent_command_params();
        if sent.last() != Some(&(op::HCI_DISCONNECT, alloc::vec![0x43, 0x00, 0x13])) {
            reset_all();
            return TestResult::Fail("disconnect_sco did not issue HCI_Disconnect(0x13)");
        }
        if send_sco(0, sco_handle, b"x") != Err(BtSendError::NoChannel) {
            reset_all();
            return TestResult::Fail("send_sco accepted a frame after disconnect");
        }
        if drain_sco_rx(0, sco_handle).is_some() {
            reset_all();
            return TestResult::Fail("drain_sco_rx returned frames after disconnect");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_sco_connect_send_recv);

    /// #814 remainder: a peer-initiated SCO link — Synchronous
    /// Connection Complete with no outbound setup in flight — stages
    /// as an accept-claimable link: `pending_sco` peeks it,
    /// `take_pending_sco` claims it once (handle, peer, MTU,
    /// class), and a second take finds nothing. The ACL seed is
    /// injected the same way the connect fixture does (the paging
    /// half is covered by the classic fixtures).
    fn smoke_pump_sco_accept_pending() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        let acl_handle = 0x0042;
        let sco_handle = 0x0043;
        fake.enqueue_event(classic_connection_complete(acl_handle, peer));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("ACL seed did not land a connection");
        }
        if pending_sco(0) {
            reset_all();
            return TestResult::Fail("no SCO link should be pending before the peer opens one");
        }
        // Peer-initiated SCO: no `sco_connect` call — the peer's
        // Synchronous Connection Complete arrives unprompted.
        fake.enqueue_event(sync_connection_complete_event(0, sco_handle, peer, 60, 60));
        let _ = pump_once(0);
        if !pending_sco(0) {
            reset_all();
            return TestResult::Fail("peer-initiated SCO link did not stage as pending");
        }
        match take_pending_sco(0) {
            Some((handle, claimed_peer, mtu, dev_class))
                if handle == sco_handle
                    && claimed_peer == peer
                    && mtu == 64
                    && dev_class == [0, 0, 0] => {}
            _ => {
                reset_all();
                return TestResult::Fail("take_pending_sco did not claim the peer link");
            }
        }
        if pending_sco(0) {
            reset_all();
            return TestResult::Fail("claimed SCO link still reports pending");
        }
        if take_pending_sco(0).is_some() {
            reset_all();
            return TestResult::Fail("second take_pending_sco claimed a link");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_sco_accept_pending);

    /// #814: SCO connect with no live ACL pages first — inquiry,
    /// Create Connection, Connection Complete, then Setup Sync —
    /// and a second connect to the live link is AlreadyConnected.
    fn smoke_pump_sco_connect_pages_first() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let peer = [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5];
        if classic_start_inquiry(0, crate::classic::GIAC, 8, 0).is_err() {
            reset_all();
            return TestResult::Fail("classic_start_inquiry rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_INQUIRY, 0));
        let _ = pump_once(0);
        fake.enqueue_event(inquiry_result_event(peer, 0x01, [0x10, 0x01, 0x00], 0x0ABC));
        let _ = pump_once(0);
        fake.enqueue_event(inquiry_complete_event(0));
        let _ = pump_once(0);
        // 1. No ACL yet: the page goes out first.
        if sco_connect(0, peer, crate::classic::SCO_VOICE_SETTING_CVSD)
            != BtScoConnectResult::Pending
        {
            reset_all();
            return TestResult::Fail("sco_connect without an ACL did not go Pending");
        }
        let sent = fake.sent_command_params();
        if sent.last().map(|(o, _)| *o) != Some(op::HCI_CREATE_CONNECTION) {
            reset_all();
            return TestResult::Fail("sco_connect without an ACL did not page first");
        }
        fake.enqueue_event(cs(op::HCI_CREATE_CONNECTION, 0));
        let _ = pump_once(0);
        if sco_connect_status(0, peer) != BtScoConnectResult::Pending {
            reset_all();
            return TestResult::Fail("sco_connect_status did not stay Pending while paging");
        }
        // 2. The page lands the ACL; Setup Sync follows at once.
        fake.enqueue_event(classic_connection_complete(0x0042, peer));
        let _ = pump_once(0);
        let sent = fake.sent_command_params();
        if sent.last()
            != Some(&(
                op::HCI_SETUP_SYNCHRONOUS_CONNECTION,
                expected_setup_sync_params(0x0042),
            ))
        {
            reset_all();
            return TestResult::Fail("page complete did not issue the pinned Setup Sync command");
        }
        // 3. Synchronous Connection Complete lands the link with
        // the peer's class from the inquiry record.
        fake.enqueue_event(sync_connection_complete_event(0, 0x0043, peer, 60, 60));
        let _ = pump_once(0);
        match sco_connect_status(0, peer) {
            BtScoConnectResult::Connected {
                handle,
                mtu,
                dev_class,
            } if handle == 0x0043 && mtu == 64 && dev_class == [0x10, 0x01, 0x00] => {}
            _ => {
                reset_all();
                return TestResult::Fail("paged SCO setup did not land the link");
            }
        }
        // 4. A second connect to the live link is refused outright.
        if sco_connect(0, peer, crate::classic::SCO_VOICE_SETTING_CVSD)
            != BtScoConnectResult::AlreadyConnected
        {
            reset_all();
            return TestResult::Fail("second sco_connect did not report AlreadyConnected");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_sco_connect_pages_first);

    /// #814: SCO connect refusals — no pump, no ACL link yet (paged),
    /// controller-refused setup (Page Timeout surfaces as
    /// Refused(0x04) and a retry re-issues the setup) — and a
    /// transport with no isoch endpoints fails SCO send closed.
    fn smoke_pump_sco_connect_refusals() -> TestResult {
        reset_all();
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        // 1. No pump for this controller index.
        if sco_connect(7, peer, crate::classic::SCO_VOICE_SETTING_CVSD)
            != BtScoConnectResult::NoPump
        {
            reset_all();
            return TestResult::Fail("sco_connect without a pump did not report NoPump");
        }
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        // 2. A peer that no inquiry has reported is paged first.
        if sco_connect(0, peer, crate::classic::SCO_VOICE_SETTING_CVSD)
            != BtScoConnectResult::Pending
            || fake.sent_opcodes().last() != Some(&op::HCI_CREATE_CONNECTION)
        {
            reset_all();
            return TestResult::Fail("sco_connect to an undiscovered peer did not page it");
        }
        // 3. Controller refuses the setup: Page Timeout surfaces.
        fake.enqueue_event(classic_connection_complete(0x0042, peer));
        let _ = pump_once(0);
        if sco_connect(0, peer, crate::classic::SCO_VOICE_SETTING_CVSD)
            != BtScoConnectResult::Pending
        {
            reset_all();
            return TestResult::Fail("sco_connect over live ACL did not go Pending");
        }
        fake.enqueue_event(sync_connection_complete_event(0x04, 0x0043, peer, 60, 60));
        let _ = pump_once(0);
        if sco_connect_status(0, peer) != BtScoConnectResult::Refused(0x04) {
            reset_all();
            return TestResult::Fail("refused setup did not surface Refused(0x04)");
        }
        // 4. A retry after the refusal re-issues the setup and lands.
        if sco_connect(0, peer, crate::classic::SCO_VOICE_SETTING_CVSD)
            != BtScoConnectResult::Pending
        {
            reset_all();
            return TestResult::Fail("sco_connect retry after refusal did not go Pending");
        }
        fake.enqueue_event(sync_connection_complete_event(0, 0x0043, peer, 60, 60));
        let _ = pump_once(0);
        if !matches!(
            sco_connect_status(0, peer),
            BtScoConnectResult::Connected { handle: 0x0043, .. }
        ) {
            reset_all();
            return TestResult::Fail("sco_connect retry did not land the link");
        }
        // 5. A transport with no isoch endpoints fails SCO send
        // closed and stages nothing on receive.
        fake.set_sco_unsupported(true);
        if send_sco(0, 0x0043, b"x") != Err(BtSendError::Unsupported) {
            reset_all();
            return TestResult::Fail("send_sco did not fail closed on an isoch-less transport");
        }
        fake.enqueue_sco(
            ScoData {
                handle: 0x0043,
                packet_status: 0,
                data: b"y".to_vec(),
            }
            .encode(),
        );
        let _ = pump_once(0);
        // `drain_sco_rx` returns `Some(vec![])` for an existing
        // link with no staged frames (`None` means no such link),
        // so "staged nothing" is an empty drain, not an absent
        // one — the link itself survives from step 4.
        if sco_rx_pending(0, 0x0043) || drain_sco_rx(0, 0x0043) != Some(alloc::vec![]) {
            reset_all();
            return TestResult::Fail("isoch-less transport staged an inbound SCO frame");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_sco_connect_refusals);

    /// #814: death of the ACL drops the SCO link riding on it —
    /// send and drain refuse, and no link survives for a later
    /// connect poll.
    fn smoke_pump_sco_acl_disconnect_drops_link() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        fake.enqueue_event(classic_connection_complete(0x0042, peer));
        let _ = pump_once(0);
        if sco_connect(0, peer, crate::classic::SCO_VOICE_SETTING_CVSD)
            != BtScoConnectResult::Pending
        {
            reset_all();
            return TestResult::Fail("sco_connect over live ACL did not go Pending");
        }
        fake.enqueue_event(sync_connection_complete_event(0, 0x0043, peer, 60, 60));
        let _ = pump_once(0);
        if !matches!(
            sco_connect_status(0, peer),
            BtScoConnectResult::Connected { handle: 0x0043, .. }
        ) {
            reset_all();
            return TestResult::Fail("SCO setup did not land the link");
        }
        fake.enqueue_event(Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, 0x42, 0x00, 0x13],
        });
        let _ = pump_once(0);
        if connection_count(0) != Some(0) {
            reset_all();
            return TestResult::Fail("ACL disconnect did not drop the connection");
        }
        if send_sco(0, 0x0043, b"x") != Err(BtSendError::NoChannel) {
            reset_all();
            return TestResult::Fail("send_sco accepted a frame after its ACL died");
        }
        if drain_sco_rx(0, 0x0043).is_some() {
            reset_all();
            return TestResult::Fail("drain_sco_rx returned frames after its ACL died");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_sco_acl_disconnect_drops_link);

    /// #814: cancelling a SCO setup while it pages leaves the page
    /// running but issues no SCO setup when the ACL lands; the
    /// poll reports Aborted.
    fn smoke_pump_sco_cancel_connect() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let peer = [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5];
        if classic_start_inquiry(0, crate::classic::GIAC, 8, 0).is_err() {
            reset_all();
            return TestResult::Fail("classic_start_inquiry rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_INQUIRY, 0));
        let _ = pump_once(0);
        fake.enqueue_event(inquiry_result_event(peer, 0x01, [0x10, 0x01, 0x00], 0x0ABC));
        let _ = pump_once(0);
        fake.enqueue_event(inquiry_complete_event(0));
        let _ = pump_once(0);
        if sco_connect(0, peer, crate::classic::SCO_VOICE_SETTING_CVSD)
            != BtScoConnectResult::Pending
        {
            reset_all();
            return TestResult::Fail("sco_connect without an ACL did not go Pending");
        }
        cancel_sco_connect(0, peer);
        if sco_connect_status(0, peer) != BtScoConnectResult::Aborted {
            reset_all();
            return TestResult::Fail("cancelled SCO setup did not report Aborted");
        }
        // The page still lands a plain ACL connection — and no SCO
        // setup follows it.
        fake.enqueue_event(cs(op::HCI_CREATE_CONNECTION, 0));
        let _ = pump_once(0);
        fake.enqueue_event(classic_connection_complete(0x0042, peer));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            reset_all();
            return TestResult::Fail("cancelled page did not land the ACL");
        }
        if fake
            .sent_command_params()
            .iter()
            .any(|(o, _)| *o == op::HCI_SETUP_SYNCHRONOUS_CONNECTION)
        {
            reset_all();
            return TestResult::Fail("cancelled SCO setup issued Setup Sync after the page landed");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_sco_cancel_connect);

    /// #1313: bring up the fake controller and land a central-role
    /// connection from Idle (Create issued directly, no scan
    /// dance), returning its handle.
    fn gatt_client_bring_up_connected(fake: Arc<ScriptedTransport>) -> Result<u16, &'static str> {
        central_bring_up(fake.clone())?;
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        if central_connect(0, crate::gap::PeerAddressType::Public, peer).is_err() {
            return Err("central_connect rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_LE_CREATE_CONNECTION, 0));
        let _ = pump_once(0);
        let handle = 0x0041;
        fake.enqueue_event(le_connection_complete_central(handle, peer));
        let _ = pump_once(0);
        if central_phase(0) != Some(crate::gap::CentralPhase::Connected)
            || connection_count(0) != Some(1)
        {
            return Err("central connection did not land");
        }
        Ok(handle)
    }

    /// Outbound ATT payloads on `handle`, in send order, from the
    /// fake's sent ACL frames.
    fn sent_att_payloads(fake: &ScriptedTransport, handle: u16) -> Vec<Vec<u8>> {
        fake.sent_acl_frames()
            .into_iter()
            .filter(|(h, f)| *h == handle && f.cid == CID_ATT)
            .map(|(_, f)| f.payload)
            .collect()
    }

    /// #1313: service discovery end-to-end — request bytes pinned
    /// against Vol 3 Part F §3.4.4.10 / Part G §4.4, continuation
    /// from the last end handle, Attribute Not Found termination,
    /// and exactly the two outbound requests (a wrong-demux server
    /// answer would add frames and fail the count).
    fn smoke_pump_gatt_client_discovery() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let handle = match gatt_client_bring_up_connected(fake.clone()) {
            Ok(h) => h,
            Err(e) => {
                reset_all();
                return TestResult::Fail(e);
            }
        };
        if gatt_client_discover_services(0, handle, 0x0001, 0xFFFF).is_err() {
            reset_all();
            return TestResult::Fail("discover_services rejected on central connection");
        }
        let _ = pump_once(0);
        // Read By Group Type Request, pinned byte-for-byte: opcode
        // 0x10, start 0x0001, end 0xFFFF, group type 0x2800.
        let expect_req: [u8; 7] = [0x10, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x28];
        let sent = sent_att_payloads(&fake, handle);
        if sent.len() != 1 || sent[0] != expect_req {
            reset_all();
            return TestResult::Fail("discover services request bytes mismatch");
        }
        // Peer answers two services (GAP 0x1800, Battery 0x180F);
        // the client must continue from the last end handle + 1.
        let rsp: [u8; 14] = [
            0x11, 0x06, // Read By Group Type Rsp, length 6
            0x01, 0x00, 0x09, 0x00, 0x00, 0x18, // 0x0001-0x0009 GAP
            0x0A, 0x00, 0x0F, 0x00, 0x0F, 0x18, // 0x000A-0x000F Battery
        ];
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, rsp.to_vec())));
        let _ = pump_once(0);
        let expect_cont: [u8; 7] = [0x10, 0x10, 0x00, 0xFF, 0xFF, 0x00, 0x28];
        let sent = sent_att_payloads(&fake, handle);
        if sent.len() != 2 || sent[1] != expect_cont {
            reset_all();
            return TestResult::Fail("discovery continuation bytes mismatch");
        }
        // Attribute Not Found terminates discovery.
        let err: [u8; 5] = [0x01, 0x10, 0x10, 0x00, 0x0A];
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, err.to_vec())));
        let _ = pump_once(0);
        let services = gatt_client_services(0, handle).unwrap_or_default();
        let ok = services.len() == 2
            && services[0].start_handle == 0x0001
            && services[0].end_handle == 0x0009
            && services[0].uuid == crate::gatt::Uuid::U16(0x1800)
            && services[1].start_handle == 0x000A
            && services[1].end_handle == 0x000F
            && services[1].uuid == crate::gatt::Uuid::U16(0x180F)
            && sent_att_payloads(&fake, handle).len() == 2;
        reset_all();
        if !ok {
            return TestResult::Fail("discovered services mismatch or stray frames");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_gatt_client_discovery);

    /// #1313: read, lock-step write, CCCD subscription, and
    /// notification/indication intake (indications confirm).
    fn smoke_pump_gatt_client_read_write_subscribe() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let handle = match gatt_client_bring_up_connected(fake.clone()) {
            Ok(h) => h,
            Err(e) => {
                reset_all();
                return TestResult::Fail(e);
            }
        };
        // Read: request pinned, value returned verbatim.
        if gatt_client_read(0, handle, 0x0003).is_err() {
            reset_all();
            return TestResult::Fail("read rejected on central connection");
        }
        let _ = pump_once(0);
        let sent = sent_att_payloads(&fake, handle);
        if sent.len() != 1 || sent[0] != [0x0A, 0x03, 0x00] {
            reset_all();
            return TestResult::Fail("read request bytes mismatch");
        }
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x0B, 0x4E, 0x41, 0x52, 0x46]),
        )); // "NARF"
        let _ = pump_once(0);
        if gatt_client_last_read(0, handle) != Some((0x0003, alloc::vec![0x4E, 0x41, 0x52, 0x46])) {
            reset_all();
            return TestResult::Fail("read value mismatch");
        }
        // Lock-step: a second request while the write is pending
        // fails, and the write completes on its Write Response.
        if gatt_client_write(0, handle, 0x0005, &[0x01, 0x02]).is_err() {
            reset_all();
            return TestResult::Fail("write rejected on central connection");
        }
        if gatt_client_read(0, handle, 0x0003) != Err(GattClientError::RequestPending) {
            reset_all();
            return TestResult::Fail("second request while pending did not fail lock-step");
        }
        let _ = pump_once(0);
        let sent = sent_att_payloads(&fake, handle);
        if sent.len() != 2 || sent[1] != [0x12, 0x05, 0x00, 0x01, 0x02] {
            reset_all();
            return TestResult::Fail("write request bytes mismatch");
        }
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, alloc::vec![0x13])));
        let _ = pump_once(0);
        // Subscribe: CCCD write 0x0001 (notifications).
        if gatt_client_subscribe(0, handle, 0x0008, true).is_err() {
            reset_all();
            return TestResult::Fail("subscribe rejected on central connection");
        }
        let _ = pump_once(0);
        let sent = sent_att_payloads(&fake, handle);
        if sent.len() != 3 || sent[2] != [0x12, 0x08, 0x00, 0x01, 0x00] {
            reset_all();
            return TestResult::Fail("subscribe request bytes mismatch");
        }
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, alloc::vec![0x13])));
        let _ = pump_once(0);
        if gatt_client_subscribed(0, handle) != Some(alloc::vec![0x0008]) {
            reset_all();
            return TestResult::Fail("subscription not recorded");
        }
        // Notification queues with no outbound traffic; indication
        // queues and confirms.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x1B, 0x05, 0x00, 0xAA]),
        ));
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x1D, 0x05, 0x00, 0xBB]),
        ));
        let _ = pump_once(0);
        let sent = sent_att_payloads(&fake, handle);
        let notes = gatt_client_take_notifications(0, handle).unwrap_or_default();
        let ok = sent.len() == 4
            && sent[3] == [0x1E]
            && notes.len() == 2
            && notes[0] == (0x0005, alloc::vec![0xAA])
            && notes[1] == (0x0005, alloc::vec![0xBB]);
        reset_all();
        if !ok {
            return TestResult::Fail("notification/indication intake mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_gatt_client_read_write_subscribe
    );

    /// #1313: failure paths fail closed — non-terminator errors
    /// and malformed/mismatched responses fail the operation
    /// (pending cleared, retry works), client ops on a
    /// peripheral-role connection are refused, and peripheral ATT
    /// still reaches the GATT server.
    fn smoke_pump_gatt_client_errors_and_roles() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        let handle = match gatt_client_bring_up_connected(fake.clone()) {
            Ok(h) => h,
            Err(e) => {
                reset_all();
                return TestResult::Fail(e);
            }
        };
        // Non-terminator error fails the operation and records it.
        if gatt_client_discover_services(0, handle, 0x0001, 0xFFFF).is_err() {
            reset_all();
            return TestResult::Fail("discover rejected on central connection");
        }
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x01, 0x10, 0x01, 0x00, 0x01]),
        ));
        let _ = pump_once(0);
        let err_ok = matches!(
            gatt_client_last_error(0, handle),
            Some(gatt_client::ClientFailure::ErrorResponse(e))
                if e.request_opcode == 0x10 && e.attribute_handle == 0x0001 && e.error_code == 0x01
        ) && gatt_client_services(0, handle) == Some(alloc::vec![]);
        if !err_ok {
            reset_all();
            return TestResult::Fail("non-terminator error not recorded");
        }
        // Retry works after failure: an immediate terminator
        // completes an empty discovery.
        if gatt_client_discover_services(0, handle, 0x0001, 0xFFFF).is_err() {
            reset_all();
            return TestResult::Fail("rediscover rejected after failure");
        }
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x01, 0x10, 0x01, 0x00, 0x0A]),
        ));
        let _ = pump_once(0);
        if gatt_client_services(0, handle) != Some(alloc::vec![]) {
            reset_all();
            return TestResult::Fail("terminator did not complete empty discovery");
        }
        // Malformed (truncated) and mismatched responses fail.
        if gatt_client_discover_services(0, handle, 0x0001, 0xFFFF).is_err() {
            reset_all();
            return TestResult::Fail("discover rejected for malformed case");
        }
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, alloc::vec![0x11])));
        let _ = pump_once(0);
        if gatt_client_last_error(0, handle)
            != Some(gatt_client::ClientFailure::Malformed { opcode: 0x11 })
        {
            reset_all();
            return TestResult::Fail("truncated discovery response did not fail malformed");
        }
        if gatt_client_discover_services(0, handle, 0x0001, 0xFFFF).is_err() {
            reset_all();
            return TestResult::Fail("discover rejected for mismatch case");
        }
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x0B, 0x00]),
        ));
        let _ = pump_once(0);
        if gatt_client_last_error(0, handle)
            != Some(gatt_client::ClientFailure::Malformed { opcode: 0x0B })
        {
            reset_all();
            return TestResult::Fail("mismatched response did not fail malformed");
        }
        // Wrong role: disconnect the central link, then accept a
        // peripheral connection on a fresh handle. Client ops on
        // it are refused, and its ATT still reaches the server.
        fake.enqueue_event(Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, 0x41, 0x00, 0x13],
        });
        let _ = pump_once(0);
        let peri = 0x0042;
        fake.enqueue_event(le_connection_complete(
            peri,
            [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5],
        ));
        let _ = pump_once(0);
        if connection_count(0) != Some(1)
            || gatt_client_read(0, peri, 0x0003) != Err(GattClientError::NotCentral)
        {
            reset_all();
            return TestResult::Fail("peripheral connection accepted client traffic");
        }
        // A read of an unknown handle on the peripheral connection
        // is answered by the server with Invalid Handle — proving
        // the route_frame change did not break server dispatch.
        let before = sent_att_payloads(&fake, peri).len();
        fake.enqueue_acl(acl_packet(
            peri,
            &BFrame::new(CID_ATT, alloc::vec![0x0A, 0xFF, 0xFF]),
        ));
        let _ = pump_once(0);
        let sent = sent_att_payloads(&fake, peri);
        let ok = sent.len() == before + 1 && sent[before] == [0x01, 0x0A, 0xFF, 0xFF, 0x01];
        reset_all();
        if !ok {
            return TestResult::Fail("peripheral ATT did not reach the server");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_gatt_client_errors_and_roles);

    /// #1314: the pump's GATT server mounts the HID service as a
    /// boot keyboard, and its stored values answer reads/writes
    /// through the generic server path (Protocol Mode flips and
    /// sticks; Control Point accepts writes).
    fn smoke_pump_hogp_server_mount() -> TestResult {
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let probe = with_pump_core(0, |core| {
            let attrs = core.gatt.db.attrs();
            let find = |uuid: u16| {
                attrs
                    .iter()
                    .find(|a| a.uuid == crate::gatt::Uuid::U16(uuid))
            };
            let svc = attrs.iter().find(|a| {
                a.uuid == crate::gatt::Uuid::U16(0x2800) && a.value == alloc::vec![0x12, 0x18]
            });
            let info = find(0x2A4A).filter(|a| a.value == alloc::vec![0x11, 0x01, 0x00, 0x02]);
            let map =
                find(0x2A4B).filter(|a| a.value == crate::hogp::BOOT_KEYBOARD_REPORT_MAP.to_vec());
            let pm = find(0x2A4E).filter(|a| a.value == alloc::vec![0x01]);
            let kbd_in = find(0x2A22).map(|a| a.handle);
            let cccd = attrs.iter().find(|a| {
                a.uuid == crate::gatt::Uuid::U16(0x2902)
                    && a.value == alloc::vec![0x00, 0x00]
                    && kbd_in.map(|k| a.handle > k).unwrap_or(false)
            });
            let pm_handle = pm.map(|a| a.handle);
            let cp_handle = find(0x2A4C).map(|a| a.handle);
            (
                svc.is_some(),
                info.is_some(),
                map.is_some(),
                pm.is_some(),
                cccd.is_some(),
                pm_handle,
                cp_handle,
            )
        });
        let Ok((svc_ok, info_ok, map_ok, pm_ok, cccd_ok, pm_handle, cp_handle)) = probe else {
            reset_all();
            return TestResult::Fail("pump core unavailable for HID mount probe");
        };
        if !(svc_ok && info_ok && map_ok && pm_ok && cccd_ok) {
            reset_all();
            return TestResult::Fail("HID service mount mismatch");
        }
        let (Some(pm_h), Some(cp_h)) = (pm_handle, cp_handle) else {
            reset_all();
            return TestResult::Fail("HID mount handles missing");
        };
        // Protocol Mode reads back REPORT, flips to BOOT on write,
        // and sticks; Control Point accepts a write.
        let driven = with_pump_core(0, |core| {
            let read = |core: &mut PumpCore, h: u16| {
                core.gatt.handle_request(&att::Pdu {
                    opcode: att::ATT_READ_REQ,
                    params: h.to_le_bytes().to_vec(),
                })
            };
            let write = |core: &mut PumpCore, h: u16, v: &[u8]| {
                let mut params = h.to_le_bytes().to_vec();
                params.extend_from_slice(v);
                core.gatt.handle_request(&att::Pdu {
                    opcode: att::ATT_WRITE_REQ,
                    params,
                })
            };
            let r0 = read(core, pm_h);
            let w = write(core, pm_h, &[0x00]);
            let r1 = read(core, pm_h);
            let c = write(core, cp_h, &[0x01]);
            (r0, w, r1, c)
        });
        let Ok((r0, w, r1, c)) = driven else {
            reset_all();
            return TestResult::Fail("pump core unavailable for HID drive");
        };
        let ok = r0.opcode == att::ATT_READ_RSP
            && r0.params == alloc::vec![0x01]
            && w.opcode == att::ATT_WRITE_RSP
            && r1.opcode == att::ATT_READ_RSP
            && r1.params == alloc::vec![0x00]
            && c.opcode == att::ATT_WRITE_RSP;
        reset_all();
        if !ok {
            return TestResult::Fail("HID Protocol Mode / Control Point drive mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_hogp_server_mount);

    /// #1314: central HOGP flow for a boot keyboard — discover the
    /// HID service, attach, read map + info, select boot protocol,
    /// subscribe the boot input CCCD, then route notifications into
    /// the input rings (press, release, rollover-suppressed,
    /// truncated-ignored, valid-again).
    fn smoke_pump_hogp_client_boot_keyboard() -> TestResult {
        use narf_input::{__reset_modifiers_for_test, init_global_ring, pop_key, KeyCode};
        reset_all();
        init_global_ring(64);
        __reset_modifiers_for_test();
        let fake = Arc::new(ScriptedTransport::new());
        let handle = match gatt_client_bring_up_connected(fake.clone()) {
            Ok(h) => h,
            Err(e) => {
                reset_all();
                return TestResult::Fail(e);
            }
        };
        // Services: GAP + HID.
        if gatt_client_discover_services(0, handle, 0x0001, 0xFFFF).is_err() {
            reset_all();
            return TestResult::Fail("discover_services rejected");
        }
        let _ = pump_once(0);
        let rsp: [u8; 14] = [
            0x11, 0x06, // Read By Group Type Rsp, length 6
            0x01, 0x00, 0x09, 0x00, 0x00, 0x18, // 0x0001-0x0009 GAP
            0x10, 0x00, 0x20, 0x00, 0x12, 0x18, // 0x0010-0x0020 HID
        ];
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, rsp.to_vec())));
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x01, 0x10, 0x21, 0x00, 0x0A]),
        ));
        let _ = pump_once(0);
        let services = gatt_client_services(0, handle).unwrap_or_default();
        if services.len() != 2 || services[1].uuid != crate::gatt::Uuid::U16(0x1812) {
            reset_all();
            return TestResult::Fail("HID service discovery mismatch");
        }
        // Characteristics in the HID range, pinned as Read By Type
        // Rsp tuples (decl, properties, value handle, UUID).
        if gatt_client_discover_characteristics(0, handle, 0x0010, 0x0020).is_err() {
            reset_all();
            return TestResult::Fail("discover_characteristics rejected");
        }
        let _ = pump_once(0);
        let chars_rsp: [u8; 44] = [
            0x09, 0x07, // Read By Type Rsp, unit 7
            0x11, 0x00, 0x02, 0x12, 0x00, 0x4A, 0x2A, // info
            0x13, 0x00, 0x02, 0x14, 0x00, 0x4B, 0x2A, // map
            0x15, 0x00, 0x04, 0x16, 0x00, 0x4C, 0x2A, // control point
            0x17, 0x00, 0x06, 0x18, 0x00, 0x4E, 0x2A, // protocol mode
            0x19, 0x00, 0x12, 0x1A, 0x00, 0x22, 0x2A, // boot kbd in
            0x1C, 0x00, 0x0E, 0x1D, 0x00, 0x32, 0x2A, // boot kbd out
        ];
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, chars_rsp.to_vec()),
        ));
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x01, 0x08, 0x1D, 0x00, 0x0A]),
        ));
        let _ = pump_once(0);
        // Descriptors: CCCDs for the two boot characteristics.
        if gatt_client_discover_descriptors(0, handle, 0x0010, 0x0020).is_err() {
            reset_all();
            return TestResult::Fail("discover_descriptors rejected");
        }
        let _ = pump_once(0);
        let desc_rsp: [u8; 10] = [
            0x05, 0x01, // Find Information Rsp, 16-bit UUIDs
            0x1B, 0x00, 0x02, 0x29, // boot kbd in CCCD
            0x1E, 0x00, 0x02, 0x29, // boot kbd out CCCD
        ];
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, desc_rsp.to_vec())));
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x01, 0x04, 0x1F, 0x00, 0x0A]),
        ));
        let _ = pump_once(0);
        let handles = match hogp_attach(0, handle) {
            Some(h) => h,
            None => {
                reset_all();
                return TestResult::Fail("hogp_attach rejected HID peer");
            }
        };
        if handles.boot_keyboard_input != Some(0x001A)
            || handles.protocol_mode != Some(0x0018)
            || handles.subscribe_targets != alloc::vec![(0x001B, true)]
        {
            reset_all();
            return TestResult::Fail("hogp_attach handle layout mismatch");
        }
        // Read map + info, feeding each back through note_last_read.
        if gatt_client_read(0, handle, 0x0014).is_err() {
            reset_all();
            return TestResult::Fail("report map read rejected");
        }
        let _ = pump_once(0);
        let mut map_rsp = alloc::vec![0x0B];
        map_rsp.extend_from_slice(&crate::hogp::BOOT_KEYBOARD_REPORT_MAP);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, map_rsp)));
        let _ = pump_once(0);
        if hogp_note_last_read(0, handle) != Some(true)
            || hogp_report_map(0, handle) != Some(crate::hogp::BOOT_KEYBOARD_REPORT_MAP.to_vec())
        {
            reset_all();
            return TestResult::Fail("report map readback mismatch");
        }
        if gatt_client_read(0, handle, 0x0012).is_err() {
            reset_all();
            return TestResult::Fail("hid info read rejected");
        }
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x0B, 0x11, 0x01, 0x00, 0x02]),
        ));
        let _ = pump_once(0);
        if hogp_note_last_read(0, handle) != Some(true)
            || hogp_hid_info(0, handle)
                != Some(crate::hogp::HidInformation {
                    bcd_hid: 0x0111,
                    country_code: 0,
                    flags: 0x02,
                })
        {
            reset_all();
            return TestResult::Fail("hid info readback mismatch");
        }
        // Boot protocol selection: write [0x00] to Protocol Mode.
        // Discovery sent 6 ATT requests (initial + continuation
        // per phase) and the two reads 2 more — the 8-packet
        // bring-up ACL budget is spent, so credit it back or
        // this Write Request never leaves the pump.
        smp888_replenish(&fake, handle);
        if hogp_protocol_mode_write(0, handle) != Some((0x0018, [0x00])) {
            reset_all();
            return TestResult::Fail("protocol mode write target mismatch");
        }
        if gatt_client_write(0, handle, 0x0018, &[0x00]).is_err() {
            reset_all();
            return TestResult::Fail("protocol mode write rejected");
        }
        let _ = pump_once(0);
        let sent = sent_att_payloads(&fake, handle);
        if !sent
            .iter()
            .any(|p| *p == alloc::vec![0x12, 0x18, 0x00, 0x00])
        {
            reset_all();
            return TestResult::Fail("protocol mode write bytes mismatch");
        }
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, alloc::vec![0x13])));
        let _ = pump_once(0);
        if hogp_note_boot_mode(0, handle) != Some(()) || hogp_boot_mode(0, handle) != Some(true) {
            reset_all();
            return TestResult::Fail("boot mode not recorded");
        }
        // Subscribe the boot input CCCD.
        if gatt_client_subscribe(0, handle, 0x001B, true).is_err() {
            reset_all();
            return TestResult::Fail("subscribe rejected");
        }
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, alloc::vec![0x13])));
        let _ = pump_once(0);
        // Press: LShift + A.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(
                CID_ATT,
                alloc::vec![0x1B, 0x1A, 0x00, 0x02, 0x00, 0x04, 0, 0, 0, 0, 0],
            ),
        ));
        let _ = pump_once(0);
        let n = hogp_route_drained(0, handle);
        let k0 = pop_key();
        let k1 = pop_key();
        if n != Some(2)
            || k0.map(|k| (k.code, k.pressed)) != Some((KeyCode::LeftShift, true))
            || k1.map(|k| (k.code, k.pressed)) != Some((KeyCode::A, true))
        {
            reset_all();
            return TestResult::Fail("boot keyboard press routing mismatch");
        }
        // Release: empty report.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(
                CID_ATT,
                alloc::vec![0x1B, 0x1A, 0x00, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
        ));
        let _ = pump_once(0);
        let n = hogp_route_drained(0, handle);
        let k0 = pop_key();
        let k1 = pop_key();
        if n != Some(2)
            || k0.map(|k| (k.code, k.pressed)) != Some((KeyCode::LeftShift, false))
            || k1.map(|k| (k.code, k.pressed)) != Some((KeyCode::A, false))
        {
            reset_all();
            return TestResult::Fail("boot keyboard release routing mismatch");
        }
        // Rollover: all six slots 0x01 — phantom, no events.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(
                CID_ATT,
                alloc::vec![0x1B, 0x1A, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01],
            ),
        ));
        let _ = pump_once(0);
        if hogp_route_drained(0, handle) != Some(0) || pop_key().is_some() {
            reset_all();
            return TestResult::Fail("rollover report produced events");
        }
        // Truncated: 6 bytes, not 8 — ignored.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x1B, 0x1A, 0x00, 0x02, 0x00, 0x04]),
        ));
        let _ = pump_once(0);
        if hogp_route_drained(0, handle) != Some(0) || pop_key().is_some() {
            reset_all();
            return TestResult::Fail("truncated report produced events");
        }
        // Valid again after rollover: B press only (rollover did
        // not corrupt the previous-key state).
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(
                CID_ATT,
                alloc::vec![0x1B, 0x1A, 0x00, 0x00, 0x00, 0x05, 0, 0, 0, 0, 0],
            ),
        ));
        let _ = pump_once(0);
        let n = hogp_route_drained(0, handle);
        let k0 = pop_key();
        let ok = n == Some(1)
            && k0.map(|k| (k.code, k.pressed)) == Some((KeyCode::B, true))
            && pop_key().is_none();
        reset_all();
        if !ok {
            return TestResult::Fail("post-rollover key routing mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_hogp_client_boot_keyboard);

    /// #1314: central HOGP flow for a boot mouse + a report-protocol
    /// input Report — mouse motion/buttons route to Pointer/Button
    /// events, and the Report payload stages undecoded only once
    /// its Report Reference has been read (unresolved payloads do
    /// not stage).
    fn smoke_pump_hogp_client_boot_mouse_and_undecoded() -> TestResult {
        use narf_input::{init_global_ring, pop_button, pop_pointer, PointerButtons};
        reset_all();
        init_global_ring(64);
        let fake = Arc::new(ScriptedTransport::new());
        let handle = match gatt_client_bring_up_connected(fake.clone()) {
            Ok(h) => h,
            Err(e) => {
                reset_all();
                return TestResult::Fail(e);
            }
        };
        // Services: GAP + HID (0x0010-0x0030).
        if gatt_client_discover_services(0, handle, 0x0001, 0xFFFF).is_err() {
            reset_all();
            return TestResult::Fail("discover_services rejected");
        }
        let _ = pump_once(0);
        let rsp: [u8; 14] = [
            0x11, 0x06, 0x01, 0x00, 0x09, 0x00, 0x00, 0x18, 0x10, 0x00, 0x30, 0x00, 0x12, 0x18,
        ];
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, rsp.to_vec())));
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x01, 0x10, 0x31, 0x00, 0x0A]),
        ));
        let _ = pump_once(0);
        // Characteristics: info, map, control, protocol, boot kbd
        // in, boot mouse in, Report.
        if gatt_client_discover_characteristics(0, handle, 0x0010, 0x0030).is_err() {
            reset_all();
            return TestResult::Fail("discover_characteristics rejected");
        }
        let _ = pump_once(0);
        let chars_rsp: [u8; 51] = [
            0x09, 0x07, 0x11, 0x00, 0x02, 0x12, 0x00, 0x4A, 0x2A, 0x13, 0x00, 0x02, 0x14, 0x00,
            0x4B, 0x2A, 0x15, 0x00, 0x04, 0x16, 0x00, 0x4C, 0x2A, 0x17, 0x00, 0x06, 0x18, 0x00,
            0x4E, 0x2A, 0x19, 0x00, 0x12, 0x1A, 0x00, 0x22, 0x2A, 0x1C, 0x00, 0x12, 0x1D, 0x00,
            0x33, 0x2A, 0x1F, 0x00, 0x12, 0x20, 0x00, 0x4D, 0x2A,
        ];
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, chars_rsp.to_vec()),
        ));
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x01, 0x08, 0x20, 0x00, 0x0A]),
        ));
        let _ = pump_once(0);
        // Descriptors: CCCDs + the Report Reference.
        if gatt_client_discover_descriptors(0, handle, 0x0010, 0x0030).is_err() {
            reset_all();
            return TestResult::Fail("discover_descriptors rejected");
        }
        let _ = pump_once(0);
        let desc_rsp: [u8; 18] = [
            0x05, 0x01, 0x1B, 0x00, 0x02, 0x29, 0x1E, 0x00, 0x02, 0x29, 0x21, 0x00, 0x02, 0x29,
            0x22, 0x00, 0x08, 0x29,
        ];
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, desc_rsp.to_vec())));
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x01, 0x04, 0x23, 0x00, 0x0A]),
        ));
        let _ = pump_once(0);
        let handles = match hogp_attach(0, handle) {
            Some(h) => h,
            None => {
                reset_all();
                return TestResult::Fail("hogp_attach rejected HID peer");
            }
        };
        if handles.boot_mouse_input != Some(0x001D)
            || handles.reports.len() != 1
            || handles.reports[0].value_handle != 0x0020
            || handles.reports[0].report_reference_handle != Some(0x0022)
            || handles.subscribe_targets
                != alloc::vec![(0x001B, true), (0x001E, true), (0x0021, true)]
        {
            reset_all();
            return TestResult::Fail("hogp_attach mouse/report layout mismatch");
        }
        // Unresolved Report payload does NOT stage.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x1B, 0x20, 0x00, 0xAA, 0xBB]),
        ));
        let _ = pump_once(0);
        if hogp_route_drained(0, handle) != Some(0)
            || hogp_take_undecoded(0, handle) != Some(alloc::vec![])
        {
            reset_all();
            return TestResult::Fail("unresolved report payload staged");
        }
        // Resolve the reference: read 0x0022 -> [id 1, input].
        if gatt_client_read(0, handle, 0x0022).is_err() {
            reset_all();
            return TestResult::Fail("report reference read rejected");
        }
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x0B, 0x01, 0x01]),
        ));
        let _ = pump_once(0);
        if hogp_note_last_read(0, handle) != Some(true) {
            reset_all();
            return TestResult::Fail("report reference readback not consumed");
        }
        // Subscribe mouse + report CCCDs (lock-step: one at a time).
        if gatt_client_subscribe(0, handle, 0x001E, true).is_err() {
            reset_all();
            return TestResult::Fail("mouse subscribe rejected");
        }
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, alloc::vec![0x13])));
        let _ = pump_once(0);
        if gatt_client_subscribe(0, handle, 0x0021, true).is_err() {
            reset_all();
            return TestResult::Fail("report subscribe rejected");
        }
        let _ = pump_once(0);
        fake.enqueue_acl(acl_packet(handle, &BFrame::new(CID_ATT, alloc::vec![0x13])));
        let _ = pump_once(0);
        // Mouse: left button down, dx +5, dy -3.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x1B, 0x1D, 0x00, 0x01, 0x05, 0xFD]),
        ));
        let _ = pump_once(0);
        let n = hogp_route_drained(0, handle);
        let btn = pop_button();
        let ptr = pop_pointer();
        if n != Some(2)
            || btn.map(|b| (b.code, b.pressed)) != Some((narf_input::btn::BTN_LEFT, true))
            || ptr.map(|p| (p.dx, p.dy, p.buttons)) != Some((5, -3, PointerButtons::LEFT))
        {
            reset_all();
            return TestResult::Fail("boot mouse routing mismatch");
        }
        // Report payload now stages with its resolved ID.
        fake.enqueue_acl(acl_packet(
            handle,
            &BFrame::new(CID_ATT, alloc::vec![0x1B, 0x20, 0x00, 0xAA, 0xBB]),
        ));
        let _ = pump_once(0);
        let n = hogp_route_drained(0, handle);
        let staged = hogp_take_undecoded(0, handle);
        let ok = n == Some(0) && staged == Some(alloc::vec![(1u8, alloc::vec![0xAA, 0xBB])]);
        reset_all();
        if !ok {
            return TestResult::Fail("resolved report payload staging mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_hogp_client_boot_mouse_and_undecoded
    );
    /// #888: the pump initiates pairing, completes a Just Works LE
    /// SC exchange against the independent peer model, auto-starts
    /// encryption, distributes keys in §3.6.1 order (peer first,
    /// then host), stores the bond, and answers a reconnect LTK
    /// Request from the store. The peer-model f5 LTK is pinned
    /// byte-for-byte in the Start Encryption command and the LTK
    /// Request reply.
    fn smoke_pump_smp_initiator_bonding_full_exchange() -> TestResult {
        reset_all();
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = |msg: &'static str| -> TestResult {
            reset_all();
            TestResult::Fail(msg)
        };
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(m) = smp888_bring_up_connect(&fake) {
            return fail(m);
        }
        // API guards: unknown handle, then the real trigger, then
        // AlreadyPairing while the session is in flight.
        if smp_initiate_pairing(0, 0x0001) != Some(Err(SmpInitiateError::UnknownHandle)) {
            return fail("initiate on unknown handle did not fail UnknownHandle");
        }
        if smp_initiate_pairing(0, SMP888_HANDLE) != Some(Ok(())) {
            return fail("initiate pairing failed");
        }
        if smp_initiate_pairing(0, SMP888_HANDLE) != Some(Err(SmpInitiateError::AlreadyPairing)) {
            return fail("second initiate did not fail AlreadyPairing");
        }
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let req = frames
            .iter()
            .find(|(h, f)| *h == SMP888_HANDLE && f.cid == CID_SMP)
            .map(|(_, f)| f.payload.clone());
        // Byte-exact Pairing Request: NoInputNoOutput (0x03 per
        // Part H §3.5.1 — NOT 0x00, which is DisplayOnly),
        // bonding|SC, IdKey|Sign offered and requested.
        if req
            != Some(alloc::vec![
                0x01,
                smp::IoCapability::NoInputNoOutput as u8,
                0x00,
                0x09,
                16,
                0x06,
                0x06
            ])
        {
            return fail("initiator Pairing Request bytes wrong");
        }
        // Peer (responder) answers: NoInputNoOutput (0x03 per
        // Part H §3.5.1), bonding|SC, IdKey|Sign both directions.
        let rsp = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_PAIRING_RESPONSE,
                &[
                    smp::IoCapability::NoInputNoOutput as u8,
                    0x00,
                    0x09,
                    16,
                    0x06,
                    0x06,
                ],
            )],
            SMP888_HANDLE,
        );
        if rsp.len() != 1 || rsp[0].len() != 65 || rsp[0][0] != smp::SMP_PAIRING_PUBLIC_KEY {
            return fail("initiator did not answer Response with a public key");
        }
        let mut pump_pk_x = [0u8; 32];
        let mut pump_pk_y = [0u8; 32];
        pump_pk_x.copy_from_slice(&rsp[0][1..33]);
        pump_pk_y.copy_from_slice(&rsp[0][33..65]);
        if pump_pk_x == [0u8; 32] {
            return fail("initiator public key is zero (entropy seam not live)");
        }
        let peer_dh = peer_dhkey_wire(SMP888_PEER_PRIV, &pump_pk_x, &pump_pk_y);
        let (peer_px, peer_py) = peer_public(SMP888_PEER_PRIV);
        let peer_pk_x = fe_to_wire(&peer_px);
        let peer_pk_y = fe_to_wire(&peer_py);
        let mut peer_pk_payload = Vec::with_capacity(64);
        peer_pk_payload.extend_from_slice(&peer_pk_x);
        peer_pk_payload.extend_from_slice(&peer_pk_y);
        let quiet = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_PAIRING_PUBLIC_KEY,
                &peer_pk_payload,
            )],
            SMP888_HANDLE,
        );
        if !quiet.is_empty() {
            return fail("initiator did not wait for the responder's Confirm");
        }
        // Peer commits Cb and reveals Nb.
        let nb: [u8; 16] = [0xBB; 16];
        let cb = peer_f4(&sbox, &peer_pk_x, &pump_pk_x, &nb, 0);
        let na_ea = smp888_step_acls(
            &fake,
            &[
                smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_CONFIRM, &cb),
                smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_RANDOM, &nb),
            ],
            SMP888_HANDLE,
        );
        if na_ea.len() != 2
            || na_ea[0].len() != 17
            || na_ea[0][0] != smp::SMP_PAIRING_RANDOM
            || na_ea[1].len() != 17
            || na_ea[1][0] != smp::SMP_PAIRING_DHKEY_CHECK
        {
            return fail("initiator did not answer Random with [Random, DHKey Check]");
        }
        let mut na = [0u8; 16];
        na.copy_from_slice(&na_ea[0][1..17]);
        if na == [0u8; 16] {
            return fail("initiator nonce is zero (entropy seam not live)");
        }
        // Peer verifies Ea against the independent model — a wrong
        // production f5/f6 fails the fixture here, not in a later
        // byte comparison.
        let mac_key = peer_f5_mac_key(
            &sbox,
            &peer_dh,
            &na,
            &nb,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let want_ltk = peer_f5_ltk(
            &sbox,
            &peer_dh,
            &na,
            &nb,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let iocap_a: [u8; 3] = [
            smp::AUTH_BONDING | smp::AUTH_SC,
            0x00,
            smp::IoCapability::NoInputNoOutput as u8,
        ];
        let want_ea = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &na,
                n2: &nb,
                r: &[0u8; 16],
                iocap: &iocap_a,
                a1: &SMP888_LOCAL_ADDR,
                a2: &SMP888_PEER_ADDR,
            },
        );
        if na_ea[1][1..17] != want_ea[..] {
            return fail("Ea mismatch: production f6 disagrees with the peer model");
        }
        // Peer answers with Eb. The initiator parks at
        // AuthComplete and auto-starts encryption — no bond yet.
        let iocap_b: [u8; 3] = [
            smp::AUTH_BONDING | smp::AUTH_SC,
            0x00,
            smp::IoCapability::NoInputNoOutput as u8,
        ];
        let eb = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &nb,
                n2: &na,
                r: &[0u8; 16],
                iocap: &iocap_b,
                a1: &SMP888_PEER_ADDR,
                a2: &SMP888_LOCAL_ADDR,
            },
        );
        let cmds_before = fake.sent_commands().len();
        let eb_out = smp888_step_acls(
            &fake,
            &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_DHKEY_CHECK, &eb)],
            SMP888_HANDLE,
        );
        if !eb_out.is_empty() {
            return fail("initiator sent SMP PDUs at AuthComplete (must wait for encryption)");
        }
        if bond_count(0) != Some(0) {
            return fail("bond stored before distribution (must wait for Phase 3)");
        }
        let new_cmds = &fake.sent_commands()[cmds_before..];
        let start_enc = new_cmds
            .iter()
            .find(|c| c.opcode == op::HCI_LE_START_ENCRYPTION);
        let mut want_start_enc = Vec::with_capacity(26);
        want_start_enc.extend_from_slice(&SMP888_HANDLE.to_le_bytes());
        want_start_enc.extend_from_slice(&[0u8; 8]);
        want_start_enc.extend_from_slice(&0u16.to_le_bytes());
        want_start_enc.extend_from_slice(&want_ltk);
        match start_enc {
            Some(cmd) if cmd.params == want_start_enc => {}
            _ => return fail("initiator did not auto-start encryption with the f5 LTK"),
        }
        // Encryption reported: the initiator still sends nothing —
        // the Peripheral (peer) distributes first (§3.6.1).
        let after_enc = smp888_step_event(
            &fake,
            smp888_encryption_change_event(SMP888_HANDLE, 0, 1),
            SMP888_HANDLE,
        );
        if !after_enc.is_empty() {
            return fail("initiator distributed before the responder (order is Peripheral first)");
        }
        smp888_replenish(&fake, SMP888_HANDLE);
        // Peer distributes IRK, identity address, CSRK in order;
        // the first two steps emit nothing, the third releases
        // the host's own distribution PDUs.
        let irk_pin: [u8; 16] = [0xC0; 16];
        let csrk_pin: [u8; 16] = [0xD0; 16];
        let step1 = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_IDENTITY_INFORMATION,
                &irk_pin,
            )],
            SMP888_HANDLE,
        );
        if !step1.is_empty() {
            return fail("initiator answered Identity Information early");
        }
        let step2 = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_IDENTITY_ADDRESS_INFORMATION,
                &SMP888_PEER_ADDR,
            )],
            SMP888_HANDLE,
        );
        if !step2.is_empty() {
            return fail("initiator answered Identity Address early");
        }
        let step3 = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_SIGNING_INFORMATION,
                &csrk_pin,
            )],
            SMP888_HANDLE,
        );
        if step3.len() != 3
            || step3[0].len() != 17
            || step3[0][0] != smp::SMP_IDENTITY_INFORMATION
            || step3[0][1..17] == [0u8; 16]
            || step3[1].len() != 8
            || step3[1][0] != smp::SMP_IDENTITY_ADDRESS_INFORMATION
            || step3[1][1..8] != SMP888_LOCAL_ADDR
            || step3[2].len() != 17
            || step3[2][0] != smp::SMP_SIGNING_INFORMATION
            || step3[2][1..17] == [0u8; 16]
        {
            return fail("initiator distribution PDUs wrong (order/length/address/randomness)");
        }
        if bond_count(0) != Some(1) {
            return fail("bond not stored after distribution completed");
        }
        // The stored bond answers a reconnect LTK Request.
        let cmds_before = fake.sent_commands().len();
        let _ = smp888_step_event(
            &fake,
            smp888_ltk_request_event(SMP888_HANDLE, 0, 0),
            SMP888_HANDLE,
        );
        let new_cmds = &fake.sent_commands()[cmds_before..];
        let reply = new_cmds
            .iter()
            .find(|c| c.opcode == op::HCI_LE_LTK_REQUEST_REPLY);
        let mut want_reply = Vec::with_capacity(18);
        want_reply.extend_from_slice(&SMP888_HANDLE.to_le_bytes());
        want_reply.extend_from_slice(&want_ltk);
        match reply {
            Some(cmd) if cmd.params == want_reply => {}
            _ => return fail("stored bond did not answer LTK Request with the f5 LTK"),
        }
        if forget_bond(0, &SMP888_PEER_ADDR) != Some(true) {
            return fail("forget_bond did not remove the bond");
        }
        let cmds_before = fake.sent_commands().len();
        let _ = smp888_step_event(
            &fake,
            smp888_ltk_request_event(SMP888_HANDLE, 0, 0),
            SMP888_HANDLE,
        );
        let new_cmds = &fake.sent_commands()[cmds_before..];
        if !new_cmds
            .iter()
            .any(|c| c.opcode == op::HCI_LE_LTK_REQUEST_NEGATIVE_REPLY)
        {
            return fail("forgotten bond still answered LTK Request");
        }
        if forget_bond(0, &SMP888_PEER_ADDR) != Some(false) {
            return fail("forget_bond on unknown peer did not return false");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_smp_initiator_bonding_full_exchange
    );

    /// mgmt opcodes/events used by the mgmt-driven pairing fixture
    /// (bluetooth/src/mgmt.rs; kept local so the pump fixture does
    /// not depend on mgmt's private consts).
    const MGMT_OP_SET_POWERED: u16 = 0x0005;
    const MGMT_OP_SET_IO_CAPABILITY: u16 = 0x0018;
    const MGMT_OP_PAIR_DEVICE: u16 = 0x0019;
    const MGMT_OP_USER_CONFIRM_REPLY: u16 = 0x001c;
    const MGMT_OP_USER_CONFIRM_NEG_REPLY: u16 = 0x001d;
    const MGMT_OP_USER_PASSKEY_REPLY: u16 = 0x001e;
    const MGMT_OP_ADD_REMOTE_OOB_DATA: u16 = 0x0021;
    const MGMT_EV_CMD_COMPLETE: u16 = 0x0001;
    const MGMT_EV_CMD_STATUS: u16 = 0x0002;
    const MGMT_EV_USER_CONFIRM_REQUEST: u16 = 0x000f;
    const MGMT_EV_USER_PASSKEY_REQUEST: u16 = 0x0010;
    const MGMT_EV_PASSKEY_NOTIFY: u16 = 0x0017;

    /// One mgmt command frame: header (opcode/index/len) + params.
    fn mgmt_frame(opcode: u16, index: u16, params: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(6 + params.len());
        f.extend_from_slice(&opcode.to_le_bytes());
        f.extend_from_slice(&index.to_le_bytes());
        f.extend_from_slice(&(params.len() as u16).to_le_bytes());
        f.extend_from_slice(params);
        f
    }

    /// mgmt event capture for the pairing fixture.
    static MGMT_CAPTURED: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
    fn mgmt_capture_sink(event: &[u8]) {
        MGMT_CAPTURED.lock().push(event.to_vec());
    }

    /// Enqueue the Command Completes a mgmt power-on consumes on
    /// the scripted transport. The identity re-reads return the
    /// bring-up values ("narf-pump" / 0x040C02), so the refresh is
    /// a no-op and no change event fires.
    fn enqueue_mgmt_power_on_ccs(fake: &ScriptedTransport) {
        fake.enqueue_event(cc(op::HCI_RESET, &[0]));
        fake.enqueue_event(cc(op::HCI_SET_EVENT_MASK, &[0]));
        let mut name_ret = alloc::vec![0u8; 249];
        name_ret[1..10].copy_from_slice(b"narf-pump");
        fake.enqueue_event(cc(op::HCI_READ_LOCAL_NAME, &name_ret));
        fake.enqueue_event(cc(op::HCI_READ_CLASS_OF_DEVICE, &[0, 0x04, 0x0C, 0x02]));
        fake.enqueue_event(cc(op::HCI_WRITE_SCAN_ENABLE, &[0]));
        fake.enqueue_event(cc(op::HCI_WRITE_AUTHENTICATION_ENABLE, &[0]));
        fake.enqueue_event(cc(op::HCI_WRITE_SIMPLE_PAIRING_MODE, &[0]));
        fake.enqueue_event(cc(op::HCI_WRITE_LE_HOST_SUPPORT, &[0]));
        fake.enqueue_event(cc(op::HCI_WRITE_SECURE_CONNECTIONS_HOST_SUPPORT, &[0]));
        fake.enqueue_event(cc(op::HCI_WRITE_PAGE_SCAN_TYPE, &[0]));
    }

    /// #815: the mgmt end of initiator pairing. PAIR_DEVICE via
    /// `mgmt::handle` returns Command Status now, and the full SMP
    /// exchange — the same scripted peer as
    /// `smoke_pump_smp_initiator_bonding_full_exchange`, initiated
    /// via mgmt instead of the pump API — ends with a Command
    /// Complete (PAIR_DEVICE, SUCCESS) on the mgmt event sink.
    fn smoke_mgmt_pair_device_full_exchange() -> TestResult {
        reset_all();
        crate::mgmt::__test_reset();
        MGMT_CAPTURED.lock().clear();
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(mgmt_capture_sink);
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        // `previous` is Option<fn> (Copy), so the `move` closure
        // copies it and the outer binding stays usable for the
        // success-path restore below.
        let fail = move |msg: &'static str| -> TestResult {
            test_entropy::clear();
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            reset_all();
            crate::mgmt::__test_reset();
            TestResult::Fail(msg)
        };
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(m) = smp888_bring_up_connect(&fake) {
            return fail(m);
        }
        // Power the controller on through mgmt: the power-on CCs
        // are scripted first (identity re-reads return the
        // bring-up values).
        enqueue_mgmt_power_on_ccs(&fake);
        let on = crate::mgmt::handle(&mgmt_frame(MGMT_OP_SET_POWERED, 0, &[1]));
        if on.len() != 1
            || u16::from_le_bytes([on[0][0], on[0][1]]) != MGMT_EV_CMD_COMPLETE
            || u16::from_le_bytes([on[0][6], on[0][7]]) != MGMT_OP_SET_POWERED
            || on[0][8] != 0
        {
            return fail("mgmt power-on failed");
        }
        // PAIR_DEVICE via mgmt: Command Status (SUCCESS) now — the
        // pairing runs async and completes on the event sink.
        let mut pair_params = [0u8; 8];
        pair_params[..6].copy_from_slice(&SMP888_PEER6);
        pair_params[6] = 0x01; // LE public
        pair_params[7] = 0x03; // NoInputNoOutput
        let pair = crate::mgmt::handle(&mgmt_frame(MGMT_OP_PAIR_DEVICE, 0, &pair_params));
        if pair.len() != 1
            || u16::from_le_bytes([pair[0][0], pair[0][1]]) != MGMT_EV_CMD_STATUS
            || u16::from_le_bytes([pair[0][6], pair[0][7]]) != MGMT_OP_PAIR_DEVICE
            || pair[0][8] != 0
        {
            return fail("mgmt PAIR_DEVICE did not return Command Status SUCCESS");
        }
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let req = frames
            .iter()
            .find(|(h, f)| *h == SMP888_HANDLE && f.cid == CID_SMP)
            .map(|(_, f)| f.payload.clone());
        // Byte-exact Pairing Request: NoInputNoOutput (0x03 per
        // Part H §3.5.1 — NOT 0x00, which is DisplayOnly),
        // bonding|SC, IdKey|Sign offered and requested.
        if req
            != Some(alloc::vec![
                0x01,
                smp::IoCapability::NoInputNoOutput as u8,
                0x00,
                0x09,
                16,
                0x06,
                0x06
            ])
        {
            return fail("mgmt-initiated Pairing Request bytes wrong");
        }
        // Peer (responder) answers: NoInputNoOutput (0x03 per
        // Part H §3.5.1), bonding|SC, IdKey|Sign both directions.
        let rsp = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_PAIRING_RESPONSE,
                &[
                    smp::IoCapability::NoInputNoOutput as u8,
                    0x00,
                    0x09,
                    16,
                    0x06,
                    0x06,
                ],
            )],
            SMP888_HANDLE,
        );
        if rsp.len() != 1 || rsp[0].len() != 65 || rsp[0][0] != smp::SMP_PAIRING_PUBLIC_KEY {
            return fail("initiator did not answer Response with a public key");
        }
        let mut pump_pk_x = [0u8; 32];
        let mut pump_pk_y = [0u8; 32];
        pump_pk_x.copy_from_slice(&rsp[0][1..33]);
        pump_pk_y.copy_from_slice(&rsp[0][33..65]);
        if pump_pk_x == [0u8; 32] {
            return fail("initiator public key is zero (entropy seam not live)");
        }
        let peer_dh = peer_dhkey_wire(SMP888_PEER_PRIV, &pump_pk_x, &pump_pk_y);
        let (peer_px, peer_py) = peer_public(SMP888_PEER_PRIV);
        let peer_pk_x = fe_to_wire(&peer_px);
        let peer_pk_y = fe_to_wire(&peer_py);
        let mut peer_pk_payload = Vec::with_capacity(64);
        peer_pk_payload.extend_from_slice(&peer_pk_x);
        peer_pk_payload.extend_from_slice(&peer_pk_y);
        let quiet = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_PAIRING_PUBLIC_KEY,
                &peer_pk_payload,
            )],
            SMP888_HANDLE,
        );
        if !quiet.is_empty() {
            return fail("initiator did not wait for the responder's Confirm");
        }
        // Peer commits Cb and reveals Nb.
        let nb: [u8; 16] = [0xBB; 16];
        let cb = peer_f4(&sbox, &peer_pk_x, &pump_pk_x, &nb, 0);
        let na_ea = smp888_step_acls(
            &fake,
            &[
                smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_CONFIRM, &cb),
                smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_RANDOM, &nb),
            ],
            SMP888_HANDLE,
        );
        if na_ea.len() != 2
            || na_ea[0].len() != 17
            || na_ea[0][0] != smp::SMP_PAIRING_RANDOM
            || na_ea[1].len() != 17
            || na_ea[1][0] != smp::SMP_PAIRING_DHKEY_CHECK
        {
            return fail("initiator did not answer Random with [Random, DHKey Check]");
        }
        let mut na = [0u8; 16];
        na.copy_from_slice(&na_ea[0][1..17]);
        if na == [0u8; 16] {
            return fail("initiator nonce is zero (entropy seam not live)");
        }
        // Peer verifies Ea against the independent model — a wrong
        // production f5/f6 fails the fixture here, not in a later
        // byte comparison.
        let mac_key = peer_f5_mac_key(
            &sbox,
            &peer_dh,
            &na,
            &nb,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let want_ltk = peer_f5_ltk(
            &sbox,
            &peer_dh,
            &na,
            &nb,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let iocap_a: [u8; 3] = [
            smp::AUTH_BONDING | smp::AUTH_SC,
            0x00,
            smp::IoCapability::NoInputNoOutput as u8,
        ];
        let want_ea = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &na,
                n2: &nb,
                r: &[0u8; 16],
                iocap: &iocap_a,
                a1: &SMP888_LOCAL_ADDR,
                a2: &SMP888_PEER_ADDR,
            },
        );
        if na_ea[1][1..17] != want_ea[..] {
            return fail("Ea mismatch: production f6 disagrees with the peer model");
        }
        // Peer answers with Eb. The initiator parks at
        // AuthComplete and auto-starts encryption — no bond yet.
        let iocap_b: [u8; 3] = [
            smp::AUTH_BONDING | smp::AUTH_SC,
            0x00,
            smp::IoCapability::NoInputNoOutput as u8,
        ];
        let eb = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &nb,
                n2: &na,
                r: &[0u8; 16],
                iocap: &iocap_b,
                a1: &SMP888_PEER_ADDR,
                a2: &SMP888_LOCAL_ADDR,
            },
        );
        let cmds_before = fake.sent_commands().len();
        let eb_out = smp888_step_acls(
            &fake,
            &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_DHKEY_CHECK, &eb)],
            SMP888_HANDLE,
        );
        if !eb_out.is_empty() {
            return fail("initiator sent SMP PDUs at AuthComplete (must wait for encryption)");
        }
        if bond_count(0) != Some(0) {
            return fail("bond stored before distribution (must wait for Phase 3)");
        }
        let new_cmds = &fake.sent_commands()[cmds_before..];
        let start_enc = new_cmds
            .iter()
            .find(|c| c.opcode == op::HCI_LE_START_ENCRYPTION);
        let mut want_start_enc = Vec::with_capacity(26);
        want_start_enc.extend_from_slice(&SMP888_HANDLE.to_le_bytes());
        want_start_enc.extend_from_slice(&[0u8; 8]);
        want_start_enc.extend_from_slice(&0u16.to_le_bytes());
        want_start_enc.extend_from_slice(&want_ltk);
        match start_enc {
            Some(cmd) if cmd.params == want_start_enc => {}
            _ => return fail("initiator did not auto-start encryption with the f5 LTK"),
        }
        // Encryption reported: the initiator still sends nothing —
        // the Peripheral (peer) distributes first (§3.6.1).
        let after_enc = smp888_step_event(
            &fake,
            smp888_encryption_change_event(SMP888_HANDLE, 0, 1),
            SMP888_HANDLE,
        );
        if !after_enc.is_empty() {
            return fail("initiator distributed before the responder (order is Peripheral first)");
        }
        smp888_replenish(&fake, SMP888_HANDLE);
        // Peer distributes IRK, identity address, CSRK in order;
        // the first two steps emit nothing, the third releases
        // the host's own distribution PDUs — and the initiator
        // reaches Done, completing the mgmt pairing.
        let irk_pin: [u8; 16] = [0xC0; 16];
        let csrk_pin: [u8; 16] = [0xD0; 16];
        let step1 = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_IDENTITY_INFORMATION,
                &irk_pin,
            )],
            SMP888_HANDLE,
        );
        if !step1.is_empty() {
            return fail("initiator answered Identity Information early");
        }
        let step2 = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_IDENTITY_ADDRESS_INFORMATION,
                &SMP888_PEER_ADDR,
            )],
            SMP888_HANDLE,
        );
        if !step2.is_empty() {
            return fail("initiator answered Identity Address early");
        }
        let step3 = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_SIGNING_INFORMATION,
                &csrk_pin,
            )],
            SMP888_HANDLE,
        );
        if step3.len() != 3
            || step3[0].len() != 17
            || step3[0][0] != smp::SMP_IDENTITY_INFORMATION
            || step3[0][1..17] == [0u8; 16]
            || step3[1].len() != 8
            || step3[1][0] != smp::SMP_IDENTITY_ADDRESS_INFORMATION
            || step3[1][1..8] != SMP888_LOCAL_ADDR
            || step3[2].len() != 17
            || step3[2][0] != smp::SMP_SIGNING_INFORMATION
            || step3[2][1..17] == [0u8; 16]
        {
            return fail("initiator distribution PDUs wrong (order/length/address/randomness)");
        }
        if bond_count(0) != Some(1) {
            return fail("bond not stored after distribution completed");
        }
        // The mgmt sink must have received the async completion:
        // Command Complete (PAIR_DEVICE, SUCCESS) echoing the peer.
        let completed = MGMT_CAPTURED.lock().iter().any(|e| {
            e.len() >= 16
                && u16::from_le_bytes([e[0], e[1]]) == MGMT_EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == MGMT_OP_PAIR_DEVICE
                && e[8] == 0
                && e[9..15] == SMP888_PEER6[..]
                && e[15] == 0x01
        });
        // The new key reaches userspace as LOAD_LONG_TERM_KEYS takes it
        // back: keep it, LE public peer, unauthenticated P-256, both
        // roles, 16 bytes, no EDIV or Rand.
        let mut new_key = alloc::vec![0x0a, 0x00, 0x00, 0x00, 37, 0x00, 0x01];
        new_key.extend_from_slice(&SMP888_PEER6);
        new_key.extend_from_slice(&[0x01, 0x02, 0x00, 16]);
        new_key.extend_from_slice(&[0u8; 10]);
        new_key.extend_from_slice(&want_ltk);
        let reported = MGMT_CAPTURED.lock().contains(&new_key);
        test_entropy::clear();
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        reset_all();
        crate::mgmt::__test_reset();
        if !reported {
            return TestResult::Fail("the new long-term key was not reported to userspace");
        }
        if !completed {
            return TestResult::Fail("mgmt sink never got PAIR_DEVICE Command Complete SUCCESS");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_mgmt_pair_device_full_exchange);

    /// Bring up the scripted controller + connection and power it
    /// on through mgmt: the shared prologue for the
    /// mgmt-driven MITM fixtures below.
    fn mgmt_pair_bring_up(fake: &Arc<ScriptedTransport>) -> Result<(), &'static str> {
        smp888_bring_up_connect(fake)?;
        // Power-on with privacy says more to the controller than these
        // tests are about.
        crate::mgmt::__test_set_privacy(0, None);
        enqueue_mgmt_power_on_ccs(fake);
        let on = crate::mgmt::handle(&mgmt_frame(MGMT_OP_SET_POWERED, 0, &[1]));
        if on.len() != 1
            || u16::from_le_bytes([on[0][0], on[0][1]]) != MGMT_EV_CMD_COMPLETE
            || u16::from_le_bytes([on[0][6], on[0][7]]) != MGMT_OP_SET_POWERED
            || on[0][8] != 0
        {
            return Err("mgmt power-on failed");
        }
        exchange_identities();
        Ok(())
    }

    /// PAIR_DEVICE via mgmt with `io_cap`; expects Command Status
    /// SUCCESS (the pairing itself completes asynchronously).
    fn mgmt_pair_start(io_cap: u8) -> Result<(), &'static str> {
        let mut pair_params = [0u8; 8];
        pair_params[..6].copy_from_slice(&SMP888_PEER6);
        pair_params[6] = 0x01; // LE public
        pair_params[7] = io_cap;
        let pair = crate::mgmt::handle(&mgmt_frame(MGMT_OP_PAIR_DEVICE, 0, &pair_params));
        if pair.len() != 1
            || u16::from_le_bytes([pair[0][0], pair[0][1]]) != MGMT_EV_CMD_STATUS
            || u16::from_le_bytes([pair[0][6], pair[0][7]]) != MGMT_OP_PAIR_DEVICE
            || pair[0][8] != 0
        {
            return Err("mgmt PAIR_DEVICE did not return Command Status SUCCESS");
        }
        Ok(())
    }

    /// Keys of an mgmt-initiated pairing once the public keys are
    /// exchanged: both sides' public-key x-coordinates (wire order),
    /// the peer-side DHKey, and the PDUs the initiator sent on having
    /// the peer's key.
    struct MgmtPairKeys {
        pump_pk_x: [u8; 32],
        peer_pk_x: [u8; 32],
        peer_dh: [u8; 32],
        first: Vec<Vec<u8>>,
    }

    /// Drive an mgmt-initiated pairing through the feature
    /// exchange and the public-key exchange against the scripted
    /// peer. `want_req` is the byte-exact Pairing Request the
    /// initiator must emit; `peer_rsp` is the peer's Pairing
    /// Response payload. Returns the exchanged keys plus what the
    /// initiator starts authentication stage 1 with.
    fn mgmt_pair_to_public_key(
        fake: &ScriptedTransport,
        want_req: &[u8; 7],
        peer_rsp: &[u8; 6],
    ) -> Result<MgmtPairKeys, &'static str> {
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let req = frames
            .iter()
            .find(|(h, f)| *h == SMP888_HANDLE && f.cid == CID_SMP)
            .map(|(_, f)| f.payload.clone());
        if req != Some(want_req.to_vec()) {
            return Err("mgmt-initiated Pairing Request bytes wrong");
        }
        let rsp = smp888_step_acls(
            fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_PAIRING_RESPONSE,
                peer_rsp,
            )],
            SMP888_HANDLE,
        );
        if rsp.len() != 1 || rsp[0].len() != 65 || rsp[0][0] != smp::SMP_PAIRING_PUBLIC_KEY {
            return Err("initiator did not answer Response with a public key");
        }
        let mut pump_pk_x = [0u8; 32];
        let mut pump_pk_y = [0u8; 32];
        pump_pk_x.copy_from_slice(&rsp[0][1..33]);
        pump_pk_y.copy_from_slice(&rsp[0][33..65]);
        if pump_pk_x == [0u8; 32] {
            return Err("initiator public key is zero (entropy seam not live)");
        }
        let peer_dh = peer_dhkey_wire(SMP888_PEER_PRIV, &pump_pk_x, &pump_pk_y);
        let (peer_px, peer_py) = peer_public(SMP888_PEER_PRIV);
        let peer_pk_x = fe_to_wire(&peer_px);
        let peer_pk_y = fe_to_wire(&peer_py);
        let mut peer_pk_payload = Vec::with_capacity(64);
        peer_pk_payload.extend_from_slice(&peer_pk_x);
        peer_pk_payload.extend_from_slice(&peer_pk_y);
        let first = smp888_step_acls(
            fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_PAIRING_PUBLIC_KEY,
                &peer_pk_payload,
            )],
            SMP888_HANDLE,
        );
        Ok(MgmtPairKeys {
            pump_pk_x,
            peer_pk_x,
            peer_dh,
            first,
        })
    }

    /// Result of the 20 passkey rounds: the round-19 nonces (Na20, Nb20)
    /// and the initiator's DHKey Check.
    type PasskeyRoundResult = ([u8; 16], [u8; 16], [u8; 16]);

    /// Drive all 20 passkey rounds (§2.3.5.6.3) against the
    /// scripted peer, which uses `passkey` for every round.
    /// `first_cai` is the initiator's round-0 Confirm (returned
    /// by the step that delivered the peer's public key, or by
    /// the USER_PASSKEY_REPLY flush for the input case). Each
    /// round the peer verifies Cai once Nai is revealed; the
    /// initiator verifies Cbi once Nbi is revealed — a wrong
    /// production f4 fails the fixture here. Returns the round-19
    /// nonces (Na20, Nb20) and the initiator's DHKey Check.
    fn mgmt_pair_passkey_rounds(
        fake: &ScriptedTransport,
        sbox: &[u8; 256],
        keys: &MgmtPairKeys,
        passkey: u32,
        first_cai: [u8; 16],
    ) -> Result<PasskeyRoundResult, &'static str> {
        let mut cai = first_cai;
        for round in 0..20u8 {
            // 20 rounds x 2 PDUs = 40 ACL packets against the
            // controller's 8-packet bring-up budget: credit it
            // back every round or the flush stalls mid-exchange
            // (a real controller returns NumberOfCompletedPackets
            // as packets complete; the scripted one only does
            // when the test says so).
            smp888_replenish(fake, SMP888_HANDLE);
            let z = smp::passkey_bit_z(passkey, round);
            // Deterministic distinct peer nonce per round (the
            // peer's real nonce is random; the fixture pins the
            // value so both sides' f4/f6 inputs are checkable).
            let nbi = [0xC0u8.wrapping_add(round); 16];
            let cbi = peer_f4(sbox, &keys.peer_pk_x, &keys.pump_pk_x, &nbi, z);
            let out = smp888_step_acls(
                fake,
                &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_CONFIRM, &cbi)],
                SMP888_HANDLE,
            );
            if out.len() != 1 || out[0].len() != 17 || out[0][0] != smp::SMP_PAIRING_RANDOM {
                return Err("initiator did not answer round Confirm with its round Random");
            }
            let mut nai = [0u8; 16];
            nai.copy_from_slice(&out[0][1..17]);
            // The peer verifies Cai now that Nai is revealed.
            let want_cai = peer_f4(sbox, &keys.pump_pk_x, &keys.peer_pk_x, &nai, z);
            if cai != want_cai {
                return Err("Cai mismatch: production f4 disagrees with the peer model");
            }
            let out = smp888_step_acls(
                fake,
                &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_RANDOM, &nbi)],
                SMP888_HANDLE,
            );
            if round < 19 {
                if out.len() != 1 || out[0].len() != 17 || out[0][0] != smp::SMP_PAIRING_CONFIRM {
                    return Err("initiator did not advance to the next passkey round");
                }
                cai.copy_from_slice(&out[0][1..17]);
            } else {
                if out.len() != 1 || out[0].len() != 17 || out[0][0] != smp::SMP_PAIRING_DHKEY_CHECK
                {
                    return Err("initiator did not finish the passkey rounds with a DHKey Check");
                }
                let mut ea = [0u8; 16];
                ea.copy_from_slice(&out[0][1..17]);
                return Ok((nai, nbi, ea));
            }
        }
        Err("passkey rounds did not terminate")
    }

    /// From AuthComplete (Eb accepted, encryption auto-started):
    /// check the Start Encryption command carries the f5 LTK,
    /// report encryption, drive the peer's Phase 3 distribution,
    /// and check the initiator's distribution PDUs, the stored
    /// bond, and the mgmt PAIR_DEVICE Command Complete.
    fn mgmt_pair_finish_distribution(
        fake: &ScriptedTransport,
        want_ltk: &[u8; 16],
    ) -> Result<(), &'static str> {
        let sent = fake.sent_commands();
        let start_enc = sent
            .iter()
            .find(|c| c.opcode == op::HCI_LE_START_ENCRYPTION);
        let mut want_start_enc = Vec::with_capacity(26);
        want_start_enc.extend_from_slice(&SMP888_HANDLE.to_le_bytes());
        want_start_enc.extend_from_slice(&[0u8; 8]);
        want_start_enc.extend_from_slice(&0u16.to_le_bytes());
        want_start_enc.extend_from_slice(want_ltk);
        match start_enc {
            Some(cmd) if cmd.params == want_start_enc => {}
            _ => return Err("initiator did not auto-start encryption with the f5 LTK"),
        }
        let after_enc = smp888_step_event(
            fake,
            smp888_encryption_change_event(SMP888_HANDLE, 0, 1),
            SMP888_HANDLE,
        );
        if !after_enc.is_empty() {
            return Err("initiator distributed before the responder (order is Peripheral first)");
        }
        smp888_replenish(fake, SMP888_HANDLE);
        let irk_pin: [u8; 16] = [0xC0; 16];
        let csrk_pin: [u8; 16] = [0xD0; 16];
        let step1 = smp888_step_acls(
            fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_IDENTITY_INFORMATION,
                &irk_pin,
            )],
            SMP888_HANDLE,
        );
        if !step1.is_empty() {
            return Err("initiator answered Identity Information early");
        }
        let step2 = smp888_step_acls(
            fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_IDENTITY_ADDRESS_INFORMATION,
                &SMP888_PEER_ADDR,
            )],
            SMP888_HANDLE,
        );
        if !step2.is_empty() {
            return Err("initiator answered Identity Address early");
        }
        let step3 = smp888_step_acls(
            fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_SIGNING_INFORMATION,
                &csrk_pin,
            )],
            SMP888_HANDLE,
        );
        if step3.len() != 3
            || step3[0].len() != 17
            || step3[0][0] != smp::SMP_IDENTITY_INFORMATION
            || step3[0][1..17] == [0u8; 16]
            || step3[1].len() != 8
            || step3[1][0] != smp::SMP_IDENTITY_ADDRESS_INFORMATION
            || step3[1][1..8] != SMP888_LOCAL_ADDR
            || step3[2].len() != 17
            || step3[2][0] != smp::SMP_SIGNING_INFORMATION
            || step3[2][1..17] == [0u8; 16]
        {
            return Err("initiator distribution PDUs wrong (order/length/address/randomness)");
        }
        if bond_count(0) != Some(1) {
            return Err("bond not stored after distribution completed");
        }
        let completed = MGMT_CAPTURED.lock().iter().any(|e| {
            e.len() >= 16
                && u16::from_le_bytes([e[0], e[1]]) == MGMT_EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == MGMT_OP_PAIR_DEVICE
                && e[8] == 0
                && e[9..15] == SMP888_PEER6[..]
                && e[15] == 0x01
        });
        if !completed {
            return Err("mgmt sink never got PAIR_DEVICE Command Complete SUCCESS");
        }
        Ok(())
    }

    /// #818: Numeric Comparison end-to-end through mgmt.
    /// PAIR_DEVICE with KeyboardDisplay io_cap negotiates
    /// Numeric Comparison against a DisplayYesNo + MITM peer;
    /// the initiator parks after the peer's Random (no DHKey
    /// Check leaves before the user confirms), the mgmt
    /// sink gets USER_CONFIRM_REQUEST with the g2 value, the
    /// USER_CONFIRM_REPLY resumes the exchange, and the pairing
    /// completes to an authenticated bond.
    fn smoke_mgmt_pair_device_numeric_comparison_full_exchange() -> TestResult {
        reset_all();
        crate::mgmt::__test_reset();
        MGMT_CAPTURED.lock().clear();
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(mgmt_capture_sink);
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = move |msg: &'static str| -> TestResult {
            test_entropy::clear();
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            reset_all();
            crate::mgmt::__test_reset();
            TestResult::Fail(msg)
        };
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(m) = mgmt_pair_bring_up(&fake) {
            return fail(m);
        }
        if let Err(m) = mgmt_pair_start(smp::IoCapability::KeyboardDisplay as u8) {
            return fail(m);
        }
        // Pairing Request: KeyboardDisplay (0x04), bonding|SC|
        // MITM (0x0D), IdKey|Sign both directions.
        let keys = match mgmt_pair_to_public_key(
            &fake,
            &[0x01, 0x04, 0x00, 0x0D, 16, 0x06, 0x06],
            &[0x01, 0x00, 0x0D, 16, 0x06, 0x06],
        ) {
            Ok(keys) => keys,
            Err(m) => return fail(m),
        };
        if !keys.first.is_empty() {
            return fail("initiator did not wait for the responder's Confirm");
        }
        // Peer commits Cb, and reveals Nb on having Na. The
        // initiator must park: no DHKey Check leaves before the
        // user confirms.
        let nb: [u8; 16] = [0xBB; 16];
        let cb = peer_f4(&sbox, &keys.peer_pk_x, &keys.pump_pk_x, &nb, 0);
        let parked = smp888_step_acls(
            &fake,
            &[
                smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_CONFIRM, &cb),
                smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_RANDOM, &nb),
            ],
            SMP888_HANDLE,
        );
        if parked.len() != 1 || parked[0].len() != 17 || parked[0][0] != smp::SMP_PAIRING_RANDOM {
            return fail("initiator did not park at Numeric Comparison after its Random");
        }
        // The mgmt sink must have the USER_CONFIRM_REQUEST event
        // (addr + type + hint 0 + value).
        let shown = match MGMT_CAPTURED.lock().iter().find(|e| {
            e.len() >= 18 && u16::from_le_bytes([e[0], e[1]]) == MGMT_EV_USER_CONFIRM_REQUEST
        }) {
            Some(e) => {
                if e[6..12] != SMP888_PEER6[..] || e[12] != 0x01 || e[13] != 0 {
                    return fail("USER_CONFIRM_REQUEST address/hint wrong");
                }
                u32::from_le_bytes([e[14], e[15], e[16], e[17]])
            }
            None => return fail("no USER_CONFIRM_REQUEST event on the mgmt sink"),
        };
        // Answer via mgmt: USER_CONFIRM_REPLY completes SUCCESS
        // echoing the peer.
        let mut confirm_params = [0u8; 7];
        confirm_params[..6].copy_from_slice(&SMP888_PEER6);
        confirm_params[6] = 0x01;
        let reply =
            crate::mgmt::handle(&mgmt_frame(MGMT_OP_USER_CONFIRM_REPLY, 0, &confirm_params));
        if reply.len() != 1
            || u16::from_le_bytes([reply[0][0], reply[0][1]]) != MGMT_EV_CMD_COMPLETE
            || u16::from_le_bytes([reply[0][6], reply[0][7]]) != MGMT_OP_USER_CONFIRM_REPLY
            || reply[0][8] != 0
            || reply[0][9..15] != SMP888_PEER6[..]
            || reply[0][15] != 0x01
        {
            return fail("USER_CONFIRM_REPLY did not complete SUCCESS");
        }
        // The confirm releases the DHKey Check.
        let ea = smp888_step_acls(&fake, &[], SMP888_HANDLE);
        if ea.len() != 1 || ea[0].len() != 17 || ea[0][0] != smp::SMP_PAIRING_DHKEY_CHECK {
            return fail("initiator did not answer confirm with its DHKey Check");
        }
        let mut na = [0u8; 16];
        na.copy_from_slice(&parked[0][1..17]);
        if na == [0u8; 16] {
            return fail("initiator nonce is zero (entropy seam not live)");
        }
        // The displayed value is the g2 of the revealed nonces.
        if shown != peer_g2(&sbox, &keys.pump_pk_x, &keys.peer_pk_x, &na, &nb) {
            return fail("USER_CONFIRM_REQUEST value is not the g2 of the exchange");
        }
        // Peer verifies Ea against the independent model.
        let mac_key = peer_f5_mac_key(
            &sbox,
            &keys.peer_dh,
            &na,
            &nb,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let want_ltk = peer_f5_ltk(
            &sbox,
            &keys.peer_dh,
            &na,
            &nb,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let iocap_a: [u8; 3] = [0x0D, 0x00, smp::IoCapability::KeyboardDisplay as u8];
        let want_ea = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &na,
                n2: &nb,
                r: &[0u8; 16],
                iocap: &iocap_a,
                a1: &SMP888_LOCAL_ADDR,
                a2: &SMP888_PEER_ADDR,
            },
        );
        if ea[0][1..17] != want_ea[..] {
            return fail("Ea mismatch: production f6 disagrees with the peer model");
        }
        // Peer answers with Eb. The initiator parks at
        // AuthComplete and auto-starts encryption — no bond yet.
        let iocap_b: [u8; 3] = [0x0D, 0x00, smp::IoCapability::DisplayYesNo as u8];
        let eb = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &nb,
                n2: &na,
                r: &[0u8; 16],
                iocap: &iocap_b,
                a1: &SMP888_PEER_ADDR,
                a2: &SMP888_LOCAL_ADDR,
            },
        );
        let eb_out = smp888_step_acls(
            &fake,
            &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_DHKEY_CHECK, &eb)],
            SMP888_HANDLE,
        );
        if !eb_out.is_empty() {
            return fail("initiator sent SMP PDUs at AuthComplete (must wait for encryption)");
        }
        if bond_count(0) != Some(0) {
            return fail("bond stored before distribution (must wait for Phase 3)");
        }
        if let Err(m) = mgmt_pair_finish_distribution(&fake, &want_ltk) {
            return fail(m);
        }
        if bond_authenticated(0, &SMP888_PEER_ADDR) != Some(true) {
            return fail("bond is not authenticated after Numeric Comparison");
        }
        test_entropy::clear();
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        reset_all();
        crate::mgmt::__test_reset();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_mgmt_pair_device_numeric_comparison_full_exchange
    );

    /// #818: a rejected Numeric Comparison aborts the pairing.
    /// Same setup as the confirmed exchange, but the mgmt reply
    /// is USER_CONFIRM_NEG_REPLY: the initiator queues Pairing
    /// Failed 0x0C (Numeric Comparison Failed), stores no bond,
    /// and the mgmt pairing completes AUTH_FAILED.
    fn smoke_mgmt_pair_device_numeric_comparison_rejected() -> TestResult {
        reset_all();
        crate::mgmt::__test_reset();
        MGMT_CAPTURED.lock().clear();
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(mgmt_capture_sink);
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = move |msg: &'static str| -> TestResult {
            test_entropy::clear();
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            reset_all();
            crate::mgmt::__test_reset();
            TestResult::Fail(msg)
        };
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(m) = mgmt_pair_bring_up(&fake) {
            return fail(m);
        }
        if let Err(m) = mgmt_pair_start(smp::IoCapability::KeyboardDisplay as u8) {
            return fail(m);
        }
        let keys = match mgmt_pair_to_public_key(
            &fake,
            &[0x01, 0x04, 0x00, 0x0D, 16, 0x06, 0x06],
            &[0x01, 0x00, 0x0D, 16, 0x06, 0x06],
        ) {
            Ok(keys) => keys,
            Err(m) => return fail(m),
        };
        let nb: [u8; 16] = [0xBB; 16];
        let cb = peer_f4(&sbox, &keys.peer_pk_x, &keys.pump_pk_x, &nb, 0);
        let parked = smp888_step_acls(
            &fake,
            &[
                smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_CONFIRM, &cb),
                smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_RANDOM, &nb),
            ],
            SMP888_HANDLE,
        );
        if parked.len() != 1 || parked[0].len() != 17 || parked[0][0] != smp::SMP_PAIRING_RANDOM {
            return fail("initiator did not park at Numeric Comparison after its Random");
        }
        let mut neg_params = [0u8; 7];
        neg_params[..6].copy_from_slice(&SMP888_PEER6);
        neg_params[6] = 0x01;
        let reply =
            crate::mgmt::handle(&mgmt_frame(MGMT_OP_USER_CONFIRM_NEG_REPLY, 0, &neg_params));
        if reply.len() != 1
            || u16::from_le_bytes([reply[0][0], reply[0][1]]) != MGMT_EV_CMD_COMPLETE
            || u16::from_le_bytes([reply[0][6], reply[0][7]]) != MGMT_OP_USER_CONFIRM_NEG_REPLY
            || reply[0][8] != 0
        {
            return fail("USER_CONFIRM_NEG_REPLY did not complete SUCCESS");
        }
        let failed = smp888_step_acls(&fake, &[], SMP888_HANDLE);
        if failed.len() != 1
            || failed[0].len() != 2
            || failed[0][0] != smp::SMP_PAIRING_FAILED
            || failed[0][1] != smp::SMP_FAILED_NUMERIC_COMPARISON_FAILED
        {
            return fail("rejected Numeric Comparison did not queue Pairing Failed 0x0C");
        }
        if bond_count(0) != Some(0) {
            return fail("bond stored after a rejected Numeric Comparison");
        }
        let completed = MGMT_CAPTURED.lock().iter().any(|e| {
            e.len() >= 16
                && u16::from_le_bytes([e[0], e[1]]) == MGMT_EV_CMD_COMPLETE
                && u16::from_le_bytes([e[6], e[7]]) == MGMT_OP_PAIR_DEVICE
                && e[8] == crate::mgmt::STATUS_AUTH_FAILED
                && e[9..15] == SMP888_PEER6[..]
                && e[15] == 0x01
        });
        test_entropy::clear();
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        reset_all();
        crate::mgmt::__test_reset();
        if !completed {
            return TestResult::Fail(
                "mgmt sink never got PAIR_DEVICE Command Complete AUTH_FAILED",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_mgmt_pair_device_numeric_comparison_rejected
    );

    /// #818: Passkey Entry, initiator displays. PAIR_DEVICE with
    /// DisplayOnly io_cap against a KeyboardOnly + MITM peer
    /// negotiates PasskeyEntryInitiatorDisplays (Table 2.8: the
    /// initiator is the only side with a display). The initiator
    /// generates the passkey, notifies it via PASSKEY_NOTIFY on
    /// the mgmt sink, and the 20 rounds complete against the
    /// scripted peer typing that passkey in — ending in an
    /// authenticated bond.
    fn smoke_mgmt_pair_device_passkey_display_full_exchange() -> TestResult {
        reset_all();
        crate::mgmt::__test_reset();
        MGMT_CAPTURED.lock().clear();
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(mgmt_capture_sink);
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = move |msg: &'static str| -> TestResult {
            test_entropy::clear();
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            reset_all();
            crate::mgmt::__test_reset();
            TestResult::Fail(msg)
        };
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(m) = mgmt_pair_bring_up(&fake) {
            return fail(m);
        }
        if let Err(m) = mgmt_pair_start(smp::IoCapability::DisplayOnly as u8) {
            return fail(m);
        }
        // Pairing Request: DisplayOnly (0x00), bonding|SC|MITM.
        let keys = match mgmt_pair_to_public_key(
            &fake,
            &[0x01, 0x00, 0x00, 0x0D, 16, 0x06, 0x06],
            &[0x02, 0x00, 0x0D, 16, 0x06, 0x06],
        ) {
            Ok(keys) => keys,
            Err(m) => return fail(m),
        };
        // The first Confirm out of the public-key step is round
        // 0's Cai — the rounds started when the key arrived.
        // The mgmt sink must have the PASSKEY_NOTIFY event with
        // the passkey the peer will type in.
        let passkey =
            match MGMT_CAPTURED.lock().iter().find(|e| {
                e.len() >= 18 && u16::from_le_bytes([e[0], e[1]]) == MGMT_EV_PASSKEY_NOTIFY
            }) {
                Some(e) => {
                    if e[6..12] != SMP888_PEER6[..] || e[12] != 0x01 || e[17] != 0 {
                        return fail("PASSKEY_NOTIFY address/entered wrong");
                    }
                    u32::from_le_bytes([e[13], e[14], e[15], e[16]])
                }
                None => return fail("no PASSKEY_NOTIFY event on the mgmt sink"),
            };
        if passkey > 999_999 {
            return fail("displayed passkey is not six digits");
        }
        let mut cai0 = [0u8; 16];
        match keys.first.as_slice() {
            [f] if f.len() == 17 && f[0] == smp::SMP_PAIRING_CONFIRM => {
                cai0.copy_from_slice(&f[1..17])
            }
            _ => return fail("initiator did not start the passkey rounds with a Confirm"),
        }
        let (na20, nb20, ea) = match mgmt_pair_passkey_rounds(&fake, &sbox, &keys, passkey, cai0) {
            Ok(r) => r,
            Err(m) => return fail(m),
        };
        // Stage 2 with the passkey as f6 R (§2.2.8 table 2.2).
        let r128 = smp::passkey_as_128(passkey);
        let mac_key = peer_f5_mac_key(
            &sbox,
            &keys.peer_dh,
            &na20,
            &nb20,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let want_ltk = peer_f5_ltk(
            &sbox,
            &keys.peer_dh,
            &na20,
            &nb20,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let iocap_a: [u8; 3] = [0x0D, 0x00, smp::IoCapability::DisplayOnly as u8];
        let want_ea = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &na20,
                n2: &nb20,
                r: &r128,
                iocap: &iocap_a,
                a1: &SMP888_LOCAL_ADDR,
                a2: &SMP888_PEER_ADDR,
            },
        );
        if ea != want_ea {
            return fail("Ea mismatch: production f6 disagrees with the peer model");
        }
        let iocap_b: [u8; 3] = [0x0D, 0x00, smp::IoCapability::KeyboardOnly as u8];
        let eb = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &nb20,
                n2: &na20,
                r: &r128,
                iocap: &iocap_b,
                a1: &SMP888_PEER_ADDR,
                a2: &SMP888_LOCAL_ADDR,
            },
        );
        let eb_out = smp888_step_acls(
            &fake,
            &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_DHKEY_CHECK, &eb)],
            SMP888_HANDLE,
        );
        if !eb_out.is_empty() {
            return fail("initiator sent SMP PDUs at AuthComplete (must wait for encryption)");
        }
        if bond_count(0) != Some(0) {
            return fail("bond stored before distribution (must wait for Phase 3)");
        }
        if let Err(m) = mgmt_pair_finish_distribution(&fake, &want_ltk) {
            return fail(m);
        }
        if bond_authenticated(0, &SMP888_PEER_ADDR) != Some(true) {
            return fail("bond is not authenticated after Passkey Entry");
        }
        test_entropy::clear();
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        reset_all();
        crate::mgmt::__test_reset();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_mgmt_pair_device_passkey_display_full_exchange
    );

    /// #818: Passkey Entry, initiator inputs. PAIR_DEVICE with
    /// KeyboardOnly io_cap against a DisplayOnly + MITM peer
    /// negotiates PasskeyEntryResponderDisplays (Table 2.8: the
    /// responder is the only side with a display). The initiator
    /// parks for the passkey, the mgmt sink gets
    /// USER_PASSKEY_REQUEST, the USER_PASSKEY_REPLY (123456)
    /// resumes the rounds, and the exchange completes to an
    /// authenticated bond.
    fn smoke_mgmt_pair_device_passkey_input_full_exchange() -> TestResult {
        reset_all();
        crate::mgmt::__test_reset();
        MGMT_CAPTURED.lock().clear();
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(mgmt_capture_sink);
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = move |msg: &'static str| -> TestResult {
            test_entropy::clear();
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            reset_all();
            crate::mgmt::__test_reset();
            TestResult::Fail(msg)
        };
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(m) = mgmt_pair_bring_up(&fake) {
            return fail(m);
        }
        if let Err(m) = mgmt_pair_start(smp::IoCapability::KeyboardOnly as u8) {
            return fail(m);
        }
        // Pairing Request: KeyboardOnly (0x02), bonding|SC|MITM.
        // The public-key step answers with NO Confirm — the
        // initiator parks for the passkey instead of starting
        // the rounds.
        let _ = pump_once(0);
        let frames = fake.sent_acl_frames();
        let req = frames
            .iter()
            .find(|(h, f)| *h == SMP888_HANDLE && f.cid == CID_SMP)
            .map(|(_, f)| f.payload.clone());
        if req != Some(alloc::vec![0x01, 0x02, 0x00, 0x0D, 16, 0x06, 0x06]) {
            return fail("mgmt-initiated Pairing Request bytes wrong");
        }
        let rsp = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_PAIRING_RESPONSE,
                &[0x00, 0x00, 0x0D, 16, 0x06, 0x06],
            )],
            SMP888_HANDLE,
        );
        if rsp.len() != 1 || rsp[0].len() != 65 || rsp[0][0] != smp::SMP_PAIRING_PUBLIC_KEY {
            return fail("initiator did not answer Response with a public key");
        }
        let mut pump_pk_x = [0u8; 32];
        let mut pump_pk_y = [0u8; 32];
        pump_pk_x.copy_from_slice(&rsp[0][1..33]);
        pump_pk_y.copy_from_slice(&rsp[0][33..65]);
        if pump_pk_x == [0u8; 32] {
            return fail("initiator public key is zero (entropy seam not live)");
        }
        let peer_dh = peer_dhkey_wire(SMP888_PEER_PRIV, &pump_pk_x, &pump_pk_y);
        let (peer_px, peer_py) = peer_public(SMP888_PEER_PRIV);
        let peer_pk_x = fe_to_wire(&peer_px);
        let peer_pk_y = fe_to_wire(&peer_py);
        let mut peer_pk_payload = Vec::with_capacity(64);
        peer_pk_payload.extend_from_slice(&peer_pk_x);
        peer_pk_payload.extend_from_slice(&peer_pk_y);
        let parked = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_PAIRING_PUBLIC_KEY,
                &peer_pk_payload,
            )],
            SMP888_HANDLE,
        );
        if !parked.is_empty() {
            return fail("initiator started the rounds before the passkey was supplied");
        }
        let asked = MGMT_CAPTURED.lock().iter().any(|e| {
            e.len() >= 13
                && u16::from_le_bytes([e[0], e[1]]) == MGMT_EV_USER_PASSKEY_REQUEST
                && e[6..12] == SMP888_PEER6[..]
                && e[12] == 0x01
        });
        if !asked {
            return fail("no USER_PASSKEY_REQUEST event on the mgmt sink");
        }
        // Answer via mgmt: USER_PASSKEY_REPLY 123456 — the
        // responder displays that value, the initiator types it.
        let mut passkey_params = [0u8; 11];
        passkey_params[..6].copy_from_slice(&SMP888_PEER6);
        passkey_params[6] = 0x01;
        passkey_params[7..11].copy_from_slice(&123456u32.to_le_bytes());
        let reply =
            crate::mgmt::handle(&mgmt_frame(MGMT_OP_USER_PASSKEY_REPLY, 0, &passkey_params));
        if reply.len() != 1
            || u16::from_le_bytes([reply[0][0], reply[0][1]]) != MGMT_EV_CMD_COMPLETE
            || u16::from_le_bytes([reply[0][6], reply[0][7]]) != MGMT_OP_USER_PASSKEY_REPLY
            || reply[0][8] != 0
            || reply[0][9..15] != SMP888_PEER6[..]
            || reply[0][15] != 0x01
        {
            return fail("USER_PASSKEY_REPLY did not complete SUCCESS");
        }
        // The reply releases round 0's Confirm.
        let first = smp888_step_acls(&fake, &[], SMP888_HANDLE);
        if first.len() != 1 || first[0].len() != 17 || first[0][0] != smp::SMP_PAIRING_CONFIRM {
            return fail("initiator did not start the passkey rounds after the reply");
        }
        let mut cai0 = [0u8; 16];
        cai0.copy_from_slice(&first[0][1..17]);
        let keys = MgmtPairKeys {
            pump_pk_x,
            peer_pk_x,
            peer_dh,
            first,
        };
        let (na20, nb20, ea) = match mgmt_pair_passkey_rounds(&fake, &sbox, &keys, 123456, cai0) {
            Ok(r) => r,
            Err(m) => return fail(m),
        };
        let r128 = smp::passkey_as_128(123456);
        let mac_key = peer_f5_mac_key(
            &sbox,
            &keys.peer_dh,
            &na20,
            &nb20,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let want_ltk = peer_f5_ltk(
            &sbox,
            &keys.peer_dh,
            &na20,
            &nb20,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let iocap_a: [u8; 3] = [0x0D, 0x00, smp::IoCapability::KeyboardOnly as u8];
        let want_ea = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &na20,
                n2: &nb20,
                r: &r128,
                iocap: &iocap_a,
                a1: &SMP888_LOCAL_ADDR,
                a2: &SMP888_PEER_ADDR,
            },
        );
        if ea != want_ea {
            return fail("Ea mismatch: production f6 disagrees with the peer model");
        }
        let iocap_b: [u8; 3] = [0x0D, 0x00, smp::IoCapability::DisplayOnly as u8];
        let eb = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &nb20,
                n2: &na20,
                r: &r128,
                iocap: &iocap_b,
                a1: &SMP888_PEER_ADDR,
                a2: &SMP888_LOCAL_ADDR,
            },
        );
        let eb_out = smp888_step_acls(
            &fake,
            &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_DHKEY_CHECK, &eb)],
            SMP888_HANDLE,
        );
        if !eb_out.is_empty() {
            return fail("initiator sent SMP PDUs at AuthComplete (must wait for encryption)");
        }
        if bond_count(0) != Some(0) {
            return fail("bond stored before distribution (must wait for Phase 3)");
        }
        if let Err(m) = mgmt_pair_finish_distribution(&fake, &want_ltk) {
            return fail(m);
        }
        if bond_authenticated(0, &SMP888_PEER_ADDR) != Some(true) {
            return fail("bond is not authenticated after Passkey Entry");
        }
        test_entropy::clear();
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        reset_all();
        crate::mgmt::__test_reset();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_mgmt_pair_device_passkey_input_full_exchange
    );

    /// #818: Out of Band, one direction. ADD_REMOTE_OOB_DATA
    /// holds the peer's P-256 hash + randomizer; PAIR_DEVICE
    /// with NoInputNoOutput negotiates OOB (Table 2.7: OOB when
    /// one OR both sides have OOB data — the peer's response
    /// carries flag 0, we carry flag 1). The peer's confirm is
    /// its OOB hash itself; stage 2 uses the OOB randoms as the
    /// f6 R values. Ends in an authenticated bond.
    fn smoke_mgmt_pair_device_oob_full_exchange() -> TestResult {
        reset_all();
        crate::mgmt::__test_reset();
        MGMT_CAPTURED.lock().clear();
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(mgmt_capture_sink);
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = move |msg: &'static str| -> TestResult {
            test_entropy::clear();
            if let Some(prev) = previous {
                narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
            }
            reset_all();
            crate::mgmt::__test_reset();
            TestResult::Fail(msg)
        };
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(m) = mgmt_pair_bring_up(&fake) {
            return fail(m);
        }
        // The peer's OOB data: rb is the randomizer, the hash is
        // f4(PKbx, PKbx, rb, 0) over the peer's known keypair.
        let (peer_px, _) = peer_public(SMP888_PEER_PRIV);
        let peer_pk_x = fe_to_wire(&peer_px);
        let rb: [u8; 16] = [0xCC; 16];
        let hash = peer_f4(&sbox, &peer_pk_x, &peer_pk_x, &rb, 0);
        let mut oob_params = [0u8; 71];
        oob_params[..6].copy_from_slice(&SMP888_PEER6);
        oob_params[6] = 0x01; // LE public
                              // P-192 fields stay zero for LE.
        oob_params[39..55].copy_from_slice(&hash);
        oob_params[55..71].copy_from_slice(&rb);
        let added = crate::mgmt::handle(&mgmt_frame(MGMT_OP_ADD_REMOTE_OOB_DATA, 0, &oob_params));
        if added.len() != 1
            || u16::from_le_bytes([added[0][0], added[0][1]]) != MGMT_EV_CMD_COMPLETE
            || u16::from_le_bytes([added[0][6], added[0][7]]) != MGMT_OP_ADD_REMOTE_OOB_DATA
            || added[0][8] != 0
        {
            return fail("ADD_REMOTE_OOB_DATA did not complete SUCCESS");
        }
        if let Err(m) = mgmt_pair_start(smp::IoCapability::NoInputNoOutput as u8) {
            return fail(m);
        }
        // Pairing Request: NoInputNoOutput, OOB flag SET (we
        // hold the peer's OOB data), bonding|SC.
        let keys = match mgmt_pair_to_public_key(
            &fake,
            &[0x01, 0x03, 0x01, 0x09, 16, 0x06, 0x06],
            &[0x03, 0x00, 0x09, 16, 0x06, 0x06],
        ) {
            Ok(keys) => keys,
            Err(m) => return fail(m),
        };
        // The hash bound the peer's key, so no Confirm is exchanged:
        // the initiator starts with its nonce (§2.3.5.6.4).
        let mut na = [0u8; 16];
        match keys.first.as_slice() {
            [f] if f.len() == 17 && f[0] == smp::SMP_PAIRING_RANDOM => {
                na.copy_from_slice(&f[1..17])
            }
            _ => return fail("OOB initiator did not answer the public key with its Random"),
        }
        if na == [0u8; 16] {
            return fail("OOB initiator Random is not a fresh nonce");
        }
        let nb: [u8; 16] = [0xBB; 16];
        let ea = smp888_step_acls(
            &fake,
            &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_RANDOM, &nb)],
            SMP888_HANDLE,
        );
        if ea.len() != 1 || ea[0].len() != 17 || ea[0][0] != smp::SMP_PAIRING_DHKEY_CHECK {
            return fail("initiator did not answer OOB Random with its DHKey Check");
        }
        // Stage 2 with the OOB randoms as f6 R: ours is 0, as the
        // peer holds no OOB data for us, the peer's is rb (§2.2.8
        // table 2.2).
        let mac_key = peer_f5_mac_key(
            &sbox,
            &keys.peer_dh,
            &na,
            &nb,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let want_ltk = peer_f5_ltk(
            &sbox,
            &keys.peer_dh,
            &na,
            &nb,
            &SMP888_LOCAL_ADDR,
            &SMP888_PEER_ADDR,
        );
        let iocap_a: [u8; 3] = [0x09, 0x01, smp::IoCapability::NoInputNoOutput as u8];
        let want_ea = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &na,
                n2: &nb,
                r: &rb,
                iocap: &iocap_a,
                a1: &SMP888_LOCAL_ADDR,
                a2: &SMP888_PEER_ADDR,
            },
        );
        if ea[0][1..17] != want_ea[..] {
            return fail("OOB Ea mismatch: production f6 disagrees with the peer model");
        }
        let iocap_b: [u8; 3] = [0x09, 0x00, smp::IoCapability::NoInputNoOutput as u8];
        let eb = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &nb,
                n2: &na,
                r: &[0u8; 16],
                iocap: &iocap_b,
                a1: &SMP888_PEER_ADDR,
                a2: &SMP888_LOCAL_ADDR,
            },
        );
        let eb_out = smp888_step_acls(
            &fake,
            &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_DHKEY_CHECK, &eb)],
            SMP888_HANDLE,
        );
        if !eb_out.is_empty() {
            return fail("initiator sent SMP PDUs at AuthComplete (must wait for encryption)");
        }
        if bond_count(0) != Some(0) {
            return fail("bond stored before distribution (must wait for Phase 3)");
        }
        if let Err(m) = mgmt_pair_finish_distribution(&fake, &want_ltk) {
            return fail(m);
        }
        if bond_authenticated(0, &SMP888_PEER_ADDR) != Some(true) {
            return fail("bond is not authenticated after Out of Band pairing");
        }
        test_entropy::clear();
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        reset_all();
        crate::mgmt::__test_reset();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_mgmt_pair_device_oob_full_exchange);

    /// #818: sealed bond storage round-trips. A store seals to
    /// `nonce ‖ ciphertext ‖ tag`, unseals back to the same
    /// bonds, and refuses a tampered tag, a wrong key, a wrong
    /// AAD, a truncation, and a malformed image — a bad image
    /// never yields a partial store.
    fn smoke_bond_store_seal_reload_round_trip() -> TestResult {
        let mut store = BondStore::new();
        store.store(Bond {
            peer_addr: [0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
            role: KeyRole::Central,
            ltk: [0x11; 16],
            key_size: 7,
            ediv: 0x1234,
            rand: [0x22; 8],
            authenticated: true,
            peer_irk: Some([0x33; 16]),
            peer_identity_addr: Some([0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5]),
            peer_csrk: Some([0x44; 16]),
        });
        store.store(Bond {
            peer_addr: [0x01, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5],
            role: KeyRole::Both,
            ltk: [0x55; 16],
            key_size: FULL_KEY_SIZE,
            ediv: 0,
            rand: [0; 8],
            authenticated: false,
            peer_irk: None,
            peer_identity_addr: None,
            peer_csrk: None,
        });
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let aad = b"narf-bond-v1:test";
        let blob = store.seal(&key, &nonce, aad);
        if blob.len() < 12 + 16 || blob[..12] != nonce[..] {
            return TestResult::Fail("sealed blob is not nonce || ciphertext || tag");
        }
        let back = match BondStore::unseal(&key, aad, &blob) {
            Some(store) => store,
            None => return TestResult::Fail("sealed store did not unseal"),
        };
        if back.len() != 2 {
            return TestResult::Fail("unsealed store lost bonds");
        }
        let peer = [0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
        if back.lookup(&peer, KeyRole::Peripheral).is_some() {
            return TestResult::Fail("a key for the Central was found for the Peripheral");
        }
        let first = match back.lookup(&peer, KeyRole::Central) {
            Some(bond) => bond,
            None => return TestResult::Fail("unsealed store lost the first bond"),
        };
        if first.ltk != [0x11; 16]
            || first.key_size != 7
            || first.ediv != 0x1234
            || first.rand != [0x22; 8]
            || !first.authenticated
            || first.peer_irk != Some([0x33; 16])
            || first.peer_csrk != Some([0x44; 16])
        {
            return TestResult::Fail("unsealed bond fields drifted");
        }
        if back
            .lookup(
                &[0x01, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5],
                KeyRole::Peripheral,
            )
            .map(|b| (b.authenticated, b.key_size))
            != Some((false, FULL_KEY_SIZE))
        {
            return TestResult::Fail("unsealed second bond drifted");
        }
        // Tampered tag.
        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        if BondStore::unseal(&key, aad, &bad).is_some() {
            return TestResult::Fail("tampered sealed image unsealed");
        }
        // Wrong key, wrong AAD, truncated blob.
        if BondStore::unseal(&[0x43u8; 32], aad, &blob).is_some() {
            return TestResult::Fail("sealed image unsealed under the wrong key");
        }
        if BondStore::unseal(&key, b"narf-bond-v1:other", &blob).is_some() {
            return TestResult::Fail("sealed image unsealed under the wrong AAD");
        }
        if BondStore::unseal(&key, aad, &blob[..blob.len() - 1]).is_some() {
            return TestResult::Fail("truncated sealed image unsealed");
        }
        // Malformed images: bad magic, unknown version, trailing
        // bytes, count mismatch.
        let image = store.encode();
        let mut bad_magic = image.clone();
        bad_magic[0] ^= 1;
        if BondStore::decode(&bad_magic).is_some() {
            return TestResult::Fail("bad-magic image decoded");
        }
        let mut bad_version = image.clone();
        bad_version[8] = 99;
        if BondStore::decode(&bad_version).is_some() {
            return TestResult::Fail("unknown-version image decoded");
        }
        let mut trailing = image.clone();
        trailing.push(0);
        if BondStore::decode(&trailing).is_some() {
            return TestResult::Fail("trailing-bytes image decoded");
        }
        if BondStore::decode(&image[..image.len() - 1]).is_some() {
            return TestResult::Fail("truncated image decoded");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_bond_store_seal_reload_round_trip);
    /// #1528: the pump cancel API. Cancelling an in-flight
    /// initiator or responder session clears it (a fresh pairing
    /// can start on the same connection) and sends the peer a
    /// Pairing Failed PDU, Unspecified Reason (Vol 3 Part H
    /// §3.5.5: code 0x05, reason 0x08 — the bytes are pinned
    /// here from the spec, not from the encoder under test).
    /// Cancelling with no session, or no connection, is a clean
    /// error, not a silent no-op.
    fn smoke_pump_smp_cancel_pairing() -> TestResult {
        reset_all();
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = |msg: &'static str| -> TestResult {
            test_entropy::clear();
            reset_all();
            TestResult::Fail(msg)
        };
        // No pump at all → None, not an error.
        if smp_cancel_pairing(0, SMP888_HANDLE).is_some() {
            return fail("cancel with no pump was not None");
        }
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(m) = smp888_bring_up_connect(&fake) {
            return fail(m);
        }
        if smp_cancel_pairing(0, 0x1234) != Some(Err(SmpCancelError::UnknownHandle)) {
            return fail("cancel on an unknown handle was not UnknownHandle");
        }
        if smp_cancel_pairing(0, SMP888_HANDLE) != Some(Err(SmpCancelError::NotPairing)) {
            return fail("cancel with no session was not NotPairing");
        }
        let failed_sent = |fake: &ScriptedTransport| {
            fake.sent_acl_frames().iter().any(|(h, f)| {
                *h == SMP888_HANDLE
                    && f.cid == CID_SMP
                    && f.payload
                        == alloc::vec![smp::SMP_PAIRING_FAILED, smp::SMP_FAILED_UNSPECIFIED]
            })
        };
        // Initiator: start, cancel, Pairing Failed goes out, and
        // the session is gone (a second cancel is NotPairing, a
        // fresh start works).
        if smp_initiate_pairing(0, SMP888_HANDLE) != Some(Ok(())) {
            return fail("initiator start failed");
        }
        if smp_cancel_pairing(0, SMP888_HANDLE) != Some(Ok(())) {
            return fail("initiator cancel failed");
        }
        let _ = pump_once(0);
        if !failed_sent(&fake) {
            return fail("initiator cancel sent no Pairing Failed (0x05, 0x08)");
        }
        if smp_cancel_pairing(0, SMP888_HANDLE) != Some(Err(SmpCancelError::NotPairing)) {
            return fail("second initiator cancel was not NotPairing");
        }
        if smp_initiate_pairing(0, SMP888_HANDLE) != Some(Ok(())) {
            return fail("pairing did not restart after cancel");
        }
        if smp_cancel_pairing(0, SMP888_HANDLE) != Some(Ok(())) {
            return fail("second initiator cancel failed");
        }
        let _ = pump_once(0);
        // Responder: a peer Pairing Request opens the session;
        // cancelling it also sends Pairing Failed and clears it.
        let rsp = smp888_step_acls(
            &fake,
            &[smp888_request_acl(SMP888_HANDLE, 0x06, 0x06)],
            SMP888_HANDLE,
        );
        if rsp.len() != 1 || rsp[0][0] != smp::SMP_PAIRING_RESPONSE {
            return fail("peer Pairing Request did not open a responder session");
        }
        if smp_cancel_pairing(0, SMP888_HANDLE) != Some(Ok(())) {
            return fail("responder cancel failed");
        }
        let _ = pump_once(0);
        if !failed_sent(&fake) {
            return fail("responder cancel sent no Pairing Failed (0x05, 0x08)");
        }
        if smp_cancel_pairing(0, SMP888_HANDLE) != Some(Err(SmpCancelError::NotPairing)) {
            return fail("second responder cancel was not NotPairing");
        }
        test_entropy::clear();
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_smp_cancel_pairing);

    /// #888: responder pairing with distribution. The LTK Request
    /// that arrives while the session is AuthComplete is answered
    /// from the session (before any bond exists); after encryption
    /// the responder distributes first, the peer's keys complete
    /// the bond, and the bond survives disconnect and answers a
    /// fresh connection's re-encryption.
    fn smoke_pump_smp_responder_distribution_and_reencrypt() -> TestResult {
        reset_all();
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = |msg: &'static str| -> TestResult {
            reset_all();
            TestResult::Fail(msg)
        };
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(m) = smp888_bring_up_connect(&fake) {
            return fail(m);
        }
        // The responder advertises the controller's
        // SET_IO_CAPABILITY value (default NoInputNoOutput); the
        // byte-exact response below is DisplayYesNo + MITM, so
        // set it before the peer's Pairing Request arrives.
        let set_io = crate::mgmt::handle(&mgmt_frame(MGMT_OP_SET_IO_CAPABILITY, 0, &[0x01]));
        if set_io.len() != 1
            || u16::from_le_bytes([set_io[0][0], set_io[0][1]]) != MGMT_EV_CMD_COMPLETE
            || u16::from_le_bytes([set_io[0][6], set_io[0][7]]) != MGMT_OP_SET_IO_CAPABILITY
            || set_io[0][8] != 0
        {
            return fail("mgmt SET_IO_CAPABILITY did not complete SUCCESS");
        }
        // Peer requests pairing with IdKey|Sign both directions.
        let rsp = smp888_step_acls(
            &fake,
            &[smp888_request_acl(SMP888_HANDLE, 0x06, 0x06)],
            SMP888_HANDLE,
        );
        // Byte-exact Pairing Response: DisplayYesNo, bonding|SC|
        // MITM, IdKey|Sign both directions.
        if rsp.len() != 1 || rsp[0] != alloc::vec![0x02, 0x01, 0x00, 0x0D, 16, 0x06, 0x06] {
            return fail("responder Pairing Response bytes wrong");
        }
        // Restore the default: the responder session already
        // captured its features, but the mgmt IO-capability store
        // is controller-global — the Security-Request test below
        // pins the default NoInputNoOutput Pairing Request.
        let restore_io = crate::mgmt::handle(&mgmt_frame(
            MGMT_OP_SET_IO_CAPABILITY,
            0,
            &[smp::IoCapability::NoInputNoOutput as u8],
        ));
        if restore_io.len() != 1
            || u16::from_le_bytes([restore_io[0][0], restore_io[0][1]]) != MGMT_EV_CMD_COMPLETE
            || u16::from_le_bytes([restore_io[0][6], restore_io[0][7]]) != MGMT_OP_SET_IO_CAPABILITY
            || restore_io[0][8] != 0
        {
            return fail("mgmt SET_IO_CAPABILITY restore did not complete SUCCESS");
        }
        let (peer_px, peer_py) = peer_public(SMP888_PEER_PRIV);
        let peer_pk_x = fe_to_wire(&peer_px);
        let peer_pk_y = fe_to_wire(&peer_py);
        let mut peer_pk_payload = Vec::with_capacity(64);
        peer_pk_payload.extend_from_slice(&peer_pk_x);
        peer_pk_payload.extend_from_slice(&peer_pk_y);
        let pk_out = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_PAIRING_PUBLIC_KEY,
                &peer_pk_payload,
            )],
            SMP888_HANDLE,
        );
        if pk_out.len() != 2
            || pk_out[0].len() != 65
            || pk_out[0][0] != smp::SMP_PAIRING_PUBLIC_KEY
            || pk_out[1].len() != 17
            || pk_out[1][0] != smp::SMP_PAIRING_CONFIRM
        {
            return fail("responder did not answer public key with [Public Key, Confirm]");
        }
        let mut pump_pk_x = [0u8; 32];
        let mut pump_pk_y = [0u8; 32];
        pump_pk_x.copy_from_slice(&pk_out[0][1..33]);
        pump_pk_y.copy_from_slice(&pk_out[0][33..65]);
        let peer_dh = peer_dhkey_wire(SMP888_PEER_PRIV, &pump_pk_x, &pump_pk_y);
        // Peer sends Na and the pump answers with the Nb that its
        // Cb commits to.
        let na: [u8; 16] = [0xAA; 16];
        let nb_out = smp888_step_acls(
            &fake,
            &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_RANDOM, &na)],
            SMP888_HANDLE,
        );
        if nb_out.len() != 1 || nb_out[0].len() != 17 || nb_out[0][0] != smp::SMP_PAIRING_RANDOM {
            return fail("responder did not answer Random with its Random");
        }
        let mut nb = [0u8; 16];
        nb.copy_from_slice(&nb_out[0][1..17]);
        let want_cb = peer_f4(&sbox, &pump_pk_x, &peer_pk_x, &nb, 0);
        if pk_out[1][1..17] != want_cb[..] {
            return fail("Cb mismatch: production f4 disagrees with the peer model");
        }
        // The peer has no IO, so this is Just Works: the user is asked.
        if smp_user_confirm(0, &SMP888_PEER_ADDR, true) != Some(true) {
            return fail("a Just Works pairing did not ask the user");
        }
        let mac_key = peer_f5_mac_key(
            &sbox,
            &peer_dh,
            &na,
            &nb,
            &SMP888_PEER_ADDR,
            &SMP888_LOCAL_ADDR,
        );
        let want_ltk = peer_f5_ltk(
            &sbox,
            &peer_dh,
            &na,
            &nb,
            &SMP888_PEER_ADDR,
            &SMP888_LOCAL_ADDR,
        );
        let iocap_a: [u8; 3] = [
            smp::AUTH_BONDING | smp::AUTH_SC,
            0x00,
            smp::IoCapability::NoInputNoOutput as u8,
        ];
        let ea = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &na,
                n2: &nb,
                r: &[0u8; 16],
                iocap: &iocap_a,
                a1: &SMP888_PEER_ADDR,
                a2: &SMP888_LOCAL_ADDR,
            },
        );
        let eb_out = smp888_step_acls(
            &fake,
            &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_DHKEY_CHECK, &ea)],
            SMP888_HANDLE,
        );
        if eb_out.len() != 1
            || eb_out[0].len() != 17
            || eb_out[0][0] != smp::SMP_PAIRING_DHKEY_CHECK
        {
            return fail("responder did not answer DHKey Check with Eb");
        }
        let iocap_b: [u8; 3] = [0x0D, 0x00, 0x01];
        let want_eb = peer_f6(
            &sbox,
            &mac_key,
            &F6Inputs {
                n1: &nb,
                n2: &na,
                r: &[0u8; 16],
                iocap: &iocap_b,
                a1: &SMP888_LOCAL_ADDR,
                a2: &SMP888_PEER_ADDR,
            },
        );
        if eb_out[0][1..17] != want_eb[..] {
            return fail("Eb mismatch: production f6 disagrees with the peer model");
        }
        // AuthComplete: no bond yet, but the session answers the
        // peer's LTK Request with the just-derived LTK.
        if bond_count(0) != Some(0) {
            return fail("bond stored before distribution (must wait for Phase 3)");
        }
        let cmds_before = fake.sent_commands().len();
        let _ = smp888_step_event(
            &fake,
            smp888_ltk_request_event(SMP888_HANDLE, 0, 0),
            SMP888_HANDLE,
        );
        let new_cmds = &fake.sent_commands()[cmds_before..];
        let reply = new_cmds
            .iter()
            .find(|c| c.opcode == op::HCI_LE_LTK_REQUEST_REPLY);
        let mut want_reply = Vec::with_capacity(18);
        want_reply.extend_from_slice(&SMP888_HANDLE.to_le_bytes());
        want_reply.extend_from_slice(&want_ltk);
        match reply {
            Some(cmd) if cmd.params == want_reply => {}
            _ => return fail("AuthComplete session did not answer LTK Request with the f5 LTK"),
        }
        // Encryption reported: the responder (Peripheral)
        // distributes first.
        smp888_replenish(&fake, SMP888_HANDLE);
        let dist = smp888_step_event(
            &fake,
            smp888_encryption_change_event(SMP888_HANDLE, 0, 1),
            SMP888_HANDLE,
        );
        if dist.len() != 3
            || dist[0].len() != 17
            || dist[0][0] != smp::SMP_IDENTITY_INFORMATION
            || dist[0][1..17] == [0u8; 16]
            || dist[1].len() != 8
            || dist[1][0] != smp::SMP_IDENTITY_ADDRESS_INFORMATION
            || dist[1][1..8] != SMP888_LOCAL_ADDR
            || dist[2].len() != 17
            || dist[2][0] != smp::SMP_SIGNING_INFORMATION
            || dist[2][1..17] == [0u8; 16]
        {
            return fail("responder distribution PDUs wrong (order/length/address/randomness)");
        }
        // Peer distributes; the responder completes and stores.
        let irk_pin: [u8; 16] = [0xC0; 16];
        let csrk_pin: [u8; 16] = [0xD0; 16];
        let done = smp888_step_acls(
            &fake,
            &[
                smp888_acl(SMP888_HANDLE, smp::SMP_IDENTITY_INFORMATION, &irk_pin),
                smp888_acl(
                    SMP888_HANDLE,
                    smp::SMP_IDENTITY_ADDRESS_INFORMATION,
                    &SMP888_PEER_ADDR,
                ),
                smp888_acl(SMP888_HANDLE, smp::SMP_SIGNING_INFORMATION, &csrk_pin),
            ],
            SMP888_HANDLE,
        );
        if !done.is_empty() {
            return fail("responder sent PDUs after distribution completed");
        }
        if bond_count(0) != Some(1) {
            return fail("bond not stored after responder distribution completed");
        }
        // Mismatched diversifier must not match the SC bond.
        let cmds_before = fake.sent_commands().len();
        let _ = smp888_step_event(
            &fake,
            smp888_ltk_request_event(SMP888_HANDLE, 0, 0x1234),
            SMP888_HANDLE,
        );
        let new_cmds = &fake.sent_commands()[cmds_before..];
        if !new_cmds
            .iter()
            .any(|c| c.opcode == op::HCI_LE_LTK_REQUEST_NEGATIVE_REPLY)
        {
            return fail("mismatched EDIV answered with an LTK");
        }
        // Disconnect: the bond survives. Reconnect on a fresh
        // handle and re-encrypt from the store.
        fake.enqueue_event(Event {
            code: EventCode::DisconnectionComplete as u8,
            params: alloc::vec![0x00, 0x40, 0x00, 0x13],
        });
        let _ = pump_once(0);
        if connection_count(0) != Some(0) || bond_count(0) != Some(1) {
            return fail("bond did not survive disconnect");
        }
        let handle2: u16 = 0x0041;
        fake.enqueue_event(le_connection_complete(handle2, SMP888_PEER6));
        let _ = pump_once(0);
        if smp_start_encryption(0, handle2) != Some(Ok(())) {
            return fail("re-encrypt from stored bond failed");
        }
        let cmds = fake.sent_commands();
        let start_enc = cmds
            .iter()
            .rev()
            .find(|c| c.opcode == op::HCI_LE_START_ENCRYPTION);
        let mut want_start_enc = Vec::with_capacity(26);
        want_start_enc.extend_from_slice(&handle2.to_le_bytes());
        want_start_enc.extend_from_slice(&[0u8; 8]);
        want_start_enc.extend_from_slice(&0u16.to_le_bytes());
        want_start_enc.extend_from_slice(&want_ltk);
        match start_enc {
            Some(cmd) if cmd.params == want_start_enc => {}
            _ => return fail("re-encrypt did not issue Start Encryption with the stored LTK"),
        }
        // Unknown handle / unknown peer guards.
        if smp_start_encryption(0, 0x0001) != Some(Err(SmpEncryptError::UnknownHandle)) {
            return fail("re-encrypt on unknown handle did not fail UnknownHandle");
        }
        let handle3: u16 = 0x0042;
        fake.enqueue_event(le_connection_complete(
            handle3,
            [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5],
        ));
        let _ = pump_once(0);
        if smp_start_encryption(0, handle3) != Some(Err(SmpEncryptError::NoBond)) {
            return fail("re-encrypt for unbonded peer did not fail NoBond");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_smp_responder_distribution_and_reencrypt
    );

    /// #888: a Security Request from the peripheral of one of our links
    /// starts an initiator pairing (Part H §3.6.7), and the live session
    /// refuses a second application trigger. With a bond that gives what
    /// is asked for, the link is encrypted from it instead.
    fn smoke_pump_smp_security_request_starts_initiator() -> TestResult {
        reset_all();
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = |msg: &'static str| -> TestResult {
            reset_all();
            TestResult::Fail(msg)
        };
        let fake = Arc::new(ScriptedTransport::new());
        let handle = match gatt_client_bring_up_connected(fake.clone()) {
            Ok(h) => h,
            Err(m) => return fail(m),
        };
        let request = smp888_acl(handle, smp::SMP_SECURITY_REQUEST, &[0x09]);
        // Not bondable: a peer that wants to bond is told so.
        let out = smp888_step_acls(&fake, core::slice::from_ref(&request), handle);
        if out
            != [alloc::vec![
                smp::SMP_PAIRING_FAILED,
                smp::SMP_FAILED_PAIRING_NOT_SUPPORTED
            ]]
        {
            return fail("a bonding request was not refused while not bondable");
        }
        set_bondable(true);
        exchange_identities();
        let out = smp888_step_acls(&fake, core::slice::from_ref(&request), handle);
        if out
            != [alloc::vec![
                0x01,
                smp::IoCapability::NoInputNoOutput as u8,
                0x00,
                0x09,
                16,
                0x06,
                0x06
            ]]
        {
            return fail("Security Request did not produce the initiator Pairing Request");
        }
        if smp_initiate_pairing(0, handle) != Some(Err(SmpInitiateError::AlreadyPairing)) {
            return fail("initiate during Security-Request session did not fail AlreadyPairing");
        }
        let out = smp888_step_acls(&fake, core::slice::from_ref(&request), handle);
        if !out.is_empty()
            || smp_initiate_pairing(0, handle) != Some(Err(SmpInitiateError::AlreadyPairing))
        {
            return fail("a second Security Request disturbed the running pairing");
        }
        if smp_cancel_pairing(0, handle) != Some(Ok(())) {
            return fail("the Security-Request session could not be cancelled");
        }
        let _ = pump_once(0);
        let bond = Bond {
            peer_addr: [0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5],
            role: KeyRole::Both,
            ltk: [0x5C; 16],
            key_size: FULL_KEY_SIZE,
            ediv: 0,
            rand: [0; 8],
            authenticated: false,
            peer_irk: None,
            peer_identity_addr: None,
            peer_csrk: None,
        };
        if store_bond(0, bond).is_none() {
            return fail("the bond could not be stored");
        }
        let starts = || {
            fake.sent_opcodes()
                .iter()
                .filter(|o| **o == op::HCI_LE_START_ENCRYPTION)
                .count()
        };
        let out = smp888_step_acls(&fake, core::slice::from_ref(&request), handle);
        if !out.is_empty() || starts() != 1 {
            return fail("a bonded peer's Security Request did not encrypt from the bond");
        }
        // Once is enough while the controller is at it; after a refusal it
        // is asked again.
        let _ = smp888_step_acls(&fake, core::slice::from_ref(&request), handle);
        if starts() != 1 {
            return fail("encryption was started twice");
        }
        fake.enqueue_event(cs(op::HCI_LE_START_ENCRYPTION, 0x0C));
        let _ = pump_once(0);
        let _ = smp888_step_acls(&fake, &[request], handle);
        if starts() != 2 {
            return fail("encryption was not tried again after a refusal");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_smp_security_request_starts_initiator
    );

    /// #888, state-machine level: production Initiator against
    /// production Responder with distribution negotiated both
    /// ways. The responder distributes first; each side's stored
    /// peer keys must equal the exact PDU bytes the other side
    /// emitted (captured bytes, not self-agreement); both sides
    /// reach Done bonded with identical LTKs.
    fn smoke_smp_distribution_initiator_responder_exchange() -> TestResult {
        reset_all();
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = |msg: &'static str| -> TestResult {
            reset_all();
            TestResult::Fail(msg)
        };
        let mut initiator = Initiator::new(NarfSmpCrypto, SMP_IAT, SMP_RAT);
        let mut responder = Responder::new(NarfSmpCrypto, SMP_IAT, SMP_RAT);
        let offer = |irk, address| smp::KeyOffer {
            own_identity: Some(smp::OwnIdentity { irk, address }),
            peer_identity: true,
            ..smp::KeyOffer::default()
        };
        initiator.offer(offer([0xA1; 16], SMP_IAT));
        responder.offer(offer([0xB1; 16], SMP_RAT));
        let req = initiator.start();
        let out = match responder.feed(&req) {
            Ok(out) => out,
            Err(_) => return fail("responder rejected the pairing request"),
        };
        if out.len() != 1 || out[0].code != smp::SMP_PAIRING_RESPONSE {
            return fail("responder did not answer with Pairing Response");
        }
        let out = match initiator.feed(&out[0]) {
            Ok(out) => out,
            Err(_) => return fail("initiator rejected the pairing response"),
        };
        if out.len() != 1 || out[0].code != smp::SMP_PAIRING_PUBLIC_KEY {
            return fail("initiator did not answer with its public key");
        }
        let out = match responder.feed(&out[0]) {
            Ok(out) => out,
            Err(_) => return fail("responder rejected the initiator public key"),
        };
        if out.len() != 2
            || out[0].code != smp::SMP_PAIRING_PUBLIC_KEY
            || out[1].code != smp::SMP_PAIRING_CONFIRM
        {
            return fail("responder did not answer with [Public Key, Confirm]");
        }
        let pk_cb = out;
        let out = match initiator.feed(&pk_cb[0]) {
            Ok(out) => out,
            Err(_) => return fail("initiator rejected the responder public key"),
        };
        if !out.is_empty() {
            return fail("initiator emitted PDUs on the public key step");
        }
        let na = match initiator.feed(&pk_cb[1]) {
            Ok(out) => out,
            Err(_) => return fail("initiator rejected the responder confirm"),
        };
        if na.len() != 1 || na[0].code != smp::SMP_PAIRING_RANDOM {
            return fail("initiator did not answer Confirm with its Random");
        }
        let nb = match responder.feed(&na[0]) {
            Ok(out) => out,
            Err(_) => return fail("responder rejected the initiator random"),
        };
        if nb.len() != 1 || nb[0].code != smp::SMP_PAIRING_RANDOM {
            return fail("responder did not answer Random with its Random");
        }
        let ea = match initiator.feed(&nb[0]) {
            Ok(out) => out,
            Err(_) => return fail("initiator rejected the responder random"),
        };
        if ea.len() != 1 || ea[0].code != smp::SMP_PAIRING_DHKEY_CHECK {
            return fail("initiator did not answer Random with its DHKey Check");
        }
        let eb = match responder.feed(&ea[0]) {
            Ok(out) => out,
            Err(_) => return fail("responder rejected the initiator DHKey Check"),
        };
        if eb.len() != 1 || eb[0].code != smp::SMP_PAIRING_DHKEY_CHECK {
            return fail("responder did not answer with Eb");
        }
        let out = match initiator.feed(&eb[0]) {
            Ok(out) => out,
            Err(_) => return fail("initiator rejected Eb"),
        };
        if !out.is_empty() {
            return fail("initiator emitted PDUs on the Eb step");
        }
        if initiator.state != smp::PairingState::AuthComplete
            || responder.state != smp::ResponderState::AuthComplete
        {
            return fail("both sides did not park at AuthComplete with distribution pending");
        }
        // Responder distributes first.
        let r_dist = responder.begin_distribution();
        if r_dist.len() != 3
            || r_dist[0].code != smp::SMP_IDENTITY_INFORMATION
            || r_dist[0].payload.len() != 16
            || r_dist[1].code != smp::SMP_IDENTITY_ADDRESS_INFORMATION
            || r_dist[1].payload.len() != 7
            || r_dist[2].code != smp::SMP_SIGNING_INFORMATION
            || r_dist[2].payload.len() != 16
        {
            return fail("responder distribution PDUs wrong");
        }
        if responder.state != smp::ResponderState::WaitDistribution {
            return fail("responder did not park in WaitDistribution");
        }
        // Initiator waits while expecting responder keys.
        if !initiator.begin_distribution().is_empty()
            || initiator.state != smp::PairingState::WaitDistribution
        {
            return fail("initiator did not wait for responder keys");
        }
        let mut i_out = Vec::new();
        for pdu in &r_dist {
            match initiator.feed(pdu) {
                Ok(out) => i_out = out,
                Err(_) => return fail("initiator rejected a responder distribution PDU"),
            }
        }
        if initiator.state != smp::PairingState::Done || i_out.len() != 3 {
            return fail("initiator did not complete with its own distribution PDUs");
        }
        // Captured-byte checks: stored peer keys equal the PDUs
        // the responder actually emitted.
        if initiator.peer_irk
            != Some({
                let mut b = [0u8; 16];
                b.copy_from_slice(&r_dist[0].payload);
                b
            })
            || initiator.peer_identity_addr
                != Some({
                    let mut b = [0u8; 7];
                    b.copy_from_slice(&r_dist[1].payload);
                    b
                })
            || initiator.peer_csrk
                != Some({
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&r_dist[2].payload);
                    b
                })
        {
            return fail("initiator stored peer keys differ from the emitted PDUs");
        }
        // Responder consumes the initiator's PDUs the same way.
        for pdu in &i_out {
            match responder.feed(pdu) {
                Ok(out) => {
                    if !out.is_empty() {
                        return fail("responder emitted PDUs on distribution intake");
                    }
                }
                Err(_) => return fail("responder rejected an initiator distribution PDU"),
            }
        }
        if responder.state != smp::ResponderState::Done {
            return fail("responder did not complete after initiator distribution");
        }
        if responder.peer_irk
            != Some({
                let mut b = [0u8; 16];
                b.copy_from_slice(&i_out[0].payload);
                b
            })
            || responder.peer_identity_addr
                != Some({
                    let mut b = [0u8; 7];
                    b.copy_from_slice(&i_out[1].payload);
                    b
                })
            || responder.peer_csrk
                != Some({
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&i_out[2].payload);
                    b
                })
        {
            return fail("responder stored peer keys differ from the emitted PDUs");
        }
        if !initiator.bonded || !responder.bonded || initiator.ltk != responder.ltk {
            return fail("bonded LTKs disagree between the two sides");
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_smp_distribution_initiator_responder_exchange
    );

    /// #888: distribution before encryption fails the pairing, and
    /// a failed encryption clears an AuthComplete session — both
    /// proven by a fresh Pairing Request starting a new pairing
    /// afterwards (a live session would answer Protocol instead).
    fn smoke_pump_smp_authcomplete_failure_paths() -> TestResult {
        // Abbreviated responder drive to AuthComplete: only step
        // shapes are asserted here; the full byte-verified
        // exchange is the previous fixture's job. Split so a
        // fresh request can double as the "session cleared" proof
        // and the rest of the drive continues from it.
        fn drive_request(fake: &ScriptedTransport) -> Result<(), &'static str> {
            smp888_replenish(fake, SMP888_HANDLE);
            let rsp = smp888_step_acls(
                fake,
                &[smp888_request_acl(SMP888_HANDLE, 0x06, 0x06)],
                SMP888_HANDLE,
            );
            if rsp.len() != 1 || rsp[0][0] != smp::SMP_PAIRING_RESPONSE {
                return Err("responder did not answer Pairing Request");
            }
            Ok(())
        }
        fn drive_rest(fake: &ScriptedTransport, sbox: &[u8; 256]) -> Result<(), &'static str> {
            smp888_replenish(fake, SMP888_HANDLE);
            let (peer_px, peer_py) = peer_public(SMP888_PEER_PRIV);
            let peer_pk_x = fe_to_wire(&peer_px);
            let peer_pk_y = fe_to_wire(&peer_py);
            let mut peer_pk_payload = Vec::with_capacity(64);
            peer_pk_payload.extend_from_slice(&peer_pk_x);
            peer_pk_payload.extend_from_slice(&peer_pk_y);
            let pk_out = smp888_step_acls(
                fake,
                &[smp888_acl(
                    SMP888_HANDLE,
                    smp::SMP_PAIRING_PUBLIC_KEY,
                    &peer_pk_payload,
                )],
                SMP888_HANDLE,
            );
            if pk_out.len() != 2 || pk_out[0].len() != 65 {
                return Err("responder public key step wrong");
            }
            let mut pump_pk_x = [0u8; 32];
            let mut pump_pk_y = [0u8; 32];
            pump_pk_x.copy_from_slice(&pk_out[0][1..33]);
            pump_pk_y.copy_from_slice(&pk_out[0][33..65]);
            let peer_dh = peer_dhkey_wire(SMP888_PEER_PRIV, &pump_pk_x, &pump_pk_y);
            let na: [u8; 16] = [0xAA; 16];
            let nb_out = smp888_step_acls(
                fake,
                &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_RANDOM, &na)],
                SMP888_HANDLE,
            );
            if nb_out.len() != 1 || nb_out[0].len() != 17 {
                return Err("responder Random step wrong");
            }
            let mut nb = [0u8; 16];
            nb.copy_from_slice(&nb_out[0][1..17]);
            let mac_key = peer_f5_mac_key(
                sbox,
                &peer_dh,
                &na,
                &nb,
                &SMP888_PEER_ADDR,
                &SMP888_LOCAL_ADDR,
            );
            let iocap_a: [u8; 3] = [
                smp::AUTH_BONDING | smp::AUTH_SC,
                0x00,
                smp::IoCapability::NoInputNoOutput as u8,
            ];
            let ea = peer_f6(
                sbox,
                &mac_key,
                &F6Inputs {
                    n1: &na,
                    n2: &nb,
                    r: &[0u8; 16],
                    iocap: &iocap_a,
                    a1: &SMP888_PEER_ADDR,
                    a2: &SMP888_LOCAL_ADDR,
                },
            );
            // The peer does not wait for our user: its check is held
            // until they accept.
            let early = smp888_step_acls(
                fake,
                &[smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_DHKEY_CHECK, &ea)],
                SMP888_HANDLE,
            );
            if !early.is_empty() {
                return Err("responder answered Ea before its user accepted");
            }
            if smp_user_confirm(0, &SMP888_PEER_ADDR, true) != Some(true) {
                return Err("a Just Works pairing did not ask the user");
            }
            let eb_out = smp888_step_acls(fake, &[], SMP888_HANDLE);
            if eb_out.len() != 1 || eb_out[0][0] != smp::SMP_PAIRING_DHKEY_CHECK {
                return Err("responder Eb step wrong");
            }
            Ok(())
        }
        reset_all();
        let sbox = build_sbox();
        if let Err(m) = peer_model_self_check(&sbox) {
            return TestResult::Fail(m);
        }
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let fail = |msg: &'static str| -> TestResult {
            reset_all();
            TestResult::Fail(msg)
        };
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(m) = smp888_bring_up_connect(&fake) {
            return fail(m);
        }
        if let Err(m) = drive_request(&fake).and_then(|_| drive_rest(&fake, &sbox)) {
            return fail(m);
        }
        // Early distribution PDU: Pairing Failed 0x08.
        let early = smp888_step_acls(
            &fake,
            &[smp888_acl(
                SMP888_HANDLE,
                smp::SMP_IDENTITY_INFORMATION,
                &[0xC0; 16],
            )],
            SMP888_HANDLE,
        );
        if early.len() != 1
            || early[0] != alloc::vec![smp::SMP_PAIRING_FAILED, smp::SMP_FAILED_UNSPECIFIED]
        {
            return fail("early distribution PDU did not fail the pairing with 0x08");
        }
        if bond_count(0) != Some(0) {
            return fail("bond stored after failed pairing");
        }
        // Fresh request starts a new pairing (session cleared),
        // and the rest of the drive reaches AuthComplete again.
        if let Err(m) = drive_request(&fake).and_then(|_| drive_rest(&fake, &sbox)) {
            return fail(m);
        }
        // Failed encryption clears the session silently.
        let cleared = smp888_step_event(
            &fake,
            smp888_encryption_change_event(SMP888_HANDLE, 0x01, 1),
            SMP888_HANDLE,
        );
        if !cleared.is_empty() || bond_count(0) != Some(0) {
            return fail("failed encryption produced PDUs or a bond");
        }
        if let Err(m) = drive_request(&fake) {
            return fail(m);
        }
        reset_all();
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_smp_authcomplete_failure_paths);

    /// LE Periodic Advertising Sync Established subevent (§7.7.65.15):
    /// subevent, status, sync handle, SID, address type, address,
    /// PHY, interval, clock accuracy.
    fn le_periodic_adv_sync_established(status: u8, handle: u16, sid: u8, peer: [u8; 6]) -> Event {
        let mut params = alloc::vec![0x0E, status];
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(sid);
        params.push(0x00); // advertiser address type: public
        params.extend_from_slice(&peer);
        params.push(0x01); // advertiser PHY: 1M
        params.extend_from_slice(&0x0050u16.to_le_bytes()); // interval 100 ms
        params.push(0x00); // advertiser clock accuracy
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// LE Periodic Advertising Report subevent (§7.7.65.14): subevent,
    /// sync handle, Tx Power, RSSI, CTE type (0xFF = none),
    /// data status, data length, data.
    fn le_periodic_adv_report(
        handle: u16,
        tx_power: i8,
        rssi: i8,
        data_status: u8,
        data: &[u8],
    ) -> Event {
        let mut params = alloc::vec![0x0F];
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(tx_power as u8);
        params.push(rssi as u8);
        params.push(0xFF); // CTE type: none
        params.push(data_status);
        params.push(data.len() as u8);
        params.extend_from_slice(data);
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// LE Periodic Advertising Sync Lost subevent (§7.7.65.16):
    /// subevent, sync handle.
    fn le_periodic_adv_sync_lost(handle: u16) -> Event {
        let mut params = alloc::vec![0x10];
        params.extend_from_slice(&handle.to_le_bytes());
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// LE Periodic Advertising Sync Transfer Received subevent [v1]
    /// (§7.7.65.21): subevent, status, connection handle, service
    /// data, sync handle, SID, address type, address, PHY,
    /// interval, clock accuracy.
    fn le_periodic_adv_sync_transfer_received(
        status: u8,
        connection_handle: u16,
        service_data: u16,
        sync_handle: u16,
        sid: u8,
        peer: [u8; 6],
    ) -> Event {
        let mut params = alloc::vec![0x18, status];
        params.extend_from_slice(&connection_handle.to_le_bytes());
        params.extend_from_slice(&service_data.to_le_bytes());
        params.extend_from_slice(&sync_handle.to_le_bytes());
        params.push(sid);
        params.push(0x00); // advertiser address type: public
        params.extend_from_slice(&peer);
        params.push(0x01); // advertiser PHY: 1M
        params.extend_from_slice(&0x0050u16.to_le_bytes()); // interval 100 ms
        params.push(0x00); // advertiser clock accuracy
        Event {
            code: EventCode::LeMeta as u8,
            params,
        }
    }

    /// #1560: the full periodic advertising conversation against the
    /// scripted controller — broadcaster parameters / data / enable,
    /// then receiver Create Sync → Sync Established → complete +
    /// fragmented + truncated reports → Sync Lost → disable.
    fn smoke_pump_periodic_adv_sync_flow() -> TestResult {
        use crate::event::{LE_PA_DATA_COMPLETE, LE_PA_DATA_MORE_TO_COME, LE_PA_DATA_TRUNCATED};
        use crate::gap::{
            PeerAddressType, PeriodicAdvDataOperation, PeriodicAdvertisingCreateSync,
            PeriodicAdvertisingParameters,
        };
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        // 1. Broadcaster: Set Parameters, pinned byte-for-byte
        // against §7.8.61 (handle 0x00, 100 ms, Tx Power included).
        let params = PeriodicAdvertisingParameters::for_handle(0x00);
        if periodic_adv_set_parameters(0, params).is_err() {
            reset_all();
            return TestResult::Fail("periodic_adv_set_parameters rejected");
        }
        let sent = fake.sent_command_params();
        // Bring-up is 8 commands (#815, #4064): parameters are the 9th.
        if sent.len() != 9
            || sent[8].0 != op::HCI_LE_SET_PERIODIC_ADVERTISING_PARAMETERS
            || sent[8].1 != [0x00, 0x50, 0x00, 0x50, 0x00, 0x01, 0x00]
        {
            reset_all();
            return TestResult::Fail("Set Periodic Adv Parameters bytes mismatch");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_PERIODIC_ADVERTISING_PARAMETERS, &[0]));
        let _ = pump_once(0);
        if periodic_adv_phase(0) != Some(crate::gap::PeriodicAdvertiserPhase::Configured) {
            reset_all();
            return TestResult::Fail("phase not Configured after parameters complete");
        }
        // 2. Set Data (Complete, Flags 0x06), then Enable.
        if periodic_adv_set_data(
            0,
            0x00,
            PeriodicAdvDataOperation::Complete,
            &[0x02, 0x01, 0x06],
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("periodic_adv_set_data rejected from Configured");
        }
        let sent = fake.sent_command_params();
        if sent.len() != 10
            || sent[9].0 != op::HCI_LE_SET_PERIODIC_ADVERTISING_DATA
            || sent[9].1 != [0x00, 0x03, 0x03, 0x02, 0x01, 0x06]
        {
            reset_all();
            return TestResult::Fail("Set Periodic Adv Data bytes mismatch");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_PERIODIC_ADVERTISING_DATA, &[0]));
        let _ = pump_once(0);
        if periodic_adv_set_enable(0, true).is_err() {
            reset_all();
            return TestResult::Fail("periodic_adv_set_enable rejected from Configured");
        }
        let sent = fake.sent_command_params();
        if sent.len() != 11
            || sent[10].0 != op::HCI_LE_SET_PERIODIC_ADVERTISING_ENABLE
            || sent[10].1 != [0x01, 0x00]
        {
            reset_all();
            return TestResult::Fail("Set Periodic Adv Enable bytes mismatch");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_PERIODIC_ADVERTISING_ENABLE, &[0]));
        let _ = pump_once(0);
        if periodic_adv_phase(0) != Some(crate::gap::PeriodicAdvertiserPhase::Enabled) {
            reset_all();
            return TestResult::Fail("phase not Enabled after enable complete");
        }
        // 3. Receiver: Create Sync, pinned byte-for-byte against
        // §7.8.67 (reporting on, SID 0x01, public peer, 10 s
        // timeout, no CTE sync).
        let req = PeriodicAdvertisingCreateSync::to_advertiser(0x01, PeerAddressType::Public, peer);
        if periodic_adv_create_sync(0, req).is_err() {
            reset_all();
            return TestResult::Fail("periodic_adv_create_sync rejected from Idle");
        }
        let sent = fake.sent_command_params();
        let want_create: [u8; 14] = [
            0x02, 0x01, 0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0x00, 0x00, 0xE8, 0x03, 0xFF,
        ];
        if sent.len() != 12
            || sent[11].0 != op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC
            || sent[11].1 != want_create
        {
            reset_all();
            return TestResult::Fail("Create Sync bytes mismatch");
        }
        if periodic_sync_snapshot(0).map(|s| s.phase)
            != Some(crate::gap::PeriodicSyncPhase::Creating)
        {
            reset_all();
            return TestResult::Fail("phase not Creating after create sync");
        }
        // Command Status (accepted) keeps Creating; Sync Established
        // lands the sync.
        fake.enqueue_event(cs(op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC, 0));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase)
            != Some(crate::gap::PeriodicSyncPhase::Creating)
        {
            reset_all();
            return TestResult::Fail("accepted Command Status moved phase out of Creating");
        }
        fake.enqueue_event(le_periodic_adv_sync_established(0x00, 0x0007, 0x01, peer));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0);
        if snap.as_ref().map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Synced)
            || snap.as_ref().and_then(|s| s.sync_handle) != Some(0x0007)
            || snap.as_ref().map(|s| s.periodic_interval) != Some(0x0050)
        {
            reset_all();
            return TestResult::Fail("Sync Established did not land the sync");
        }
        // 4. Reports: one complete, one fragmented across two
        // subevents, one truncated then re-delivered.
        fake.enqueue_event(le_periodic_adv_report(
            0x0007,
            4,
            -60,
            LE_PA_DATA_COMPLETE,
            &[0x02, 0x01, 0x06],
        ));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0).unwrap();
        if snap.reports_received != 1 || snap.last_report != [0x02, 0x01, 0x06] {
            reset_all();
            return TestResult::Fail("complete report not delivered");
        }
        fake.enqueue_event(le_periodic_adv_report(
            0x0007,
            4,
            -60,
            LE_PA_DATA_MORE_TO_COME,
            &[0x02, 0x01],
        ));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.reports_received) != Some(1) {
            reset_all();
            return TestResult::Fail("partial fragment delivered early");
        }
        fake.enqueue_event(le_periodic_adv_report(
            0x0007,
            4,
            -60,
            LE_PA_DATA_COMPLETE,
            &[0x06],
        ));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0).unwrap();
        if snap.reports_received != 2 || snap.last_report != [0x02, 0x01, 0x06] {
            reset_all();
            return TestResult::Fail("fragmented report not reassembled");
        }
        fake.enqueue_event(le_periodic_adv_report(
            0x0007,
            4,
            -60,
            LE_PA_DATA_MORE_TO_COME,
            &[0x02, 0x01],
        ));
        let _ = pump_once(0);
        fake.enqueue_event(le_periodic_adv_report(
            0x0007,
            4,
            -60,
            LE_PA_DATA_TRUNCATED,
            &[0x06],
        ));
        let _ = pump_once(0);
        fake.enqueue_event(le_periodic_adv_report(
            0x0007,
            4,
            -60,
            LE_PA_DATA_COMPLETE,
            &[0x09],
        ));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0).unwrap();
        if snap.reports_received != 3 || snap.last_report != [0x09] {
            reset_all();
            return TestResult::Fail("truncated fragment poisoned reassembly");
        }
        // 5. Malformed report (Data_Length overruns the event) and
        // a report for another handle: both ignored, no panic, no
        // state change.
        fake.enqueue_event(Event {
            code: EventCode::LeMeta as u8,
            params: alloc::vec![0x0F, 0x07, 0x00, 0x04, 0xC4, 0xFF, 0x00, 0x09, 0x02, 0x01, 0x06],
        });
        let _ = pump_once(0);
        fake.enqueue_event(le_periodic_adv_report(
            0x0009,
            4,
            -60,
            LE_PA_DATA_COMPLETE,
            &[0xAA],
        ));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0).unwrap();
        if snap.reports_received != 3 || snap.phase != crate::gap::PeriodicSyncPhase::Synced {
            reset_all();
            return TestResult::Fail("malformed / foreign report moved sync state");
        }
        // 6. Sync Lost ends the sync; the train is then disabled.
        fake.enqueue_event(le_periodic_adv_sync_lost(0x0007));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0).unwrap();
        if snap.phase != crate::gap::PeriodicSyncPhase::Idle || snap.sync_handle.is_some() {
            reset_all();
            return TestResult::Fail("Sync Lost did not return to Idle");
        }
        if periodic_adv_set_enable(0, false).is_err() {
            reset_all();
            return TestResult::Fail("periodic_adv_set_enable(false) rejected from Enabled");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_PERIODIC_ADVERTISING_ENABLE, &[0]));
        let _ = pump_once(0);
        let ok = periodic_adv_phase(0) == Some(crate::gap::PeriodicAdvertiserPhase::Configured);
        reset_all();
        if !ok {
            return TestResult::Fail("disable did not return advertiser to Configured");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_periodic_adv_sync_flow);

    /// #1654: the sender-side sync-transfer conversation against
    /// the scripted controller — transfer our sync (§7.8.89) and
    /// our advertising set's info (§7.8.90) to a connected device,
    /// per-connection (§7.8.91) and default (§7.8.92) transfer
    /// parameters, each byte-pinned against its spec section, with
    /// Command Complete outcomes (success, 0x42 / 0x02 / 0x11
    /// rejections, short return) recorded and the sync / train
    /// phases unchanged by every transfer.
    ///
    /// Counts are relative to the bring-up baseline: #1560's
    /// absolute counts went stale when #815 added the Read Local
    /// Name + Read Class of Device bring-up phases, so this test
    /// records the baseline instead of assuming it.
    fn smoke_pump_periodic_adv_sync_transfer_flow() -> TestResult {
        use crate::gap::{
            PeerAddressType, PeriodicAdvDataOperation, PeriodicAdvertisingCreateSync,
            PeriodicAdvertisingDefaultSyncTransferParameters, PeriodicAdvertisingParameters,
            PeriodicAdvertisingSyncTransferParameters, SyncTransferOutcome,
        };
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        // Commands sent so far are exactly the bring-up sequence;
        // every assertion below counts from this baseline.
        let base = fake.sent_command_params().len();
        let sent_is = |want: &[(u16, &[u8])]| -> bool {
            let sent = fake.sent_command_params();
            if sent.len() != base + want.len() {
                return false;
            }
            want.iter().enumerate().all(|(i, (opcode, params))| {
                sent[base + i].0 == *opcode && sent[base + i].1 == *params
            })
        };
        // 1. Rejections before anything exists: no sync to
        // transfer, no train enabled, no connection, and the
        // default-parameters struct refuses a reserved mode.
        if periodic_adv_sync_transfer(0, 0x0001, 0xBEEF, 0x0007) != Err(PeriodicError::WrongPhase) {
            reset_all();
            return TestResult::Fail("sync transfer accepted with no sync");
        }
        if periodic_adv_set_info_transfer(0, 0x0001, 0xBEEF, 0x00) != Err(PeriodicError::WrongPhase)
        {
            reset_all();
            return TestResult::Fail("set info transfer accepted with no train");
        }
        if periodic_adv_set_sync_transfer_parameters(
            0,
            PeriodicAdvertisingSyncTransferParameters {
                connection_handle: 0x0001,
                mode: 0x02,
                skip: 0,
                sync_timeout: 0x03E8,
                cte_type: 0x00,
            },
        ) != Err(PeriodicError::WrongPhase)
        {
            reset_all();
            return TestResult::Fail("transfer parameters accepted with no connection");
        }
        if periodic_adv_set_default_sync_transfer_parameters(
            0,
            PeriodicAdvertisingDefaultSyncTransferParameters {
                mode: 0x04,
                skip: 0,
                sync_timeout: 0x03E8,
                cte_type: 0x00,
            },
        ) != Err(PeriodicError::BadParameter)
        {
            reset_all();
            return TestResult::Fail("default transfer parameters accepted mode 0x04");
        }
        if !sent_is(&[]) {
            reset_all();
            return TestResult::Fail("rejected transfer commands reached the controller");
        }
        if periodic_sync_transfer_last_outcome(0).is_some() {
            reset_all();
            return TestResult::Fail("transfer outcome recorded before any transfer");
        }
        // 2. Establish the peer connection, the broadcaster train,
        // and the receiver sync (same pinned bytes as #1560).
        fake.enqueue_event(le_connection_complete(0x0001, peer));
        let _ = pump_once(0);
        let params = PeriodicAdvertisingParameters::for_handle(0x00);
        if periodic_adv_set_parameters(0, params).is_err() {
            reset_all();
            return TestResult::Fail("periodic_adv_set_parameters rejected");
        }
        if !sent_is(&[(
            op::HCI_LE_SET_PERIODIC_ADVERTISING_PARAMETERS,
            &[0x00, 0x50, 0x00, 0x50, 0x00, 0x01, 0x00],
        )]) {
            reset_all();
            return TestResult::Fail("Set Periodic Adv Parameters bytes mismatch");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_PERIODIC_ADVERTISING_PARAMETERS, &[0]));
        let _ = pump_once(0);
        if periodic_adv_set_data(
            0,
            0x00,
            PeriodicAdvDataOperation::Complete,
            &[0x02, 0x01, 0x06],
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("periodic_adv_set_data rejected from Configured");
        }
        if !sent_is(&[
            (
                op::HCI_LE_SET_PERIODIC_ADVERTISING_PARAMETERS,
                &[0x00, 0x50, 0x00, 0x50, 0x00, 0x01, 0x00],
            ),
            (
                op::HCI_LE_SET_PERIODIC_ADVERTISING_DATA,
                &[0x00, 0x03, 0x03, 0x02, 0x01, 0x06],
            ),
        ]) {
            reset_all();
            return TestResult::Fail("Set Periodic Adv Data bytes mismatch");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_PERIODIC_ADVERTISING_DATA, &[0]));
        let _ = pump_once(0);
        if periodic_adv_set_enable(0, true).is_err() {
            reset_all();
            return TestResult::Fail("periodic_adv_set_enable rejected from Configured");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_PERIODIC_ADVERTISING_ENABLE, &[0]));
        let _ = pump_once(0);
        if periodic_adv_phase(0) != Some(crate::gap::PeriodicAdvertiserPhase::Enabled) {
            reset_all();
            return TestResult::Fail("phase not Enabled after enable complete");
        }
        let req = PeriodicAdvertisingCreateSync::to_advertiser(0x01, PeerAddressType::Public, peer);
        if periodic_adv_create_sync(0, req).is_err() {
            reset_all();
            return TestResult::Fail("periodic_adv_create_sync rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC, 0));
        let _ = pump_once(0);
        fake.enqueue_event(le_periodic_adv_sync_established(0x00, 0x0007, 0x01, peer));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0);
        if snap.as_ref().map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Synced)
            || snap.as_ref().and_then(|s| s.sync_handle) != Some(0x0007)
        {
            reset_all();
            return TestResult::Fail("Sync Established did not land the sync");
        }
        // 3. Rejections with state present: a sync handle we do not
        // hold, an unknown connection, and out-of-range transfer
        // parameters for the live connection.
        if periodic_adv_sync_transfer(0, 0x0001, 0xBEEF, 0x0009) != Err(PeriodicError::WrongPhase) {
            reset_all();
            return TestResult::Fail("sync transfer accepted for a foreign sync handle");
        }
        if periodic_adv_sync_transfer(0, 0x0002, 0xBEEF, 0x0007) != Err(PeriodicError::WrongPhase) {
            reset_all();
            return TestResult::Fail("sync transfer accepted for an unknown connection");
        }
        if periodic_adv_set_info_transfer(0, 0x0002, 0xBEEF, 0x00) != Err(PeriodicError::WrongPhase)
        {
            reset_all();
            return TestResult::Fail("set info transfer accepted for an unknown connection");
        }
        let bad_params: [PeriodicAdvertisingSyncTransferParameters; 5] = [
            // Mode 0x04 is reserved (§7.8.91).
            PeriodicAdvertisingSyncTransferParameters {
                connection_handle: 0x0001,
                mode: 0x04,
                skip: 0,
                sync_timeout: 0x03E8,
                cte_type: 0x00,
            },
            // Skip above 0x01F3.
            PeriodicAdvertisingSyncTransferParameters {
                connection_handle: 0x0001,
                mode: 0x02,
                skip: 0x01F4,
                sync_timeout: 0x03E8,
                cte_type: 0x00,
            },
            // Timeout below 0x000A.
            PeriodicAdvertisingSyncTransferParameters {
                connection_handle: 0x0001,
                mode: 0x02,
                skip: 0,
                sync_timeout: 0x0009,
                cte_type: 0x00,
            },
            // Reserved CTE_Type bit 3.
            PeriodicAdvertisingSyncTransferParameters {
                connection_handle: 0x0001,
                mode: 0x02,
                skip: 0,
                sync_timeout: 0x03E8,
                cte_type: 0x08,
            },
            // All non-reserved CTE_Type bits set (0x17): the
            // controller refuses with Command Disallowed.
            PeriodicAdvertisingSyncTransferParameters {
                connection_handle: 0x0001,
                mode: 0x02,
                skip: 0,
                sync_timeout: 0x03E8,
                cte_type: 0x17,
            },
        ];
        for params in bad_params {
            if periodic_adv_set_sync_transfer_parameters(0, params)
                != Err(PeriodicError::BadParameter)
            {
                reset_all();
                return TestResult::Fail("out-of-range transfer parameters accepted");
            }
        }
        if !sent_is(&[
            (
                op::HCI_LE_SET_PERIODIC_ADVERTISING_PARAMETERS,
                &[0x00, 0x50, 0x00, 0x50, 0x00, 0x01, 0x00],
            ),
            (
                op::HCI_LE_SET_PERIODIC_ADVERTISING_DATA,
                &[0x00, 0x03, 0x03, 0x02, 0x01, 0x06],
            ),
            (op::HCI_LE_SET_PERIODIC_ADVERTISING_ENABLE, &[0x01, 0x00]),
            (
                op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC,
                &[
                    0x02, 0x01, 0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0x00, 0x00, 0xE8, 0x03,
                    0xFF,
                ],
            ),
        ]) {
            reset_all();
            return TestResult::Fail("rejected transfer commands reached the controller");
        }
        // 4. §7.8.89 happy path: connection 0x0001, service data
        // 0xBEEF, sync 0x0007 — 6 bytes, little-endian handles.
        if periodic_adv_sync_transfer(0, 0x0001, 0xBEEF, 0x0007).is_err() {
            reset_all();
            return TestResult::Fail("sync transfer rejected from Synced");
        }
        let sent = fake.sent_command_params();
        let last = match sent.last() {
            Some(c) => c,
            None => {
                reset_all();
                return TestResult::Fail("no command sent for sync transfer");
            }
        };
        if last.0 != op::HCI_LE_PERIODIC_ADVERTISING_SYNC_TRANSFER
            || last.1 != [0x01, 0x00, 0xEF, 0xBE, 0x07, 0x00]
        {
            reset_all();
            return TestResult::Fail("Sync Transfer bytes mismatch");
        }
        // Command Complete (status 0 + echoed connection handle):
        // the outcome is recorded and the sync stays Synced.
        fake.enqueue_event(cc(
            op::HCI_LE_PERIODIC_ADVERTISING_SYNC_TRANSFER,
            &[0, 0x01, 0x00],
        ));
        let _ = pump_once(0);
        if periodic_sync_transfer_last_outcome(0)
            != Some(SyncTransferOutcome {
                opcode: op::HCI_LE_PERIODIC_ADVERTISING_SYNC_TRANSFER,
                status: 0,
                connection_handle: Some(0x0001),
            })
            || periodic_sync_snapshot(0).map(|s| s.phase)
                != Some(crate::gap::PeriodicSyncPhase::Synced)
        {
            reset_all();
            return TestResult::Fail("Sync Transfer success outcome wrong");
        }
        // A Command Status for this opcode is not its completion:
        // it records nothing.
        fake.enqueue_event(cs(op::HCI_LE_PERIODIC_ADVERTISING_SYNC_TRANSFER, 0));
        let _ = pump_once(0);
        if periodic_sync_transfer_last_outcome(0)
            != Some(SyncTransferOutcome {
                opcode: op::HCI_LE_PERIODIC_ADVERTISING_SYNC_TRANSFER,
                status: 0,
                connection_handle: Some(0x0001),
            })
        {
            reset_all();
            return TestResult::Fail("Command Status overwrote the transfer outcome");
        }
        // 5. §7.8.89 error path: Unknown Advertising Identifier
        // (0x42) — the transfer failed, the sync is untouched.
        if periodic_adv_sync_transfer(0, 0x0001, 0xBEEF, 0x0007).is_err() {
            reset_all();
            return TestResult::Fail("sync transfer rejected before its 0x42 complete");
        }
        fake.enqueue_event(cc(
            op::HCI_LE_PERIODIC_ADVERTISING_SYNC_TRANSFER,
            &[0x42, 0x01, 0x00],
        ));
        let _ = pump_once(0);
        if periodic_sync_transfer_last_outcome(0)
            != Some(SyncTransferOutcome {
                opcode: op::HCI_LE_PERIODIC_ADVERTISING_SYNC_TRANSFER,
                status: 0x42,
                connection_handle: Some(0x0001),
            })
            || periodic_sync_snapshot(0).map(|s| s.phase)
                != Some(crate::gap::PeriodicSyncPhase::Synced)
        {
            reset_all();
            return TestResult::Fail("Sync Transfer 0x42 outcome wrong");
        }
        // 6. §7.8.90 happy path: our train (handle 0x00) to the
        // same connection — 5 bytes.
        if periodic_adv_set_info_transfer(0, 0x0001, 0xBEEF, 0x00).is_err() {
            reset_all();
            return TestResult::Fail("set info transfer rejected from Enabled");
        }
        let sent = fake.sent_command_params();
        let last = match sent.last() {
            Some(c) => c,
            None => {
                reset_all();
                return TestResult::Fail("no command sent for set info transfer");
            }
        };
        if last.0 != op::HCI_LE_PERIODIC_ADVERTISING_SET_INFO_TRANSFER
            || last.1 != [0x01, 0x00, 0xEF, 0xBE, 0x00]
        {
            reset_all();
            return TestResult::Fail("Set Info Transfer bytes mismatch");
        }
        fake.enqueue_event(cc(
            op::HCI_LE_PERIODIC_ADVERTISING_SET_INFO_TRANSFER,
            &[0, 0x01, 0x00],
        ));
        let _ = pump_once(0);
        if periodic_sync_transfer_last_outcome(0)
            != Some(SyncTransferOutcome {
                opcode: op::HCI_LE_PERIODIC_ADVERTISING_SET_INFO_TRANSFER,
                status: 0,
                connection_handle: Some(0x0001),
            })
            || periodic_adv_phase(0) != Some(crate::gap::PeriodicAdvertiserPhase::Enabled)
        {
            reset_all();
            return TestResult::Fail("Set Info Transfer success outcome wrong");
        }
        // 7. §7.8.90 error path: Unknown Connection Identifier
        // (0x02) — the train stays Enabled.
        if periodic_adv_set_info_transfer(0, 0x0001, 0xBEEF, 0x00).is_err() {
            reset_all();
            return TestResult::Fail("set info transfer rejected before its 0x02 complete");
        }
        fake.enqueue_event(cc(
            op::HCI_LE_PERIODIC_ADVERTISING_SET_INFO_TRANSFER,
            &[0x02, 0x01, 0x00],
        ));
        let _ = pump_once(0);
        if periodic_sync_transfer_last_outcome(0)
            != Some(SyncTransferOutcome {
                opcode: op::HCI_LE_PERIODIC_ADVERTISING_SET_INFO_TRANSFER,
                status: 0x02,
                connection_handle: Some(0x0001),
            })
            || periodic_adv_phase(0) != Some(crate::gap::PeriodicAdvertiserPhase::Enabled)
        {
            reset_all();
            return TestResult::Fail("Set Info Transfer 0x02 outcome wrong");
        }
        // 8. §7.8.91 happy path: mode 0x02 (reports on, no
        // duplicate filtering), skip 0, 10 s timeout, CTE 0x00 —
        // 8 bytes.
        if periodic_adv_set_sync_transfer_parameters(
            0,
            PeriodicAdvertisingSyncTransferParameters {
                connection_handle: 0x0001,
                mode: 0x02,
                skip: 0,
                sync_timeout: 0x03E8,
                cte_type: 0x00,
            },
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("set transfer parameters rejected for a live connection");
        }
        let sent = fake.sent_command_params();
        let last = match sent.last() {
            Some(c) => c,
            None => {
                reset_all();
                return TestResult::Fail("no command sent for set transfer parameters");
            }
        };
        if last.0 != op::HCI_LE_SET_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS
            || last.1 != [0x01, 0x00, 0x02, 0x00, 0x00, 0xE8, 0x03, 0x00]
        {
            reset_all();
            return TestResult::Fail("Set Transfer Parameters bytes mismatch");
        }
        fake.enqueue_event(cc(
            op::HCI_LE_SET_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
            &[0, 0x01, 0x00],
        ));
        let _ = pump_once(0);
        if periodic_sync_transfer_last_outcome(0)
            != Some(SyncTransferOutcome {
                opcode: op::HCI_LE_SET_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
                status: 0,
                connection_handle: Some(0x0001),
            })
        {
            reset_all();
            return TestResult::Fail("Set Transfer Parameters success outcome wrong");
        }
        // 9. §7.8.91 short return: status only, no echoed handle.
        if periodic_adv_set_sync_transfer_parameters(
            0,
            PeriodicAdvertisingSyncTransferParameters {
                connection_handle: 0x0001,
                mode: 0x01,
                skip: 0,
                sync_timeout: 0x03E8,
                cte_type: 0x00,
            },
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("set transfer parameters rejected before short complete");
        }
        fake.enqueue_event(cc(
            op::HCI_LE_SET_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
            &[0],
        ));
        let _ = pump_once(0);
        if periodic_sync_transfer_last_outcome(0)
            != Some(SyncTransferOutcome {
                opcode: op::HCI_LE_SET_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
                status: 0,
                connection_handle: None,
            })
        {
            reset_all();
            return TestResult::Fail("short Set Transfer Parameters complete misread");
        }
        // 10. §7.8.92 happy path: mode 0x01, skip 0, 10 s timeout,
        // CTE 0x00 — 6 bytes, no connection handle, and the return
        // carries Status only.
        if periodic_adv_set_default_sync_transfer_parameters(
            0,
            PeriodicAdvertisingDefaultSyncTransferParameters {
                mode: 0x01,
                skip: 0,
                sync_timeout: 0x03E8,
                cte_type: 0x00,
            },
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("set default transfer parameters rejected");
        }
        let sent = fake.sent_command_params();
        let last = match sent.last() {
            Some(c) => c,
            None => {
                reset_all();
                return TestResult::Fail("no command sent for set default transfer parameters");
            }
        };
        if last.0 != op::HCI_LE_SET_DEFAULT_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS
            || last.1 != [0x01, 0x00, 0x00, 0xE8, 0x03, 0x00]
        {
            reset_all();
            return TestResult::Fail("Set Default Transfer Parameters bytes mismatch");
        }
        fake.enqueue_event(cc(
            op::HCI_LE_SET_DEFAULT_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
            &[0],
        ));
        let _ = pump_once(0);
        if periodic_sync_transfer_last_outcome(0)
            != Some(SyncTransferOutcome {
                opcode: op::HCI_LE_SET_DEFAULT_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
                status: 0,
                connection_handle: None,
            })
        {
            reset_all();
            return TestResult::Fail("Set Default Transfer Parameters success outcome wrong");
        }
        // 11. §7.8.92 error path: Unsupported Feature or Parameter
        // Value (0x11, e.g. mode 0x03 without ADI support).
        if periodic_adv_set_default_sync_transfer_parameters(
            0,
            PeriodicAdvertisingDefaultSyncTransferParameters {
                mode: 0x03,
                skip: 0,
                sync_timeout: 0x03E8,
                cte_type: 0x00,
            },
        )
        .is_err()
        {
            reset_all();
            return TestResult::Fail("set default transfer parameters rejected before 0x11");
        }
        fake.enqueue_event(cc(
            op::HCI_LE_SET_DEFAULT_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
            &[0x11],
        ));
        let _ = pump_once(0);
        if periodic_sync_transfer_last_outcome(0)
            != Some(SyncTransferOutcome {
                opcode: op::HCI_LE_SET_DEFAULT_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
                status: 0x11,
                connection_handle: None,
            })
        {
            reset_all();
            return TestResult::Fail("Set Default Transfer Parameters 0x11 outcome wrong");
        }
        // 12. §7.8.89 BadParameter: a held sync handle above
        // 0x0EFF is refused even though the sync, the connection,
        // and the service data are all otherwise valid.
        fake.enqueue_event(le_periodic_adv_sync_lost(0x0007));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Idle) {
            reset_all();
            return TestResult::Fail("Sync Lost did not return to Idle");
        }
        if periodic_adv_create_sync(0, req).is_err() {
            reset_all();
            return TestResult::Fail("periodic_adv_create_sync rejected for the second sync");
        }
        fake.enqueue_event(cs(op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC, 0));
        let _ = pump_once(0);
        fake.enqueue_event(le_periodic_adv_sync_established(0x00, 0x0F00, 0x01, peer));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).and_then(|s| s.sync_handle) != Some(0x0F00) {
            reset_all();
            return TestResult::Fail("out-of-range sync handle not adopted for the probe");
        }
        let before = fake.sent_command_params().len();
        if periodic_adv_sync_transfer(0, 0x0001, 0xBEEF, 0x0F00) != Err(PeriodicError::BadParameter)
        {
            reset_all();
            return TestResult::Fail("sync transfer accepted an out-of-range sync handle");
        }
        if fake.sent_command_params().len() != before {
            reset_all();
            return TestResult::Fail("out-of-range sync transfer reached the controller");
        }
        // The refused command recorded no outcome: the last one is
        // still the §7.8.92 0x11 rejection.
        let ok = periodic_sync_transfer_last_outcome(0)
            == Some(SyncTransferOutcome {
                opcode: op::HCI_LE_SET_DEFAULT_PERIODIC_ADVERTISING_SYNC_TRANSFER_PARAMETERS,
                status: 0x11,
                connection_handle: None,
            });
        reset_all();
        if !ok {
            return TestResult::Fail("refused transfer overwrote the last outcome");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_periodic_adv_sync_transfer_flow);

    /// #1575: a transferred sync adopts into PeriodicSync with no
    /// (named `..._received_flow` on rebase: #1654's sender-side test
    /// on main already owns `smoke_pump_periodic_adv_sync_transfer_flow`.)
    /// pending Create Sync — the scripted controller sends the
    /// 0x18 subevent, reports then deliver on the transferred
    /// handle, and Sync Lost ends it. Failed, truncated, and
    /// racing transfers are ignored.
    fn smoke_pump_periodic_adv_sync_transfer_received_flow() -> TestResult {
        use crate::event::LE_PA_DATA_COMPLETE;
        use crate::gap::{PeerAddressType, PeriodicAdvertisingCreateSync};
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        // 1. Failed transfer (status 0x3E): nothing is adopted.
        fake.enqueue_event(le_periodic_adv_sync_transfer_received(
            0x3E, 0x0001, 0xBEEF, 0x0007, 0x01, peer,
        ));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Idle) {
            reset_all();
            return TestResult::Fail("failed transfer adopted a sync");
        }
        // 2. Truncated transfer (19 of 20 params bytes): ignored.
        let mut truncated =
            le_periodic_adv_sync_transfer_received(0x00, 0x0001, 0xBEEF, 0x0007, 0x01, peer);
        truncated.params.truncate(19);
        fake.enqueue_event(truncated);
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Idle) {
            reset_all();
            return TestResult::Fail("truncated transfer adopted a sync");
        }
        // 3. Good transfer, no pending Create Sync: adopts.
        fake.enqueue_event(le_periodic_adv_sync_transfer_received(
            0x00, 0x0001, 0xBEEF, 0x0007, 0x01, peer,
        ));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0);
        if snap.as_ref().map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Synced)
            || snap.as_ref().and_then(|s| s.sync_handle) != Some(0x0007)
            || snap.as_ref().map(|s| s.periodic_interval) != Some(0x0050)
            || snap.as_ref().and_then(|s| s.transfer_connection_handle) != Some(0x0001)
            || snap.as_ref().map(|s| s.service_data) != Some(0xBEEF)
        {
            reset_all();
            return TestResult::Fail("transfer did not adopt the sync");
        }
        // 4. A report on the transferred handle delivers.
        fake.enqueue_event(le_periodic_adv_report(
            0x0007,
            4,
            -60,
            LE_PA_DATA_COMPLETE,
            &[0x02, 0x01, 0x06],
        ));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0).unwrap();
        if snap.reports_received != 1 || snap.last_report != [0x02, 0x01, 0x06] {
            reset_all();
            return TestResult::Fail("report on transferred sync not delivered");
        }
        // 5. A second transfer while Synced is ignored (existing
        // sync wins; no hijack to handle 0x0009).
        fake.enqueue_event(le_periodic_adv_sync_transfer_received(
            0x00, 0x0002, 0x1234, 0x0009, 0x02, peer,
        ));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0).unwrap();
        if snap.sync_handle != Some(0x0007) || snap.transfer_connection_handle != Some(0x0001) {
            reset_all();
            return TestResult::Fail("transfer while Synced hijacked the sync");
        }
        // 6. Sync Lost ends the transferred sync.
        fake.enqueue_event(le_periodic_adv_sync_lost(0x0007));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0).unwrap();
        if snap.phase != crate::gap::PeriodicSyncPhase::Idle
            || snap.sync_handle.is_some()
            || snap.transfer_connection_handle.is_some()
        {
            reset_all();
            return TestResult::Fail("Sync Lost did not end the transferred sync");
        }
        // 7. A transfer racing a pending Create Sync is ignored;
        // the local attempt then lands normally, with no transfer
        // provenance.
        let req = PeriodicAdvertisingCreateSync::to_advertiser(0x01, PeerAddressType::Public, peer);
        if periodic_adv_create_sync(0, req).is_err() {
            reset_all();
            return TestResult::Fail("periodic_adv_create_sync rejected from Idle");
        }
        fake.enqueue_event(le_periodic_adv_sync_transfer_received(
            0x00, 0x0001, 0xBEEF, 0x0009, 0x01, peer,
        ));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase)
            != Some(crate::gap::PeriodicSyncPhase::Creating)
        {
            reset_all();
            return TestResult::Fail("transfer racing Create Sync moved phase out of Creating");
        }
        fake.enqueue_event(cs(op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC, 0));
        let _ = pump_once(0);
        fake.enqueue_event(le_periodic_adv_sync_established(0x00, 0x0007, 0x01, peer));
        let _ = pump_once(0);
        let snap = periodic_sync_snapshot(0).unwrap();
        let ok = snap.phase == crate::gap::PeriodicSyncPhase::Synced
            && snap.sync_handle == Some(0x0007)
            && snap.transfer_connection_handle.is_none();
        reset_all();
        if !ok {
            return TestResult::Fail("local Create Sync did not land after racing transfer");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_periodic_adv_sync_transfer_received_flow
    );

    /// #1560: failure paths fail closed — out-of-order API calls are
    /// rejected, out-of-range parameters never reach the controller,
    /// refused commands return to Idle without wedging the machine,
    /// and malformed sync subevents change nothing.
    fn smoke_pump_periodic_adv_failure_and_malformed() -> TestResult {
        use crate::gap::{
            PeerAddressType, PeriodicAdvDataOperation, PeriodicAdvertisingCreateSync,
            PeriodicAdvertisingParameters,
        };
        reset_all();
        let fake = Arc::new(ScriptedTransport::new());
        if let Err(e) = central_bring_up(fake.clone()) {
            reset_all();
            return TestResult::Fail(e);
        }
        let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
        // Data / enable before any parameters: WrongPhase, and no
        // command reaches the controller.
        if periodic_adv_set_data(0, 0x00, PeriodicAdvDataOperation::Complete, &[0x02]).is_ok() {
            reset_all();
            return TestResult::Fail("set_data accepted before configure");
        }
        if periodic_adv_set_enable(0, true).is_ok() {
            reset_all();
            return TestResult::Fail("set_enable accepted before configure");
        }
        if periodic_adv_terminate_sync(0).is_ok() || periodic_adv_cancel_create_sync(0).is_ok() {
            reset_all();
            return TestResult::Fail("terminate/cancel accepted from Idle");
        }
        // Bring-up is 8 commands (#815, #4064): nothing else sent yet.
        if fake.sent_command_params().len() != 8 {
            reset_all();
            return TestResult::Fail("rejected calls emitted commands");
        }
        // Out-of-range parameters never reach the controller.
        let bad_params = PeriodicAdvertisingParameters {
            advertising_handle: 0x00,
            interval_min: 0x0005,
            interval_max: 0x0050,
            include_tx_power: false,
            include_adi: false,
        };
        if periodic_adv_set_parameters(0, bad_params).is_ok() {
            reset_all();
            return TestResult::Fail("out-of-range parameters accepted");
        }
        let mut bad_req =
            PeriodicAdvertisingCreateSync::to_advertiser(0x01, PeerAddressType::Public, peer);
        bad_req.sync_timeout = 0x0009;
        if periodic_adv_create_sync(0, bad_req).is_ok() {
            reset_all();
            return TestResult::Fail("out-of-range Create Sync accepted");
        }
        if fake.sent_command_params().len() != 8 {
            reset_all();
            return TestResult::Fail("bad parameters emitted commands");
        }
        // Refused parameters change nothing; retry works.
        if periodic_adv_set_parameters(0, PeriodicAdvertisingParameters::for_handle(0x00)).is_err()
        {
            reset_all();
            return TestResult::Fail("set_parameters rejected");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_PERIODIC_ADVERTISING_PARAMETERS, &[0x0C]));
        let _ = pump_once(0);
        if periodic_adv_phase(0) != Some(crate::gap::PeriodicAdvertiserPhase::Idle) {
            reset_all();
            return TestResult::Fail("refused parameters left Idle");
        }
        if periodic_adv_set_parameters(0, PeriodicAdvertisingParameters::for_handle(0x00)).is_err()
        {
            reset_all();
            return TestResult::Fail("retry set_parameters rejected");
        }
        fake.enqueue_event(cc(op::HCI_LE_SET_PERIODIC_ADVERTISING_PARAMETERS, &[0]));
        let _ = pump_once(0);
        if periodic_adv_phase(0) != Some(crate::gap::PeriodicAdvertiserPhase::Configured) {
            reset_all();
            return TestResult::Fail("retry parameters did not configure");
        }
        // Create Sync rejected by Command Status: Idle, no sync.
        let req = PeriodicAdvertisingCreateSync::to_advertiser(0x01, PeerAddressType::Public, peer);
        if periodic_adv_create_sync(0, req).is_err() {
            reset_all();
            return TestResult::Fail("create_sync rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC, 0x0C));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Idle) {
            reset_all();
            return TestResult::Fail("rejected Create Sync did not return to Idle");
        }
        // Failed establishment (status != 0): Idle.
        if periodic_adv_create_sync(0, req).is_err() {
            reset_all();
            return TestResult::Fail("retry create_sync rejected");
        }
        fake.enqueue_event(cs(op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC, 0));
        let _ = pump_once(0);
        // Malformed Sync Established (truncated) while Creating:
        // ignored, still Creating.
        fake.enqueue_event(Event {
            code: EventCode::LeMeta as u8,
            params: alloc::vec![0x0E, 0x00, 0x07, 0x00, 0x01, 0x00, 0xC0, 0xC1],
        });
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase)
            != Some(crate::gap::PeriodicSyncPhase::Creating)
        {
            reset_all();
            return TestResult::Fail("malformed Sync Established moved phase out of Creating");
        }
        fake.enqueue_event(le_periodic_adv_sync_established(0x3E, 0x0007, 0x01, peer));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Idle) {
            reset_all();
            return TestResult::Fail("failed establishment did not return to Idle");
        }
        // Establish, then phase guards: no second create, no
        // cancel while Synced; refused terminate stays Synced.
        if periodic_adv_create_sync(0, req).is_err() {
            reset_all();
            return TestResult::Fail("create_sync rejected from Idle");
        }
        fake.enqueue_event(cs(op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC, 0));
        let _ = pump_once(0);
        fake.enqueue_event(le_periodic_adv_sync_established(0x00, 0x0007, 0x01, peer));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Synced)
        {
            reset_all();
            return TestResult::Fail("establishment did not reach Synced");
        }
        if periodic_adv_create_sync(0, req).is_ok() || periodic_adv_cancel_create_sync(0).is_ok() {
            reset_all();
            return TestResult::Fail("create/cancel accepted while Synced");
        }
        // Malformed Sync Lost (truncated) while Synced: ignored.
        fake.enqueue_event(Event {
            code: EventCode::LeMeta as u8,
            params: alloc::vec![0x10, 0x07],
        });
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Synced)
        {
            reset_all();
            return TestResult::Fail("malformed Sync Lost moved phase out of Synced");
        }
        if periodic_adv_terminate_sync(0).is_err() {
            reset_all();
            return TestResult::Fail("terminate_sync rejected from Synced");
        }
        let sent = fake.sent_command_params();
        if sent.last().map(|(o, p)| (*o, p.clone()))
            != Some((
                op::HCI_LE_PERIODIC_ADVERTISING_TERMINATE_SYNC,
                alloc::vec![0x07, 0x00],
            ))
        {
            reset_all();
            return TestResult::Fail("Terminate Sync bytes mismatch");
        }
        fake.enqueue_event(cc(op::HCI_LE_PERIODIC_ADVERTISING_TERMINATE_SYNC, &[0x0C]));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Synced)
        {
            reset_all();
            return TestResult::Fail("refused terminate did not stay Synced");
        }
        if periodic_adv_terminate_sync(0).is_err() {
            reset_all();
            return TestResult::Fail("retry terminate_sync rejected");
        }
        fake.enqueue_event(cc(op::HCI_LE_PERIODIC_ADVERTISING_TERMINATE_SYNC, &[0]));
        let _ = pump_once(0);
        if periodic_sync_snapshot(0).map(|s| s.phase) != Some(crate::gap::PeriodicSyncPhase::Idle) {
            reset_all();
            return TestResult::Fail("accepted terminate did not return to Idle");
        }
        // Cancel flow: Create → Cancel command → complete → Idle.
        if periodic_adv_create_sync(0, req).is_err() {
            reset_all();
            return TestResult::Fail("create_sync rejected from Idle");
        }
        if periodic_adv_cancel_create_sync(0).is_err() {
            reset_all();
            return TestResult::Fail("cancel_create_sync rejected from Creating");
        }
        let sent = fake.sent_command_params();
        if sent.last().map(|(o, p)| (*o, p.clone()))
            != Some((
                op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC_CANCEL,
                alloc::vec![],
            ))
        {
            reset_all();
            return TestResult::Fail("Create Sync Cancel bytes mismatch");
        }
        fake.enqueue_event(cc(op::HCI_LE_PERIODIC_ADVERTISING_CREATE_SYNC_CANCEL, &[0]));
        let _ = pump_once(0);
        let ok =
            periodic_sync_snapshot(0).map(|s| s.phase) == Some(crate::gap::PeriodicSyncPhase::Idle);
        reset_all();
        if !ok {
            return TestResult::Fail("accepted cancel did not return to Idle");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_periodic_adv_failure_and_malformed
    );

    // ── Queue limits, pairing policy and service security ─────────

    const SEC_HANDLE: u16 = 0x0041;
    const SEC_PEER: [u8; 6] = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];

    /// Bring controller 0 up with one BR/EDR link, both ends doing Secure
    /// Simple Pairing.
    fn classic_link(fake: &Arc<ScriptedTransport>) -> Result<(), &'static str> {
        classic_link_unread(fake)?;
        read_features(fake, true);
        Ok(())
    }

    /// [`classic_link`] before the peer's features are known.
    fn classic_link_unread(fake: &Arc<ScriptedTransport>) -> Result<(), &'static str> {
        central_bring_up(fake.clone())?;
        // SET_SSP, only recorded while the controller is not powered.
        let _ = crate::mgmt::handle(&mgmt_frame(0x000b, 0, &[1]));
        fake.enqueue_event(classic_connection_complete(SEC_HANDLE, SEC_PEER));
        let _ = pump_once(0);
        if connection_count(0) != Some(1) {
            return Err("BR/EDR connection not tracked");
        }
        if fake.sent_opcodes().last() != Some(&op::HCI_READ_REMOTE_SUPPORTED_FEATURES) {
            return Err("the peer's features were not asked for");
        }
        Ok(())
    }

    /// The controller reads the features of the peer of `SEC_HANDLE`,
    /// whose host does Secure Simple Pairing when `ssp`. One that does not
    /// has no second page to tell so (§7.7.11, §7.7.34).
    fn read_features(fake: &ScriptedTransport, ssp: bool) {
        let [lo, hi] = SEC_HANDLE.to_le_bytes();
        let more = if ssp { 0x80 } else { 0 };
        fake.enqueue_event(Event {
            code: EventCode::ReadRemoteSupportedFeaturesComplete as u8,
            params: alloc::vec![0, lo, hi, 0, 0, 0, 0, 0, 0, 0, more],
        });
        if ssp {
            fake.enqueue_event(Event {
                code: EventCode::ReadRemoteExtendedFeaturesComplete as u8,
                params: alloc::vec![0, lo, hi, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
            });
        }
        let _ = pump_once(0);
    }

    /// Give the controller its transmit buffers back, so that what the
    /// test looks for has been sent.
    fn replenish(fake: &ScriptedTransport, handle: u16) {
        smp888_replenish(fake, handle);
        let _ = pump_once(0);
    }

    /// Have the peer open `psm` from its CID `source_cid`.
    fn peer_opens(fake: &ScriptedTransport, ident: u8, psm: u16, source_cid: u16) {
        let mut payload = Vec::new();
        l2cap::build_connection_request(ident, psm, source_cid).encode(&mut payload);
        fake.enqueue_acl(acl_packet(
            SEC_HANDLE,
            &BFrame::new(CID_SIGNALLING, payload),
        ));
        let _ = pump_once(0);
        replenish(fake, SEC_HANDLE);
    }

    /// The (result, status) of every Connection Response to request
    /// `ident`, in order.
    fn open_answers(fake: &ScriptedTransport, ident: u8) -> Vec<(u16, u16)> {
        sent_bredr_signalling(fake, SEC_HANDLE)
            .iter()
            .filter(|c| {
                c.code == l2cap::SignallingCode::ConnectionResponse as u8
                    && c.identifier == ident
                    && c.data.len() == 8
            })
            .map(|c| {
                (
                    u16::from_le_bytes([c.data[4], c.data[5]]),
                    u16::from_le_bytes([c.data[6], c.data[7]]),
                )
            })
            .collect()
    }

    const OPEN_OK: (u16, u16) = (
        l2cap::CONN_RESULT_SUCCESS,
        l2cap::CONN_STATUS_NO_INFORMATION,
    );
    const OPEN_HELD: (u16, u16) = (
        l2cap::CONN_RESULT_PENDING,
        l2cap::CONN_STATUS_AUTHENTICATION_PENDING,
    );
    const OPEN_BLOCKED: (u16, u16) = (
        l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK,
        l2cap::CONN_STATUS_NO_INFORMATION,
    );

    /// Run one fixture body and reset whatever it left.
    fn run_fixture(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
        reset_all();
        let result = body();
        reset_all();
        match result {
            Ok(()) => TestResult::Pass,
            Err(m) => TestResult::Fail(m),
        }
    }

    /// Only SDP is open to a BR/EDR link without encryption; every other
    /// service opens once the link has it.
    fn smoke_pump_services_need_encryption() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            if register_psm(0, 0x1001, false) != BtRegisterStatus::Registered {
                return Err("PSM registration should succeed");
            }
            peer_opens(&fake, 1, l2cap::PSM_SDP, 0x0050);
            if open_answers(&fake, 1) != [OPEN_OK] {
                return Err("SDP should open on an unencrypted link");
            }
            peer_opens(&fake, 2, 0x1001, 0x0051);
            peer_opens(&fake, 3, l2cap::PSM_RFCOMM, 0x0052);
            if open_answers(&fake, 2) != [OPEN_BLOCKED] || open_answers(&fake, 3) != [OPEN_BLOCKED]
            {
                return Err("a service should be refused on an unencrypted link");
            }
            encrypt_classic(&fake, SEC_HANDLE, 16);
            peer_opens(&fake, 4, 0x1001, 0x0051);
            peer_opens(&fake, 5, l2cap::PSM_RFCOMM, 0x0052);
            if open_answers(&fake, 4) != [OPEN_OK] || open_answers(&fake, 5) != [OPEN_OK] {
                return Err("a service should open on an encrypted link");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_services_need_encryption);

    /// An open that arrives before the key length is known is answered
    /// "pending", then accepted for a long enough key and refused for a
    /// short one. A channel that is pending takes no data.
    fn smoke_pump_open_waits_for_the_key_length() -> TestResult {
        for (key_size, want) in [(16u8, OPEN_OK), (7, OPEN_OK), (6, OPEN_BLOCKED)] {
            let result = run_fixture(|| {
                let fake = Arc::new(ScriptedTransport::new());
                classic_link(&fake)?;
                let _ = register_psm(0, 0x1001, false);
                fake.enqueue_event(smp888_encryption_change_event(SEC_HANDLE, 0, 1));
                let _ = pump_once(0);
                let asked = fake
                    .sent_commands()
                    .last()
                    .is_some_and(|c| c.opcode == op::HCI_READ_ENCRYPTION_KEY_SIZE);
                if !asked {
                    return Err("the key length was not read");
                }
                peer_opens(&fake, 1, 0x1001, 0x0051);
                if open_answers(&fake, 1) != [OPEN_HELD] {
                    return Err("the open should be pending");
                }
                fake.enqueue_acl(acl_packet(SEC_HANDLE, &BFrame::new(0x0040, alloc::vec![1])));
                let _ = pump_once(0);
                if channel_rx_pending(0, SEC_HANDLE, 0x0040) {
                    return Err("a pending channel took data");
                }
                fake.enqueue_event(key_size_read_event(SEC_HANDLE, key_size));
                let _ = pump_once(0);
                replenish(&fake, SEC_HANDLE);
                if open_answers(&fake, 1) != [OPEN_HELD, want] {
                    return Err("the open did not follow the key length");
                }
                let configures = our_config_request(&fake, SEC_HANDLE, 0x0051).is_some();
                if configures != (want == OPEN_OK) {
                    return Err("only an accepted channel is configured");
                }
                Ok(())
            });
            if !matches!(result, TestResult::Pass) {
                return result;
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_open_waits_for_the_key_length);

    /// A paired peer that opens a service before it encrypts has the
    /// link authenticated with the stored key and encrypted, and the open
    /// goes on; when the authentication fails it is refused.
    fn smoke_pump_open_authenticates_a_paired_link() -> TestResult {
        for works in [true, false] {
            let result = run_fixture(|| {
                let fake = Arc::new(ScriptedTransport::new());
                classic_link(&fake)?;
                crate::mgmt::store_link_key(
                    0,
                    crate::classic_security::LinkKey {
                        bd_addr: SEC_PEER,
                        key_type: crate::classic_security::LK_UNAUTH_COMBINATION_P256,
                        value: [0x4B; 16],
                        pin_len: 0,
                    },
                );
                let listener = BtListener {
                    psm: 0x1001,
                    le: false,
                    rfcomm: false,
                    sec_level: BT_SECURITY_MEDIUM,
                    backlog: 0,
                };
                let _ = register_listener(0, listener);
                peer_opens(&fake, 1, 0x1001, 0x0051);
                let last = |fake: &ScriptedTransport| fake.sent_opcodes().last().copied();
                if open_answers(&fake, 1) != [OPEN_HELD]
                    || last(&fake) != Some(op::HCI_AUTHENTICATION_REQUESTED)
                {
                    return Err("the open should wait while the link is authenticated");
                }
                let [lo, hi] = SEC_HANDLE.to_le_bytes();
                // §7.7.6: Status, Handle. 0x05 is Authentication Failure.
                let status = if works { 0x00 } else { 0x05 };
                fake.enqueue_event(Event {
                    code: EventCode::AuthenticationComplete as u8,
                    params: alloc::vec![status, lo, hi],
                });
                let _ = pump_once(0);
                let want = if works {
                    if last(&fake) != Some(op::HCI_SET_CONNECTION_ENCRYPTION) {
                        return Err("an authenticated link should be encrypted");
                    }
                    encrypt_classic(&fake, SEC_HANDLE, 16);
                    OPEN_OK
                } else {
                    OPEN_BLOCKED
                };
                replenish(&fake, SEC_HANDLE);
                if open_answers(&fake, 1) != [OPEN_HELD, want] {
                    return Err("the open did not follow the authentication");
                }
                Ok(())
            });
            if !matches!(result, TestResult::Pass) {
                return result;
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_open_authenticates_a_paired_link
    );

    /// Authentication Complete (§7.7.6) on the BR/EDR link.
    fn authentication_complete(status: u8) -> Event {
        let [lo, hi] = SEC_HANDLE.to_le_bytes();
        Event {
            code: EventCode::AuthenticationComplete as u8,
            params: alloc::vec![status, lo, hi],
        }
    }

    /// Hold a link key of `key_type` for the peer of the BR/EDR link.
    fn hold_link_key(key_type: u8) {
        let key = crate::classic_security::LinkKey {
            bd_addr: SEC_PEER,
            key_type,
            value: [0x4B; 16],
            pin_len: 0,
        };
        let _ = crate::mgmt::store_link_key(0, key);
    }

    /// Whether a BR/EDR Connection Request to `psm` went out.
    fn asked_for(fake: &ScriptedTransport, psm: u16) -> bool {
        sent_bredr_signalling(fake, SEC_HANDLE).iter().any(|c| {
            c.code == l2cap::SignallingCode::ConnectionRequest as u8
                && c.data.get(..2) == Some(&psm.to_le_bytes()[..])
        })
    }

    /// The peer of the BR/EDR link, as a socket names it.
    const SEC_SOCKET_PEER: [u8; 7] = [0, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];

    /// A peer older than Bluetooth 2.1 is served at the default level over
    /// a link without encryption, both ways, and is paired with for more.
    /// Until its features are known nothing is decided.
    fn smoke_pump_peer_before_simple_pairing() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            classic_link_unread(&fake)?;
            let _ = register_psm(0, 0x1001, false);
            let listener = BtListener {
                psm: 0x1003,
                le: false,
                rfcomm: false,
                sec_level: BT_SECURITY_MEDIUM,
                backlog: 0,
            };
            let _ = register_listener(0, listener);
            peer_opens(&fake, 1, 0x1001, 0x0051);
            let open = || connect(0, SEC_SOCKET_PEER, 0x1005, false, false);
            if open_answers(&fake, 1) != [OPEN_HELD]
                || open() != BtConnectStatus::Pending
                || asked_for(&fake, 0x1005)
            {
                return Err("an open did not wait for the peer's features");
            }
            read_features(&fake, false);
            replenish(&fake, SEC_HANDLE);
            if open_answers(&fake, 1) != [OPEN_HELD, OPEN_OK] || !asked_for(&fake, 0x1005) {
                return Err("a peer before 2.1 was not served as it is");
            }
            if fake
                .sent_opcodes()
                .contains(&op::HCI_AUTHENTICATION_REQUESTED)
            {
                return Err("the default level should ask nothing of such a peer");
            }
            peer_opens(&fake, 2, 0x1003, 0x0052);
            if open_answers(&fake, 2) != [OPEN_HELD]
                || fake.sent_opcodes().last() != Some(&op::HCI_AUTHENTICATION_REQUESTED)
            {
                return Err("such a peer should be paired with where a service asks for it");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_peer_before_simple_pairing);

    /// While this host does not bond, a pairing goes on only where a
    /// program here asked for it: not one that comes from the peer opening
    /// a service, with a PIN or with Simple Pairing.
    fn smoke_pump_peer_open_does_not_bond() -> TestResult {
        use crate::classic_security::LK_UNAUTH_COMBINATION_P256;
        for (ssp, own) in [(false, false), (false, true), (true, false), (true, true)] {
            let result = run_fixture(|| {
                let fake = Arc::new(ScriptedTransport::new());
                classic_link_unread(&fake)?;
                read_features(&fake, ssp);
                if ssp {
                    // Such a peer is refused at once unless it is paired.
                    hold_link_key(LK_UNAUTH_COMBINATION_P256);
                }
                let listener = BtListener {
                    psm: 0x1003,
                    le: false,
                    rfcomm: false,
                    sec_level: BT_SECURITY_MEDIUM,
                    backlog: 0,
                };
                let _ = register_listener(0, listener);
                if own {
                    let level = BT_SECURITY_MEDIUM;
                    let _ = connect_secured(0, SEC_SOCKET_PEER, 0x1005, false, false, level);
                } else {
                    peer_opens(&fake, 1, 0x1003, 0x0052);
                }
                if fake.sent_opcodes().last() != Some(&op::HCI_AUTHENTICATION_REQUESTED) {
                    return Err("the link was not authenticated");
                }
                let (question, no) = if ssp {
                    (
                        EventCode::IoCapabilityRequest,
                        op::HCI_IO_CAPABILITY_REQUEST_NEGATIVE_REPLY,
                    )
                } else {
                    (
                        EventCode::PinCodeRequest,
                        op::HCI_PIN_CODE_REQUEST_NEGATIVE_REPLY,
                    )
                };
                fake.enqueue_event(Event {
                    code: question as u8,
                    params: SEC_PEER.to_vec(),
                });
                let _ = pump_once(0);
                if (fake.sent_opcodes().last() == Some(&no)) == own {
                    return Err("a pairing did not follow who asked for it");
                }
                Ok(())
            });
            if !matches!(result, TestResult::Pass) {
                return result;
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_peer_open_does_not_bond);

    /// A peer that has paired with Simple Pairing is authenticated also
    /// when it says that it does not know that: both ways, and at the
    /// default level.
    fn smoke_pump_paired_peer_stays_authenticated() -> TestResult {
        for own in [false, true] {
            let result = run_fixture(|| {
                let fake = Arc::new(ScriptedTransport::new());
                classic_link_unread(&fake)?;
                hold_link_key(crate::classic_security::LK_UNAUTH_COMBINATION_P256);
                read_features(&fake, false);
                let _ = register_psm(0, 0x1001, false);
                let waits = if own {
                    connect(0, SEC_SOCKET_PEER, 0x1005, false, false) == BtConnectStatus::Pending
                        && !asked_for(&fake, 0x1005)
                } else {
                    peer_opens(&fake, 1, 0x1001, 0x0051);
                    open_answers(&fake, 1) == [OPEN_HELD]
                };
                if !waits || fake.sent_opcodes().last() != Some(&op::HCI_AUTHENTICATION_REQUESTED) {
                    return Err("a paired peer's word was taken for it");
                }
                Ok(())
            });
            if !matches!(result, TestResult::Pass) {
                return result;
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_paired_peer_stays_authenticated);

    /// A connect that asks for more while it is under way gets its channel
    /// once the link has that.
    fn smoke_pump_connect_asks_for_more() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            hold_link_key(crate::classic_security::LK_UNAUTH_COMBINATION_P256);
            encrypt_classic(&fake, SEC_HANDLE, 16);
            let open = |level| connect_secured(0, SEC_SOCKET_PEER, 0x1001, false, false, level);
            if open(BT_SECURITY_LOW) != BtConnectStatus::Pending {
                return Err("the connect did not start");
            }
            replenish(&fake, SEC_HANDLE);
            let request = sent_bredr_signalling(&fake, SEC_HANDLE)
                .into_iter()
                .find(|c| c.code == l2cap::SignallingCode::ConnectionRequest as u8);
            let Some(request) = request else {
                return Err("the peer was not asked for the channel");
            };
            if open(BT_SECURITY_HIGH) != BtConnectStatus::Pending {
                return Err("the connect did not go on");
            }
            let mut payload = Vec::new();
            l2cap::build_connection_response(
                request.identifier,
                0x0051,
                0x0040,
                l2cap::CONN_RESULT_SUCCESS,
                l2cap::CONN_STATUS_NO_INFORMATION,
            )
            .encode(&mut payload);
            fake.enqueue_acl(acl_packet(
                SEC_HANDLE,
                &BFrame::new(CID_SIGNALLING, payload),
            ));
            let _ = pump_once(0);
            replenish(&fake, SEC_HANDLE);
            if !peer_configure_bredr(&fake, SEC_HANDLE, 0x0040, 0x0051, 672) {
                return Err("the channel was not configured");
            }
            if connect_ready(0, SEC_SOCKET_PEER, 0x1001, false, false)
                || open(BT_SECURITY_HIGH) != BtConnectStatus::Pending
                || fake.sent_opcodes().last() != Some(&op::HCI_AUTHENTICATION_REQUESTED)
            {
                return Err("the channel was there before its security");
            }
            hold_link_key(crate::classic_security::LK_AUTH_COMBINATION_P192);
            fake.enqueue_event(authentication_complete(0));
            let _ = pump_once(0);
            if open(BT_SECURITY_HIGH)
                != BtConnectStatus::Open((SEC_HANDLE, 0x0040, 0x0051, SEC_SOCKET_PEER))
                || channel_security(0, SEC_HANDLE, 0x0040).map(|s| s.sec_level)
                    != Some(BT_SECURITY_HIGH)
            {
                return Err("the channel did not open at its level");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_connect_asks_for_more);

    /// A connect at the default level to a peer that was never paired has
    /// the link authenticated and encrypted before it is sent, with a
    /// pairing that is for the link alone.
    fn smoke_pump_connect_secures_a_new_peer() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            let open = || connect(0, SEC_SOCKET_PEER, 0x1001, false, false);
            if open() != BtConnectStatus::Pending
                || asked_for(&fake, 0x1001)
                || fake.sent_opcodes().last() != Some(&op::HCI_AUTHENTICATION_REQUESTED)
            {
                return Err("the link was not authenticated first");
            }
            fake.enqueue_event(Event {
                code: EventCode::IoCapabilityRequest as u8,
                params: SEC_PEER.to_vec(),
            });
            let _ = pump_once(0);
            // §7.1.29: address, NoInputNoOutput, no OOB data, no bonding.
            let mut want = SEC_PEER.to_vec();
            want.extend_from_slice(&[0x03, 0x00, 0x00]);
            let sent = fake.sent_command_params();
            if sent.last() != Some(&(op::HCI_IO_CAPABILITY_REQUEST_REPLY, want)) {
                return Err("the pairing should ask for no bond");
            }
            fake.enqueue_event(authentication_complete(0));
            let _ = pump_once(0);
            if asked_for(&fake, 0x1001)
                || fake.sent_opcodes().last() != Some(&op::HCI_SET_CONNECTION_ENCRYPTION)
            {
                return Err("the link was not encrypted next");
            }
            encrypt_classic(&fake, SEC_HANDLE, 16);
            replenish(&fake, SEC_HANDLE);
            if !asked_for(&fake, 0x1001) {
                return Err("the open did not go on over the encrypted link");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_connect_secures_a_new_peer);

    /// Open PSM 0x1001 from the peer on a link encrypted with a Just Works
    /// key: our CID is 0x0040.
    fn open_over_unauthenticated_key(fake: &Arc<ScriptedTransport>) -> Result<(), &'static str> {
        open_over_key_of(fake, true)
    }

    /// [`open_over_unauthenticated_key`], or on one with a key from a short
    /// PIN to a peer that does no Simple Pairing.
    fn open_over_key_of(fake: &Arc<ScriptedTransport>, ssp: bool) -> Result<(), &'static str> {
        classic_link_unread(fake)?;
        read_features(fake, ssp);
        hold_link_key(if ssp {
            crate::classic_security::LK_UNAUTH_COMBINATION_P256
        } else {
            crate::classic_security::LK_COMBINATION
        });
        encrypt_classic(fake, SEC_HANDLE, 16);
        let _ = register_psm(0, 0x1001, false);
        peer_opens(fake, 1, 0x1001, 0x0051);
        if !peer_configure_bredr(fake, SEC_HANDLE, 0x0040, 0x0051, 672) {
            return Err("the channel did not open");
        }
        if send_channel(0, SEC_HANDLE, 0x0040, &[1]) != Ok(1) {
            return Err("the channel cannot send");
        }
        Ok(())
    }

    /// A connected channel that asks for more than its link has gets the
    /// link authenticated again, and sends nothing until it has what it
    /// asked for; when that fails it goes on waiting.
    fn smoke_pump_connected_channel_asks_for_more() -> TestResult {
        for works in [true, false] {
            let result = run_fixture(|| {
                let fake = Arc::new(ScriptedTransport::new());
                open_over_unauthenticated_key(&fake)?;
                let before = fake.sent_opcodes().len();
                secure_channel(0, SEC_HANDLE, 0x0040, BT_SECURITY_MEDIUM, true);
                if fake.sent_opcodes().len() != before || sends_wait(0, SEC_HANDLE, 0x0040, 0) {
                    return Err("what the link has already should cost nothing");
                }
                secure_channel(0, SEC_HANDLE, 0x0040, BT_SECURITY_HIGH, true);
                if fake.sent_opcodes().last() != Some(&op::HCI_AUTHENTICATION_REQUESTED) {
                    return Err("the link was not authenticated again");
                }
                let send = || send_channel(0, SEC_HANDLE, 0x0040, &[2]);
                if !sends_wait(0, SEC_HANDLE, 0x0040, 0) || send() != Err(BtSendError::Busy) {
                    return Err("a send went out before the link was secured");
                }
                // The Just Works key is no answer any more.
                fake.enqueue_event(Event {
                    code: EventCode::LinkKeyRequest as u8,
                    params: SEC_PEER.to_vec(),
                });
                let _ = pump_once(0);
                if fake.sent_opcodes().last() != Some(&op::HCI_LINK_KEY_REQUEST_NEGATIVE_REPLY) {
                    return Err("the old key was offered again");
                }
                if works {
                    hold_link_key(crate::classic_security::LK_AUTH_COMBINATION_P192);
                }
                fake.enqueue_event(authentication_complete(if works { 0 } else { 5 }));
                let _ = pump_once(0);
                if sends_wait(0, SEC_HANDLE, 0x0040, 0) == works || send().is_ok() != works {
                    return Err("sends did not follow the authentication");
                }
                Ok(())
            });
            if !matches!(result, TestResult::Pass) {
                return result;
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_connected_channel_asks_for_more);

    /// What a socket asks of its link while a pump step has the core is
    /// done when that comes back, before anything else is sent.
    fn smoke_pump_raise_during_a_step() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            open_over_unauthenticated_key(&fake)?;
            let waits = with_core(0, |_| {
                secure_channel(0, SEC_HANDLE, 0x0040, BT_SECURITY_HIGH, true);
                sends_wait(0, SEC_HANDLE, 0x0040, 0)
            });
            if waits != Some(true) {
                return Err("the raise was lost");
            }
            // Asking again and again while a step has the core is one ask.
            let left = with_core(0, |_| {
                for level in [BT_SECURITY_MEDIUM, BT_SECURITY_HIGH, BT_SECURITY_HIGH] {
                    secure_channel(0, SEC_HANDLE, 0x0040, level, false);
                }
                find_slot_mut_quiet(&mut PUMPS.lock(), 0).map(|slot| {
                    let raises = slot.raises.iter();
                    raises.map(|r| r.sec_level).collect::<Vec<u8>>()
                })
            });
            if left != Some(Some(alloc::vec![BT_SECURITY_HIGH])) {
                return Err("raises for one channel piled up");
            }
            if send_channel(0, SEC_HANDLE, 0x0040, &[2]) != Err(BtSendError::Busy)
                || fake.sent_opcodes().last() != Some(&op::HCI_AUTHENTICATION_REQUESTED)
            {
                return Err("a send overtook the raise");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_raise_during_a_step);

    /// Let the timeouts that run on every link of controller 0 run out.
    fn expire_link_timeouts() {
        let _ = with_core(0, |core| {
            for conn in core.connections.iter_mut() {
                conn.cipher.expire_timeouts();
            }
        });
        let _ = pump_once(0);
    }

    /// When encryption stops on a link to a peer older than Bluetooth 2.1,
    /// a channel that relies on it alone has a few seconds for it to come
    /// back, with a key long enough, and one that relies on an
    /// authenticated key none. An open the peer has not answered is refused.
    fn smoke_pump_channels_without_encryption() -> TestResult {
        // The channel's level after opening, the length of the key with
        // which encryption comes back, and whether the channel is there at
        // once and in the end.
        for (level, back, at_once, in_the_end) in [
            (BT_SECURITY_MEDIUM, None, true, false),
            (BT_SECURITY_MEDIUM, Some(16), true, true),
            (BT_SECURITY_MEDIUM, Some(1), true, false),
            (BT_SECURITY_HIGH, None, false, false),
        ] {
            let result = run_fixture(|| {
                let fake = Arc::new(ScriptedTransport::new());
                open_over_key_of(&fake, false)?;
                secure_channel(0, SEC_HANDLE, 0x0040, level, false);
                let medium = BT_SECURITY_MEDIUM;
                let open = || connect_secured(0, SEC_SOCKET_PEER, 0x1005, false, false, medium);
                let pending = open() == BtConnectStatus::Pending;
                replenish(&fake, SEC_HANDLE);
                if !pending || !asked_for(&fake, 0x1005) {
                    return Err("the peer was not asked for a channel");
                }
                let there = || drain_channel_rx(0, SEC_HANDLE, 0x0040).is_some();
                fake.enqueue_event(smp888_encryption_change_event(SEC_HANDLE, 0, 0));
                let _ = pump_once(0);
                if there() != at_once {
                    return Err("a channel ended at the wrong moment");
                }
                if open() != BtConnectStatus::Refused(l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK) {
                    return Err("an open went on without encryption");
                }
                if let Some(key_size) = back {
                    encrypt_classic(&fake, SEC_HANDLE, key_size);
                }
                expire_link_timeouts();
                if there() != in_the_end {
                    return Err("a channel's time without encryption was not kept");
                }
                Ok(())
            });
            if !matches!(result, TestResult::Pass) {
                return result;
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_channels_without_encryption);

    /// A link whose two ends do Simple Pairing ends with its encryption,
    /// also when the peer says that it does not any more.
    fn smoke_pump_link_ends_with_its_encryption() -> TestResult {
        for says_so in [true, false] {
            let result = run_fixture(|| {
                let fake = Arc::new(ScriptedTransport::new());
                classic_link_unread(&fake)?;
                hold_link_key(crate::classic_security::LK_UNAUTH_COMBINATION_P256);
                read_features(&fake, says_so);
                encrypt_classic(&fake, SEC_HANDLE, 16);
                fake.enqueue_event(smp888_encryption_change_event(SEC_HANDLE, 0, 0));
                let _ = pump_once(0);
                if !dropped_for_security(&fake, SEC_HANDLE) {
                    return Err("a link went on without encryption");
                }
                Ok(())
            });
            if !matches!(result, TestResult::Pass) {
                return result;
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_link_ends_with_its_encryption);

    /// Whether the last command drops link `handle` for Authentication
    /// Failure.
    fn dropped_for_security(fake: &ScriptedTransport, handle: u16) -> bool {
        let [lo, hi] = handle.to_le_bytes();
        fake.sent_command_params().last() == Some(&(op::HCI_DISCONNECT, alloc::vec![lo, hi, 0x05]))
    }

    /// A pairing whose peer goes silent costs it the link, and so does an
    /// encryption that fails.
    fn smoke_pump_silent_pairing_ends_the_link() -> TestResult {
        run_fixture(|| {
            test_entropy::install_stream(0x0123_4567_89AB_CDEF);
            let fake = Arc::new(ScriptedTransport::new());
            let handle = gatt_client_bring_up_connected(fake.clone())?;
            expire_link_timeouts();
            if fake.sent_opcodes().contains(&op::HCI_DISCONNECT) {
                return Err("a link without a pairing has no timeout");
            }
            if smp_initiate_pairing(0, handle) != Some(Ok(())) {
                return Err("the pairing did not start");
            }
            let runs = with_core(0, |core| core.next_link_timeout());
            let _ = pump_once(0);
            if !matches!(runs, Some(Some(_))) || fake.sent_opcodes().contains(&op::HCI_DISCONNECT) {
                return Err("the pairing had no time");
            }
            expire_link_timeouts();
            if !dropped_for_security(&fake, handle) {
                return Err("a silent peer kept its link");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_silent_pairing_ends_the_link);

    /// SMP PDUs sent on `handle`.
    fn sent_smp(fake: &ScriptedTransport, handle: u16) -> Vec<Vec<u8>> {
        fake.sent_acl_frames()
            .into_iter()
            .filter(|(h, f)| *h == handle && f.cid == CID_SMP)
            .map(|(_, f)| f.payload)
            .collect()
    }

    /// An open that needs an authenticated key over a link encrypted with
    /// a Just Works one pairs again, and goes on over the new key. A peer
    /// that can do no better than Just Works is refused with the open.
    fn smoke_pump_le_link_pairs_again() -> TestResult {
        for works in [true, false] {
            let result = run_fixture(|| {
                test_entropy::install_stream(0x0123_4567_89AB_CDEF);
                let fake = Arc::new(ScriptedTransport::new());
                let handle = gatt_client_bring_up_connected(fake.clone())?;
                let bond = Bond {
                    peer_addr: [0x00, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5],
                    role: KeyRole::Both,
                    ltk: [0x5C; 16],
                    key_size: FULL_KEY_SIZE,
                    ediv: 0,
                    rand: [0; 8],
                    authenticated: false,
                    peer_irk: None,
                    peer_identity_addr: None,
                    peer_csrk: None,
                };
                let _ = store_bond(0, bond);
                fake.enqueue_event(smp888_encryption_change_event(handle, 0, 1));
                let _ = pump_once(0);
                // LE public in the socket domain.
                let peer = [0x01, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
                let open = || connect_secured(0, peer, 0x0080, true, false, BT_SECURITY_HIGH);
                let pending = open() == BtConnectStatus::Pending;
                let _ = pump_once(0);
                let request = sent_smp(&fake, handle).pop().unwrap_or_default();
                if !pending
                    || request.first() != Some(&smp::SMP_PAIRING_REQUEST)
                    || request.get(3).is_none_or(|auth| auth & smp::AUTH_MITM == 0)
                {
                    return Err("the two did not pair again for an authenticated key");
                }
                if !works {
                    // The peer has no input and no output.
                    let response = smp::PairingFeatureExchange {
                        io_capability: smp::IoCapability::NoInputNoOutput as u8,
                        oob_data_flag: 0,
                        auth_req: smp::AUTH_BONDING | smp::AUTH_SC,
                        max_encryption_key_size: 16,
                        initiator_key_distribution: 0,
                        responder_key_distribution: 0,
                    }
                    .encode(smp::SMP_PAIRING_RESPONSE);
                    let out = smp888_step_acls(
                        &fake,
                        &[smp888_acl(handle, response.code, &response.payload)],
                        handle,
                    );
                    if out
                        != [alloc::vec![
                            smp::SMP_PAIRING_FAILED,
                            smp::SMP_FAILED_AUTH_REQUIREMENTS
                        ]]
                        || open()
                            != BtConnectStatus::Refused(l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK)
                    {
                        return Err("a Just Works key was taken for an authenticated one");
                    }
                    return Ok(());
                }
                // As after the last DHKey Check of an authenticated pairing:
                // the controller changes to the new key.
                let _ = with_core(0, |core| {
                    if let Some(conn) = core.connection_mut(handle) {
                        if let Some(SmpSession::Initiator(i)) = conn.smp.as_mut() {
                            i.state = smp::PairingState::AuthComplete;
                            i.method = smp::PairingMethod::NumericComparison;
                        }
                        conn.cipher.starting = true;
                    }
                });
                let [lo, hi] = handle.to_le_bytes();
                fake.enqueue_event(Event {
                    code: EventCode::EncryptionKeyRefreshComplete as u8,
                    params: alloc::vec![0, lo, hi],
                });
                let _ = pump_once(0);
                let paired = with_core(0, |core| {
                    core.connection(handle).is_some_and(|c| c.smp.is_none())
                });
                if paired != Some(true)
                    || link_state(0, handle).map(|s| s.sec_level) != Some(BT_SECURITY_FIPS)
                {
                    return Err("the link did not take the new key's level");
                }
                let asked = fake
                    .sent_acl_frames()
                    .iter()
                    .any(|(h, f)| *h == handle && f.cid == CID_LE_SIGNALLING);
                if !asked {
                    return Err("the open did not go on over the new key");
                }
                Ok(())
            });
            if !matches!(result, TestResult::Pass) {
                return result;
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_le_link_pairs_again);

    /// The peripheral of an LE link asks the central for the security an
    /// open needs, and refuses the open when the central will not.
    fn smoke_pump_peripheral_asks_for_security() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            smp888_bring_up_connect(&fake)?;
            let mut peer = SMP888_PEER_ADDR;
            peer[0] = 1; // LE public in the socket domain.
            let open = || connect_secured(0, peer, 0x0080, true, false, BT_SECURITY_MEDIUM);
            let pending = open() == BtConnectStatus::Pending;
            let _ = pump_once(0);
            if !pending
                || sent_smp(&fake, SMP888_HANDLE)
                    != [alloc::vec![
                        smp::SMP_SECURITY_REQUEST,
                        smp::AUTH_BONDING | smp::AUTH_SC
                    ]]
            {
                return Err("the central was not asked for security");
            }
            let no = smp888_acl(
                SMP888_HANDLE,
                smp::SMP_PAIRING_FAILED,
                &[smp::SMP_FAILED_PAIRING_NOT_SUPPORTED],
            );
            let _ = smp888_step_acls(&fake, &[no], SMP888_HANDLE);
            if open() != BtConnectStatus::Refused(l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK) {
                return Err("the open outlived the central's refusal");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_peripheral_asks_for_security);

    /// Have the peer open an LE channel to a new listener at `sec_level`.
    /// True when the answer is the §4.23 result `want`.
    fn le_open_answers(fake: &ScriptedTransport, ident: u8, sec_level: u8, want: u16) -> bool {
        let psm = 0x0080 + u16::from(ident);
        let listener = BtListener {
            psm,
            le: true,
            rfcomm: false,
            sec_level,
            backlog: 0,
        };
        let _ = register_listener(0, listener);
        let mut payload = Vec::new();
        l2cap::build_le_credit_based_connection_request(
            ident,
            psm,
            0x0041 + u16::from(ident),
            1024,
            256,
            8,
        )
        .encode(&mut payload);
        fake.enqueue_acl(acl_packet(
            SMP888_HANDLE,
            &BFrame::new(CID_LE_SIGNALLING, payload),
        ));
        let _ = pump_once(0);
        fake.sent_acl_frames().iter().any(|(_, f)| {
            f.cid == CID_LE_SIGNALLING
                && f.payload.get(1) == Some(&ident)
                && f.payload.get(8..10) == Some(&want.to_le_bytes()[..])
        })
    }

    /// An LE listener's security level decides whether an unencrypted
    /// link may open it, and with which §4.23 result it is refused.
    fn smoke_pump_le_listener_security_level() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            smp888_bring_up_connect(&fake)?;
            let levels = [
                (BT_SECURITY_LOW, l2cap::LE_COC_RESULT_SUCCESS),
                (
                    BT_SECURITY_MEDIUM,
                    l2cap::LE_COC_RESULT_INSUFFICIENT_ENCRYPTION,
                ),
                (
                    BT_SECURITY_HIGH,
                    l2cap::LE_COC_RESULT_INSUFFICIENT_AUTHENTICATION,
                ),
            ];
            for (ident, (sec_level, want)) in (1u8..).zip(levels) {
                if !le_open_answers(&fake, ident, sec_level, want) {
                    return Err("the LE open was not answered for its listener's level");
                }
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_le_listener_security_level);

    /// A link encrypted from a Just Works bond has that bond's level, also
    /// while a pairing that would give a better one waits for the user.
    fn smoke_pump_unfinished_pairing_gives_no_level() -> TestResult {
        run_fixture(|| {
            test_entropy::install_stream(0x0123_4567_89AB_CDEF);
            let fake = Arc::new(ScriptedTransport::new());
            smp888_bring_up_connect(&fake)?;
            let bond = Bond {
                peer_addr: SMP888_PEER_ADDR,
                role: KeyRole::Both,
                ltk: [0x5C; 16],
                key_size: FULL_KEY_SIZE,
                ediv: 0,
                rand: [0; 8],
                authenticated: false,
                peer_irk: None,
                peer_identity_addr: None,
                peer_csrk: None,
            };
            let _ = store_bond(0, bond);
            // The peer shows a passkey, which our user has to type in.
            let _ = crate::mgmt::handle(&mgmt_frame(
                MGMT_OP_SET_IO_CAPABILITY,
                0,
                &[smp::IoCapability::KeyboardOnly as u8],
            ));
            let request = smp::PairingFeatureExchange {
                io_capability: smp::IoCapability::DisplayOnly as u8,
                oob_data_flag: 0,
                auth_req: smp::AUTH_BONDING | smp::AUTH_SC | smp::AUTH_MITM,
                max_encryption_key_size: 16,
                initiator_key_distribution: 0x06,
                responder_key_distribution: 0x06,
            }
            .encode(smp::SMP_PAIRING_REQUEST);
            let (peer_px, peer_py) = peer_public(SMP888_PEER_PRIV);
            let mut public_key = fe_to_wire(&peer_px).to_vec();
            public_key.extend_from_slice(&fe_to_wire(&peer_py));
            let out = smp888_step_acls(
                &fake,
                &[
                    smp888_acl(SMP888_HANDLE, request.code, &request.payload),
                    smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_PUBLIC_KEY, &public_key),
                ],
                SMP888_HANDLE,
            );
            let waits = with_core(0, |core| {
                core.connection(SMP888_HANDLE).is_some_and(|c| {
                    matches!(
                        &c.smp,
                        Some(SmpSession::Responder(r))
                            if r.state == smp::ResponderState::WaitPasskey
                    )
                })
            });
            if out.len() != 2 || waits != Some(true) {
                return Err("the pairing did not wait for the passkey");
            }
            smp888_replenish(&fake, SMP888_HANDLE);
            fake.enqueue_event(smp888_encryption_change_event(SMP888_HANDLE, 0, 1));
            let _ = pump_once(0);
            if link_state(0, SMP888_HANDLE).map(|s| s.sec_level) != Some(BT_SECURITY_MEDIUM) {
                return Err("the link does not have its bond's level");
            }
            if !le_open_answers(
                &fake,
                1,
                BT_SECURITY_HIGH,
                l2cap::LE_COC_RESULT_INSUFFICIENT_AUTHENTICATION,
            ) {
                return Err("an authenticated service opened over a Just Works key");
            }
            if !le_open_answers(&fake, 2, BT_SECURITY_MEDIUM, l2cap::LE_COC_RESULT_SUCCESS) {
                return Err("a service at the bond's level should open");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_unfinished_pairing_gives_no_level
    );

    /// A peer's DLC opens only on a server channel somebody listens on,
    /// and only while the listener's backlog has room.
    fn smoke_pump_rfcomm_dlc_needs_a_listener() -> TestResult {
        run_fixture(|| {
            use crate::rfcomm::Frame;
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            encrypt_classic(&fake, SEC_HANDLE, 16);
            if listen_rfcomm(1, BT_SECURITY_LOW, 0) != BtRegisterStatus::Registered
                || listen_rfcomm(1, BT_SECURITY_LOW, 0) != BtRegisterStatus::InUse
            {
                return Err("one server channel takes one listener");
            }
            peer_opens(&fake, 1, l2cap::PSM_RFCOMM, 0x0051);
            // DLCI 2 and 3 are server channel 1, DLCI 4 is channel 2.
            for (dlci, want) in [
                (0, Frame::ua(0, false)),
                (4, Frame::dm(4, false)),
                (2, Frame::ua(2, false)),
                (3, Frame::dm(3, false)),
            ] {
                let before = fake.sent_acl_frames().len();
                fake.enqueue_acl(acl_packet(
                    SEC_HANDLE,
                    &BFrame::new(0x0040, Frame::sabm(dlci, true).encode()),
                ));
                let _ = pump_once(0);
                replenish(&fake, SEC_HANDLE);
                let frames = fake.sent_acl_frames();
                let answer = frames[before..].iter().find(|(_, f)| f.cid == 0x0051);
                if answer.map(|(_, f)| f.payload.clone()) != Some(want.encode()) {
                    return Err("a SABM was not answered as its listener asks");
                }
            }
            if take_pending_rfcomm(0, 1).is_none() || pending_rfcomm(0, 2) {
                return Err("only the listener's DLC should wait for accept");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_rfcomm_dlc_needs_a_listener);

    /// A listener comes and goes also while a pump step has the core.
    fn smoke_pump_listener_does_not_wait_for_a_step() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            central_bring_up(fake.clone())?;
            let during = with_core(0, |_| listen_rfcomm(1, BT_SECURITY_LOW, 0));
            if during != Some(BtRegisterStatus::Registered) {
                return Err("listening failed while a step had the core");
            }
            if listen_rfcomm(1, BT_SECURITY_LOW, 0) != BtRegisterStatus::InUse {
                return Err("the listener was not kept");
            }
            let listener = BtListener {
                psm: 1,
                le: false,
                rfcomm: true,
                sec_level: BT_SECURITY_LOW,
                backlog: 0,
            };
            let _ = with_core(0, |_| unregister_listener(0, listener));
            if listen_rfcomm(1, BT_SECURITY_LOW, 0) != BtRegisterStatus::Registered {
                return Err("the listener was not released");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_listener_does_not_wait_for_a_step
    );

    /// A channel nobody reads keeps one receive queue's worth of data
    /// and drops the rest, and takes data again once it is read.
    fn smoke_pump_unread_channel_is_bounded() -> TestResult {
        run_fixture(|| {
            const SENT: usize = 320;
            const LEN: usize = 1000;
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            encrypt_classic(&fake, SEC_HANDLE, 16);
            let _ = register_psm(0, 0x1001, false);
            peer_opens(&fake, 1, 0x1001, 0x0051);
            let data = acl_packet(SEC_HANDLE, &BFrame::new(0x0040, alloc::vec![0x5A; LEN]));
            for _ in 0..SENT {
                fake.enqueue_acl(data.clone());
            }
            while pump_once(0).acl_received != 0 {}
            let kept = drain_channel_rx(0, SEC_HANDLE, 0x0040).map_or(0, |v| v.len());
            let each = LEN + narf_net::raw_sock::SKB_TRUESIZE_OVERHEAD;
            if kept != narf_filesystem::procfs::sys_net::rmem_default().div_ceil(each) {
                return Err("an unread channel did not stop at its limit");
            }
            let dropped = stats(0).map_or(0, |s| s.frames_dropped_rx_full);
            if dropped as usize != SENT - kept {
                return Err("dropped frames were not counted");
            }
            fake.enqueue_acl(data);
            let _ = pump_once(0);
            if drain_channel_rx(0, SEC_HANDLE, 0x0040).map(|v| v.len()) != Some(1) {
                return Err("a channel that was read should take data again");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_unread_channel_is_bounded);

    /// A socket's sends wait once its send buffer is full, and a poll does
    /// once half of it is; a peer that keeps asking for answers it never
    /// takes loses the link, and the next link finds the controller's
    /// buffers free.
    fn smoke_pump_transmit_queue_is_bounded() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            encrypt_classic(&fake, SEC_HANDLE, 16);
            let _ = register_psm(0, 0x1001, false);
            peer_opens(&fake, 1, 0x1001, 0x0051);
            if !peer_configure_bredr(&fake, SEC_HANDLE, 0x0040, 0x0051, 1691) {
                return Err("inbound channel Configure Request missing");
            }
            let sends = narf_filesystem::procfs::sys_net::wmem_default() / 1000;
            let ready = || channel_ready(0, SEC_HANDLE, 0x0040, 0).is_some_and(|r| r.writable);
            let wakes = || {
                with_core(0, |core| {
                    core.connection(SEC_HANDLE)
                        .is_some_and(|c| c.tx.iter().any(|t| t.blocked))
                }) == Some(true)
            };
            // The controller gives no buffer back from here on. No send is
            // refused: it is a poll that finds the queue full.
            let fill = || {
                for _ in 0..sends {
                    if !ready() {
                        break;
                    }
                    if send_channel(0, SEC_HANDLE, 0x0040, &[0x5A; 1000]) != Ok(1000) {
                        return Err("a writable link refused a send");
                    }
                }
                if ready() || !wakes() {
                    return Err("nobody would wake a poll that finds the queue full");
                }
                Ok(())
            };
            fill()?;
            for _ in 0..sends {
                if !wakes() {
                    break;
                }
                replenish(&fake, SEC_HANDLE);
            }
            if wakes() || !ready() {
                return Err("a queue that drained should be writable again");
            }
            fill()?;
            // Half of the buffer is left for sends that do not poll.
            let more = (0..sends)
                .take_while(|_| send_channel(0, SEC_HANDLE, 0x0040, &[0x5A; 1000]) == Ok(1000))
                .count();
            if more == 0
                || send_channel(0, SEC_HANDLE, 0x0040, &[0x5A; 1000]) != Err(BtSendError::Busy)
                || ready()
            {
                return Err("a full transmit queue should make a sender wait");
            }
            let mut echo = Vec::new();
            l2cap::build_echo_request(9, &[0u8; 1000]).encode(&mut echo);
            let echo = acl_packet(SEC_HANDLE, &BFrame::new(CID_SIGNALLING, echo));
            for _ in 0..512 {
                fake.enqueue_acl(echo.clone());
            }
            while pump_once(0).acl_received != 0 {}
            let hang_ups = fake
                .sent_opcodes()
                .iter()
                .filter(|o| **o == op::HCI_DISCONNECT)
                .count();
            if hang_ups != 1 {
                return Err("a peer that takes no answers should lose the link");
            }
            let [lo, hi] = SEC_HANDLE.to_le_bytes();
            fake.enqueue_event(Event {
                code: EventCode::DisconnectionComplete as u8,
                params: alloc::vec![0x00, lo, hi, 0x16],
            });
            fake.enqueue_event(classic_connection_complete(SEC_HANDLE, SEC_PEER));
            let _ = pump_once(0);
            let before = fake.sent_acl_frames().len();
            peer_opens(&fake, 2, l2cap::PSM_SDP, 0x0050);
            if fake.sent_acl_frames().len() == before || open_answers(&fake, 2) != [OPEN_OK] {
                return Err("the next link could not send");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_transmit_queue_is_bounded);

    /// One SDU of the peer's MTU may be more than the queue's limit in
    /// small packets. It goes out whole, and the pump's answers behind it
    /// do not cost the link.
    fn smoke_pump_large_sdu_keeps_the_link() -> TestResult {
        run_fixture(|| {
            const LEN: usize = 60_000;
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            encrypt_classic(&fake, SEC_HANDLE, 16);
            let _ = register_psm(0, 0x1001, false);
            peer_opens(&fake, 1, 0x1001, 0x0051);
            if !peer_configure_bredr(&fake, SEC_HANDLE, 0x0040, 0x0051, 0xFFFF) {
                return Err("inbound channel Configure Request missing");
            }
            // The smallest ACL buffers a controller may have.
            let _ = with_core(0, |core| core.info.acl_data_mtu = 27);
            let sdu = alloc::vec![0x5A; LEN];
            if send_channel(0, SEC_HANDLE, 0x0040, &sdu) != Ok(LEN) {
                return Err("an SDU within the peer's MTU was refused");
            }
            let mut echo = Vec::new();
            l2cap::build_echo_request(9, &[0u8; 8]).encode(&mut echo);
            fake.enqueue_acl(acl_packet(SEC_HANDLE, &BFrame::new(CID_SIGNALLING, echo)));
            let _ = pump_once(0);
            if fake.sent_opcodes().contains(&op::HCI_DISCONNECT) {
                return Err("a socket's own SDU cost it the link");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_large_sdu_keeps_the_link);

    /// Each socket has its own SO_RCVBUF and SO_SNDBUF: one with small
    /// buffers keeps and queues less, and the one beside it on the link
    /// neither. Sizes set while a step has the core count after it, the last
    /// ones of each socket.
    fn smoke_pump_sockets_have_their_own_buffers() -> TestResult {
        run_fixture(|| {
            const LEN: usize = 1000;
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            encrypt_classic(&fake, SEC_HANDLE, 16);
            let _ = register_psm(0, 0x1001, false);
            for (ident, local, peer) in [(1, 0x0040, 0x0051), (2, 0x0041, 0x0052)] {
                peer_opens(&fake, ident, 0x1001, peer);
                if !peer_configure_bredr(&fake, SEC_HANDLE, local, peer, 1691) {
                    return Err("inbound channel Configure Request missing");
                }
            }
            let mut sizes = narf_filesystem::bluetooth::BtBuffers {
                snd: 4608,
                rcv: 2304,
            };
            let left = with_core(0, |_| {
                let first = narf_filesystem::bluetooth::BtBuffers {
                    rcv: 100_000,
                    ..sizes
                };
                set_buffers(0, SEC_HANDLE, 0x0040, 0, first);
                set_buffers(0, SEC_HANDLE, 0x0040, 0, sizes);
                find_slot_mut_quiet(&mut PUMPS.lock(), 0).map(|slot| slot.requests.len())
            });
            if left != Some(Some(1)) {
                return Err("sizes for one socket piled up");
            }
            for cid in [0x0040, 0x0041] {
                for _ in 0..5 {
                    let frame = BFrame::new(cid, alloc::vec![0x5A; LEN]);
                    fake.enqueue_acl(acl_packet(SEC_HANDLE, &frame));
                }
            }
            while pump_once(0).acl_received != 0 {}
            // A read takes one SDU, and the others go on counting.
            let queued = || {
                with_core(0, |core| {
                    let conn = core.connection(SEC_HANDLE)?;
                    match &conn.channels[conn.channel_pos(0x0041)?] {
                        Channel::BrEdr(BrEdrChannel {
                            service: ChannelService::Generic { rx },
                            ..
                        }) => Some(rx.bytes()),
                        _ => None,
                    }
                })
                .flatten()
            };
            if queued() != Some(5 * LEN)
                || read_channel(0, SEC_HANDLE, 0x0041).map(|v| v.len()) != Some(1)
                || queued() != Some(4 * LEN)
            {
                return Err("a read took more than its SDU");
            }
            let kept = |cid| drain_channel_rx(0, SEC_HANDLE, cid).map_or(0, |v| v.len());
            let each = LEN + TX_PACKET_OVERHEAD;
            if kept(0x0040) != sizes.rcv.div_ceil(each) || kept(0x0041) != 4 {
                return Err("SO_RCVBUF did not bound its own socket alone");
            }

            // The controller gives no buffer back from here on.
            let send = |cid| send_channel(0, SEC_HANDLE, cid, &[0x5A; LEN]);
            let writable = |cid| channel_ready(0, SEC_HANDLE, cid, 0).is_some_and(|r| r.writable);
            if !(0..32).any(|_| send(0x0040) == Err(BtSendError::Busy)) || writable(0x0040) {
                return Err("SO_SNDBUF did not bound its socket");
            }
            if !writable(0x0041) || send(0x0041) != Ok(LEN) {
                return Err("another socket's full buffer made this one wait");
            }
            sizes.snd = narf_filesystem::procfs::sys_net::wmem_default();
            set_buffers(0, SEC_HANDLE, 0x0040, 0, sizes);
            if !writable(0x0040) || send(0x0040) != Ok(LEN) {
                return Err("a larger SO_SNDBUF should take more at once");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_sockets_have_their_own_buffers);

    /// What a socket sends while its peer has stopped the DLC waits in its
    /// send buffer, and goes out in order once the peer lets it.
    fn smoke_pump_rfcomm_send_follows_the_peer() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            encrypt_classic(&fake, SEC_HANDLE, 16);
            let _ = listen_rfcomm(1, BT_SECURITY_LOW, 0);
            peer_opens(&fake, 1, l2cap::PSM_RFCOMM, 0x0051);
            if !peer_configure_bredr(&fake, SEC_HANDLE, 0x0040, 0x0051, 1691) {
                return Err("RFCOMM channel Configure Request missing");
            }
            let peer = |frame: crate::rfcomm::Frame| {
                let frame = BFrame::new(0x0040, frame.encode());
                fake.enqueue_acl(acl_packet(SEC_HANDLE, &frame));
                let _ = pump_once(0);
            };
            // The peer's MSC for DLCI 2, with or without FC.
            let msc = |signals| {
                crate::rfcomm::Frame::uih(0, true, alloc::vec![0xE3, 0x05, 0x0B, signals])
            };
            let send = |byte| send_rfcomm(0, SEC_HANDLE, 0x0040, 2, &[byte]);
            let writable = || channel_ready(0, SEC_HANDLE, 0x0040, 2).is_some_and(|r| r.writable);
            // The bytes that have gone out on the DLC.
            let sent = || {
                replenish(&fake, SEC_HANDLE);
                let frames = fake.sent_acl_frames();
                let ours = frames.iter().filter(|(_, f)| f.cid == 0x0051);
                ours.filter_map(|(_, f)| crate::rfcomm::Frame::decode(&f.payload).ok())
                    .filter(|(f, _)| f.dlci == 2 && f.frame_type == crate::rfcomm::FRAME_UIH)
                    .flat_map(|(f, _)| f.info)
                    .collect::<Vec<u8>>()
            };
            peer(crate::rfcomm::Frame::sabm(0, true));
            peer(crate::rfcomm::Frame::sabm(2, true));
            if send(1) != Ok(1) || sent() != [1] {
                return Err("an open DLC should send");
            }
            peer(msc(0x8F));
            if send(2) != Ok(1) || send(3) != Ok(1) || sent() != [1] || !writable() {
                return Err("sends should wait for a peer that stopped the DLC");
            }
            peer(msc(0x8D));
            if sent() != [1, 2, 3] || send(4) != Ok(1) || sent() != [1, 2, 3, 4] {
                return Err("sends did not go on with the peer");
            }
            // What waits fills the send buffer.
            peer(msc(0x8F));
            let taken = (0..200).take_while(|_| send(5) == Ok(1)).count();
            let each = TX_PACKET_OVERHEAD;
            if taken == 200
                || taken < narf_filesystem::bluetooth::RFCOMM_SOCKET_BUFFER / (2 * each)
                || send(5) != Err(BtSendError::Busy)
                || writable()
            {
                return Err("SO_SNDBUF did not bound what waits");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_rfcomm_send_follows_the_peer);

    /// A DLC that its peer closed and opened again waits for `accept` once
    /// the socket that had it has closed.
    fn smoke_pump_reopened_dlc_is_accepted() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            encrypt_classic(&fake, SEC_HANDLE, 16);
            let _ = listen_rfcomm(1, BT_SECURITY_LOW, 0);
            peer_opens(&fake, 1, l2cap::PSM_RFCOMM, 0x0051);
            let peer = |frame: crate::rfcomm::Frame| {
                let frame = BFrame::new(0x0040, frame.encode());
                fake.enqueue_acl(acl_packet(SEC_HANDLE, &frame));
                let _ = pump_once(0);
                replenish(&fake, SEC_HANDLE);
            };
            peer(crate::rfcomm::Frame::sabm(0, true));
            peer(crate::rfcomm::Frame::sabm(2, true));
            if take_pending_rfcomm(0, 1).map(|c| c.3) != Some(2) {
                return Err("the DLC was not accepted");
            }
            peer(crate::rfcomm::Frame::disc(2, true));
            let _ = close_rfcomm_dlc(0, SEC_HANDLE, 0x0040, 2);
            peer(crate::rfcomm::Frame::sabm(2, true));
            if take_pending_rfcomm(0, 1).map(|c| c.3) != Some(2) {
                return Err("a DLC that opened again was never accepted");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_reopened_dlc_is_accepted);

    /// A socket that closes while a step has the core closes its channel
    /// when that is over, and one whose link ended keeps the ID from the
    /// next link with that handle until it closes.
    fn smoke_pump_closed_sockets_give_channels_back() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            encrypt_classic(&fake, SEC_HANDLE, 16);
            let _ = register_psm(0, 0x1001, false);
            // The peer opens a channel, and `accept` takes it: our CID.
            let accept = |ident: u8, peer_cid: u16| {
                peer_opens(&fake, ident, 0x1001, peer_cid);
                let local = with_core(0, |core| {
                    let conn = core.connection(SEC_HANDLE)?;
                    let channel = conn.channels.iter().find(|c| c.peer_cid() == peer_cid)?;
                    Some(channel.local_cid())
                })
                .flatten()?;
                if !peer_configure_bredr(&fake, SEC_HANDLE, local, peer_cid, 672) {
                    return None;
                }
                replenish(&fake, SEC_HANDLE);
                take_pending_channel(0, 0x1001, false).map(|c| c.1)
            };
            let Some(first) = accept(1, 0x0051) else {
                return Err("the first channel was not accepted");
            };
            let _ = with_core(0, |_| disconnect_channel(0, SEC_HANDLE, first));
            let _ = pump_once(0);
            if drain_channel_rx(0, SEC_HANDLE, first).is_some() {
                return Err("a channel outlived its socket");
            }

            let Some(second) = accept(2, 0x0052) else {
                return Err("the second channel was not accepted");
            };
            let named = || with_core(0, |core| core.ended.clone());
            let [lo, hi] = SEC_HANDLE.to_le_bytes();
            fake.enqueue_event(Event {
                code: EventCode::DisconnectionComplete as u8,
                params: alloc::vec![0x00, lo, hi, 0x13],
            });
            fake.enqueue_event(classic_connection_complete(SEC_HANDLE, SEC_PEER));
            let _ = pump_once(0);
            if named() != Some(alloc::vec![(SEC_HANDLE, second, 0)]) {
                return Err("a socket's channel ended without a trace");
            }
            // Have the next link's IDs start where the socket's is.
            let ids = with_core(0, |core| {
                let conn_idx = core.connections.iter().position(|c| !c.le)?;
                (0..3)
                    .map(|_| core.alloc_cid(conn_idx))
                    .collect::<Option<Vec<u16>>>()
            });
            if ids.flatten().is_none_or(|ids| ids.contains(&second)) {
                return Err("the next link was given the ID of an open socket");
            }
            let _ = disconnect_channel(0, SEC_HANDLE, second);
            if named() != Some(Vec::new()) {
                return Err("a closed socket kept its ID");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_closed_sockets_give_channels_back
    );

    /// A peer may open as many of a socket's channels as its backlog takes.
    fn smoke_pump_socket_channels_have_no_count_limit() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            encrypt_classic(&fake, SEC_HANDLE, 16);
            let _ = register_psm(0, 0x1001, false);
            for ident in 1..=70u8 {
                peer_opens(&fake, ident, 0x1001, 0x0100 + u16::from(ident));
                if open_answers(&fake, ident) != [OPEN_OK] {
                    return Err("a channel within the backlog was refused");
                }
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_socket_channels_have_no_count_limit
    );

    /// A link does not run out of channel IDs: those of ended channels are
    /// used again, but never one that is open or that a socket still names.
    fn smoke_pump_channel_ids_are_used_again() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            central_bring_up(fake.clone())?;
            fake.enqueue_event(le_connection_complete(SMP888_HANDLE, SMP888_PEER6));
            let _ = pump_once(0);
            register_le_psm(0, 0x0080);
            let signal = |cmd: l2cap::SignallingCommand| {
                let mut payload = Vec::new();
                cmd.encode(&mut payload);
                let frame = BFrame::new(CID_LE_SIGNALLING, payload);
                fake.enqueue_acl(acl_packet(SMP888_HANDLE, &frame));
                let _ = pump_once(0);
                replenish(&fake, SMP888_HANDLE);
            };
            // Open a channel from the peer's CID, and tell which ID it got.
            let open = |peer_cid: u16| {
                signal(l2cap::build_le_credit_based_connection_request(
                    7, 0x0080, peer_cid, 1024, 256, 8,
                ));
                with_core(0, |core| {
                    let conn = core.connection(SMP888_HANDLE)?;
                    let channel = conn.channels.iter().find(|c| c.peer_cid() == peer_cid)?;
                    Some(channel.local_cid())
                })
                .flatten()
            };
            let close = |cid, peer_cid| {
                signal(l2cap::build_disconnection_request(8, cid, peer_cid));
            };
            let Some(held) = open(0x0041) else {
                return Err("the first channel did not open");
            };
            if take_pending_channel(0, 0x0080, true).map(|c| c.1) != Some(held) {
                return Err("the first channel was not claimed");
            }
            close(held, 0x0041);
            let Some(kept) = open(0x0042) else {
                return Err("the second channel did not open");
            };
            for _ in 0..100 {
                match open(0x0043) {
                    Some(cid) if cid != held && cid != kept => close(cid, 0x0043),
                    Some(_) => return Err("a channel ID in use was used again"),
                    None => return Err("the link ran out of channel IDs"),
                }
            }
            let _ = disconnect_channel(0, SMP888_HANDLE, held);
            for _ in 0..64 {
                match open(0x0043) {
                    Some(cid) if cid == held => return Ok(()),
                    Some(cid) => close(cid, 0x0043),
                    None => return Err("the link ran out of channel IDs"),
                }
            }
            Err("the ID of a closed socket was never used again")
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_channel_ids_are_used_again);

    /// A peer that connects to us while a connect of our own is in flight
    /// is a peripheral-role link, and not that connect's outcome.
    fn smoke_pump_inbound_link_during_connect() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            central_bring_up(fake.clone())?;
            let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
            if central_connect(0, crate::gap::PeerAddressType::Public, peer).is_err() {
                return Err("central_connect rejected from Idle");
            }
            fake.enqueue_event(le_connection_complete(SMP888_HANDLE, SMP888_PEER6));
            let _ = pump_once(0);
            if connection_count(0) != Some(1)
                || central_phase(0) != Some(crate::gap::CentralPhase::Connecting)
                || gatt_client_read(0, SMP888_HANDLE, 0x0003) != Err(GattClientError::NotCentral)
            {
                return Err("an inbound link was taken for the one being made");
            }
            fake.enqueue_event(le_connection_complete_central(0x0041, peer));
            let _ = pump_once(0);
            if connection_count(0) != Some(2)
                || central_phase(0) != Some(crate::gap::CentralPhase::Connected)
            {
                return Err("the own connect did not complete");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_inbound_link_during_connect);

    /// A refused authentication or encryption command fails the link it was
    /// sent for, and not one beside it at the same step or a later one with
    /// the same handle.
    fn smoke_pump_refused_command_fails_its_own_link() -> TestResult {
        const OTHER: u16 = 0x0042;
        let classic = run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            classic_link(&fake)?;
            let peer = [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5];
            let later = [0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5];
            let waits = |bd: [u8; 6]| {
                classic_pairings(0)
                    .unwrap_or_default()
                    .iter()
                    .any(|p| p.bd_addr == bd && p.auth_pending)
            };
            let pair = |bd| {
                if classic_pair(0, bd, 0x03) != Some(Ok(())) || !waits(bd) {
                    return Err("the link is not being authenticated");
                }
                Ok(())
            };
            let answer = |status| {
                fake.enqueue_event(cs(op::HCI_AUTHENTICATION_REQUESTED, status));
                let _ = pump_once(0);
            };
            fake.enqueue_event(classic_connection_complete(OTHER, peer));
            let _ = pump_once(0);
            pair(SEC_PEER)?;
            pair(peer)?;
            answer(0x00);
            answer(0x0C);
            if !waits(SEC_PEER) || waits(peer) {
                return Err("a refused authentication failed the wrong link");
            }

            pair(peer)?;
            let [lo, hi] = OTHER.to_le_bytes();
            fake.enqueue_event(Event {
                code: EventCode::DisconnectionComplete as u8,
                params: alloc::vec![0x00, lo, hi, 0x13],
            });
            fake.enqueue_event(classic_connection_complete(OTHER, later));
            let _ = pump_once(0);
            pair(later)?;
            answer(0x0C);
            if !waits(later) {
                return Err("a later link was failed for the one before it");
            }
            answer(0x0C);
            if waits(later) || !waits(SEC_PEER) {
                return Err("the later link's own refusal was lost");
            }

            // A command that a reset left without an answer takes nobody
            // else's.
            pair(later)?;
            let _ = with_core(0, |_| note_controller_reset(0));
            let last = [0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5];
            fake.enqueue_event(classic_connection_complete(OTHER + 1, last));
            let _ = pump_once(0);
            pair(last)?;
            answer(0x0C);
            if !waits(later) || waits(last) {
                return Err("a command from before a reset was answered");
            }
            Ok(())
        });
        if !matches!(classic, TestResult::Pass) {
            return classic;
        }
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            let first = gatt_client_bring_up_connected(fake.clone())?;
            let peer = [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5];
            fake.enqueue_event(le_connection_complete_central(OTHER, peer));
            let _ = pump_once(0);
            for handle in [first, OTHER] {
                let asked = with_core(0, |core| {
                    let conn_idx = core.connections.iter().position(|c| c.handle == handle)?;
                    core.bonds.store(Bond {
                        peer_addr: core.connections[conn_idx].peer_addr,
                        role: KeyRole::Both,
                        ltk: [0x5C; 16],
                        key_size: FULL_KEY_SIZE,
                        ediv: 0,
                        rand: [0; 8],
                        authenticated: false,
                        peer_irk: None,
                        peer_identity_addr: None,
                        peer_csrk: None,
                    });
                    Some(core.encrypt_from_bond(conn_idx))
                });
                if asked != Some(Some(true)) {
                    return Err("encryption was not asked for");
                }
            }
            fake.enqueue_event(cs(op::HCI_LE_START_ENCRYPTION, 0x00));
            fake.enqueue_event(cs(op::HCI_LE_START_ENCRYPTION, 0x0C));
            let _ = pump_once(0);
            let starting = |handle| {
                with_core(0, |core| {
                    core.connection(handle).is_some_and(|c| c.cipher.starting)
                }) == Some(true)
            };
            if !starting(first) || starting(OTHER) {
                return Err("a refused encryption failed the wrong link");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_refused_command_fails_its_own_link
    );

    /// A pairing whose key the controller will not encrypt with is over,
    /// and so is the open that waited for it.
    fn smoke_pump_refused_encryption_ends_the_pairing() -> TestResult {
        run_fixture(|| {
            test_entropy::install_stream(0x0123_4567_89AB_CDEF);
            let fake = Arc::new(ScriptedTransport::new());
            let handle = gatt_client_bring_up_connected(fake.clone())?;
            if smp_initiate_pairing(0, handle) != Some(Ok(())) {
                return Err("the pairing did not start");
            }
            // LE public in the socket domain.
            let peer = [0x01, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
            let open = || connect_secured(0, peer, 0x0080, true, false, BT_SECURITY_MEDIUM);
            if open() != BtConnectStatus::Pending {
                return Err("the open should wait for the pairing");
            }
            // As after the last DHKey Check: encryption has been asked for.
            let _ = with_core(0, |core| {
                if let Some(conn) = core.connection_mut(handle) {
                    if let Some(SmpSession::Initiator(i)) = conn.smp.as_mut() {
                        i.state = smp::PairingState::AuthComplete;
                    }
                    conn.cipher.starting = true;
                }
            });
            fake.enqueue_event(cs(op::HCI_LE_START_ENCRYPTION, 0x0C));
            let _ = pump_once(0);
            if open() != BtConnectStatus::Refused(l2cap::CONN_RESULT_REFUSED_SECURITY_BLOCK) {
                return Err("the open outlived the refused encryption");
            }
            if !dropped_for_security(&fake, handle) {
                return Err("a link that cannot be encrypted should be dropped");
            }
            if smp_initiate_pairing(0, handle) != Some(Ok(())) {
                return Err("the refused pairing is still in the way");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_refused_encryption_ends_the_pairing
    );

    /// Who may start an LE pairing: a peer that wants to bond needs a
    /// bondable controller, a stray PDU starts nothing, only the central
    /// may be asked for security, and a BR/EDR link has no SMP channel.
    fn smoke_pump_smp_pairing_policy() -> TestResult {
        run_fixture(|| {
            test_entropy::install_stream(0x0123_4567_89AB_CDEF);
            let fake = Arc::new(ScriptedTransport::new());
            smp888_bring_up_connect(&fake)?;
            set_bondable(false);
            let request = smp888_request_acl(SMP888_HANDLE, 0x06, 0x06);
            let out = smp888_step_acls(&fake, core::slice::from_ref(&request), SMP888_HANDLE);
            if out
                != [alloc::vec![
                    smp::SMP_PAIRING_FAILED,
                    smp::SMP_FAILED_PAIRING_NOT_SUPPORTED
                ]]
            {
                return Err("a bonding request was not refused while not bondable");
            }
            let stray = smp888_acl(SMP888_HANDLE, smp::SMP_PAIRING_CONFIRM, &[0; 16]);
            if !smp888_step_acls(&fake, &[stray], SMP888_HANDLE).is_empty() {
                return Err("a PDU with no pairing should be ignored");
            }
            let ask = smp888_acl(SMP888_HANDLE, smp::SMP_SECURITY_REQUEST, &[0x09]);
            if smp888_step_acls(&fake, &[ask], SMP888_HANDLE)
                != [alloc::vec![
                    smp::SMP_PAIRING_FAILED,
                    smp::SMP_FAILED_COMMAND_NOT_SUPPORTED
                ]]
            {
                return Err("a Security Request to the peripheral should be refused");
            }
            set_bondable(true);
            let out = smp888_step_acls(&fake, core::slice::from_ref(&request), SMP888_HANDLE);
            if out.len() != 1 || out[0][0] != smp::SMP_PAIRING_RESPONSE {
                return Err("a bondable controller should answer the Pairing Request");
            }

            fake.enqueue_event(classic_connection_complete(SEC_HANDLE, SEC_PEER));
            let _ = pump_once(0);
            let request = smp888_request_acl(SEC_HANDLE, 0x06, 0x06);
            if !smp888_step_acls(&fake, &[request], SEC_HANDLE).is_empty() {
                return Err("a BR/EDR link should not pair over the LE SMP channel");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_smp_pairing_policy);

    /// A peer's IRK, a private address made with it, and the identity the
    /// peer hands out with it (the sample of Vol 3 Part H Appendix D.7).
    const ID_IRK: [u8; 16] = [
        0x9B, 0x7D, 0x39, 0x0A, 0xA6, 0x10, 0x10, 0x34, 0x05, 0xAD, 0xC8, 0x57, 0xA3, 0x34, 0x02,
        0xEC,
    ];
    const ID_RPA: [u8; 6] = [0xAA, 0xFB, 0x0D, 0x94, 0x81, 0x70];
    const ID_PEER: [u8; 7] = [0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5];
    const ID_HANDLE: u16 = 0x0047;

    /// A link with `address` as its random address, this side being the
    /// Central or the Peripheral.
    fn random_connection(handle: u16, address: [u8; 6], role: u8) -> Event {
        let mut event = le_connection_complete(handle, address);
        event.params[4] = role;
        event.params[5] = 0x01;
        event
    }

    fn peer_of(handle: u16) -> Option<[u8; 7]> {
        connections(0)?
            .into_iter()
            .find(|c| c.handle == handle)
            .map(|c| c.peer_addr)
    }

    fn id_irk(identity: [u8; 7]) -> Irk {
        Irk {
            identity,
            key: ID_IRK,
            rpa: [0; 6],
        }
    }

    fn id_bond(peer_addr: [u8; 7], ltk: [u8; 16]) -> Bond {
        Bond {
            peer_addr,
            role: KeyRole::Both,
            ltk,
            key_size: FULL_KEY_SIZE,
            ediv: 0,
            rand: [0; 8],
            authenticated: false,
            peer_irk: None,
            peer_identity_addr: None,
            peer_csrk: None,
        }
    }

    /// The answer to the last command `opcode` started with `handle`.
    fn sent_ltk(fake: &ScriptedTransport, handle: u16) -> Option<Vec<u8>> {
        fake.sent_commands()
            .into_iter()
            .rfind(|c| c.opcode == op::HCI_LE_LTK_REQUEST_REPLY)
            .filter(|c| c.params[..2] == handle.to_le_bytes())
            .map(|c| c.params[2..].to_vec())
    }

    /// A peer whose IRK is held goes by its identity whatever private
    /// address it uses: on its link, for its key, when it is blocked, in
    /// discovery, and when it is to be connected to.
    fn smoke_pump_peer_goes_by_its_identity() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            central_bring_up(fake.clone())?;
            if !identity::add(0, id_irk(ID_PEER)) {
                return Err("the key was not kept");
            }
            let _ = store_bond(0, id_bond(ID_PEER, [0x5C; 16]));

            fake.enqueue_event(random_connection(ID_HANDLE, ID_RPA, 0x01));
            let _ = pump_once(0);
            if peer_of(ID_HANDLE) != Some(ID_PEER) {
                return Err("the link does not go by its peer's identity");
            }
            fake.enqueue_event(smp888_ltk_request_event(ID_HANDLE, 0, 0));
            let _ = pump_once(0);
            if sent_ltk(&fake, ID_HANDLE) != Some(alloc::vec![0x5C; 16]) {
                return Err("the key was not found under the identity");
            }
            // A blocked key is as good as none.
            identity::set_blocked(0, [(KeyKind::LongTerm as u8, [0x5C; 16])].into_iter());
            fake.enqueue_event(smp888_ltk_request_event(ID_HANDLE, 0, 0));
            let _ = pump_once(0);
            if fake.sent_opcodes().last() != Some(&op::HCI_LE_LTK_REQUEST_NEGATIVE_REPLY) {
                return Err("a blocked key was used");
            }
            fake.enqueue_event(Event {
                code: EventCode::DisconnectionComplete as u8,
                params: alloc::vec![0x00, 0x47, 0x00, 0x13],
            });
            let _ = pump_once(0);

            // An address that the controller has resolved comes with a type
            // that says so.
            let mut resolved =
                random_connection(ID_HANDLE, [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5], 1);
            resolved.params[5] = 0x03;
            fake.enqueue_event(resolved);
            let _ = pump_once(0);
            if peer_of(ID_HANDLE) != Some(ID_PEER) {
                return Err("a resolved address was not taken for the identity");
            }
            fake.enqueue_event(Event {
                code: EventCode::DisconnectionComplete as u8,
                params: alloc::vec![0x00, 0x47, 0x00, 0x13],
            });
            let _ = pump_once(0);

            // Connecting to the identity calls the address last seen.
            let mut address = [0u8; 6];
            address.copy_from_slice(&ID_PEER[1..]);
            if central_connect(0, crate::gap::PeerAddressType::Random, address).is_err() {
                return Err("the connect did not start");
            }
            let create = fake
                .sent_commands()
                .into_iter()
                .rfind(|c| c.opcode == op::HCI_LE_CREATE_CONNECTION);
            // Peer_Address_Type and Peer_Address follow the scan parameters
            // and the filter policy (§7.8.12).
            if create.is_none_or(|c| c.params[5] != 1 || c.params[6..12] != ID_RPA) {
                return Err("the peer was not called at its private address");
            }
            fake.enqueue_event(random_connection(ID_HANDLE, ID_RPA, 0x00));
            let _ = pump_once(0);
            if peer_of(ID_HANDLE) != Some(ID_PEER) {
                return Err("the new link does not go by its peer's identity");
            }

            // BLOCK_DEVICE names the identity; a private address is no way
            // round it.
            let mut block = ID_PEER[1..].to_vec();
            block.push(0x02);
            let _ = crate::mgmt::handle(&mgmt_frame(0x0026, 0, &block));
            let drops = || {
                fake.sent_opcodes()
                    .iter()
                    .filter(|o| **o == op::HCI_DISCONNECT)
                    .count()
            };
            let before = drops();
            fake.enqueue_event(random_connection(ID_HANDLE + 1, ID_RPA, 0x01));
            let _ = pump_once(0);
            if peer_of(ID_HANDLE + 1).is_some() || drops() != before + 1 {
                return Err("a blocked peer was let in under a private address");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_peer_goes_by_its_identity);

    /// Discovery reports a known peer under its identity, and others as
    /// they advertise.
    fn smoke_pump_discovery_reports_identities() -> TestResult {
        run_fixture(|| {
            let fake = Arc::new(ScriptedTransport::new());
            central_bring_up(fake.clone())?;
            let _ = identity::add(0, id_irk(ID_PEER));
            let other = [0xAB, 0xFB, 0x0D, 0x94, 0x81, 0x70];
            let _ = with_core(0, |core| {
                core.central.note_parameters_sent();
                core.central.note_scanning();
            });
            for address in [ID_RPA, other] {
                let mut params = alloc::vec![0x02, 0x01, 0x00, 0x01];
                params.extend_from_slice(&address);
                params.extend_from_slice(&[0x00, 0xC4]);
                fake.enqueue_event(Event {
                    code: EventCode::LeMeta as u8,
                    params,
                });
            }
            let _ = pump_once(0);
            let found: Vec<(u8, [u8; 6])> = with_core(0, |core| {
                core.central
                    .peers
                    .iter()
                    .map(|p| (p.address_type, p.address))
                    .collect()
            })
            .unwrap_or_default();
            let mut address = [0u8; 6];
            address.copy_from_slice(&ID_PEER[1..]);
            if found != [(1, address), (1, other)] {
                return Err("the peers were not reported under their identities");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_discovery_reports_identities);

    /// Bring a pairing that this side starts on `handle` to where the peer
    /// hands out its keys.
    fn pair_to_distribution(fake: &ScriptedTransport, handle: u16) -> Result<(), &'static str> {
        if smp_initiate_pairing(0, handle) != Some(Ok(())) {
            return Err("the pairing did not start");
        }
        let response = smp::PairingFeatureExchange {
            io_capability: smp::IoCapability::NoInputNoOutput as u8,
            oob_data_flag: 0,
            auth_req: smp::AUTH_BONDING | smp::AUTH_SC,
            max_encryption_key_size: 16,
            initiator_key_distribution: 0x06,
            responder_key_distribution: 0x06,
        }
        .encode(smp::SMP_PAIRING_RESPONSE);
        let acl = smp888_acl(handle, response.code, &response.payload);
        let _ = smp888_step_acls(fake, &[acl], handle);
        // As after the last DHKey Check.
        let ready = with_core(0, |core| {
            match core.connection_mut(handle).and_then(|c| c.smp.as_mut()) {
                Some(SmpSession::Initiator(i)) => {
                    i.state = smp::PairingState::AuthComplete;
                    true
                }
                _ => false,
            }
        });
        if ready != Some(true) {
            return Err("the pairing ended early");
        }
        smp888_replenish(fake, handle);
        fake.enqueue_event(smp888_encryption_change_event(handle, 0, 1));
        let _ = pump_once(0);
        Ok(())
    }

    /// The identity `peer` hands out, as SMP PDUs.
    fn identity_acls(handle: u16, irk: &[u8; 16], peer: &[u8; 7]) -> [Vec<u8>; 3] {
        [
            smp888_acl(handle, smp::SMP_IDENTITY_INFORMATION, irk),
            smp888_acl(handle, smp::SMP_IDENTITY_ADDRESS_INFORMATION, peer),
            smp888_acl(handle, smp::SMP_SIGNING_INFORMATION, &[0xD0; 16]),
        ]
    }

    /// A peer that pairs from a private address goes by the identity it
    /// names from then on. Nobody else can name it after that: its keys stay
    /// until userspace removes them, all at once.
    fn smoke_pump_pairing_gives_an_identity() -> TestResult {
        MGMT_CAPTURED.lock().clear();
        let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(mgmt_capture_sink);
        let result = run_fixture(|| {
            test_entropy::install_stream(0x0123_4567_89AB_CDEF);
            let fake = Arc::new(ScriptedTransport::new());
            central_bring_up(fake.clone())?;
            set_bondable(true);
            exchange_identities();
            let reported = |event: u16, body: &[u8]| {
                MGMT_CAPTURED.lock().iter().any(|e| {
                    e.len() > 6 && u16::from_le_bytes([e[0], e[1]]) == event && e[6..] == *body
                })
            };
            fake.enqueue_event(random_connection(ID_HANDLE, ID_RPA, 0x00));
            let _ = with_core(0, |core| {
                core.central.peers.push(crate::gap::DiscoveredPeer {
                    address_type: 0x01,
                    address: ID_RPA,
                    last_rssi: -40,
                    event_type: 0x00,
                    ad_data: alloc::vec![0x02, 0x01, 0x06],
                });
                core.central.note_connecting()
            });
            let _ = pump_once(0);
            // DEVICE_CONNECTED: this side connected, with what the peer
            // advertised.
            let mut connected = ID_RPA.to_vec();
            connected.extend_from_slice(&[0x02, 0x08, 0, 0, 0, 0x03, 0x00, 0x02, 0x01, 0x06]);
            if !reported(0x000b, &connected) {
                return Err("the link was not reported with the advertised data");
            }
            pair_to_distribution(&fake, ID_HANDLE)?;
            let acls = identity_acls(ID_HANDLE, &ID_IRK, &ID_PEER);
            let out = smp888_step_acls(&fake, &acls, ID_HANDLE);
            if peer_of(ID_HANDLE) != Some(ID_PEER) || has_bond(0, &ID_PEER) != Some(true) {
                return Err("the peer does not go by the identity it named");
            }
            let mut on_air = [1u8; 7];
            on_air[1..].copy_from_slice(&ID_RPA);
            if identity::resolve(0, &on_air) != ID_PEER || bond_count(0) != Some(1) {
                return Err("the peer's key was not kept");
            }
            // NEW_CSRK: to be kept, the identity address and its type, whose
            // key of an unauthenticated pairing it is, and the key.
            let csrk = |owner: u8, key: &[u8]| {
                let mut body = alloc::vec![1u8];
                body.extend_from_slice(&ID_PEER[1..]);
                body.extend_from_slice(&[0x02, owner]);
                body.extend_from_slice(key);
                reported(0x0019, &body)
            };
            let own = out
                .iter()
                .find(|pdu| pdu.first() == Some(&smp::SMP_SIGNING_INFORMATION));
            if !csrk(0x01, &[0xD0; 16]) || !own.is_some_and(|pdu| csrk(0x00, &pdu[1..])) {
                return Err("the signing keys were not reported");
            }

            // Another device under a private address claims to be that peer.
            let stranger = [0x01, 0x02, 0x03, 0x04, 0x05, 0x46];
            let handle = ID_HANDLE + 1;
            fake.enqueue_event(random_connection(handle, stranger, 0x00));
            let _ = with_core(0, |core| core.central.note_connecting());
            let _ = pump_once(0);
            pair_to_distribution(&fake, handle)?;
            let acls = identity_acls(handle, &[0x66; 16], &ID_PEER);
            let out = smp888_step_acls(&fake, &acls, handle);
            if out
                != [alloc::vec![
                    smp::SMP_PAIRING_FAILED,
                    smp::SMP_FAILED_KEY_REJECTED
                ]]
            {
                return Err("another peer's identity was taken");
            }
            if !reported(0x0011, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x46, 0x02, 0x05]) {
                return Err("the failed pairing was not reported");
            }
            let kept = identity::by_address(0, &ID_PEER).map(|irk| irk.key);
            if kept != Some(ID_IRK) || bond_count(0) != Some(1) {
                return Err("a pairing changed another peer's keys");
            }

            // A blocked IRK ends the pairing as well.
            identity::set_blocked(0, [(KeyKind::Identity as u8, [0x66; 16])].into_iter());
            pair_to_distribution(&fake, handle)?;
            let acls = identity_acls(handle, &[0x66; 16], &[0, 9, 9, 9, 9, 9, 9]);
            let out = smp888_step_acls(&fake, &acls[..1], handle);
            if out
                != [alloc::vec![
                    smp::SMP_PAIRING_FAILED,
                    smp::SMP_FAILED_INVALID_PARAMETERS
                ]]
            {
                return Err("a blocked key was taken from a peer");
            }

            // Unpairing takes everything, and only once.
            if unpair(0, &ID_PEER) != Some(true)
                || unpair(0, &ID_PEER) != Some(false)
                || bond_count(0) != Some(0)
                || identity::by_address(0, &ID_PEER).is_some()
            {
                return Err("unpairing left a key behind");
            }
            Ok(())
        });
        if let Some(prev) = previous {
            narf_filesystem::bluetooth::install_mgmt_event_sink(prev);
        }
        result
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_pairing_gives_an_identity);

    /// Of two peers that name one identity at the same time, the first to end
    /// its pairing has it. The other's ends without a key.
    fn smoke_pump_an_identity_is_given_once() -> TestResult {
        run_fixture(|| {
            test_entropy::install_stream(0x0123_4567_89AB_CDEF);
            let fake = Arc::new(ScriptedTransport::new());
            central_bring_up(fake.clone())?;
            set_bondable(true);
            exchange_identities();
            let late = ID_HANDLE + 1;
            for (handle, address) in [(ID_HANDLE, ID_RPA), (late, [1, 2, 3, 4, 5, 0x46])] {
                fake.enqueue_event(random_connection(handle, address, 0x00));
                let _ = with_core(0, |core| core.central.note_connecting());
                let _ = pump_once(0);
                pair_to_distribution(&fake, handle)?;
            }
            // The late one names the identity first, and still owes a key.
            let [irk, address, csrk] = identity_acls(late, &[0x66; 16], &ID_PEER);
            if !smp888_step_acls(&fake, &[irk, address], late).is_empty() {
                return Err("a pairing did not wait for the peer's last key");
            }
            let acls = identity_acls(ID_HANDLE, &ID_IRK, &ID_PEER);
            let _ = smp888_step_acls(&fake, &acls, ID_HANDLE);
            if peer_of(ID_HANDLE) != Some(ID_PEER) {
                return Err("the peer does not go by the identity it named");
            }
            smp888_replenish(&fake, ID_HANDLE);
            let out = smp888_step_acls(&fake, &[csrk], late);
            if out
                != [alloc::vec![
                    smp::SMP_PAIRING_FAILED,
                    smp::SMP_FAILED_KEY_REJECTED
                ]]
            {
                return Err("an identity was given twice");
            }
            let kept = identity::by_address(0, &ID_PEER).map(|irk| irk.key);
            if kept != Some(ID_IRK) || bond_count(0) != Some(1) || peer_of(late) == Some(ID_PEER) {
                return Err("a pairing changed another peer's keys");
            }
            Ok(())
        })
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_an_identity_is_given_once);

    /// With privacy, scans and connects go out under one resolvable private
    /// address, which pairings are computed over, and take a new one when it
    /// has run out. A controller that makes its own says which it used.
    fn smoke_pump_goes_out_under_a_private_address() -> TestResult {
        run_fixture(|| {
            test_entropy::install_stream(0x0123_4567_89AB_CDEF);
            let fake = Arc::new(ScriptedTransport::new());
            central_bring_up(fake.clone())?;
            exchange_identities();
            let programmed = || -> Vec<[u8; 6]> {
                fake.sent_commands()
                    .into_iter()
                    .filter(|c| c.opcode == op::HCI_LE_SET_RANDOM_ADDRESS)
                    .filter_map(|c| c.params.first_chunk::<6>().copied())
                    .collect()
            };
            let last = |opcode: u16| {
                fake.sent_commands()
                    .into_iter()
                    .rfind(|c| c.opcode == opcode)
                    .map(|c| c.params)
                    .unwrap_or_default()
            };
            if central_start_scan(0, gap::ScanParameters::default()).is_err() {
                return Err("the scan did not start");
            }
            let addresses = programmed();
            let [first] = addresses[..] else {
                return Err("the scan has no address of its own");
            };
            // Own_Address_Type (§7.8.10) random.
            if !identity::irk_matches(&[0x5E; 16], &first)
                || last(op::HCI_LE_SET_SCAN_PARAMETERS).get(5) != Some(&1)
            {
                return Err("the scan does not go out under a private address");
            }
            // The scan does not come about; a connect uses the same address.
            fake.enqueue_event(cc(op::HCI_LE_SET_SCAN_PARAMETERS, &[0x0C]));
            let _ = pump_once(0);
            let mut peer = [0u8; 6];
            peer.copy_from_slice(&ID_PEER[1..]);
            let connect = || central_connect(0, crate::gap::PeerAddressType::Random, peer).is_ok();
            // Own_Address_Type (§7.8.12) random.
            if !connect()
                || programmed().len() != 1
                || last(op::HCI_LE_CREATE_CONNECTION).get(12) != Some(&1)
            {
                return Err("the connect does not go out under the same address");
            }
            fake.enqueue_event(random_connection(ID_HANDLE, peer, 0x00));
            let _ = pump_once(0);
            let own = |handle| {
                with_core(0, |core| core.connection(handle).map(|c| c.own_on_air)).flatten()
            };
            if own(ID_HANDLE) != Some(le_address(1, &first)) {
                return Err("the link does not know this side's address");
            }

            identity::expire_own_rpa(0);
            if !connect() {
                return Err("the second connect did not start");
            }
            let addresses = programmed();
            let [_, second] = addresses[..] else {
                return Err("the address outlived its time");
            };
            if second == first || !identity::irk_matches(&[0x5E; 16], &second) {
                return Err("the new address is no other one");
            }
            // LE Enhanced Connection Complete with Local_Resolvable_Private_
            // Address (§7.7.65.10).
            let mut params = alloc::vec![0x0A, 0x00, 0x48, 0x00, 0x00, 0x01];
            params.extend_from_slice(&[0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5]);
            params.extend_from_slice(&[1, 2, 3, 4, 5, 0x46]);
            params.extend_from_slice(&[0; 6]);
            params.extend_from_slice(&[0x28, 0, 0, 0, 0xF4, 0x01, 0]);
            fake.enqueue_event(Event {
                code: EventCode::LeMeta as u8,
                params,
            });
            let _ = pump_once(0);
            if own(0x0048) != Some([1, 1, 2, 3, 4, 5, 0x46]) {
                return Err("the controller's own address was not taken");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "bluetooth/pump",
        smoke_pump_goes_out_under_a_private_address
    );

    /// A full bond store refuses a new peer's pairing and takes a bonded
    /// one's. A legacy key serves one side of the link, next to the key for
    /// the other.
    fn smoke_bond_store_keeps_what_it_has() -> TestResult {
        let peer = |n: usize| {
            let mut addr = [0u8; 7];
            addr[1..3].copy_from_slice(&(n as u16).to_le_bytes());
            addr
        };
        let mut store = BondStore::new();
        let half = |role, ltk| Bond {
            role,
            ..id_bond(peer(0), ltk)
        };
        let _ = store.store(half(KeyRole::Central, [1; 16]));
        let _ = store.store(half(KeyRole::Peripheral, [2; 16]));
        let ltk = |store: &BondStore, role| store.lookup(&peer(0), role).map(|b| b.ltk);
        if store.len() != 2
            || ltk(&store, KeyRole::Central) != Some([1; 16])
            || ltk(&store, KeyRole::Peripheral) != Some([2; 16])
        {
            return TestResult::Fail("a legacy key took the place of the other side's");
        }
        let _ = store.store(half(KeyRole::Both, [3; 16]));
        if store.len() != 1 || ltk(&store, KeyRole::Central) != Some([3; 16]) {
            return TestResult::Fail("a new key did not replace both old ones");
        }
        let full =
            (0..crate::bond_store::MAX_BONDS).all(|n| store.store(id_bond(peer(n), [n as u8; 16])));
        let one_more = peer(crate::bond_store::MAX_BONDS);
        if !full
            || store.has_room_for(&one_more)
            || store.store(id_bond(one_more, [9; 16]))
            || !store.has_room_for(&peer(7))
            || !store.store(id_bond(peer(7), [9; 16]))
            || store.len() != crate::bond_store::MAX_BONDS
        {
            return TestResult::Fail("a full store did not keep what it has");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_bond_store_keeps_what_it_has);

    /// The discovery tables forget the peer known longest rather than
    /// grow with every address that advertises.
    fn smoke_pump_discovery_tables_are_bounded() -> TestResult {
        let mut central = gap::Central::new();
        let mut last = [0u8; 6];
        for i in 0..2000u16 {
            last[..2].copy_from_slice(&i.to_le_bytes());
            central.report_advertisement(1, last, 0, &[], -40);
        }
        if central.peers.len() >= 2000 || central.peers.last().map(|p| p.address) != Some(last) {
            return TestResult::Fail(
                "the table should keep a bounded number, the newest among them",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/pump", smoke_pump_discovery_tables_are_bounded);
}
