// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! HCI transport abstraction.
//!
//! Vol 4 Part B (USB Transport Layer) and Vol 4 Part A (UART
//! Transport Layer) define the same packet shape over different
//! physical pipes. We hide that behind a trait so the controller
//! state machine doesn't care which is in use.
//!
//! USB transport mapping per Vol 4 Part B §2.1:
//!
//! | Endpoint               | Direction | Packet type        |
//! | ---------------------- | --------- | ------------------ |
//! | EP0 (Control)          | OUT       | HCI Command        |
//! | EP1 (Interrupt IN)     | IN        | HCI Event          |
//! | EP2 (Bulk IN/OUT)      | IN/OUT    | ACL Data           |
//! | EP1 (Isoch IN/OUT)     | IN/OUT    | Synchronous Data   |
//!
//! USB-IF class identifier per "USB Class Definitions for Wireless
//! Controllers" v1.0: class 0xE0, subclass 0x01, protocol 0x01.
//!
//! Stage 2: `HciTransport` gains optional `send_sco` / `recv_sco`
//! (and `send_iso` / `recv_iso` for LE Audio) whose defaults fail
//! closed with [`TransportError::Unsupported`] — a transport that
//! cannot carry synchronous/isochronous data must say so, never
//! silently drop it (issue #3748). Linux reference:
//! `drivers/bluetooth/btusb.c` —
//! `btusb_send_frame` dispatches on packet-type indicator byte to
//! select control/bulk/isoch endpoint.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Debug;

use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::hci::{Command, Event};

/// USB Wireless-Controller class triple per §USB-IF Class Defs.
pub const USB_CLASS_WIRELESS: u8 = 0xE0;
pub const USB_SUBCLASS_RF: u8 = 0x01;
pub const USB_PROTOCOL_BLUETOOTH: u8 = 0x01;

/// Errors a transport may surface to the controller.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// Underlying I/O timed out (e.g. EP1 IN bulk did not complete).
    Timeout,
    /// USB stall on the control / event endpoint — controller is
    /// gone.
    EndpointStalled,
    /// Transport is registered but its host (USB hub) was unplugged.
    Detached,
    /// Controller is parked for a power reason (mgmt power-off or
    /// system suspend, issue #820) — transfers are refused, not
    /// retried. A USB-autosuspend park does not surface here: the
    /// transport resumes the port on TX demand instead.
    Suspended,
    /// Generic catch-all for non-fatal transport errors that should
    /// trigger a retry.
    Transient,
    /// The transport cannot carry this packet — e.g. SCO over a USB
    /// controller that offers no isochronous endpoints, a SCO packet
    /// larger than the selected isoch alternate's budget, or an
    /// alternate-setting switch the device's endpoint layout does
    /// not support. Fail-closed: callers must not fall back to
    /// another endpoint (in particular, never to bulk-OUT).
    Unsupported,
}

// ── Byte port ───────────────────────────────────────────────────────

/// A byte-at-a-time serial port backing a UART HCI transport (H4 /
/// H5). The UART HCI transports share this shape instead of each
/// inventing a port binding: a UART HCI transport holds an
/// `Arc<dyn BytePort>` and frames bytes over it.
///
/// The serial registry (`narf_drivers_serial::registry`) publishes
/// descriptors only — base, stride, clock, IRQ, name, baud, kind,
/// mapped VA — so a byte port is built by rebuilding the UART handle
/// from the descriptor, the same shape `filesystem::console_tty` uses
/// for probed-UART ttys (`Uart8250::new` / `new_mmio` + polled
/// `write_byte` / `read_byte`). [`crate::h5_transport::Uart8250BytePort`]
/// is the 8250 implementation and [`crate::h5_transport::Pl011BytePort`]
/// the PL011 one; fixtures substitute a scripted peer behind this trait.
pub trait BytePort: Send + Sync + Debug {
    /// Write bytes to the port. May block briefly on the UART's
    /// transmit-holding-empty bit (the 8250 implementation spins on
    /// THRE, like the console tty's polled backend); it never waits
    /// for the peer.
    fn write_bytes(&self, bytes: &[u8]);

    /// Read one received byte, if one is available. Returns `None`
    /// when dry — never blocks. Callers poll this from their drive
    /// step; there is no IRQ wake behind a polled port.
    fn read_byte(&self) -> Option<u8>;

    /// Stable port name for diagnostics (e.g. the registry entry's
    /// name, "COM2").
    fn name(&self) -> &'static str;
}

/// HCI transport interface. One instance per Bluetooth controller.
///
/// Stage 2 extends the trait with optional `send_sco` / `recv_sco`
/// so the SCO audio channel can be pumped independently of the ACL
/// data plane, and `send_iso` / `recv_iso` for the LE Audio ISO
/// channel (HCI packet type 0x05, Vol 4 Part E §5.4.5). The
/// defaults fail closed with [`TransportError::Unsupported`]:
/// reporting success for a packet that went nowhere would make
/// HFP/LE-Audio callers believe audio is flowing (issue #3748).
pub trait HciTransport: Send + Sync + Debug {
    /// Submit a Command packet (the 0x01 indicator is added by the
    /// transport when needed; on USB the indicator is implicit in the
    /// EP0 control transfer's `bRequest`).
    fn send_command(&self, cmd: &Command) -> Result<(), TransportError>;

    /// Pull the next Event packet. Should park (yield / await IRQ)
    /// when no event is pending. Returns `None` on a clean shutdown.
    fn recv_event(&self) -> Result<Option<Event>, TransportError>;

    /// Submit an ACL data packet.
    fn send_acl(&self, data: &[u8]) -> Result<(), TransportError>;

    /// Pull pending ACL data. Returns `None` when no data is ready.
    fn recv_acl(&self) -> Result<Option<Vec<u8>>, TransportError>;

    /// Submit a Synchronous Data (SCO/eSCO) packet.
    /// Default: [`TransportError::Unsupported`] (fail closed).
    fn send_sco(&self, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::Unsupported)
    }

    /// Pull pending Synchronous Data. Returns `None` when no data
    /// is ready. Default: [`TransportError::Unsupported`], so a
    /// caller polling a SCO-less transport learns that instead of
    /// waiting forever on an always-empty queue.
    fn recv_sco(&self) -> Result<Option<Vec<u8>>, TransportError> {
        Err(TransportError::Unsupported)
    }

    /// Submit an ISO Data packet (LE Audio, HCI packet type 0x05).
    /// Default: [`TransportError::Unsupported`] until a transport
    /// wires an ISO channel (btusb isoch alt settings / H4 framing;
    /// issue #1316).
    fn send_iso(&self, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::Unsupported)
    }

    /// Pull pending ISO Data. Default:
    /// [`TransportError::Unsupported`], as [`Self::recv_sco`].
    fn recv_iso(&self) -> Result<Option<Vec<u8>>, TransportError> {
        Err(TransportError::Unsupported)
    }

    /// Have `waker` woken whenever inbound data may be pending: the event,
    /// ACL and SCO pipes' completions (Linux `btusb_intr_complete` /
    /// `btusb_bulk_complete` resubmitting their URBs and handing the
    /// packet up). The registration stays until [`Self::clear_rx_waker`].
    /// Returns `false` when the transport cannot signal that, and the pump
    /// then samples it on a timer. Default: unsupported.
    fn register_rx_waker(&self, _waker: &core::task::Waker) -> bool {
        false
    }

    /// Drop the waker [`Self::register_rx_waker`] installed.
    fn clear_rx_waker(&self) {}

    /// Stable transport name for diagnostics ("usb", "uart-115200",
    /// "vhci-test").
    fn name(&self) -> &'static str;
}

// ── Registry ────────────────────────────────────────────────────────

static TRANSPORTS: SharedRegistryLock<Vec<Arc<dyn HciTransport>>> =
    SharedRegistryLock::new(Vec::new());

/// Register an HCI transport. Multiple controllers (USB Bluetooth
/// dongle + onboard) coexist as separate registry entries. The pump, the
/// HCI sockets and the management commands all call through `t`, so it has
/// to be shared memory.
pub fn register(t: Arc<dyn HciTransport>) {
    narf_memory::debug_assert_shared(&*t);
    TRANSPORTS.lock().push(t);
}

/// Unregister an HCI transport by pointer identity — the detach half
/// of [`register`]. Returns `true` when an entry was removed.
/// Without this a detached transport would survive in the registry
/// and a later [`crate::controller::bring_up_all`] pass could
/// re-bring-up a controller whose device is gone.
pub fn unregister(t: &Arc<dyn HciTransport>) -> bool {
    let mut transports = TRANSPORTS.lock();
    let Some(pos) = transports.iter().position(|x| Arc::ptr_eq(x, t)) else {
        return false;
    };
    transports.remove(pos);
    true
}

/// Snapshot every registered transport.
pub fn transports() -> Vec<Arc<dyn HciTransport>> {
    TRANSPORTS.lock().clone()
}

/// Number of registered transports.
pub fn transport_count() -> usize {
    TRANSPORTS.lock().len()
}

/// Test helper: drain the registry.
#[doc(hidden)]
pub fn __test_reset() {
    TRANSPORTS.lock().clear();
}

// ── Test transport ──────────────────────────────────────────────────

/// In-memory loopback transport. The bring-up smoke uses this to
/// exercise the controller state machine without a real USB stack.
/// Pre-canned events get queued; the controller pulls them via
/// `recv_event` after sending each command.
#[derive(Debug)]
pub struct LoopbackTransport {
    inbox: IrqSafeSpinLock<Vec<Event>>,
    sent: IrqSafeSpinLock<Vec<Command>>,
    sent_sco: IrqSafeSpinLock<Vec<Vec<u8>>>,
    sent_iso: IrqSafeSpinLock<Vec<Vec<u8>>>,
    name: &'static str,
}

impl LoopbackTransport {
    pub fn new(name: &'static str) -> Self {
        Self {
            inbox: IrqSafeSpinLock::new(Vec::new()),
            sent: IrqSafeSpinLock::new(Vec::new()),
            sent_sco: IrqSafeSpinLock::new(Vec::new()),
            sent_iso: IrqSafeSpinLock::new(Vec::new()),
            name,
        }
    }

    /// Push an event onto the inbox so a future `recv_event` returns it.
    pub fn enqueue_event(&self, e: Event) {
        self.inbox.lock().push(e);
    }

    /// Snapshot every command the controller has sent.
    pub fn sent_commands(&self) -> Vec<Command> {
        self.sent.lock().clone()
    }

    /// Snapshot every SCO packet submitted via `send_sco`.
    pub fn sent_sco(&self) -> Vec<Vec<u8>> {
        self.sent_sco.lock().clone()
    }

    /// Snapshot every ISO packet submitted via `send_iso`.
    pub fn sent_iso(&self) -> Vec<Vec<u8>> {
        self.sent_iso.lock().clone()
    }
}

impl HciTransport for LoopbackTransport {
    fn send_command(&self, cmd: &Command) -> Result<(), TransportError> {
        self.sent.lock().push(cmd.clone());
        Ok(())
    }

    fn recv_event(&self) -> Result<Option<Event>, TransportError> {
        let mut inbox = self.inbox.lock();
        if inbox.is_empty() {
            return Ok(None);
        }
        Ok(Some(inbox.remove(0)))
    }

    fn send_acl(&self, _data: &[u8]) -> Result<(), TransportError> {
        Ok(())
    }

    fn recv_acl(&self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }

    // The loopback explicitly accepts and records SCO/ISO so
    // fixtures prove forwarding; the trait defaults refuse.
    fn send_sco(&self, data: &[u8]) -> Result<(), TransportError> {
        self.sent_sco.lock().push(data.to_vec());
        Ok(())
    }

    fn recv_sco(&self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }

    fn send_iso(&self, data: &[u8]) -> Result<(), TransportError> {
        self.sent_iso.lock().push(data.to_vec());
        Ok(())
    }

    fn recv_iso(&self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }

    fn name(&self) -> &'static str {
        self.name
    }
}
