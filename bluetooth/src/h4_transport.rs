// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! H4 UART transport — `HciTransport` over a serial byte port.
//!
//! Reference: **Bluetooth Core Specification 5.3, Vol 4 Part A
//! "UART Transport Layer"** (Bluetooth SIG, public).
//!   <https://www.bluetooth.com/specifications/specs/core-specification/>
//!
//! H4 is the single-stream UART transport: every HCI packet is
//! prefixed by a one-byte packet-type indicator (Vol 4 Part A §2:
//! `0x01` Command, `0x02` ACL Data, `0x03` Synchronous Data, `0x04`
//! Event, `0x05` ISO Data) and shares the wire body of the USB
//! transport (Vol 4 Part E §5.4). The framing codec lives in
//! [`crate::h4`]; this module is the binding that turns a UART byte
//! stream into an [`HciTransport`].
//!
//! No GPL Linux source consulted.
//!
//! ## Binding
//!
//! The transport talks to the serial layer through the
//! [`H4BytePort`] trait — `write_byte` / `read_byte` — which mirrors
//! the two byte methods [`Uart8250`] already exposes, and is
//! implemented for it here. `H4Transport` holds a `&'static dyn
//! H4BytePort`, the same `&'static` handle shape the console/TTY
//! layer builds from a serial-registry entry
//! (`filesystem::console_tty` rebuilds its `&'static Uart8250` the
//! same way).
//!
//! [`bind_uart`] is the boot-time entry point: it looks a port up
//! by name in the `narf-drivers-serial` registry, programs it to
//! the requested baud, and registers the transport, so the existing
//! Stage::Late `bluetooth-bringup` initcall picks it up through
//! `controller::bring_up_all` — no new initcall, no pump change.
//! Auto-discovery (#1556): with no `bt-h4=` opt-in, a Devicetree
//! `bluetooth` child node under a serial parent names the UART
//! ([`bind_discovered_dt`]); there is never a blind bind, which
//! would emit HCI Reset bytes on an arbitrary COM port and stall
//! bring-up on the 5.5 s command-complete timeout. The bind
//! dispatches on the registry entry's UART family ([`bind_port_for`]):
//! PL011 entries get a PL011 byte port programmed to the
//! discovered baud, never an 8250 rebuild. Binding the console
//! port (`COM1`, the early console) is refused.
//!
//! ## Receive path
//!
//! H4 carries every packet type on one RX byte stream, while
//! `HciTransport` asks for them through separate `recv_event` /
//! `recv_acl` / `recv_sco` / `recv_iso` calls. `pump_rx` drains the UART FIFO
//! into the [`h4::Decoder`] and sorts completed frames into
//! per-type queues, so a call for one type never loses a frame of
//! another type. Inbound Command frames (a host never expects them)
//! are dropped. A malformed indicator increments
//! `frame_errors` and the decoder resynchronises on the next byte.
//!
//! `recv_*` are non-blocking, like the USB transport's: they return
//! `Ok(None)` when no frame of the requested type is queued. The
//! pump and `Controller::bring_up`'s `wait_for_event` poll on that
//! contract.
//!
//! ## Scope
//!
//! H4 only. H5 (Vol 4 Part D) does not fall out of this binding:
//! its codec is wire-format only and the retransmission / link
//! establishment state machine (SYNC / CONFIG / RST, sliding
//! window) is still missing — see `h5.rs` scope note. That is a
//! follow-up issue, not part of this transport.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_drivers_serial::pl011::Pl011;
use narf_drivers_serial::registry::{self, UartFamily, UartInfo};
use narf_drivers_serial::uart_8250::{Uart8250, UartBase};
use narf_lib::sync::IrqSafeSpinLock;

use crate::h4::{self, Decoder, H4Frame};
use crate::hci::{Command, Event, PacketType, ScoData};
use crate::transport::{HciTransport, TransportError};

/// Default H4 baud: 115200, the rate the serial layer already
/// programs probed legacy UARTs to, and the power-on rate of most
/// UART-attached controllers.
pub const DEFAULT_H4_BAUD: u32 = 115_200;

/// Largest H4 frame body the decoder accepts. An ACL body tops out
/// at the controller's buffer size (typically 1021 bytes); 4096
/// leaves headroom for ISO-sized loads while bounding a runaway
/// controller's RAM grab.
pub const MAX_H4_FRAME_BYTES: usize = 4096;

/// Bytes drained from the UART FIFO per `recv_*` call. Bounds one
/// pump step against a flooding controller; the pump re-polls on
/// its next step.
const MAX_RX_BYTES_PER_CALL: usize = 1024;

/// A serial byte port: the two operations an H4 transport needs.
///
/// Mirrors [`Uart8250::write_byte`] / [`Uart8250::read_byte`]
/// exactly — no new UART API is invented here. A fake port
/// implementing this trait is what the fixtures drive.
pub trait H4BytePort: Send + Sync + core::fmt::Debug {
    /// Write one byte, blocking until the transmitter accepts it
    /// (the 8250 spins on THRE, as the console does).
    fn write_byte(&self, b: u8);
    /// Read one received byte if available, else `None` (polled;
    /// never blocks).
    fn read_byte(&self) -> Option<u8>;
}

impl H4BytePort for Pl011 {
    fn write_byte(&self, b: u8) {
        Pl011::write_byte(self, b);
    }

    fn read_byte(&self) -> Option<u8> {
        Pl011::read_byte(self)
    }
}

impl H4BytePort for Uart8250 {
    fn write_byte(&self, b: u8) {
        Uart8250::write_byte(self, b);
    }

    fn read_byte(&self) -> Option<u8> {
        Uart8250::read_byte(self)
    }
}

/// H4 transport: an [`HciTransport`] over a [`H4BytePort`].
#[derive(Debug)]
pub struct H4Transport {
    port: &'static dyn H4BytePort,
    decoder: IrqSafeSpinLock<Decoder>,
    events: IrqSafeSpinLock<VecDeque<Event>>,
    acl: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
    sco: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
    iso: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
    frame_errors: AtomicU64,
    name: &'static str,
}

impl H4Transport {
    /// Build a transport over `port`. `name` is the diagnostic
    /// name `HciTransport::name` returns — for a bound UART this is
    /// the registry port name (e.g. `"COM2"`).
    pub fn new(port: &'static dyn H4BytePort, name: &'static str) -> Self {
        Self {
            port,
            decoder: IrqSafeSpinLock::new(Decoder::new(MAX_H4_FRAME_BYTES)),
            events: IrqSafeSpinLock::new(VecDeque::new()),
            acl: IrqSafeSpinLock::new(VecDeque::new()),
            sco: IrqSafeSpinLock::new(VecDeque::new()),
            iso: IrqSafeSpinLock::new(VecDeque::new()),
            frame_errors: AtomicU64::new(0),
            name,
        }
    }

    /// Frames rejected by the H4 decoder since construction (bad
    /// indicator or over-budget body). Monotonic; a rising count
    /// with no events means the peer is speaking another protocol
    /// (or the wrong baud).
    pub fn frame_errors(&self) -> u64 {
        self.frame_errors.load(Ordering::Relaxed)
    }

    /// Drain the UART FIFO into the decoder and sort completed
    /// frames into the per-type queues. Non-blocking: returns when
    /// the FIFO is empty or the per-call byte budget is spent.
    fn pump_rx(&self) {
        let mut events = Vec::new();
        let mut acl = Vec::new();
        let mut sco = Vec::new();
        let mut errors = 0u64;
        {
            let mut decoder = self.decoder.lock();
            let mut budget = MAX_RX_BYTES_PER_CALL;
            while budget > 0 {
                let Some(b) = self.port.read_byte() else {
                    break;
                };
                budget -= 1;
                match decoder.feed(b) {
                    Ok(Some(H4Frame::Event(e))) => events.push(e),
                    Ok(Some(H4Frame::AclData(a))) => acl.push(a.encode()),
                    Ok(Some(H4Frame::SyncData {
                        handle,
                        pb_flag,
                        data,
                    })) => sco.push(
                        ScoData {
                            handle,
                            packet_status: pb_flag,
                            data,
                        }
                        .encode(),
                    ),
                    Ok(Some(H4Frame::IsoData {
                        handle,
                        pb_flag,
                        ts_present,
                        data,
                    })) => {
                        let body = crate::hci::IsoData {
                            handle,
                            pb_flag,
                            ts_flag: ts_present,
                            data,
                        }
                        .encode();
                        let mut queue = self.iso.lock();
                        if queue.len() >= 64 {
                            queue.pop_front();
                        }
                        queue.push_back(body);
                    }
                    // Inbound Command: a host never expects one.
                    Ok(Some(_)) => {}
                    Ok(None) => {}
                    // `feed` resets the decoder on error, so the
                    // next byte is treated as a fresh indicator.
                    Err(_) => errors += 1,
                }
            }
        }
        if !events.is_empty() {
            self.events.lock().extend(events);
        }
        if !acl.is_empty() {
            self.acl.lock().extend(acl);
        }
        if !sco.is_empty() {
            self.sco.lock().extend(sco);
        }
        if errors > 0 {
            self.frame_errors.fetch_add(errors, Ordering::Relaxed);
        }
    }

    fn write_frame(&self, indicator: PacketType, body: &[u8]) {
        self.port.write_byte(indicator as u8);
        for &b in body {
            self.port.write_byte(b);
        }
    }
}

impl HciTransport for H4Transport {
    fn send_command(&self, cmd: &Command) -> Result<(), TransportError> {
        // `h4::encode_command` is indicator + body; write it out
        // byte by byte (the port blocks on THRE per byte).
        for b in h4::encode_command(cmd) {
            self.port.write_byte(b);
        }
        Ok(())
    }

    fn recv_event(&self) -> Result<Option<Event>, TransportError> {
        self.pump_rx();
        Ok(self.events.lock().pop_front())
    }

    fn send_acl(&self, data: &[u8]) -> Result<(), TransportError> {
        // `data` is already the ACL body (handle+flags, length,
        // payload) as the pump hands it out; H4 only adds the 0x02
        // indicator (Vol 4 Part A §2).
        self.write_frame(PacketType::AclData, data);
        Ok(())
    }

    fn recv_acl(&self) -> Result<Option<Vec<u8>>, TransportError> {
        self.pump_rx();
        Ok(self.acl.lock().pop_front())
    }

    fn send_sco(&self, data: &[u8]) -> Result<(), TransportError> {
        // Same shape as ACL: 0x03 indicator + SCO body (Vol 4
        // Part A §2, Vol 4 Part E §5.4.3).
        self.write_frame(PacketType::SyncData, data);
        Ok(())
    }

    fn recv_sco(&self) -> Result<Option<Vec<u8>>, TransportError> {
        self.pump_rx();
        Ok(self.sco.lock().pop_front())
    }

    fn send_iso(&self, data: &[u8]) -> Result<(), TransportError> {
        if !crate::hci::IsoData::exact_frame(data) || data.len() > MAX_H4_FRAME_BYTES + 4 {
            return Err(TransportError::Unsupported);
        }
        self.write_frame(PacketType::IsoData, data);
        Ok(())
    }

    fn recv_iso(&self) -> Result<Option<Vec<u8>>, TransportError> {
        self.pump_rx();
        Ok(self.iso.lock().pop_front())
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

/// Opt-in boot bind name from `bt-h4=<uart-name>` (#1556), mirroring
/// `bt-h5=` (#1580). Absent/empty means the caller falls back to
/// Devicetree discovery ([`bind_discovered_dt`]) — never a blind
/// bind, and `bind_uart` still refuses the COM1 console.
pub fn boot_bind_name<'a>(args: narf_boot::args::KernelCmdline<'a>) -> Option<&'a str> {
    let name = args.value("bt-h4")?;
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

// ── Binding ─────────────────────────────────────────────────────────

/// Why [`bind_uart`] refused to bind a UART.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BindError {
    /// No UART by that name in the serial registry.
    NotFound,
    /// `COM1` is the early console; a Bluetooth transport must not
    /// share the console port.
    ConsolePort,
    /// The UART did not detect / program at the requested baud
    /// (absent port, or no 8250 byte I/O on this arch).
    InitFailed,
    /// A transport with this name is already registered; two
    /// transports sharing one UART would split its byte stream
    /// between two decoders.
    AlreadyBound,
    /// The registry entry's UART family has no H4 byte port
    /// (BCM2835 mini-UART: its divisor/line control are not the
    /// 8250's, so rebuilding it as one would misprogram it).
    UnsupportedFamily,
}

/// Which byte port [`bind_uart`] builds for a registry entry.
/// Pure over the entry so the dispatch is fixture-testable:
/// a PL011 entry must never be rebuilt as an 8250 (LSR at +5
/// vs FR at +0x18), and a PL011 entry without a mapped VA or
/// with an I/O base is corrupt and binds nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BindPort {
    Uart8250,
    Pl011,
}

pub fn bind_port_for(entry: &UartInfo) -> Result<BindPort, BindError> {
    match entry.kind {
        UartFamily::Uart8250 => Ok(BindPort::Uart8250),
        UartFamily::Pl011 => match (entry.base, entry.virt) {
            (UartBase::Mmio(_), Some(_)) => Ok(BindPort::Pl011),
            _ => Err(BindError::InitFailed),
        },
        UartFamily::Bcm2835Aux => Err(BindError::UnsupportedFamily),
    }
}

/// Bind a registered UART to a new H4 transport.
///
/// Looks `name` up in the `narf-drivers-serial` registry, rebuilds
/// the `&'static Uart8250` handle from the registry entry (the same
/// construction the console/TTY layer uses), programs it to `baud`
/// with [`Uart8250::init`], and registers the transport — the
/// Stage::Late `bluetooth-bringup` initcall then brings it up
/// through `controller::bring_up_all` like any other transport.
///
/// Returns the transport so callers can inspect it (e.g.
/// [`H4Transport::frame_errors`]); registration in the global
/// transport registry has already happened on success.
pub fn bind_uart(name: &str, baud: u32) -> Result<Arc<H4Transport>, BindError> {
    if name == "COM1" {
        return Err(BindError::ConsolePort);
    }
    if crate::transport::transports()
        .iter()
        .any(|t| t.name() == name)
    {
        return Err(BindError::AlreadyBound);
    }
    let entry = registry::uarts()
        .into_iter()
        .find(|e| e.name == name)
        .ok_or(BindError::NotFound)?;
    let port: &'static dyn H4BytePort = match bind_port_for(&entry)? {
        BindPort::Uart8250 => {
            let mut uart = match entry.base {
                UartBase::Io(port) => Uart8250::new(port, entry.irq),
                UartBase::Mmio(addr) => {
                    Uart8250::new_mmio(addr, entry.irq, entry.reg_shift, entry.clock_hz)
                }
            };
            uart.clock_hz = entry.clock_hz;
            let uart: &'static mut Uart8250 = alloc::boxed::Box::leak(alloc::boxed::Box::new(uart));
            if !uart.init(baud) {
                return Err(BindError::InitFailed);
            }
            uart
        }
        BindPort::Pl011 => {
            // SAFETY: `bind_port_for` checked the entry carries a
            // mapped VA; it is the probe-installed ioremap for this
            // PL011 (see `UartInfo::virt`), which persists.
            let uart = unsafe { Pl011::from_va(entry.virt.unwrap_or(0), entry.irq) };
            // The probe programs baud only for the console PL011;
            // a discovered module's `max-speed` (or the bt-h4
            // default) must be programmed from the entry clock.
            // An unknown clock refuses instead of garbling.
            if entry.baud != baud && !uart.program_baud_8n1(entry.clock_hz, baud) {
                return Err(BindError::InitFailed);
            }
            alloc::boxed::Box::leak(alloc::boxed::Box::new(uart))
        }
    };
    let transport = Arc::new(H4Transport::new(port, entry.name));
    crate::transport::register(transport.clone() as Arc<dyn HciTransport>);
    let _ = writeln!(
        narf_console::Writer,
        "  bluetooth: H4 on {} @ {} baud",
        entry.name,
        baud
    );
    Ok(transport)
}

// ── Fixtures ────────────────────────────────────────────────────────
//
// The fake below plays the controller half of the conversation:
// it answers every complete H4 Command frame with a scripted
// Command Complete event (Vol 4 Part E §7.7.14) whose bytes are
// built literally in the test — no production encoder is involved
// in the expected bytes, so a wrong codec cannot agree with its
// own fake and pass while silicon would fail.

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    /// Scripted fake UART-attached controller.
    ///
    /// Outbound bytes are accumulated until they form one complete
    /// H4 frame (indicator + header + announced body, per Vol 4
    /// Part A §2 — the same header layout `h4::Decoder` uses).
    /// A complete Command frame is answered synchronously with the
    /// scripted Command Complete for its opcode, so
    /// `Controller::bring_up`'s poll loop finds the reply waiting.
    /// Other outbound frames are swallowed (the host side of an H4
    /// link only originates commands, ACL and SCO).
    #[derive(Debug)]
    struct FakeUart {
        rx: IrqSafeSpinLock<VecDeque<u8>>,
        tx: IrqSafeSpinLock<Vec<u8>>,
        tx_frame: IrqSafeSpinLock<Vec<u8>>,
        /// (opcode, return parameters after the status byte).
        script: Vec<(u16, Vec<u8>)>,
    }

    /// Total length of the frame starting at `buf`, once enough
    /// bytes are present to read its announced body length.
    /// Returns `None` while the frame is incomplete.
    fn frame_total_len(buf: &[u8]) -> Option<usize> {
        if buf.is_empty() {
            return None;
        }
        let header_len = match buf[0] {
            0x01 => 3,           // Command
            0x02 => 4,           // ACL
            0x03 => 3,           // Synchronous
            0x04 => 2,           // Event
            0x05 => 4,           // ISO
            _ => return Some(1), // Unknown indicator: drop the byte.
        };
        if buf.len() < 1 + header_len {
            return None;
        }
        let header = &buf[1..1 + header_len];
        let body_len = match buf[0] {
            0x01 => header[2] as usize,
            0x02 => u16::from_le_bytes([header[2], header[3]]) as usize,
            0x03 => header[2] as usize,
            0x04 => header[1] as usize,
            0x05 => {
                let raw = u16::from_le_bytes([header[2], header[3]]);
                (raw & 0x3FFF) as usize
            }
            _ => unreachable!(),
        };
        Some(1 + header_len + body_len)
    }

    impl FakeUart {
        fn new(script: Vec<(u16, Vec<u8>)>) -> Self {
            Self {
                rx: IrqSafeSpinLock::new(VecDeque::new()),
                tx: IrqSafeSpinLock::new(Vec::new()),
                tx_frame: IrqSafeSpinLock::new(Vec::new()),
                script,
            }
        }

        /// Inject bytes the controller "received" (inbound to host).
        fn push_rx(&self, bytes: &[u8]) {
            self.rx.lock().extend(bytes.iter().copied());
        }

        /// Snapshot every byte the host wrote.
        fn tx_bytes(&self) -> Vec<u8> {
            self.tx.lock().clone()
        }

        /// Answer one complete outbound Command frame, if scripted.
        fn answer_command(&self, frame: &[u8]) {
            if frame.len() < 4 || frame[0] != 0x01 {
                return;
            }
            let opcode = u16::from_le_bytes([frame[1], frame[2]]);
            let Some((_, ret)) = self.script.iter().find(|(op, _)| *op == opcode) else {
                return;
            };
            // Command Complete event, literal per Vol 4 Part E
            // §7.7.14: indicator 0x04, code 0x0E, plen, then
            // [num_cmd_packets=1, opcode LE, status=0, ...return].
            let mut params = Vec::with_capacity(4 + ret.len());
            params.push(1u8);
            params.extend_from_slice(&opcode.to_le_bytes());
            params.push(0u8);
            params.extend_from_slice(ret);
            let mut ev = Vec::with_capacity(3 + params.len());
            ev.push(0x04);
            ev.push(0x0E);
            ev.push(params.len() as u8);
            ev.extend_from_slice(&params);
            self.rx.lock().extend(ev);
        }
    }

    impl H4BytePort for FakeUart {
        fn write_byte(&self, b: u8) {
            self.tx.lock().push(b);
            let mut pending = self.tx_frame.lock();
            pending.push(b);
            if let Some(total) = frame_total_len(&pending) {
                if pending.len() >= total {
                    let frame: Vec<u8> = pending.drain(..total).collect();
                    drop(pending);
                    self.answer_command(&frame);
                }
            }
        }

        fn read_byte(&self) -> Option<u8> {
            self.rx.lock().pop_front()
        }
    }

    /// Unwrap a transport `Result` or fail the smoke. `?` cannot be
    /// used here: these smokes return `TestResult`, not `Result`.
    macro_rules! check {
        ($e:expr, $msg:literal) => {
            match $e {
                Ok(v) => v,
                Err(_) => return TestResult::Fail($msg),
            }
        };
    }

    fn fixture_transport(script: Vec<(u16, Vec<u8>)>) -> (&'static FakeUart, H4Transport) {
        let fake: &'static FakeUart =
            alloc::boxed::Box::leak(alloc::boxed::Box::new(FakeUart::new(script)));
        let transport = H4Transport::new(fake, "h4-fixture");
        (fake, transport)
    }

    fn smoke_h4_transport_command_bytes_are_spec_shaped() -> TestResult {
        let (fake, transport) = fixture_transport(Vec::new());
        // HCI_Reset, no params: indicator 0x01 + opcode 0x0C03 LE +
        // plen 0 (Vol 4 Part A §2 + Part E §5.4.1).
        check!(
            transport.send_command(&Command::with_params(0x0C03, &[])),
            "send_command failed"
        );
        // A command with parameters: opcode 0x1001 LE + plen 1.
        check!(
            transport.send_command(&Command::with_params(0x1001, &[0x01])),
            "send_command failed"
        );
        kt_assert_eq!(
            fake.tx_bytes(),
            alloc::vec![0x01, 0x03, 0x0C, 0x00, 0x01, 0x01, 0x10, 0x01, 0x01]
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/h4-transport",
        smoke_h4_transport_command_bytes_are_spec_shaped
    );

    fn smoke_h4_transport_acl_and_sco_bytes_are_spec_shaped() -> TestResult {
        let (fake, transport) = fixture_transport(Vec::new());
        check!(
            transport.send_acl(&[0x01, 0x00, 0x03, 0x00, 0xAA, 0xBB, 0xCC]),
            "send_acl failed"
        );
        check!(
            transport.send_sco(&[0x01, 0x00, 0x02, 0x11, 0x22]),
            "send_sco failed"
        );
        kt_assert_eq!(
            fake.tx_bytes(),
            alloc::vec![
                0x02, 0x01, 0x00, 0x03, 0x00, 0xAA, 0xBB, 0xCC, // ACL
                0x03, 0x01, 0x00, 0x02, 0x11, 0x22, // SCO
            ]
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/h4-transport",
        smoke_h4_transport_acl_and_sco_bytes_are_spec_shaped
    );

    fn smoke_h4_transport_bring_up_end_to_end() -> TestResult {
        // Scripted controller answers, return-parameters after the
        // status byte (Vol 4 Part E §7.4.1/§7.4.2/§7.4.5):
        // local version, BD_ADDR, buffer size, local name, class of
        // device, plus bare status for Reset and Set Event Mask.
        let mut name = alloc::vec![0u8; 248];
        name[..6].copy_from_slice(b"narf-1");
        let script = alloc::vec![
            (0x0C03u16, alloc::vec![]),
            (
                0x1001u16,
                alloc::vec![0x0C, 0x34, 0x12, 0x0C, 0x02, 0x00, 0x78, 0x56]
            ),
            (0x1009u16, alloc::vec![0x06, 0x05, 0x04, 0x03, 0x02, 0x01]),
            (
                0x1005u16,
                alloc::vec![0xFD, 0x03, 0xFF, 0x0A, 0x00, 0x02, 0x00]
            ),
            (0x0C01u16, alloc::vec![]),
            (0x0C14u16, name),
            (0x0C23u16, alloc::vec![0x0C, 0x01, 0x00]),
            // LE features: LE 2M PHY (byte 1 bit 0) only.
            (0x2003u16, alloc::vec![0, 0x01, 0, 0, 0, 0, 0, 0]),
        ];
        let (fake, transport) = fixture_transport(script);
        let transport: Arc<dyn HciTransport> = Arc::new(transport);
        let controller = crate::controller::Controller::new(transport);
        let cap = crate::bootstrap_bluetooth_authority();
        let info = match controller.bring_up(&cap) {
            Ok(info) => info,
            Err(_) => return TestResult::Fail("bring_up failed over the H4 transport"),
        };
        kt_assert_eq!(info.bd_addr, [0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        kt_assert_eq!(info.hci_version, 0x0C);
        kt_assert_eq!(info.hci_revision, 0x1234);
        kt_assert_eq!(info.lmp_version, 0x0C);
        kt_assert_eq!(info.manufacturer, 0x0002);
        kt_assert_eq!(info.lmp_subversion, 0x5678);
        kt_assert_eq!(info.acl_data_mtu, 1021);
        kt_assert_eq!(info.sco_data_mtu, 0xFF);
        kt_assert_eq!(info.acl_total_num, 10);
        kt_assert_eq!(info.sco_total_num, 2);
        kt_assert_eq!(&info.local_name[..6], b"narf-1");
        kt_assert_eq!(info.dev_class, [0x0C, 0x01, 0x00]);
        kt_assert_eq!(info.le_features, [0, 0x01, 0, 0, 0, 0, 0, 0]);
        // The eight bring-up commands, in order, as literal H4
        // frames — including the 8-byte default event mask
        // (0xFF×5, 0xDF, 0x3F, 0x3C) on Set Event Mask.
        kt_assert_eq!(
            fake.tx_bytes(),
            alloc::vec![
                0x01, 0x03, 0x0C, 0x00, // Reset
                0x01, 0x01, 0x10, 0x00, // Read Local Version
                0x01, 0x09, 0x10, 0x00, // Read BD_ADDR
                0x01, 0x05, 0x10, 0x00, // Read Buffer Size
                0x01, 0x01, 0x0C, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xDF, 0x3F,
                0x3C, // Set Event Mask
                0x01, 0x14, 0x0C, 0x00, // Read Local Name
                0x01, 0x23, 0x0C, 0x00, // Read Class of Device
                0x01, 0x03, 0x20, 0x00, // LE Read Local Supported Features
            ]
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/h4-transport",
        smoke_h4_transport_bring_up_end_to_end
    );

    fn smoke_h4_transport_demuxes_interleaved_frames() -> TestResult {
        let (fake, transport) = fixture_transport(Vec::new());
        // Two Command Complete events with an ACL frame between
        // them — all literal wire bytes. A single-entry fixture
        // would hide a demux that returns the wrong queue's head.
        fake.push_rx(&[
            0x04, 0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00, // CC(Reset)
            0x02, 0x01, 0x00, 0x03, 0x00, 0xAA, 0xBB, 0xCC, // ACL
            0x04, 0x0E, 0x04, 0x01, 0x01, 0x10, 0x00, // CC(Read Local Version)
        ]);
        let first = check!(transport.recv_event(), "recv_event failed");
        kt_assert_eq!(
            first,
            Some(Event {
                code: 0x0E,
                params: alloc::vec![0x01, 0x03, 0x0C, 0x00],
            })
        );
        let acl = check!(transport.recv_acl(), "recv_acl failed");
        kt_assert_eq!(
            acl,
            Some(alloc::vec![0x01, 0x00, 0x03, 0x00, 0xAA, 0xBB, 0xCC])
        );
        let second = check!(transport.recv_event(), "recv_event failed");
        kt_assert_eq!(
            second,
            Some(Event {
                code: 0x0E,
                params: alloc::vec![0x01, 0x01, 0x10, 0x00],
            })
        );
        let none_event = check!(transport.recv_event(), "recv_event failed");
        kt_assert_eq!(none_event, None);
        let none_acl = check!(transport.recv_acl(), "recv_acl failed");
        kt_assert_eq!(none_acl, None);
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/h4-transport",
        smoke_h4_transport_demuxes_interleaved_frames
    );

    fn smoke_h4_transport_bad_indicator_resyncs() -> TestResult {
        let (fake, transport) = fixture_transport(Vec::new());
        // 0xFF is not a packet indicator; the decoder must reject
        // it, count the error, and still deliver the valid event
        // that follows.
        fake.push_rx(&[0xFF, 0x04, 0x0E, 0x00]);
        let event = check!(transport.recv_event(), "recv_event failed");
        kt_assert_eq!(
            event,
            Some(Event {
                code: 0x0E,
                params: alloc::vec![],
            })
        );
        kt_assert_eq!(transport.frame_errors(), 1);
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/h4-transport",
        smoke_h4_transport_bad_indicator_resyncs
    );

    fn smoke_h4_transport_split_frame_across_polls() -> TestResult {
        let (fake, transport) = fixture_transport(Vec::new());
        // First half of a Command Complete event: nothing complete
        // yet, so recv_event reports nothing ready.
        fake.push_rx(&[0x04, 0x0E, 0x04]);
        let none_event = check!(transport.recv_event(), "recv_event failed");
        kt_assert_eq!(none_event, None);
        // Second half completes the frame on a later poll.
        fake.push_rx(&[0x01, 0x03, 0x0C, 0x00]);
        let event = check!(transport.recv_event(), "recv_event failed");
        kt_assert_eq!(
            event,
            Some(Event {
                code: 0x0E,
                params: alloc::vec![0x01, 0x03, 0x0C, 0x00],
            })
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/h4-transport",
        smoke_h4_transport_split_frame_across_polls
    );

    fn smoke_h4_transport_sco_round_trip() -> TestResult {
        let (fake, transport) = fixture_transport(Vec::new());
        fake.push_rx(&[0x03, 0x01, 0x00, 0x02, 0x11, 0x22]);
        let sco = check!(transport.recv_sco(), "recv_sco failed");
        kt_assert_eq!(sco, Some(alloc::vec![0x01, 0x00, 0x02, 0x11, 0x22]));
        check!(
            transport.send_sco(&[0x01, 0x00, 0x02, 0x11, 0x22]),
            "send_sco failed"
        );
        kt_assert_eq!(
            fake.tx_bytes(),
            alloc::vec![0x03, 0x01, 0x00, 0x02, 0x11, 0x22]
        );
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/h4-transport", smoke_h4_transport_sco_round_trip);

    fn smoke_h4_iso_timestamp_and_demux() -> TestResult {
        let (fake, transport) = fixture_transport(Vec::new());
        let frame = [5, 1, 0x60, 8, 0, 1, 2, 3, 4, 5, 0, 0, 0];
        fake.push_rx(&frame[..6]);
        kt_assert_eq!(check!(transport.recv_iso(), "ISO poll"), None);
        fake.push_rx(&frame[6..]);
        fake.push_rx(&[3, 2, 0, 1, 9]);
        kt_assert_eq!(
            check!(transport.recv_sco(), "SCO poll"),
            Some(alloc::vec![2, 0, 1, 9])
        );
        kt_assert_eq!(
            check!(transport.recv_iso(), "ISO poll"),
            Some(frame[1..].to_vec())
        );
        if transport.send_iso(&frame[1..6]).is_ok() {
            return TestResult::Fail("truncated ISO write");
        }
        check!(transport.send_iso(&frame[1..]), "ISO send");
        kt_assert_eq!(fake.tx_bytes(), frame.to_vec());
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/h4-transport", smoke_h4_iso_timestamp_and_demux);

    fn smoke_bind_uart_unknown_name_is_not_found() -> TestResult {
        kt_assert!(matches!(
            bind_uart("NOPE", DEFAULT_H4_BAUD),
            Err(BindError::NotFound)
        ));
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/h4-transport",
        smoke_bind_uart_unknown_name_is_not_found
    );

    fn smoke_h4_boot_bind_name_parses() -> TestResult {
        use narf_boot::args::KernelCmdline;
        kt_assert_eq!(
            boot_bind_name(KernelCmdline::new("bt-h4=COM2")),
            Some("COM2")
        );
        kt_assert_eq!(
            boot_bind_name(KernelCmdline::new("quiet bt-h4=PL011-0 debug")),
            Some("PL011-0")
        );
        kt_assert!(boot_bind_name(KernelCmdline::new("")).is_none());
        kt_assert!(boot_bind_name(KernelCmdline::new("bt-h4")).is_none());
        kt_assert!(boot_bind_name(KernelCmdline::new("bt-h4=")).is_none());
        kt_assert!(boot_bind_name(KernelCmdline::new("bt-h5=COM2")).is_none());
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/h4-transport", smoke_h4_boot_bind_name_parses);
}

// ── Discovery-signal decision (#1556) ────────────────────────────

/// Decide whether a board-described UART child node names a
/// Bluetooth module, from its compatible strings and optional
/// `max-speed`. This is the signal auto-discovery was missing:
/// bind only when the board description says a module is there,
/// never blind. A compatible matches when it ends in `-bt` or
/// contains `bluetooth` (the Linux DT binding shapes); the baud
/// must be a rate H4 modules actually run at.
pub fn discovery_bind_baud(compatibles: &[&str], max_speed: Option<u32>) -> Option<u32> {
    let named = compatibles.iter().any(|c| {
        let lower = c.as_bytes();
        lower.ends_with(b"-bt") || c.contains("bluetooth")
    });
    if !named {
        return None;
    }
    match max_speed {
        None => Some(DEFAULT_H4_BAUD),
        Some(baud)
            if matches!(
                baud,
                9_600 | 57_600 | 115_200 | 460_800 | 921_600 | 3_000_000
            ) =>
        {
            Some(baud)
        }
        Some(_) => None,
    }
}

/// One board-described Bluetooth module found by DT discovery
/// (#1556): the parent serial node's `reg` base and the baud the
/// child node asks for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredH4 {
    /// Parent serial register-file base (physical MMIO).
    pub parent_reg: u64,
    /// Baud from `max-speed`, or the H4 default.
    pub baud: u32,
}

/// Walk a Devicetree blob for Bluetooth child nodes (#1556):
/// a node whose compatible names a Bluetooth module
/// ([`discovery_bind_baud`]) under a serial parent. The parent's
/// `reg` first cell pair is the UART base the registry entry is
/// matched against — the board description, not a blind probe,
/// says which UART carries the module. Disabled nodes
/// (`status = "disabled"`) are skipped, as Linux skips them.
pub fn discover_dt_h4(blob: &[u8]) -> Vec<DiscoveredH4> {
    use narf_firmware_fdt::{node_status, prop_u32, walk_with_cells, Status};

    // Parent serial bases by path depth: walk is depth-first, so
    // the most recent node at depth-1 is the current parent.
    let mut parents: Vec<(u8, u64)> = Vec::new();
    let mut found = Vec::new();
    walk_with_cells(blob, |path, props, cells| {
        let depth = path.depth();
        parents.retain(|(d, _)| *d < depth);
        // This node's own reg (for children to match against).
        let mut reg_base = None;
        let mut compatibles: Vec<alloc::string::String> = Vec::new();
        for (name, value) in props {
            match name {
                "reg" => {
                    reg_base = cells.read_one_reg(value, 0).map(|(addr, _)| addr);
                }
                "compatible" => {
                    narf_firmware_fdt::for_each_compatible_string(value, |c| {
                        compatibles.push(alloc::string::String::from(c))
                    });
                }
                _ => {}
            }
        }
        if node_status(props) != Status::Disabled {
            let max_speed = prop_u32(props, "max-speed");
            let refs: Vec<&str> = compatibles.iter().map(|c| c.as_str()).collect();
            if let Some(baud) = discovery_bind_baud(&refs, max_speed) {
                if let Some((_, parent_reg)) = parents.iter().rev().find(|(d, _)| *d + 1 == depth) {
                    found.push(DiscoveredH4 {
                        parent_reg: *parent_reg,
                        baud,
                    });
                }
            }
        }
        if let Some(base) = reg_base {
            parents.push((depth, base));
        }
    });
    found
}

/// The registry UART name a discovered module binds to: the
/// entry whose MMIO base is the parent serial `reg`. Pure over
/// `(name, mmio_base)` pairs so the match is fixture-testable
/// without a registry. No match, no bind — discovery never
/// guesses a UART.
pub fn discovered_uart_name<'a>(
    discovered: &DiscoveredH4,
    uarts: &[(&'a str, Option<u64>)],
) -> Option<&'a str> {
    uarts
        .iter()
        .find(|(_, base)| *base == Some(discovered.parent_reg))
        .map(|(name, _)| *name)
}

/// Bind every DT-discovered H4 module on the boot Devicetree
/// (#1556). Returns how many bound. No DTB (x86_64 ACPI boot),
/// no bluetooth child node, or no registry match binds nothing —
/// the `bt-h4=` operator opt-in remains the ACPI-side signal.
pub fn bind_discovered_dt() -> usize {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let Some(phys) = narf_bus::boot_dtb() else {
        return 0;
    };
    // SAFETY: the boot path reserved the firmware DTB in RAM
    // covered by the kernel direct map; `discover` validates the
    // header and bounds the slice by the blob's own totalsize.
    let Some(blob) = (unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) })
    else {
        return 0;
    };
    let uarts: Vec<(&'static str, Option<u64>)> = registry::uarts()
        .iter()
        .map(|e| {
            (
                e.name,
                match e.base {
                    UartBase::Mmio(addr) => Some(addr.raw()),
                    UartBase::Io(_) => None,
                },
            )
        })
        .collect();
    let mut bound = 0;
    for discovered in discover_dt_h4(blob) {
        if let Some(name) = discovered_uart_name(&discovered, &uarts) {
            if bind_uart(name, discovered.baud).is_ok() {
                bound += 1;
            }
        }
    }
    bound
}

#[cfg(any(test, feature = "kernel-test"))]
mod h4_discovery_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_h4_discovery_decision() -> TestResult {
        if discovery_bind_baud(&["vendor,module-bt"], Some(921_600)) != Some(921_600)
            || discovery_bind_baud(&["vendor,bluetooth"], None) != Some(DEFAULT_H4_BAUD)
            || discovery_bind_baud(&["arm,pl011"], Some(115_200)).is_some()
            || discovery_bind_baud(&["vendor,module-bt"], Some(12_345)).is_some()
            || discovery_bind_baud(&[], None).is_some()
        {
            return TestResult::Fail("h4 discovery decision drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/h4-transport", smoke_h4_discovery_decision);

    fn smoke_h4_discovered_uart_match() -> TestResult {
        let discovered = DiscoveredH4 {
            parent_reg: 0xfe20_1000,
            baud: 921_600,
        };
        let uarts = [
            ("COM1", None),
            ("PL011-0", Some(0xfe20_1000)),
            ("PL011-1", Some(0xfe20_2000)),
        ];
        if discovered_uart_name(&discovered, &uarts) != Some("PL011-0") {
            return TestResult::Fail("discovered module must bind its parent UART");
        }
        // No registry match: no bind, never a guessed UART.
        let orphan = DiscoveredH4 {
            parent_reg: 0xdead_0000,
            baud: DEFAULT_H4_BAUD,
        };
        if discovered_uart_name(&orphan, &uarts).is_some()
            || discovered_uart_name(&discovered, &[]).is_some()
        {
            return TestResult::Fail("unmatched discovery must not bind");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/h4-transport", smoke_h4_discovered_uart_match);

    fn smoke_h4_bind_port_dispatches_on_family() -> TestResult {
        use narf_memory::PhysAddr;
        let base = registry::UartInfo {
            base: UartBase::Mmio(PhysAddr::new(0xfe20_1000)),
            reg_shift: 0,
            clock_hz: 48_000_000,
            irq: None,
            name: "PL011-0",
            baud: 0,
            kind: UartFamily::Pl011,
            virt: Some(0xffff_0000),
        };
        if bind_port_for(&base) != Ok(BindPort::Pl011) {
            return TestResult::Fail("PL011 entry must bind a PL011 port");
        }
        let no_virt = registry::UartInfo {
            virt: None,
            ..base.clone()
        };
        if bind_port_for(&no_virt) != Err(BindError::InitFailed) {
            return TestResult::Fail("PL011 without VA must refuse");
        }
        let aux = registry::UartInfo {
            kind: UartFamily::Bcm2835Aux,
            ..base.clone()
        };
        if bind_port_for(&aux) != Err(BindError::UnsupportedFamily) {
            return TestResult::Fail("mini-UART must refuse, not rebuild as 8250");
        }
        let legacy = registry::UartInfo {
            kind: UartFamily::Uart8250,
            ..base
        };
        if bind_port_for(&legacy) != Ok(BindPort::Uart8250) {
            return TestResult::Fail("8250 entry must bind an 8250 port");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/h4-transport",
        smoke_h4_bind_port_dispatches_on_family
    );
}
