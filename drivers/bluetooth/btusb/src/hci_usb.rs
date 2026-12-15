// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HCI-over-USB pieces with no kernel dependency, shared by both builds.
//!
//! The loadable `btusb.ko` (`module_probe`) cannot use the built-in
//! driver's xHCI paths, so it needs its own endpoint discovery and its own
//! packet reassembly. Both live here, free of `narf-drivers-usb`, so the
//! built-in kernel tests (`btusb_tests`) can exercise exactly the code the
//! module runs.
//!
//! References: Bluetooth Core 5.3 Vol 4 Part B (USB transport: commands on
//! the default control endpoint, events on the interrupt-IN endpoint, ACL
//! data on the bulk pair) and Vol 4 Part E §5.4 (packet headers). Linux
//! `drivers/bluetooth/btusb.c` (`btusb_probe` endpoint walk,
//! `btusb_recv_intr` / `btusb_recv_bulk` reassembly) for the same split.

use alloc::vec::Vec;

/// H4 packet type numbers, which the module HCI ABI uses to name streams.
pub const PKT_COMMAND: u32 = 1;
pub const PKT_ACL: u32 = 2;
pub const PKT_SCO: u32 = 3;
pub const PKT_EVENT: u32 = 4;

/// HCI Event packet header: event code, parameter length.
pub const EVENT_HEADER: usize = 2;
/// Largest HCI Event packet: the header and 255 parameter bytes.
pub const MAX_EVENT: usize = EVENT_HEADER + 255;
/// HCI ACL Data packet header: handle/flags, data length.
pub const ACL_HEADER: usize = 4;
/// Largest ACL packet the module HCI ABI carries (`module_transport`'s
/// receive limit, and the USB KABI's single-transfer limit).
pub const MAX_ACL: usize = 4096;
/// HCI Command packet header: opcode, parameter length.
pub const COMMAND_HEADER: usize = 3;
/// Largest HCI Command packet.
pub const MAX_COMMAND: usize = COMMAND_HEADER + 255;

/// USB interface descriptor triple for an HCI interface: the USB-IF
/// Wireless Controller / RF / Bluetooth class.
pub const CLASS_WIRELESS: u8 = 0xe0;
pub const SUBCLASS_RF: u8 = 0x01;
pub const PROTOCOL_BLUETOOTH: u8 = 0x01;

const DESC_INTERFACE: u8 = 0x04;
const DESC_ENDPOINT: u8 = 0x05;
const XFER_BULK: u8 = 2;
const XFER_INTERRUPT: u8 = 3;

/// The alternate-setting-0 endpoints of a device's HCI interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HciEndpoints {
    /// `bConfigurationValue` for SET_CONFIGURATION.
    pub config_value: u8,
    /// `bInterfaceNumber` of the HCI interface (the command wIndex).
    pub interface: u8,
    /// Interrupt-IN endpoint address carrying HCI Events.
    pub event_in: u8,
    /// Its `wMaxPacketSize` (low 11 bits).
    pub event_max_packet: u16,
    /// Bulk-IN endpoint address carrying ACL data from the controller.
    pub acl_in: u8,
    /// Bulk-OUT endpoint address carrying ACL data to the controller.
    pub acl_out: u8,
}

/// Find the first 0xe0/0x01/0x01 interface's alternate setting 0 and its
/// three HCI endpoints. Later alternate settings (the SCO isochronous
/// pairs) and other interfaces are skipped. `None` when the descriptor is
/// malformed or an endpoint is missing.
pub fn parse_hci_endpoints(config: &[u8]) -> Option<HciEndpoints> {
    let &[_, 0x02, _, _, _, config_value, ..] = config else {
        return None;
    };
    let mut found: Option<u8> = None;
    let (mut event_in, mut event_max_packet, mut acl_in, mut acl_out) = (0u8, 0u16, 0u8, 0u8);
    let mut rest = config;
    while let [len, ..] = *rest {
        let len = usize::from(len);
        if len < 2 {
            return None;
        }
        let (descriptor, tail) = rest.split_at_checked(len)?;
        rest = tail;
        match *descriptor {
            [_, DESC_INTERFACE, number, alt, _, class, subclass, protocol, ..] => {
                if found.is_some() {
                    // The HCI interface's alternate setting 0 is complete.
                    break;
                }
                if alt == 0
                    && class == CLASS_WIRELESS
                    && subclass == SUBCLASS_RF
                    && protocol == PROTOCOL_BLUETOOTH
                {
                    found = Some(number);
                }
            }
            [_, DESC_ENDPOINT, address, attributes, mps_lo, mps_hi, ..] if found.is_some() => {
                let is_in = address & 0x80 != 0;
                match (attributes & 0x03, is_in) {
                    (XFER_INTERRUPT, true) if event_in == 0 => {
                        event_in = address;
                        event_max_packet = u16::from_le_bytes([mps_lo, mps_hi]) & 0x07ff;
                    }
                    (XFER_BULK, true) if acl_in == 0 => acl_in = address,
                    (XFER_BULK, false) if acl_out == 0 => acl_out = address,
                    _ => {}
                }
            }
            _ => {}
        }
    }
    let interface = found?;
    (event_in != 0 && event_max_packet != 0 && acl_in != 0 && acl_out != 0).then_some(
        HciEndpoints {
            config_value,
            interface,
            event_in,
            event_max_packet,
            acl_in,
            acl_out,
        },
    )
}

/// The SETUP packet carrying one HCI Command to the controller: a
/// class-specific OUT request (`bmRequestType` 0x20) with bRequest 0
/// (Vol 4 Part B §2.2.1; Linux `btusb_send_frame`). `wIndex` carries the
/// interface number, as the built-in driver's `RT_HCI_COMMAND` path does
/// (0 on every single-function controller, Linux's fixed value).
pub fn command_setup(interface: u8, len: usize) -> [u8; 8] {
    let len = len as u16;
    [
        0x20,
        0x00,
        0x00,
        0x00,
        interface,
        0x00,
        len as u8,
        (len >> 8) as u8,
    ]
}

/// Whether `bytes` is a well-formed HCI Command packet the module may
/// send: a full header whose parameter length matches.
pub fn command_is_well_formed(bytes: &[u8]) -> bool {
    bytes.len() >= COMMAND_HEADER
        && bytes.len() <= MAX_COMMAND
        && usize::from(bytes[2]) == bytes.len() - COMMAND_HEADER
}

/// Which HCI stream a [`Reassembler`] frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// Interrupt-IN: HCI Events.
    Event,
    /// Bulk-IN: HCI ACL data.
    Acl,
}

impl Stream {
    fn header(self) -> usize {
        match self {
            Stream::Event => EVENT_HEADER,
            Stream::Acl => ACL_HEADER,
        }
    }

    fn limit(self) -> usize {
        match self {
            Stream::Event => MAX_EVENT,
            Stream::Acl => MAX_ACL,
        }
    }

    /// The full packet length the header at the front of `bytes` declares.
    fn packet_len(self, bytes: &[u8]) -> Option<usize> {
        match (self, bytes) {
            (Stream::Event, [_, plen, ..]) => Some(EVENT_HEADER + usize::from(*plen)),
            (Stream::Acl, [_, _, lo, hi, ..]) => {
                Some(ACL_HEADER + usize::from(u16::from_le_bytes([*lo, *hi])))
            }
            _ => None,
        }
    }
}

/// Reassemble HCI packets from a USB pipe's transfers.
///
/// A USB transfer is not an HCI packet: an event longer than the
/// interrupt endpoint's packet size arrives over several transfers, and a
/// bulk transfer may end mid-packet or carry more than one packet. Like
/// Linux's `btusb_recv_intr` / `btusb_recv_bulk`, the header's length
/// decides where each packet ends. A header that declares more than the
/// stream's limit cannot be framed: the partial data is dropped and
/// [`Reassembler::push`] reports the desync.
pub struct Reassembler {
    stream: Stream,
    /// One packet of the stream's largest size, on the heap: a 4 KiB
    /// array would sit on whatever stack builds the owning state.
    buf: Vec<u8>,
    len: usize,
}

impl core::fmt::Debug for Reassembler {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reassembler")
            .field("stream", &self.stream)
            .field("pending", &self.len)
            .finish()
    }
}

impl Reassembler {
    pub fn new(stream: Stream) -> Self {
        Self {
            stream,
            buf: alloc::vec![0; stream.limit()],
            len: 0,
        }
    }

    /// Bytes of a packet received so far.
    pub fn pending(&self) -> usize {
        self.len
    }

    /// Drop a partial packet (after a pipe error or a resume).
    pub fn reset(&mut self) {
        self.len = 0;
    }

    /// Feed one transfer's bytes; `sink` receives every packet they
    /// complete, in order. `false` when a header declared an impossible
    /// length (the partial packet is dropped and framing restarts at the
    /// next transfer).
    pub fn push(&mut self, mut input: &[u8], sink: &mut dyn FnMut(&[u8])) -> bool {
        let limit = self.stream.limit();
        let mut in_sync = true;
        while !input.is_empty() {
            let take = (limit - self.len).min(input.len());
            self.buf[self.len..self.len + take].copy_from_slice(&input[..take]);
            self.len += take;
            input = &input[take..];
            loop {
                if self.len < self.stream.header() {
                    break;
                }
                let Some(total) = self.stream.packet_len(&self.buf[..self.len]) else {
                    break;
                };
                if total > limit {
                    self.len = 0;
                    in_sync = false;
                    break;
                }
                if self.len < total {
                    break;
                }
                sink(&self.buf[..total]);
                self.buf.copy_within(total..self.len, 0);
                self.len -= total;
            }
            if !in_sync {
                // Resynchronise on the next transfer boundary rather than
                // reading a header out of the middle of this one.
                return false;
            }
        }
        in_sync
    }
}
