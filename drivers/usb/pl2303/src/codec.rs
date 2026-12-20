// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2001-2007 Greg Kroah-Hartman (greg@kroah.com)
// Copyright (C) 2003 IBM Corp.
// Linux sources for portions of this file:
// - drivers/usb/serial/pl2303.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/serial/pl2303.c
//   Original authors: Greg Kroah-Hartman, IBM Corp. (original 2.2.x driver by anonymous)
// - drivers/usb/serial/pl2303.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/serial/pl2303.h
// Modified for NARF.

//! Prolific PL2303 wire codec, shared by both builds.
//!
//! Pure constants and arithmetic, no I/O and no allocation: the built-in
//! driver (`narf-drivers-usb`'s `serial::pl2303`, which re-exports this
//! module) and the loadable `.ko` (`crate::module_probe`) program the chip
//! with exactly the same values. Moved from the built-in driver; the values
//! are unchanged.
//!
//! The PL2303 mixes CDC PSTN class requests (`SET_LINE_CODING` /
//! `GET_LINE_CODING` / `SET_CONTROL_LINE_STATE`) with a vendor request for
//! internal register access. The 7-byte line coding is the CDC-ACM layout:
//!
//! ```text
//!   bytes 0–3:  baud rate (u32 little-endian)
//!   byte  4:    stop bits (0=1, 1=1.5, 2=2)
//!   byte  5:    parity    (0=none, 1=odd, 2=even, 3=mark, 4=space)
//!   byte  6:    data bits (5, 6, 7, 8)
//! ```
//!
//! Linux symbols cited (`drivers/usb/serial/pl2303.c` unless noted):
//! `SET_LINE_REQUEST*`, `SET_CONTROL_REQUEST*`, `CONTROL_DTR` / `CONTROL_RTS`,
//! `GET_LINE_REQUEST*`, `VENDOR_WRITE_REQUEST*`, `VENDOR_READ_REQUEST*`,
//! `pl2303_startup` (register 0x0404), `pl2303_vendor_write`,
//! `pl2303_vendor_read`, `pl2303_encode_baud_rate_direct`,
//! `pl2303_encode_baud_rate_divisor`, `pl2303_set_line_request`,
//! `pl2303_set_control_lines`; `PL2303_VENDOR_ID` and the product ids in
//! `pl2303.h`.

// ── USB ids ───────────────────────────────────────────────────────

/// Prolific vendor id. Linux: pl2303.h `PL2303_VENDOR_ID`.
pub const VENDOR_ID: u16 = 0x067B;

/// The Prolific product ids NARF binds as PL2303 — the PL2303 rows of
/// `narf-drivers-usb`'s `serial::KNOWN_IDS` dispatch table, which the
/// built-in cascade matches and the module registers.
///
/// - 0x2303: pl2303.h `PL2303_PRODUCT_ID` (PL2303HX and most clones)
/// - 0x2304: pl2303.h `PL2303_PRODUCT_ID_TB`
/// - 0x0611: pl2303.h `PL2303_PRODUCT_ID_ALDIGA`
/// - 0x0612: pl2303.h `PL2303_PRODUCT_ID_MMX`
/// - 0x0613, 0x0614, 0x0615: carried over from the dispatch table, where
///   they are labelled as HXN parts; Linux lists the HXN parts as
///   0x23a3–0x23f3 and does not list these three.
pub const PRODUCT_IDS: [u16; 7] = [0x2303, 0x2304, 0x0611, 0x0612, 0x0613, 0x0614, 0x0615];

// ── Request codes ─────────────────────────────────────────────────

/// `bRequest` for SET_LINE_CODING (identical to CDC-ACM).
/// Linux: `SET_LINE_REQUEST`
pub const SET_LINE_REQUEST: u8 = 0x20;

/// `bmRequestType` for SET_LINE_CODING (host → device, class, iface).
/// Linux: `SET_LINE_REQUEST_TYPE`
pub const SET_LINE_REQUEST_TYPE: u8 = 0x21;

/// `bRequest` for SET_CONTROL_LINE_STATE (DTR / RTS).
/// Linux: `SET_CONTROL_REQUEST`
pub const SET_CONTROL_REQUEST: u8 = 0x22;

/// `bmRequestType` for SET_CONTROL_LINE_STATE (host → device, class, iface).
/// Linux: `SET_CONTROL_REQUEST_TYPE`
pub const SET_CONTROL_REQUEST_TYPE: u8 = 0x21;

/// SET_CONTROL_LINE_STATE `wValue` bit: assert DTR. Linux: `CONTROL_DTR`
pub const CONTROL_DTR: u16 = 0x01;

/// SET_CONTROL_LINE_STATE `wValue` bit: assert RTS. Linux: `CONTROL_RTS`
pub const CONTROL_RTS: u16 = 0x02;

/// `bmRequestType` for SEND_BREAK. Linux: `BREAK_REQUEST_TYPE`
pub const BREAK_REQUEST_TYPE: u8 = 0x21;

/// `bRequest` for SEND_BREAK. Linux: `BREAK_REQUEST`
pub const BREAK_REQUEST: u8 = 0x23;

/// SEND_BREAK `wValue` that starts a break. Linux: `BREAK_ON`
pub const BREAK_ON: u16 = 0xffff;

/// SEND_BREAK `wValue` that ends a break. Linux: `BREAK_OFF`
pub const BREAK_OFF: u16 = 0x0000;

/// Vendor-write `wIndex` selecting no flow control in
/// `pl2303_set_termios`.
pub const FLOW_NONE: u16 = 0x0000;

/// Vendor-write `wIndex` selecting RTS/CTS on HX-class parts in
/// `pl2303_set_termios`.
pub const FLOW_RTS_CTS: u16 = 0x0061;

/// Vendor-write `wIndex` selecting RTS/CTS on legacy parts in
/// `pl2303_set_termios`. NARF has no PL2303 type detection yet, so
/// the port layer programs the HX form used by the bound
/// 067B:2303/2304 parts; this constant records the legacy form
/// for the type-detection follow-on rather than guessing a type.
pub const FLOW_RTS_CTS_LEGACY: u16 = 0x0041;

/// Vendor-write `wIndex` selecting transmit XON/XOFF in
/// `pl2303_set_termios`.
pub const FLOW_XON_XOFF: u16 = 0x00c0;

/// `bRequest` for GET_LINE_CODING.
/// Linux: `GET_LINE_REQUEST`
pub const GET_LINE_REQUEST: u8 = 0x21;

/// `bmRequestType` for GET_LINE_CODING (device → host, class, iface).
/// Linux: `GET_LINE_REQUEST_TYPE`
pub const GET_LINE_REQUEST_TYPE: u8 = 0xA1;

/// `bRequest` for vendor write to internal register.
/// Linux: `VENDOR_WRITE_REQUEST`
pub const VENDOR_WRITE_REQUEST: u8 = 0x01;

/// `bmRequestType` for vendor write (host → device, vendor, device).
/// Linux: `VENDOR_WRITE_REQUEST_TYPE`
pub const VENDOR_WRITE_REQUEST_TYPE: u8 = 0x40;

/// `bRequest` for vendor read from internal register.
/// Linux: `VENDOR_READ_REQUEST`
pub const VENDOR_READ_REQUEST: u8 = 0x01;

/// `bmRequestType` for vendor read (device → host, vendor, device).
/// Linux: `VENDOR_READ_REQUEST_TYPE`
pub const VENDOR_READ_REQUEST_TYPE: u8 = 0xC0;

// ── Init sequence register values ────────────────────────────────

/// Register address written twice during init (0, then 1) to release the
/// chip from its power-on-reset state.
/// Linux: `pl2303_startup` — `pl2303_vendor_write(serial, 0x0404, 0/1)`
pub const INIT_REG: u16 = 0x0404;

// ── Line-coding field values ──────────────────────────────────────

/// Length of the SET_LINE_CODING / GET_LINE_CODING payload.
pub const LINE_CODING_LEN: usize = 7;

/// Line-coding byte 4: one stop bit.
pub const STOP_BITS_1: u8 = 0;
/// Line-coding byte 4: one and a half stop bits.
pub const STOP_BITS_1_5: u8 = 1;
/// Line-coding byte 4: two stop bits.
pub const STOP_BITS_2: u8 = 2;

/// Line-coding byte 5: no parity.
pub const PARITY_NONE: u8 = 0;
/// Line-coding byte 5: odd parity.
pub const PARITY_ODD: u8 = 1;
/// Line-coding byte 5: even parity.
pub const PARITY_EVEN: u8 = 2;
/// Line-coding byte 5: mark parity.
pub const PARITY_MARK: u8 = 3;
/// Line-coding byte 5: space parity.
pub const PARITY_SPACE: u8 = 4;

// ── Baud rate encoding ────────────────────────────────────────────

/// Encode baud rate using the direct method (raw 32-bit LE integer).
///
/// Used for standard supported rates and newer chip types that do
/// not support divisor encoding.
///
/// Linux: `pl2303_encode_baud_rate_direct`
pub const fn encode_baud_direct(baud: u32) -> [u8; 4] {
    baud.to_le_bytes()
}

/// Encode baud rate using the divisor method.
///
/// Formula: `baud = 12_000_000 * 32 / (mantissa * 4^exponent)`.
///
/// Returns the 4-byte encoding and the actual achieved baud rate.
///
/// Linux: `pl2303_encode_baud_rate_divisor`
pub fn encode_baud_divisor(baud: u32) -> ([u8; 4], u32) {
    let baseline: u32 = 12_000_000 * 32;
    let mut mantissa = baseline / baud.max(1);
    if mantissa == 0 {
        mantissa = 1;
    }
    let mut exponent: u32 = 0;
    while mantissa >= 512 {
        if exponent < 7 {
            mantissa >>= 2; // divide by 4
            exponent += 1;
        } else {
            mantissa = 511;
            break;
        }
    }
    let mut buf = [0u8; 4];
    buf[3] = 0x80;
    buf[2] = 0;
    buf[1] = ((exponent << 1) | (mantissa >> 8)) as u8;
    buf[0] = (mantissa & 0xFF) as u8;

    let actual = baseline / (mantissa << (exponent * 2));
    (buf, actual)
}

// ── Line-coding payload ───────────────────────────────────────────

/// Build the 7-byte line-coding payload for SET_LINE_CODING from raw field
/// values (`stop` = `STOP_BITS_*`, `parity` = `PARITY_*`, `data_bits` = 5..=8).
///
/// The layout is identical to CDC-ACM (PSTN spec §6.3.10). Baud bytes 0–3
/// use the direct encoding; callers can overwrite bytes 0–3 with
/// [`encode_baud_divisor`] output if needed. `const` so the module folds
/// its payload at compile time.
///
/// Linux: the buffer `pl2303_set_termios` hands to `pl2303_set_line_request`.
pub const fn line_coding(baud: u32, stop: u8, parity: u8, data_bits: u8) -> [u8; LINE_CODING_LEN] {
    let [b0, b1, b2, b3] = encode_baud_direct(baud);
    [b0, b1, b2, b3, stop, parity, data_bits]
}

// ── SETUP packets ─────────────────────────────────────────────────

/// Build the SETUP packet fields for SET_LINE_CODING.
///
/// Returns `(bmRequestType, bRequest, wValue, wIndex, wLength)`.
/// The 7-byte payload must be sent in the data stage.
pub const fn setup_set_line_coding() -> (u8, u8, u16, u16, u16) {
    (
        SET_LINE_REQUEST_TYPE,
        SET_LINE_REQUEST,
        0,
        0,
        LINE_CODING_LEN as u16,
    )
}

/// Build the SETUP packet fields for GET_LINE_CODING.
///
/// Returns `(bmRequestType, bRequest, wValue, wIndex, wLength)`.
pub const fn setup_get_line_coding() -> (u8, u8, u16, u16, u16) {
    (
        GET_LINE_REQUEST_TYPE,
        GET_LINE_REQUEST,
        0,
        0,
        LINE_CODING_LEN as u16,
    )
}

/// Build the SETUP packet fields for a vendor register write.
///
/// `reg` is written to `wValue`; `val` is written to `wIndex`.
///
/// Linux: `pl2303_vendor_write`, which calls
/// `usb_control_msg(..., VENDOR_WRITE_REQUEST, VENDOR_WRITE_REQUEST_TYPE,
///   value, index, NULL, 0, 100)`.
pub const fn setup_vendor_write(reg: u16, val: u16) -> (u8, u8, u16, u16, u16) {
    (VENDOR_WRITE_REQUEST_TYPE, VENDOR_WRITE_REQUEST, reg, val, 0)
}

/// Build the SETUP packet fields for a vendor register read.
///
/// Linux: `pl2303_vendor_read`
pub const fn setup_vendor_read(reg: u16) -> (u8, u8, u16, u16, u16) {
    (VENDOR_READ_REQUEST_TYPE, VENDOR_READ_REQUEST, reg, 0, 1)
}

/// `wValue` for SET_CONTROL_LINE_STATE: bit 0 = DTR, bit 1 = RTS.
///
/// Linux: `pl2303_set_control_lines` (value built from `CONTROL_DTR` /
/// `CONTROL_RTS`).
pub const fn encode_control_lines(dtr: bool, rts: bool) -> u16 {
    let mut lines: u16 = 0;
    if dtr {
        lines |= CONTROL_DTR;
    }
    if rts {
        lines |= CONTROL_RTS;
    }
    lines
}

/// Vendor-write `wIndex` for a flow-control selection, as in
/// Linux `pl2303_set_termios`: hardware RTS/CTS wins over
/// software XON/XOFF, and neither selects [`FLOW_NONE`]. The
/// vendor write itself is `setup_vendor_write(0, index)`.
pub const fn flow_control_index(rts_cts: bool, xon_xoff: bool) -> u16 {
    if rts_cts {
        FLOW_RTS_CTS
    } else if xon_xoff {
        FLOW_XON_XOFF
    } else {
        FLOW_NONE
    }
}

/// The 8-byte SETUP packet for `(bmRequestType, bRequest, wValue, wIndex,
/// wLength)`, little-endian per USB 2.0 §9.3.
pub const fn setup_packet(
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    length: u16,
) -> [u8; 8] {
    let [v0, v1] = value.to_le_bytes();
    let [i0, i1] = index.to_le_bytes();
    let [l0, l1] = length.to_le_bytes();
    [request_type, request, v0, v1, i0, i1, l0, l1]
}

// ── Host tests ────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_read_encode() {
        assert_eq!(
            setup_vendor_read(0x8484),
            (VENDOR_READ_REQUEST_TYPE, VENDOR_READ_REQUEST, 0x8484, 0, 1)
        );
        assert_eq!(
            (VENDOR_READ_REQUEST_TYPE, VENDOR_READ_REQUEST),
            (0xC0, 0x01)
        );
    }

    #[test]
    fn vendor_write_encode() {
        // Init sequence: write 0 then 1 to register 0x0404, no data stage.
        assert_eq!(setup_vendor_write(INIT_REG, 0), (0x40, 0x01, 0x0404, 0, 0));
        assert_eq!(setup_vendor_write(INIT_REG, 1), (0x40, 0x01, 0x0404, 1, 0));
    }

    #[test]
    fn baud_direct_round_trip() {
        assert_eq!(u32::from_le_bytes(encode_baud_direct(9600)), 9600);
        assert_eq!(encode_baud_direct(115_200), [0x00, 0xC2, 0x01, 0x00]);
    }

    #[test]
    fn baud_divisor_flag_and_rate() {
        let (buf, actual) = encode_baud_divisor(9600);
        assert_eq!(buf[3], 0x80);
        assert_eq!(buf[2], 0);
        // 384e6 / 9600 = 40000 -> /4 three times = 625 -> /4 = 156, exp 4.
        assert_eq!(buf[0], 156);
        assert_eq!(buf[1], 4 << 1);
        assert_eq!(actual, 384_000_000 / (156 << 8));
        // A zero baud is clamped rather than dividing by zero.
        let (buf, _) = encode_baud_divisor(0);
        assert_eq!(buf[3], 0x80);
    }

    #[test]
    fn set_line_coding_setup() {
        assert_eq!(setup_set_line_coding(), (0x21, 0x20, 0, 0, 7));
        assert_eq!(setup_get_line_coding(), (0xA1, 0x21, 0, 0, 7));
    }

    #[test]
    fn line_coding_8n1() {
        let lc = line_coding(9600, STOP_BITS_1, PARITY_NONE, 8);
        assert_eq!(u32::from_le_bytes([lc[0], lc[1], lc[2], lc[3]]), 9600);
        assert_eq!(&lc[4..], &[0, 0, 8]);
        let lc = line_coding(115_200, STOP_BITS_2, PARITY_SPACE, 7);
        assert_eq!(lc, [0x00, 0xC2, 0x01, 0x00, 2, 4, 7]);
        assert_eq!(
            (STOP_BITS_1, STOP_BITS_1_5, STOP_BITS_2),
            (0, 1, 2),
            "CDC PSTN stop-bit codes"
        );
        assert_eq!(
            (
                PARITY_NONE,
                PARITY_ODD,
                PARITY_EVEN,
                PARITY_MARK,
                PARITY_SPACE
            ),
            (0, 1, 2, 3, 4),
            "CDC PSTN parity codes"
        );
    }

    #[test]
    fn control_lines() {
        assert_eq!(encode_control_lines(false, false), 0);
        assert_eq!(encode_control_lines(true, false), 1);
        assert_eq!(encode_control_lines(false, true), 2);
        assert_eq!(encode_control_lines(true, true), 3);
        assert_eq!(
            (SET_CONTROL_REQUEST_TYPE, SET_CONTROL_REQUEST),
            (0x21, 0x22)
        );
    }

    #[test]
    fn setup_packet_layout() {
        let (rt, req, v, i, l) = setup_set_line_coding();
        assert_eq!(
            setup_packet(rt, req, v, i, l),
            [0x21, 0x20, 0, 0, 0, 0, 7, 0]
        );
        let (rt, req, v, i, l) = setup_vendor_write(INIT_REG, 1);
        assert_eq!(
            setup_packet(rt, req, v, i, l),
            [0x40, 0x01, 0x04, 0x04, 0x01, 0x00, 0, 0]
        );
    }

    #[test]
    fn flow_and_break_encodings() {
        assert_eq!(flow_control_index(false, false), 0x0000);
        assert_eq!(flow_control_index(true, false), 0x0061);
        assert_eq!(flow_control_index(false, true), 0x00c0);
        assert_eq!(flow_control_index(true, true), 0x0061);
        assert_eq!(
            setup_vendor_write(0, FLOW_RTS_CTS),
            (0x40, 0x01, 0, 0x61, 0)
        );
        assert_eq!((BREAK_REQUEST_TYPE, BREAK_REQUEST), (0x21, 0x23));
        assert_eq!((BREAK_ON, BREAK_OFF), (0xffff, 0x0000));
    }

    #[test]
    fn id_table() {
        assert_eq!(VENDOR_ID, 0x067B);
        assert_eq!(PRODUCT_IDS[0], 0x2303);
        for (n, a) in PRODUCT_IDS.iter().enumerate() {
            assert!(
                PRODUCT_IDS.iter().skip(n + 1).all(|b| a != b),
                "duplicate product id {a:#06x}"
            );
        }
    }
}
