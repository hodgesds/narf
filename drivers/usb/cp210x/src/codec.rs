// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2005 Craig Shelley (craig@microtron.org.uk)
// Copyright (C) 2010-2021 Johan Hovold (johan@kernel.org)
// Linux sources for portions of this file:
// - drivers/usb/serial/cp210x.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/serial/cp210x.c
//   Original authors: Craig Shelley, Johan Hovold, Karl Hiramoto, Munir Nassar
// Modified for NARF.

//! Silicon Labs CP210x wire codec, shared by both builds.
//!
//! Pure constants and `const fn` encoders, no I/O and no allocation: the
//! built-in driver (`narf-drivers-usb`'s `serial::cp210x`, which re-exports
//! this module) and the loadable `.ko` (`crate::module_probe`) program the
//! chip with exactly the same values. Moved from the built-in driver with
//! every value unchanged; the encoders became `const fn` so the module
//! folds them at compile time.
//!
//! Every configuration request is a vendor request on EP0 addressed to the
//! interface (`bmRequestType` 0x41 / 0xC1, `wIndex` = interface number), as
//! in Linux `cp210x_write_u16_reg` / `cp210x_write_reg_block` and Silicon
//! Labs AN571. Line numbers below are from Linux v7.4 `cp210x.c`.

// ── bmRequestType values ──────────────────────────────────────────

/// Host-to-device, vendor class, interface recipient.
/// Linux: cp210x.c l.334 `REQTYPE_HOST_TO_INTERFACE`
pub const REQTYPE_HOST_TO_INTERFACE: u8 = 0x41;

/// Device-to-host, vendor class, interface recipient.
/// Linux: cp210x.c l.335 `REQTYPE_INTERFACE_TO_HOST`
pub const REQTYPE_INTERFACE_TO_HOST: u8 = 0xC1;

// ── bRequest values ───────────────────────────────────────────────

/// Enable / disable the UART.  wValue = UART_ENABLE / UART_DISABLE.
/// Linux: cp210x.c l.340 `CP210X_IFC_ENABLE`
pub const IFC_ENABLE: u8 = 0x00;

/// Set baud-rate divisor (legacy path, pre-CP2102).
/// Linux: cp210x.c l.341 `CP210X_SET_BAUDDIV`
pub const SET_BAUDDIV: u8 = 0x01;

/// Set line characteristics (data bits / parity / stop bits).
/// Linux: cp210x.c l.343 `CP210X_SET_LINE_CTL`
pub const SET_LINE_CTL: u8 = 0x03;

/// Set modem handshake lines (DTR / RTS, with write-enable masks).
/// Linux: cp210x.c l.347 `CP210X_SET_MHS`
pub const SET_MHS: u8 = 0x07;

/// Get modem status byte (CTS / DSR / RI / DCD).
/// Linux: cp210x.c l.348 `CP210X_GET_MDMSTS`
pub const GET_MDMSTS: u8 = 0x08;

/// Write the 16-byte flow-control structure. Linux: `CP210X_SET_FLOW`
pub const SET_FLOW: u8 = 0x13;

/// Read the 16-byte flow-control structure. Linux: `CP210X_GET_FLOW`
pub const GET_FLOW: u8 = 0x14;

/// Write the special-character structure. Linux: `CP210X_SET_CHARS`
pub const SET_CHARS: u8 = 0x19;

/// Set baud rate directly (full 32-bit Hz value).
/// Linux: cp210x.c l.365 `CP210X_SET_BAUDRATE`
pub const SET_BAUDRATE: u8 = 0x1E;

/// Set/clear the break condition. AN571 §5.20 `SET_BREAK`:
/// bmRequestType 0x41, wValue = break state ([`BREAK_ON`] /
/// [`BREAK_OFF`]), wIndex = interface, no data stage.
/// Linux: cp210x.c l.345 `CP210X_SET_BREAK`
pub const SET_BREAK: u8 = 0x05;

/// AN571 §5.20: `SET_BREAK` wValue that starts transmitting a break.
/// Linux: cp210x.c l.396 `BREAK_ON`
pub const BREAK_ON: u16 = 0x0001;

/// AN571 §5.20: `SET_BREAK` wValue that resets (clears) the break.
/// Linux: cp210x.c l.397 `BREAK_OFF`
pub const BREAK_OFF: u16 = 0x0000;

// ── IFC_ENABLE wValue constants ───────────────────────────────────

/// Enable the UART (`wValue` for `IFC_ENABLE`).
/// Linux: cp210x.c l.369 `UART_ENABLE`
pub const UART_ENABLE: u16 = 0x0001;

/// Disable the UART.
/// Linux: cp210x.c l.370 `UART_DISABLE`
pub const UART_DISABLE: u16 = 0x0000;

// ── SET_LINE_CTL bit fields ───────────────────────────────────────

// Data bits — bits 11:8
// Linux: cp210x.c l.376–380
pub const BITS_DATA_MASK: u16 = 0x0F00;
pub const BITS_DATA_5: u16 = 0x0500;
pub const BITS_DATA_6: u16 = 0x0600;
pub const BITS_DATA_7: u16 = 0x0700;
pub const BITS_DATA_8: u16 = 0x0800;

// Parity — bits 7:4
// Linux: cp210x.c l.383–388
pub const BITS_PARITY_NONE: u16 = 0x0000;
pub const BITS_PARITY_ODD: u16 = 0x0010;
pub const BITS_PARITY_EVEN: u16 = 0x0020;
pub const BITS_PARITY_MARK: u16 = 0x0030;
pub const BITS_PARITY_SPACE: u16 = 0x0040;

// Stop bits — bits 3:0
// Linux: cp210x.c l.390–393
pub const BITS_STOP_1: u16 = 0x0000;
pub const BITS_STOP_1_5: u16 = 0x0001;
pub const BITS_STOP_2: u16 = 0x0002;

/// `SET_LINE_CTL` wValue for 8 data bits, no parity, one stop bit: the
/// `CS8` default `cp210x_set_termios` (cp210x.c l.1256) programs.
pub const LINE_CTL_8N1: u16 = BITS_DATA_8 | BITS_PARITY_NONE | BITS_STOP_1;

// ── SET_MHS and GET_MDMSTS bit fields ─────────────────────────────

// SET_MHS wValue bits — Linux: cp210x.c l.400–407
pub const CONTROL_DTR: u16 = 0x0001;
pub const CONTROL_RTS: u16 = 0x0002;
pub const CONTROL_CTS: u16 = 0x0010;
pub const CONTROL_DSR: u16 = 0x0020;
pub const CONTROL_RING: u16 = 0x0040;
pub const CONTROL_DCD: u16 = 0x0080;
/// Write-enable bit for DTR: must be set to actually change DTR.
pub const CONTROL_WRITE_DTR: u16 = 0x0100;
/// Write-enable bit for RTS: must be set to actually change RTS.
pub const CONTROL_WRITE_RTS: u16 = 0x0200;

// ── USB ids ───────────────────────────────────────────────────────

/// Silicon Labs vendor id.
/// Linux: cp210x.c `id_table` (l.170+, `USB_DEVICE(0x10C4, …)`)
pub const VID_SILABS: u16 = 0x10C4;
/// CP2102 / CP2104 (and CP2102N) factory default. Linux: cp210x.c l.170.
pub const PID_CP2102: u16 = 0xEA60;
/// CP2101 factory default. Linux: cp210x.c l.171.
pub const PID_CP2101: u16 = 0xEA61;
/// CP2103 (Windows Update PID). Linux: cp210x.c l.172.
pub const PID_CP2103: u16 = 0xEA63;
/// CP2105 dual-port factory default. Linux: cp210x.c l.173.
pub const PID_CP2105: u16 = 0xEA70;
/// CP2108 quad-port. Linux: cp210x.c l.174.
pub const PID_CP2108: u16 = 0xEA71;
/// 10C4:EA80, carried by the built-in dispatch table (labelled CP2109
/// there). Linux `cp210x.c` has no entry for it.
pub const PID_EA80: u16 = 0xEA80;

/// The CP210x product ids of the built-in VID/PID dispatch table
/// (`narf-drivers-usb`'s `serial::KNOWN_IDS`), in table order, all under
/// [`VID_SILABS`].
pub const PIDS: [u16; 6] = [
    PID_CP2102, PID_CP2101, PID_CP2103, PID_CP2105, PID_CP2108, PID_EA80,
];

// ── Flow control (AN571 SET_FLOW / Linux cp210x_set_flow_control) ──

/// Length of the `cp210x_flow_ctl` structure read by GET_FLOW and
/// written by SET_FLOW: four little-endian `u32` fields
/// (`ulControlHandshake`, `ulFlowReplace`, `ulXonLimit`,
/// `ulXoffLimit`).
pub const FLOW_CTL_LEN: usize = 16;

// ulControlHandshake fields (Linux cp210x.c `cp210x_set_flow_control`).
pub const FLOW_HANDSHAKE_DTR_MASK: u32 = 0x0000_0003;
pub const FLOW_HANDSHAKE_DTR_INACTIVE: u32 = 0;
pub const FLOW_HANDSHAKE_DTR_ACTIVE: u32 = 1;
pub const FLOW_HANDSHAKE_DTR_FLOW: u32 = 2;
pub const FLOW_HANDSHAKE_CTS: u32 = 1 << 3;
pub const FLOW_HANDSHAKE_DSR: u32 = 1 << 4;
pub const FLOW_HANDSHAKE_DCD: u32 = 1 << 5;
pub const FLOW_HANDSHAKE_DSR_SENSITIVITY: u32 = 1 << 6;

// ulFlowReplace fields (Linux cp210x.c `cp210x_set_flow_control`).
pub const FLOW_REPLACE_AUTO_TRANSMIT: u32 = 1 << 0;
pub const FLOW_REPLACE_AUTO_RECEIVE: u32 = 1 << 1;
pub const FLOW_REPLACE_RTS_MASK: u32 = 0x0000_00c0;
pub const FLOW_REPLACE_RTS_INACTIVE: u32 = 0;
pub const FLOW_REPLACE_RTS_ACTIVE: u32 = 1 << 6;
pub const FLOW_REPLACE_RTS_FLOW: u32 = 2 << 6;

/// XON/XOFF characters programmed through SET_CHARS when software
/// flow control is enabled (the standard DC1/DC3 pair Linux uses
/// from the termios START/STOP characters by default).
pub const XON_CHAR: u8 = 0x11;
pub const XOFF_CHAR: u8 = 0x13;

/// Receive-buffer limits Linux programs for IXOFF.
pub const FLOW_XON_XOFF_LIMIT: u32 = 128;

/// The six-byte `cp210x_special_chars` payload for SET_CHARS:
/// EOF/error/break/event are zero, XON/XOFF carry DC1/DC3.
pub const fn special_chars() -> [u8; 6] {
    [0, 0, 0, 0, XON_CHAR, XOFF_CHAR]
}

/// Apply a flow-control selection to a GET_FLOW structure.
///
/// This is the pure transform half of Linux
/// `cp210x_set_flow_control`: unrelated bits read from the device
/// are preserved, DSR/DCD handshaking and DSR sensitivity are
/// cleared, DTR/RTS are encoded as active/inactive or, for RTS
/// under hardware flow control, as device-driven. Software flow
/// control enables both auto-transmit (IXON) and auto-receive
/// (IXOFF) and programs both limits to
/// [`FLOW_XON_XOFF_LIMIT`]; otherwise the auto bits are cleared
/// and the limits are preserved.
pub const fn apply_flow_control(
    current: [u8; FLOW_CTL_LEN],
    rts_cts: bool,
    xon_xoff: bool,
    dtr: bool,
    rts: bool,
) -> [u8; FLOW_CTL_LEN] {
    let mut handshake = u32::from_le_bytes([current[0], current[1], current[2], current[3]]);
    let mut replace = u32::from_le_bytes([current[4], current[5], current[6], current[7]]);
    let mut xon_limit = u32::from_le_bytes([current[8], current[9], current[10], current[11]]);
    let mut xoff_limit = u32::from_le_bytes([current[12], current[13], current[14], current[15]]);

    handshake &= !(FLOW_HANDSHAKE_DTR_MASK
        | FLOW_HANDSHAKE_DSR
        | FLOW_HANDSHAKE_DCD
        | FLOW_HANDSHAKE_DSR_SENSITIVITY);
    handshake |= if dtr {
        FLOW_HANDSHAKE_DTR_ACTIVE
    } else {
        FLOW_HANDSHAKE_DTR_INACTIVE
    };
    if rts_cts {
        handshake |= FLOW_HANDSHAKE_CTS;
    } else {
        handshake &= !FLOW_HANDSHAKE_CTS;
    }

    replace &= !(FLOW_REPLACE_AUTO_TRANSMIT | FLOW_REPLACE_AUTO_RECEIVE | FLOW_REPLACE_RTS_MASK);
    if rts_cts {
        if rts {
            replace |= FLOW_REPLACE_RTS_FLOW;
        }
    } else if rts {
        replace |= FLOW_REPLACE_RTS_ACTIVE;
    }
    if xon_xoff {
        replace |= FLOW_REPLACE_AUTO_TRANSMIT | FLOW_REPLACE_AUTO_RECEIVE;
        xon_limit = FLOW_XON_XOFF_LIMIT;
        xoff_limit = FLOW_XON_XOFF_LIMIT;
    }

    let h = handshake.to_le_bytes();
    let r = replace.to_le_bytes();
    let x = xon_limit.to_le_bytes();
    let y = xoff_limit.to_le_bytes();
    [
        h[0], h[1], h[2], h[3], r[0], r[1], r[2], r[3], x[0], x[1], x[2], x[3], y[0], y[1], y[2],
        y[3],
    ]
}

// ── Control transfer builders ─────────────────────────────────────

/// Build the control transfer parameters for `SET_BAUDRATE`.
///
/// `SET_BAUDRATE` takes the baud rate directly as a 32-bit
/// little-endian value in the data stage.
///
/// Returns `(bmRequestType, bRequest, wValue, wIndex, data[4])` for
/// a control-out transfer.  `iface` is the USB interface number.
///
/// Linux: cp210x.c `cp210x_change_speed` l.1075
/// `cp210x_write_u32_reg(port, CP210X_SET_BAUDRATE, baud)`
pub const fn build_set_baudrate(baud: u32, iface: u8) -> (u8, u8, u16, u16, [u8; 4]) {
    (
        REQTYPE_HOST_TO_INTERFACE,
        SET_BAUDRATE,
        0,
        iface as u16,
        baud.to_le_bytes(),
    )
}

/// Build the control transfer parameters for `IFC_ENABLE`.
///
/// Pass `true` for `UART_ENABLE` or `false` for `UART_DISABLE`.
/// Returns `(bmRequestType, bRequest, wValue, wIndex, wLength)`.
///
/// Linux: cp210x.c `cp210x_open` l.782 / `cp210x_close` l.814
pub const fn build_ifc_enable(enable: bool, iface: u8) -> (u8, u8, u16, u16, u16) {
    let v = if enable { UART_ENABLE } else { UART_DISABLE };
    (REQTYPE_HOST_TO_INTERFACE, IFC_ENABLE, v, iface as u16, 0)
}

/// Encode DTR / RTS state into the `wValue` for `SET_MHS`.
///
/// CONTROL_WRITE_DTR and CONTROL_WRITE_RTS must be set alongside the
/// value bits so the chip actually updates the corresponding signal.
///
/// Linux: cp210x.c `cp210x_tiocmset_port` l.1337.
pub const fn encode_modem_ctrl(dtr: bool, rts: bool) -> u16 {
    let mut v: u16 = CONTROL_WRITE_DTR | CONTROL_WRITE_RTS;
    if dtr {
        v |= CONTROL_DTR;
    }
    if rts {
        v |= CONTROL_RTS;
    }
    v
}

/// Pack a USB SETUP packet (USB 2.0 §9.3): `bmRequestType`, `bRequest`,
/// then `wValue`, `wIndex` and `wLength` little-endian.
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
    fn set_baudrate_carries_rate_in_data_stage() {
        let (rt, req, value, index, data) = build_set_baudrate(115_200, 0);
        assert_eq!(rt, REQTYPE_HOST_TO_INTERFACE);
        assert_eq!(req, SET_BAUDRATE);
        assert_eq!(value, 0);
        assert_eq!(index, 0);
        assert_eq!(u32::from_le_bytes(data), 115_200);
        assert_eq!(data, [0x00, 0xC2, 0x01, 0x00]);
        // wIndex is the interface (CP2105 second port).
        assert_eq!(build_set_baudrate(9600, 1).3, 1);
    }

    #[test]
    fn ifc_enable_and_disable() {
        assert_eq!(
            build_ifc_enable(true, 0),
            (REQTYPE_HOST_TO_INTERFACE, IFC_ENABLE, UART_ENABLE, 0, 0)
        );
        assert_eq!(build_ifc_enable(false, 2).2, UART_DISABLE);
        assert_eq!(build_ifc_enable(false, 2).3, 2);
    }

    #[test]
    fn line_ctl_8n1() {
        assert_eq!(LINE_CTL_8N1, 0x0800);
        assert_eq!(LINE_CTL_8N1 & BITS_DATA_MASK, BITS_DATA_8);
        assert_eq!(LINE_CTL_8N1 & 0x00F0, BITS_PARITY_NONE);
        assert_eq!(LINE_CTL_8N1 & 0x000F, BITS_STOP_1);
    }

    #[test]
    fn modem_ctrl_always_sets_write_enables() {
        assert_eq!(encode_modem_ctrl(true, true), 0x0303);
        assert_eq!(encode_modem_ctrl(true, false), 0x0301);
        assert_eq!(encode_modem_ctrl(false, true), 0x0302);
        assert_eq!(encode_modem_ctrl(false, false), 0x0300);
    }

    #[test]
    fn setup_packet_is_little_endian() {
        assert_eq!(
            setup_packet(REQTYPE_HOST_TO_INTERFACE, SET_BAUDRATE, 0, 1, 4),
            [0x41, 0x1E, 0x00, 0x00, 0x01, 0x00, 0x04, 0x00]
        );
        assert_eq!(
            setup_packet(
                REQTYPE_HOST_TO_INTERFACE,
                SET_MHS,
                encode_modem_ctrl(true, true),
                0,
                0
            ),
            [0x41, 0x07, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn flow_control_transform_matches_linux_fields() {
        // Start from unrelated set bits in every field; the
        // transform must preserve bits Linux does not own.
        let mut current = [0xffu8; FLOW_CTL_LEN];
        current[8..12].copy_from_slice(&7u32.to_le_bytes());
        current[12..16].copy_from_slice(&9u32.to_le_bytes());

        let none = apply_flow_control(current, false, false, true, false);
        let handshake = u32::from_le_bytes(none[0..4].try_into().unwrap());
        let replace = u32::from_le_bytes(none[4..8].try_into().unwrap());
        assert_eq!(
            handshake & FLOW_HANDSHAKE_DTR_MASK,
            FLOW_HANDSHAKE_DTR_ACTIVE
        );
        assert_eq!(handshake & FLOW_HANDSHAKE_CTS, 0);
        assert_eq!(
            handshake & (FLOW_HANDSHAKE_DSR | FLOW_HANDSHAKE_DCD | FLOW_HANDSHAKE_DSR_SENSITIVITY),
            0
        );
        assert_eq!(replace & FLOW_REPLACE_RTS_MASK, FLOW_REPLACE_RTS_INACTIVE);
        assert_eq!(
            replace & (FLOW_REPLACE_AUTO_TRANSMIT | FLOW_REPLACE_AUTO_RECEIVE),
            0
        );
        assert_eq!(u32::from_le_bytes(none[8..12].try_into().unwrap()), 7);
        assert_eq!(u32::from_le_bytes(none[12..16].try_into().unwrap()), 9);

        let hw = apply_flow_control(current, true, false, false, true);
        let handshake = u32::from_le_bytes(hw[0..4].try_into().unwrap());
        let replace = u32::from_le_bytes(hw[4..8].try_into().unwrap());
        assert_eq!(
            handshake & FLOW_HANDSHAKE_DTR_MASK,
            FLOW_HANDSHAKE_DTR_INACTIVE
        );
        assert_ne!(handshake & FLOW_HANDSHAKE_CTS, 0);
        assert_eq!(replace & FLOW_REPLACE_RTS_MASK, FLOW_REPLACE_RTS_FLOW);

        let sw = apply_flow_control(current, false, true, true, true);
        let replace = u32::from_le_bytes(sw[4..8].try_into().unwrap());
        assert_eq!(replace & FLOW_REPLACE_RTS_MASK, FLOW_REPLACE_RTS_ACTIVE);
        assert_eq!(
            replace & (FLOW_REPLACE_AUTO_TRANSMIT | FLOW_REPLACE_AUTO_RECEIVE),
            FLOW_REPLACE_AUTO_TRANSMIT | FLOW_REPLACE_AUTO_RECEIVE
        );
        assert_eq!(
            u32::from_le_bytes(sw[8..12].try_into().unwrap()),
            FLOW_XON_XOFF_LIMIT
        );
        assert_eq!(
            u32::from_le_bytes(sw[12..16].try_into().unwrap()),
            FLOW_XON_XOFF_LIMIT
        );
        assert_eq!(special_chars(), [0, 0, 0, 0, 0x11, 0x13]);
        assert_eq!((SET_FLOW, GET_FLOW, SET_CHARS), (0x13, 0x14, 0x19));
    }

    #[test]
    fn id_table_matches_builtin_order() {
        assert_eq!(VID_SILABS, 0x10C4);
        assert_eq!(PIDS, [0xEA60, 0xEA61, 0xEA63, 0xEA70, 0xEA71, 0xEA80]);
    }
}
