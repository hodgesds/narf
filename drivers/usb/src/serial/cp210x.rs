// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Silicon Labs CP210x USB-to-serial adapter driver — clean-room.
//!
//! ## Hardware overview
//!
//! The CP210x family (CP2101 / CP2102 / CP2103 / CP2104 / CP2105)
//! from Silicon Labs is a low-cost USB-to-serial bridge found in
//! many embedded development boards.  The USB interface presents
//! bulk-OUT (TX) and bulk-IN (RX) endpoints for data, and an
//! interrupt-IN endpoint for modem status notifications.
//!
//! Configuration is via vendor-specific control transfers using
//! `bmRequestType = 0x41` (host-to-interface, vendor class).
//!
//! ## Control interface
//!
//! All configuration requests use `wIndex` = interface number.
//! Notable requests:
//!
//! - `IFC_ENABLE` (0x00):  enable/disable the UART interface
//! - `SET_BAUDDIV` (0x01): set baud clock divisor (legacy)
//! - `SET_LINE_CTL` (0x03): data bits / parity / stop bits
//! - `SET_MHS` (0x07): modem control (DTR / RTS)
//! - `GET_MDMSTS` (0x08): read modem status byte
//! - `SET_BAUDRATE` (0x1E): set baud rate directly (in Hz)
//!
//! ## Line control encoding
//!
//! `SET_LINE_CTL` takes a 16-bit word packed as:
//! ```text
//! bits 11:8   = data bits (5 → 0x500, 6 → 0x600, 7 → 0x700, 8 → 0x800)
//! bits  7:4   = parity (0=none, 1=odd, 2=even, 3=mark, 4=space)
//! bits  3:0   = stop bits (0=1, 1=1.5, 2=2)
//! ```
//!
//! ## Modem control encoding
//!
//! `SET_MHS` uses a mask-plus-value 16-bit word:
//! ```text
//! bit 0: DTR value     bit 8: write DTR (must be 1 to update DTR)
//! bit 1: RTS value     bit 9: write RTS (must be 1 to update RTS)
//! ```
//!
//! ## Linux references
//!
//! `drivers/usb/serial/cp210x.c` — GPL-2.0-only.
//!
//! The wire constants, the VID/PID table and the IFC_ENABLE /
//! SET_BAUDRATE / SET_MHS encoders now live in
//! `narf_drivers_usb_cp210x::codec` (re-exported below), whose header
//! carries the Linux attribution; the loadable `cp210x.ko` uses the same
//! codec.
//!
//! Key symbols cited:
//! - `REQTYPE_*`: cp210x.c l.333–336
//! - `CP210X_IFC_ENABLE`, `CP210X_SET_BAUDDIV`, `CP210X_SET_LINE_CTL`,
//!   `CP210X_SET_MHS`, `CP210X_GET_MDMSTS`, `CP210X_SET_BAUDRATE`:
//!   cp210x.c l.339–364
//! - `UART_ENABLE` / `UART_DISABLE`: cp210x.c l.368–369
//! - `BITS_DATA_*`, `BITS_PARITY_*`, `BITS_STOP_*`: cp210x.c l.375–392
//! - `CONTROL_DTR`, `CONTROL_RTS`, `CONTROL_CTS`, `CONTROL_DSR`,
//!   `CONTROL_RING`, `CONTROL_DCD`, `CONTROL_WRITE_DTR`,
//!   `CONTROL_WRITE_RTS`: cp210x.c l.399–406
//! - `cp210x_tiocmset_port` SET_MHS encoding: cp210x.c l.1336–1403
//! - `cp210x_tiocmget` modem status decode: cp210x.c l.1421–1436
//! - `cp210x_change_speed` SET_BAUDRATE direct: cp210x.c l.1074

use super::{DataBits, FlowControl, ModemStatus, Parity, StopBits, UsbSerial};

// Wire constants, the VID/PID table and the IFC_ENABLE / SET_BAUDRATE /
// SET_MHS encoders live in the shared codec crate so the loadable `.ko`
// uses the same values; re-exported here so existing paths keep resolving.
pub use narf_drivers_usb_cp210x::codec::{
    apply_flow_control, build_ifc_enable, build_set_baudrate, encode_modem_ctrl, setup_packet,
    special_chars, BITS_DATA_5, BITS_DATA_6, BITS_DATA_7, BITS_DATA_8, BITS_DATA_MASK,
    BITS_PARITY_EVEN, BITS_PARITY_MARK, BITS_PARITY_NONE, BITS_PARITY_ODD, BITS_PARITY_SPACE,
    BITS_STOP_1, BITS_STOP_1_5, BITS_STOP_2, BREAK_OFF, BREAK_ON, CONTROL_CTS, CONTROL_DCD,
    CONTROL_DSR, CONTROL_DTR, CONTROL_RING, CONTROL_RTS, CONTROL_WRITE_DTR, CONTROL_WRITE_RTS,
    FLOW_CTL_LEN, GET_FLOW, GET_MDMSTS, IFC_ENABLE, LINE_CTL_8N1, PIDS, PID_CP2101, PID_CP2102,
    PID_CP2103, PID_CP2105, PID_CP2108, PID_EA80, REQTYPE_HOST_TO_INTERFACE,
    REQTYPE_INTERFACE_TO_HOST, SET_BAUDDIV, SET_BAUDRATE, SET_BREAK, SET_CHARS, SET_FLOW,
    SET_LINE_CTL, SET_MHS, UART_DISABLE, UART_ENABLE, VID_SILABS,
};

// ── Line-control encoding ─────────────────────────────────────────

/// Encode data bits / parity / stop bits into the `wValue` word
/// for `SET_LINE_CTL`.
///
/// Linux: cp210x.c `cp210x_set_termios` l.1272–1313.
pub fn encode_line_ctl(data_bits: DataBits, parity: Parity, stop_bits: StopBits) -> u16 {
    let db = match data_bits {
        DataBits::Five => BITS_DATA_5,
        DataBits::Six => BITS_DATA_6,
        DataBits::Seven => BITS_DATA_7,
        DataBits::Eight => BITS_DATA_8,
    };
    let par = match parity {
        Parity::None => BITS_PARITY_NONE,
        Parity::Odd => BITS_PARITY_ODD,
        Parity::Even => BITS_PARITY_EVEN,
        Parity::Mark => BITS_PARITY_MARK,
        Parity::Space => BITS_PARITY_SPACE,
    };
    let stop = match stop_bits {
        StopBits::One => BITS_STOP_1,
        StopBits::OnePointFive => BITS_STOP_1_5,
        StopBits::Two => BITS_STOP_2,
    };
    db | par | stop
}

/// Build the control transfer parameters for `SET_LINE_CTL`.
///
/// Returns `(bmRequestType, bRequest, wValue, wIndex, wLength)`.
/// `wValue` encodes the line format; wIndex = interface number.
///
/// Linux: cp210x.c l.1313
/// `cp210x_write_u16_reg(port, CP210X_SET_LINE_CTL, bits)`
pub fn build_set_line_ctl(
    data_bits: DataBits,
    parity: Parity,
    stop_bits: StopBits,
    iface: u8,
) -> (u8, u8, u16, u16, u16) {
    let bits = encode_line_ctl(data_bits, parity, stop_bits);
    (
        REQTYPE_HOST_TO_INTERFACE,
        SET_LINE_CTL,
        bits,
        iface as u16,
        0,
    )
}

// ── Modem status decode ───────────────────────────────────────────

/// Decode the modem status byte returned by `GET_MDMSTS`.
///
/// Linux: cp210x.c `cp210x_tiocmget` l.1421–1436.
pub fn decode_modem_status(byte: u8) -> ModemStatus {
    let w = byte as u16;
    ModemStatus {
        cts: w & CONTROL_CTS != 0,
        dsr: w & CONTROL_DSR != 0,
        ri: w & CONTROL_RING != 0,
        dcd: w & CONTROL_DCD != 0,
    }
}

// ── Concrete driver state ─────────────────────────────────────────

/// Error type for CP210x operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Cp210xError {
    /// A control transfer failed.
    ControlTransferFailed,
}

/// Per-port state for a bound CP210x device.
#[derive(Debug)]
pub struct Cp210xState {
    /// USB slot ID.
    pub slot_id: u8,
    /// USB interface number.
    pub iface: u8,
    /// Current baud rate (Hz).
    pub baud: u32,
    /// Current line control word.
    pub line_ctl: u16,
    /// Last modem status snapshot.
    pub modem: ModemStatus,
    /// DTR state.
    pub dtr: bool,
    /// RTS state.
    pub rts: bool,
    /// Flow-control selection last recorded for this port. The
    /// wire programming itself is the port layer's configure plan
    /// (AN571 GET_FLOW/SET_FLOW read-modify-write).
    pub flow: FlowControl,
}

impl Cp210xState {
    /// Create a new state block defaulting to 9600 8N1.
    pub fn new(slot_id: u8, iface: u8) -> Self {
        Self {
            slot_id,
            iface,
            baud: 9600,
            line_ctl: encode_line_ctl(DataBits::Eight, Parity::None, StopBits::One),
            modem: ModemStatus::default(),
            dtr: false,
            rts: false,
            flow: FlowControl::None,
        }
    }
}

impl UsbSerial for Cp210xState {
    type Error = Cp210xError;

    fn set_baud(&mut self, rate: u32) -> Result<(), Cp210xError> {
        self.baud = rate;
        Ok(())
    }

    fn set_line(
        &mut self,
        data_bits: DataBits,
        parity: Parity,
        stop_bits: StopBits,
    ) -> Result<(), Cp210xError> {
        self.line_ctl = encode_line_ctl(data_bits, parity, stop_bits);
        Ok(())
    }

    fn set_flow(&mut self, flow: FlowControl) -> Result<(), Cp210xError> {
        // Record the selection; the bound-port layer programs it
        // on the wire through the GET_FLOW/SET_FLOW
        // read-modify-write in its configure plan.
        self.flow = flow;
        Ok(())
    }

    fn set_modem(&mut self, dtr: bool, rts: bool) -> Result<(), Cp210xError> {
        self.dtr = dtr;
        self.rts = rts;
        Ok(())
    }

    fn get_modem(&self) -> Result<ModemStatus, Cp210xError> {
        Ok(self.modem)
    }
}

// ── Tests ─────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_cp210x_set_baudrate_control_transfer() -> TestResult {
        // SET_BAUDRATE for 115200 on interface 0.
        let (bm_rt, b_req, w_val, w_idx, data) = build_set_baudrate(115200, 0);
        if bm_rt != REQTYPE_HOST_TO_INTERFACE {
            return TestResult::Fail("SET_BAUDRATE bmRequestType wrong");
        }
        if b_req != SET_BAUDRATE {
            return TestResult::Fail("SET_BAUDRATE bRequest wrong");
        }
        if w_val != 0 {
            return TestResult::Fail("SET_BAUDRATE wValue must be 0");
        }
        if w_idx != 0 {
            return TestResult::Fail("SET_BAUDRATE wIndex (iface) wrong");
        }
        let baud_back = u32::from_le_bytes(data);
        if baud_back != 115200 {
            return TestResult::Fail("SET_BAUDRATE data payload wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/cp210x",
        smoke_cp210x_set_baudrate_control_transfer
    );

    fn smoke_cp210x_set_line_ctl_8n1() -> TestResult {
        let word = encode_line_ctl(DataBits::Eight, Parity::None, StopBits::One);
        // Data bits 8 → 0x0800
        if word & BITS_DATA_MASK != BITS_DATA_8 {
            return TestResult::Fail("data-bits field not 0x0800 for 8 bits");
        }
        // No parity → 0x0000
        if word & 0x00F0 != BITS_PARITY_NONE {
            return TestResult::Fail("parity field not 0 for None");
        }
        // 1 stop bit → 0x0000
        if word & 0x000F != BITS_STOP_1 {
            return TestResult::Fail("stop-bits field not 0 for 1 stop bit");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/cp210x", smoke_cp210x_set_line_ctl_8n1);

    fn smoke_cp210x_set_line_ctl_7e15() -> TestResult {
        // 7 data bits, even parity, 1.5 stop bits
        let word = encode_line_ctl(DataBits::Seven, Parity::Even, StopBits::OnePointFive);
        if word & BITS_DATA_MASK != BITS_DATA_7 {
            return TestResult::Fail("data-bits field not 0x0700");
        }
        if word & 0x00F0 != BITS_PARITY_EVEN {
            return TestResult::Fail("parity field not even");
        }
        if word & 0x000F != BITS_STOP_1_5 {
            return TestResult::Fail("stop-bits field not 1.5");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/cp210x", smoke_cp210x_set_line_ctl_7e15);

    fn smoke_cp210x_modem_ctrl_both_set() -> TestResult {
        let v = encode_modem_ctrl(true, true);
        // Both WRITE bits must be present.
        if v & CONTROL_WRITE_DTR == 0 {
            return TestResult::Fail("CONTROL_WRITE_DTR missing");
        }
        if v & CONTROL_WRITE_RTS == 0 {
            return TestResult::Fail("CONTROL_WRITE_RTS missing");
        }
        // Both value bits asserted.
        if v & CONTROL_DTR == 0 {
            return TestResult::Fail("CONTROL_DTR missing");
        }
        if v & CONTROL_RTS == 0 {
            return TestResult::Fail("CONTROL_RTS missing");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/cp210x",
        smoke_cp210x_modem_ctrl_both_set
    );

    fn smoke_cp210x_modem_ctrl_dtr_only() -> TestResult {
        let v = encode_modem_ctrl(true, false);
        // WRITE_RTS must still be set (to tell chip to update RTS).
        if v & CONTROL_WRITE_RTS == 0 {
            return TestResult::Fail("CONTROL_WRITE_RTS missing even when RTS=false");
        }
        // RTS value bit must be clear.
        if v & CONTROL_RTS != 0 {
            return TestResult::Fail("CONTROL_RTS should be clear");
        }
        // DTR bits must be set.
        if v & (CONTROL_WRITE_DTR | CONTROL_DTR) != (CONTROL_WRITE_DTR | CONTROL_DTR) {
            return TestResult::Fail("DTR write+value bits missing");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/cp210x",
        smoke_cp210x_modem_ctrl_dtr_only
    );

    fn smoke_cp210x_modem_status_decode() -> TestResult {
        // CTS=0x10, DSR=0x20, RI=0x40, DCD=0x80
        let ms = decode_modem_status(0xF0);
        if !ms.cts || !ms.dsr || !ms.ri || !ms.dcd {
            return TestResult::Fail("0xF0 should assert all modem signals");
        }
        let ms2 = decode_modem_status(0x10);
        if !ms2.cts || ms2.dsr || ms2.ri || ms2.dcd {
            return TestResult::Fail("0x10 should assert only CTS");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/cp210x",
        smoke_cp210x_modem_status_decode
    );

    fn smoke_cp210x_ifc_enable_setup() -> TestResult {
        let (bm_rt, b_req, w_val, _w_idx, _w_len) = build_ifc_enable(true, 0);
        if bm_rt != REQTYPE_HOST_TO_INTERFACE {
            return TestResult::Fail("IFC_ENABLE bmRequestType wrong");
        }
        if b_req != IFC_ENABLE {
            return TestResult::Fail("IFC_ENABLE bRequest wrong");
        }
        if w_val != UART_ENABLE {
            return TestResult::Fail("IFC_ENABLE wValue should be UART_ENABLE");
        }
        let (_, _, w_val2, _, _) = build_ifc_enable(false, 0);
        if w_val2 != UART_DISABLE {
            return TestResult::Fail("IFC_ENABLE false should give UART_DISABLE");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/cp210x", smoke_cp210x_ifc_enable_setup);
}
