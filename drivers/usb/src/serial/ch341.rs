// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! WCH CH340/CH341 USB-to-serial adapter driver — clean-room.
//!
//! ## Hardware overview
//!
//! The CH340/CH341 (WCH, Nanjing Qinheng Microelectronics) is the
//! dominant low-cost USB-to-serial chip.  It exposes a vendor-class
//! USB interface with a bulk-OUT / bulk-IN pair for data and one
//! interrupt-IN endpoint for modem status notifications.
//!
//! Configuration is performed through `CH341_REQ_WRITE_REG`
//! (`bRequest = 0x9A`) control transfers — a single request encodes
//! a 16-bit register address in `wValue` and a 16-bit data word in
//! `wIndex`.  Two register pairs control the UART:
//!
//! - `0x1312` (prescaler high) + `0x0F2C` (divisor low) — baud rate
//! - `0x2518` (line control) — parity / stop / data bits via the
//!   LCR byte in the low byte of `wIndex` (`CH341_REG_LCR2`, the high
//!   byte, is always written as zero)
//!
//! Modem signals are set via `CH341_REQ_MODEM_CTRL` (`0xA4`).
//!
//! ## Baud-rate algorithm
//!
//! The CH341 derives its baud clock from a 48 MHz crystal via:
//!
//! ```text
//! divisor_clock = 48_000_000 / (2^(12 − 3·ps − fact))
//! baud_rate     = divisor_clock / div
//! ```
//!
//! where `ps ∈ 0..=3` (prescaler), `fact ∈ {0,1}` (clock halving
//! flag), and `div ∈ 2..=256`.  The algorithm tries `fact=1` first
//! (higher base clock) and falls back to `fact=0` (halved clock)
//! when `div` would be outside the valid range.
//!
//! The returned 16-bit divisor word is packed as:
//! ```text
//!   bits 15:8  = (0x100 - div) & 0xFF   (two's-complement divisor)
//!   bits  3:2  = fact
//!   bits  1:0  = ps
//! ```
//!
//! ## Linux references
//!
//! `drivers/usb/serial/ch341.c` — GPL-2.0-only.
//!
//! The wire codec (constants, divisor, modem-control word, USB ids) now
//! lives in `narf-drivers-usb-ch341`'s `codec` module, which carries the
//! Linux attribution; it is re-exported below unchanged.
//!
//! Key symbols cited (line numbers in Linux 6.15-rc):
//! - `CH341_REQ_WRITE_REG` (l.56), `CH341_REQ_MODEM_CTRL` (l.58)
//! - `CH341_LCR_*` constants (l.70–79)
//! - `CH341_CLKRATE` / `CH341_CLK_DIV` (l.154–155)
//! - `ch341_get_divisor` algorithm (l.179–241)
//! - `ch341_set_baudrate_lcr` wire encoding (l.253–291)

use super::{DataBits, FlowControl, ModemStatus, Parity, StopBits, UsbSerial};

// USB ids, request codes, register addresses, LCR bits, the baud divisor
// and the modem-control encoder live in the shared codec crate so the
// loadable `.ko` uses the same values; re-exported here so existing paths
// keep resolving.
pub use narf_drivers_usb_ch341::codec::{
    apply_break, baud_control_words, calc_divisor, encode_modem_ctrl, flow_control_write,
    lcr_write, CLKRATE, FLOW_CTL_NONE, FLOW_CTL_RTSCTS, IDS, ID_CH340, ID_CH340K, ID_CH341,
    ID_CH341_ALT, LCR_8N1, LCR_CS5, LCR_CS6, LCR_CS7, LCR_CS8, LCR_ENABLE_PAR, LCR_ENABLE_RX,
    LCR_ENABLE_TX, LCR_MARK_SPACE, LCR_PAR_EVEN, LCR_STOP_BITS_2, MAX_BPS, MIN_BPS, NBREAK_BITS,
    REG_BAUD_HIGH, REG_BAUD_LOW, REG_BREAK, REG_FLOW_CTL, REG_LCR, REQ_MODEM_CTRL, REQ_READ_REG,
    REQ_SERIAL_INIT, REQ_WRITE_REG, RT_DEV_TO_HOST_VENDOR, RT_HOST_TO_DEV_VENDOR,
};

// ── LCR encoding ─────────────────────────────────────────────────

/// Encode data-bits / parity / stop-bits into the CH341 LCR byte.
///
/// The LCR byte is placed in the low byte of `wIndex` for the
/// `REG_LCR` write request.  TX and RX are always enabled.
///
/// Mirrors `ch341_set_baudrate_lcr` parity / stop / data-bits
/// encoding (Linux ch341.c l.526–552).
pub fn encode_lcr(data_bits: DataBits, parity: Parity, stop_bits: StopBits) -> u8 {
    let mut lcr = LCR_ENABLE_RX | LCR_ENABLE_TX;

    lcr |= match data_bits {
        DataBits::Five => LCR_CS5,
        DataBits::Six => LCR_CS6,
        DataBits::Seven => LCR_CS7,
        DataBits::Eight => LCR_CS8,
    };

    match parity {
        Parity::None => {}
        Parity::Odd => {
            lcr |= LCR_ENABLE_PAR;
            // ODD: PAR_EVEN=0, MARK_SPACE=0
        }
        Parity::Even => {
            lcr |= LCR_ENABLE_PAR | LCR_PAR_EVEN;
        }
        Parity::Mark => {
            lcr |= LCR_ENABLE_PAR | LCR_MARK_SPACE;
        }
        Parity::Space => {
            lcr |= LCR_ENABLE_PAR | LCR_PAR_EVEN | LCR_MARK_SPACE;
        }
    }

    if stop_bits == StopBits::Two {
        lcr |= LCR_STOP_BITS_2;
    }

    lcr
}

// ── Control-transfer packet builders ─────────────────────────────

/// Build the `(wValue, wIndex)` pair for a line-control write.
///
/// `wIndex` carries the LCR byte in bits 7:0 and 0 (the unused
/// `CH341_REG_LCR2`) in bits 15:8.
/// Linux: ch341_set_baudrate_lcr l.282 → wValue=0x2518, wIndex=lcr
pub fn lcr_control_word(data_bits: DataBits, parity: Parity, stop_bits: StopBits) -> (u16, u16) {
    lcr_write(encode_lcr(data_bits, parity, stop_bits))
}

// ── Modem-status decode ───────────────────────────────────────────

/// Decode the modem status byte from a CH341 interrupt-IN report.
///
/// The CH341 interrupt-IN endpoint delivers a 4-byte status packet.
/// Byte 0 carries the modem status bits, active-low per RS-232
/// convention:
/// - bit 0: CTS inverted (0 = CTS asserted)
/// - bit 1: DSR inverted
/// - bit 2: RI inverted
/// - bit 3: DCD inverted
///
/// Linux: ch341.c `ch341_update_status` l.302+ reads reg 0x0706
/// (two bytes); byte index 0 = modem status, active-low.
pub fn decode_modem_status(byte: u8) -> ModemStatus {
    ModemStatus {
        cts: (byte & 0x01) == 0,
        dsr: (byte & 0x02) == 0,
        ri: (byte & 0x04) == 0,
        dcd: (byte & 0x08) == 0,
    }
}

// ── Concrete driver state ─────────────────────────────────────────

/// Error type for CH341 operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Ch341Error {
    /// Baud rate not achievable with the CH341 clock.
    UnsupportedBaud(u32),
    /// Flow-control mode with no CH341 hardware encoding
    /// (XON/XOFF is a line-discipline function on this family).
    UnsupportedFlow,
    /// A control transfer to the device failed.
    ControlTransferFailed,
}

/// Soft state for a bound CH341 device.
///
/// Holds the USB slot ID and the current line settings so callers
/// can read them back without a round-trip to the hardware.
///
/// The actual control transfers are issued by the caller via the
/// `build_*` helpers above, keeping this struct `no_std` and free
/// from any xHCI dependency at the codec layer.
#[derive(Debug)]
pub struct Ch341State {
    /// USB slot ID assigned by the xHCI controller.
    pub slot_id: u8,
    /// Current baud rate, bits/second.
    pub baud: u32,
    /// Current line settings (LCR byte).
    pub lcr: u8,
    /// Last modem status snapshot.
    pub modem: ModemStatus,
    /// DTR assertion state.
    pub dtr: bool,
    /// RTS assertion state.
    pub rts: bool,
    /// Flow-control selection last recorded for this port. The
    /// wire programming itself is the port layer's configure plan
    /// (WRITE_REG to the flow-control register pair).
    pub flow: FlowControl,
}

impl Ch341State {
    /// Create a new state block with 9600 8N1 as default line coding.
    pub fn new(slot_id: u8) -> Self {
        Self {
            slot_id,
            baud: 9600,
            lcr: encode_lcr(DataBits::Eight, Parity::None, StopBits::One),
            modem: ModemStatus::default(),
            dtr: false,
            rts: false,
            flow: FlowControl::None,
        }
    }
}

impl UsbSerial for Ch341State {
    type Error = Ch341Error;

    fn set_baud(&mut self, rate: u32) -> Result<(), Ch341Error> {
        if calc_divisor(rate).is_none() {
            return Err(Ch341Error::UnsupportedBaud(rate));
        }
        self.baud = rate;
        Ok(())
    }

    fn set_line(
        &mut self,
        data_bits: DataBits,
        parity: Parity,
        stop_bits: StopBits,
    ) -> Result<(), Ch341Error> {
        self.lcr = encode_lcr(data_bits, parity, stop_bits);
        Ok(())
    }

    fn set_flow(&mut self, flow: FlowControl) -> Result<(), Ch341Error> {
        // CH341 programs RTS/CTS through WRITE_REG to the
        // flow-control register pair (0x2727) in the bound-port
        // layer's configure plan. It has no hardware XON/XOFF
        // mode (Linux leaves that to the line discipline), so
        // refuse it typed instead of recording a silent no-op.
        if flow == FlowControl::XonXoff {
            return Err(Ch341Error::UnsupportedFlow);
        }
        self.flow = flow;
        Ok(())
    }

    fn set_modem(&mut self, dtr: bool, rts: bool) -> Result<(), Ch341Error> {
        self.dtr = dtr;
        self.rts = rts;
        Ok(())
    }

    fn get_modem(&self) -> Result<ModemStatus, Ch341Error> {
        Ok(self.modem)
    }
}

// ── Tests ─────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_ch341_baud_9600() -> TestResult {
        // 9600 baud must produce a valid (non-None) divisor.
        match calc_divisor(9600) {
            Some(w) => {
                // 9600 falls between MIN_RATES[1]=366 and MIN_RATES[2]=2929
                // (below MIN_RATES[3]=23437), so the selector picks ps=2.
                let _div_high = (w >> 8) as u8;
                let ps = w & 0x03;
                if ps == 2 {
                    TestResult::Pass
                } else {
                    TestResult::Fail("9600 baud: expected ps=2")
                }
            }
            None => TestResult::Fail("9600 baud should produce valid divisor"),
        }
    }
    kernel_test_in!("drivers/usb/serial/ch341", smoke_ch341_baud_9600);

    fn smoke_ch341_baud_115200() -> TestResult {
        match calc_divisor(115200) {
            Some(_) => TestResult::Pass,
            None => TestResult::Fail("115200 baud should be supported"),
        }
    }
    kernel_test_in!("drivers/usb/serial/ch341", smoke_ch341_baud_115200);

    fn smoke_ch341_lcr_8n1() -> TestResult {
        let lcr = encode_lcr(DataBits::Eight, Parity::None, StopBits::One);
        // Must have RX+TX enabled and CS8 bits set.
        if lcr & LCR_ENABLE_RX == 0 {
            return TestResult::Fail("RX enable bit missing");
        }
        if lcr & LCR_ENABLE_TX == 0 {
            return TestResult::Fail("TX enable bit missing");
        }
        if lcr & 0x03 != LCR_CS8 {
            return TestResult::Fail("data-bits field not CS8");
        }
        if lcr & LCR_STOP_BITS_2 != 0 {
            return TestResult::Fail("stop-bits-2 should not be set for 8N1");
        }
        if lcr & LCR_ENABLE_PAR != 0 {
            return TestResult::Fail("parity should not be set for 8N1");
        }
        // The loadable `.ko` programs the codec's 8N1 constant; it must be
        // the byte the built-in encoder produces.
        if lcr != LCR_8N1 {
            return TestResult::Fail("codec LCR_8N1 differs from encode_lcr(8N1)");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/ch341", smoke_ch341_lcr_8n1);

    fn smoke_ch341_lcr_even_parity() -> TestResult {
        let lcr = encode_lcr(DataBits::Eight, Parity::Even, StopBits::One);
        if lcr & LCR_ENABLE_PAR == 0 {
            return TestResult::Fail("PAR_ENABLE missing for even parity");
        }
        if lcr & LCR_PAR_EVEN == 0 {
            return TestResult::Fail("PAR_EVEN missing for even parity");
        }
        if lcr & LCR_MARK_SPACE != 0 {
            return TestResult::Fail("MARK_SPACE must not be set for even parity");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/ch341", smoke_ch341_lcr_even_parity);

    fn smoke_ch341_lcr_word_low_byte() -> TestResult {
        // Linux writes the LCR byte as the whole `wIndex`; the high byte
        // feeds the unused LCR2 register and must stay zero.
        let (reg, index) = lcr_control_word(DataBits::Seven, Parity::Even, StopBits::Two);
        let lcr = encode_lcr(DataBits::Seven, Parity::Even, StopBits::Two);
        if reg != REG_LCR {
            return TestResult::Fail("LCR write must address REG_LCR");
        }
        if index != u16::from(lcr) {
            return TestResult::Fail("LCR byte must be the low byte of wIndex");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/ch341", smoke_ch341_lcr_word_low_byte);

    fn smoke_ch341_baud_control_words() -> TestResult {
        match baud_control_words(9600) {
            Some([(rv, _), (rv2, _)]) => {
                if rv != REG_BAUD_HIGH {
                    return TestResult::Fail("first word must target REG_BAUD_HIGH");
                }
                if rv2 != REG_BAUD_LOW {
                    return TestResult::Fail("second word must target REG_BAUD_LOW");
                }
                TestResult::Pass
            }
            None => TestResult::Fail("9600 baud control words failed"),
        }
    }
    kernel_test_in!("drivers/usb/serial/ch341", smoke_ch341_baud_control_words);

    fn smoke_ch341_modem_ctrl_both_asserted() -> TestResult {
        let w = encode_modem_ctrl(true, true);
        // Active-low: both bits set in control, then inverted.
        let raw: u16 = (1 << 5) | (1 << 6);
        let expected = (!raw) & 0xFF;
        if w != expected {
            return TestResult::Fail("modem ctrl word incorrect");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/ch341",
        smoke_ch341_modem_ctrl_both_asserted
    );

    fn smoke_ch341_modem_status_decode() -> TestResult {
        // All signals active (active-low, so byte=0x00 → all asserted).
        let ms = decode_modem_status(0x00);
        if !ms.cts || !ms.dsr || !ms.ri || !ms.dcd {
            return TestResult::Fail("0x00 should assert all modem signals");
        }
        // No signals active (byte=0xFF).
        let ms2 = decode_modem_status(0xFF);
        if ms2.cts || ms2.dsr || ms2.ri || ms2.dcd {
            return TestResult::Fail("0xFF should deassert all modem signals");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/ch341", smoke_ch341_modem_status_decode);
}
