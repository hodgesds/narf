// SPDX-License-Identifier: GPL-2.0-only
// Copyright 2007, Frank A Kingswood <frank@kingswood-consulting.co.uk>
// Copyright 2007, Werner Cornelius <werner@cornelius-consult.de>
// Copyright 2009, Boris Hajduk <boris@hajduk.org>
// Linux sources for portions of this file:
// - drivers/usb/serial/ch341.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/serial/ch341.c
//   Original authors: Frank A Kingswood, Werner Cornelius, Boris Hajduk
// Modified for NARF.

//! WCH CH340/CH341 wire codec, shared by both builds.
//!
//! Pure constants and arithmetic, no I/O and no allocation: the built-in
//! driver (`narf-drivers-usb`'s `serial::ch341`, which re-exports this
//! module) and the loadable `.ko` (`crate::module_probe`) program the chip
//! with exactly the same values. Moved from the built-in driver with the
//! same results; the encoders became `const fn` so the module folds them at
//! compile time and carries no out-of-line division or panic paths.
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
//! `drivers/usb/serial/ch341.c` (GPL-2.0-only):
//! - `CH341_REQ_*` request codes and `CH341_LCR_*` bits (the defines at
//!   the top of the file)
//! - `id_table` (the USB ids)
//! - `CH341_CLKRATE`, `CH341_CLK_DIV`, `ch341_min_rates`
//! - `ch341_get_divisor` (the divisor algorithm)
//! - `ch341_set_baudrate_lcr` (the register writes)
//! - `ch341_set_handshake` (the active-low modem-control word)

// ── USB ids ───────────────────────────────────────────────────────

/// WCH CH340 (`1A86:7523`).
/// Linux: ch341.c `id_table`
pub const ID_CH340: (u16, u16) = (0x1A86, 0x7523);
/// WCH CH341 (`1A86:5523`).
/// Linux: ch341.c `id_table`
pub const ID_CH341: (u16, u16) = (0x1A86, 0x5523);
/// WCH CH340K (`1A86:7522`).
/// Linux: ch341.c `id_table`
pub const ID_CH340K: (u16, u16) = (0x1A86, 0x7522);
/// CH341 under its alternate vendor id (`4348:5523`).
/// Linux: ch341.c `id_table`
pub const ID_CH341_ALT: (u16, u16) = (0x4348, 0x5523);

/// Every `(vid, pid)` this driver binds, in the built-in dispatch table's
/// order (`narf-drivers-usb`'s `serial::KNOWN_IDS`).
pub const IDS: [(u16, u16); 4] = [ID_CH340, ID_CH341, ID_CH340K, ID_CH341_ALT];

// ── Register/request constants ────────────────────────────────────

/// Write register request (`bRequest`). Encodes reg in `wValue`,
/// data in `wIndex`.
/// Linux: ch341.c `CH341_REQ_WRITE_REG`
pub const REQ_WRITE_REG: u8 = 0x9A;

/// Read register request.
/// Linux: ch341.c `CH341_REQ_READ_REG`
pub const REQ_READ_REG: u8 = 0x95;

/// Serial port init request.
/// Linux: ch341.c `CH341_REQ_SERIAL_INIT`
pub const REQ_SERIAL_INIT: u8 = 0xA1;

/// Modem control request (`bRequest`). Active-low DTR/RTS in `wValue`.
/// Linux: ch341.c `CH341_REQ_MODEM_CTRL`
pub const REQ_MODEM_CTRL: u8 = 0xA4;

/// `bmRequestType` for host-to-device vendor-class interface requests.
pub const RT_HOST_TO_DEV_VENDOR: u8 = 0x40;

/// `bmRequestType` for device-to-host vendor-class interface requests.
pub const RT_DEV_TO_HOST_VENDOR: u8 = 0xC0;

// Baud-rate register addresses written via `REQ_WRITE_REG`.
// Each `wValue` selects which register pair to write.
/// High prescaler register address in `wValue`.
/// Linux: ch341.c `ch341_set_baudrate_lcr` → wValue = 0x1312
/// (`CH341_REG_DIVISOR << 8 | CH341_REG_PRESCALER`)
pub const REG_BAUD_HIGH: u16 = 0x1312;
/// Low divisor register address in `wValue`.
pub const REG_BAUD_LOW: u16 = 0x0F2C;

/// Flow-control register pair address in `wValue`
/// (`CH341_REG_FLOW_CTL << 8 | CH341_REG_FLOW_CTL`).
/// Linux: ch341.c `ch341_set_flow_control`
pub const REG_FLOW_CTL: u16 = 0x2727;

/// Flow-control register value: no hardware flow control.
/// Linux: ch341.c `CH341_FLOW_CTL_NONE`
pub const FLOW_CTL_NONE: u8 = 0x00;

/// Flow-control register value: RTS/CTS hardware flow control.
/// Linux: ch341.c `CH341_FLOW_CTL_RTSCTS`
pub const FLOW_CTL_RTSCTS: u8 = 0x01;

/// Break register pair address in `wValue`
/// (`CH341_REG_LCR << 8 | CH341_REG_BREAK`).
/// Linux: ch341.c `ch341_break_ctl`
pub const REG_BREAK: u16 = 0x1805;

/// Active-low break bit in the first break-register byte.
/// Linux: ch341.c `CH341_NBREAK_BITS`
pub const NBREAK_BITS: u8 = 0x01;

/// Line-control register address.
/// Linux: ch341.c `ch341_set_baudrate_lcr` → wValue = 0x2518
/// (`CH341_REG_LCR2 << 8 | CH341_REG_LCR`)
pub const REG_LCR: u16 = 0x2518;

// ── LCR bit definitions ───────────────────────────────────────────

/// Enable receiver (LCR bit 7).
/// Linux: ch341.c `CH341_LCR_ENABLE_RX`
pub const LCR_ENABLE_RX: u8 = 0x80;
/// Enable transmitter (LCR bit 6).
/// Linux: ch341.c `CH341_LCR_ENABLE_TX`
pub const LCR_ENABLE_TX: u8 = 0x40;
/// Mark/space parity (LCR bit 5).
/// Linux: ch341.c `CH341_LCR_MARK_SPACE`
pub const LCR_MARK_SPACE: u8 = 0x20;
/// Even parity (LCR bit 4).
/// Linux: ch341.c `CH341_LCR_PAR_EVEN`
pub const LCR_PAR_EVEN: u8 = 0x10;
/// Parity enable (LCR bit 3).
/// Linux: ch341.c `CH341_LCR_ENABLE_PAR`
pub const LCR_ENABLE_PAR: u8 = 0x08;
/// 2 stop bits (LCR bit 2); cleared = 1 stop bit.
/// Linux: ch341.c `CH341_LCR_STOP_BITS_2`
pub const LCR_STOP_BITS_2: u8 = 0x04;
/// Data bits: 8 = CS8 (bits 1:0 = 0b11).
/// Linux: ch341.c `CH341_LCR_CS8`
pub const LCR_CS8: u8 = 0x03;
/// Data bits: 7 (bits 1:0 = 0b10).
/// Linux: ch341.c `CH341_LCR_CS7`
pub const LCR_CS7: u8 = 0x02;
/// Data bits: 6 (bits 1:0 = 0b01).
/// Linux: ch341.c `CH341_LCR_CS6`
pub const LCR_CS6: u8 = 0x01;
/// Data bits: 5 (bits 1:0 = 0b00).
/// Linux: ch341.c `CH341_LCR_CS5`
pub const LCR_CS5: u8 = 0x00;

/// 8 data bits, no parity, one stop bit, RX and TX enabled: the LCR byte
/// the built-in `encode_lcr(Eight, None, One)` produces.
/// Linux: ch341.c `ch341_port_probe` sets the same 8N1 default
/// (`CH341_LCR_ENABLE_RX | CH341_LCR_ENABLE_TX | CH341_LCR_CS8`).
pub const LCR_8N1: u8 = LCR_ENABLE_RX | LCR_ENABLE_TX | LCR_CS8;

// ── Clock constants ───────────────────────────────────────────────

/// Base crystal frequency: 48 MHz.
/// Linux: ch341.c `CH341_CLKRATE`
pub const CLKRATE: u32 = 48_000_000;

/// Minimum acceptable baud rate ≈ 46 bps (ps=0, fact=0, div=256×2).
pub const MIN_BPS: u32 = 46;
/// Maximum baud rate = 48_000_000 / (2^(12-3*3-0) * 2) = 2_000_000.
pub const MAX_BPS: u32 = 2_000_000;

/// Per-`ps` minimum rates where using `fact=1` is still possible.
/// Linux: ch341.c `ch341_min_rates`.
/// Rate must exceed `ch341_min_rates[ps]` to use `ps`.
const MIN_RATES: [u32; 4] = [
    // ps=0: CLK_DIV(0,1) * 512 = 2^11 * 512 = clk/512/512 ≈ 183
    CLKRATE / (1 << 11) / 512,
    // ps=1: CLK_DIV(1,1) * 512 = 2^8 * 512
    CLKRATE / (1 << 8) / 512,
    // ps=2: CLK_DIV(2,1) * 512 = 2^5 * 512
    CLKRATE / (1 << 5) / 512,
    // ps=3: CLK_DIV(3,1) * 512 = 2^2 * 512
    CLKRATE / (1 << 2) / 512,
];

// ── Divisor calculation ───────────────────────────────────────────

/// Compute the packed 16-bit divisor word for the given baud rate.
///
/// The word is written as `wIndex` of `REG_BAUD_HIGH`; its low byte
/// (plus `0x30`) is the `wIndex` of `REG_BAUD_LOW`
/// (see [`baud_control_words`]).
///
/// Mirrors `ch341_get_divisor` in Linux ch341.c. `const` so the module
/// folds it at compile time.
///
/// Returns `None` for unsupported rates (out of [MIN_BPS, MAX_BPS]).
pub const fn calc_divisor(baud: u32) -> Option<u16> {
    // `clamp(MIN_BPS, MAX_BPS)`, spelled out for `const fn`.
    let baud = if baud < MIN_BPS {
        MIN_BPS
    } else if baud > MAX_BPS {
        MAX_BPS
    } else {
        baud
    };

    // Find the highest prescaler ps such that baud > MIN_RATES[ps].
    let mut ps: i32 = 3;
    while ps >= 0 {
        if baud > MIN_RATES[ps as usize] {
            break;
        }
        ps -= 1;
    }
    if ps < 0 {
        return None;
    }
    let ps = ps as u32;

    // Start with fact=1 (higher base clock).
    let mut fact: u32 = 1;
    // CLK_DIV(ps, fact) = 1 << (12 - 3*ps - fact)
    let mut clk_div: u32 = 1u32 << (12 - 3 * ps - fact);
    let mut div = CLKRATE / (clk_div * baud);

    // Fall back to fact=0 if div is outside [9, 255].
    if div < 9 || div > 255 {
        div /= 2;
        clk_div *= 2;
        fact = 0;
    }

    if div < 2 {
        return None;
    }

    // Round to closer divisor (scaled by 16 to avoid rounding errors on
    // low rates). Linux: ch341_get_divisor, "Pick next divisor if
    // resulting rate is closer to the requested one".
    let actual_lo = 16 * CLKRATE / at_least_one(clk_div * div);
    let actual_hi = 16 * CLKRATE / at_least_one(clk_div * (div + 1));
    let target = 16 * baud;
    if actual_lo.saturating_sub(target) >= target.saturating_sub(actual_hi) {
        div += 1;
    }

    // Prefer lower base clock (fact=0) if div is even.
    // Linux: ch341_get_divisor, "Prefer lower base clock (fact = 0) if
    // even divisor".
    if fact == 1 && div % 2 == 0 {
        div /= 2;
        fact = 0;
    }

    // Pack: bits 15:8 = (0x100 - div), bits 3:2 = fact, bits 1:0 = ps
    let word = (((0x100u32.wrapping_sub(div)) & 0xFF) << 8) | (fact << 2) | ps;
    Some(word as u16)
}

/// `x.max(1)`, spelled out for `const fn`.
const fn at_least_one(x: u32) -> u32 {
    if x == 0 {
        1
    } else {
        x
    }
}

// ── Control-transfer packet builders ─────────────────────────────

/// Build the two `wValue`/`wIndex` pairs for a baud-rate write.
///
/// Returns `[(reg_addr, data_word), (reg_addr, data_word)]` where
/// each tuple is `(wValue, wIndex)` for a `REQ_WRITE_REG` control
/// transfer.  Returns `None` if `baud` is not achievable.
///
/// Linux: ch341.c `ch341_set_baudrate_lcr` writes the divisor word to
/// `wValue=0x1312`; the second write to `wValue=0x0F2C` is the built-in
/// driver's, kept unchanged.
pub const fn baud_control_words(baud: u32) -> Option<[(u16, u16); 2]> {
    let div_word = match calc_divisor(baud) {
        Some(word) => word,
        None => return None,
    };
    // High prescaler register: wIndex = divisor word
    // Low divisor register: wIndex = low byte of divisor | 0x0030
    //   (keep bits 5:4 set; they enable the baud generator in the
    //    chip's internal state machine.)
    let low_byte = (div_word & 0xFF) | 0x30;
    Some([(REG_BAUD_HIGH, div_word), (REG_BAUD_LOW, low_byte)])
}

/// Build the `(wValue, wIndex)` pair that writes the LCR byte `lcr`.
///
/// `wValue` addresses `CH341_REG_LCR2 << 8 | CH341_REG_LCR`, and the
/// chip takes the data byte for the low register (`REG_LCR`, 0x18)
/// from bits 7:0 of `wIndex` and the one for `CH341_REG_LCR2` (0x25)
/// from bits 15:8. LCR2 is unused on version 0x30+ parts and must be
/// zero, so `wIndex` is the bare LCR byte.
/// Linux: ch341.c `ch341_set_baudrate_lcr` →
/// `ch341_control_out(dev, CH341_REQ_WRITE_REG,
/// CH341_REG_LCR2 << 8 | CH341_REG_LCR, lcr)`.
pub const fn lcr_write(lcr: u8) -> (u16, u16) {
    (REG_LCR, lcr as u16)
}

// ── Modem control ─────────────────────────────────────────────────

/// Encode the modem-control `wValue` for `REQ_MODEM_CTRL`.
///
/// The CH341 uses active-low logic: clear DTR bit → DTR asserted.
/// Linux: ch341.c `ch341_set_handshake` →
/// `ch341_control_out(dev, CH341_REQ_MODEM_CTRL, ~control, 0)`
/// where `control` has bit 5 = DTR (`CH341_BIT_DTR`), bit 6 = RTS
/// (`CH341_BIT_RTS`).
pub const fn encode_modem_ctrl(dtr: bool, rts: bool) -> u16 {
    let mut control: u16 = 0;
    if dtr {
        control |= 1 << 5;
    }
    if rts {
        control |= 1 << 6;
    }
    // Active-low: invert the low 8 bits.
    (!control) & 0xFF
}

/// Build the `(wValue, wIndex)` pair that programs hardware flow
/// control. Linux writes the same flow-control byte to both
/// halves of the register pair: `wIndex` is `0x0101` for RTS/CTS
/// and `0x0000` for none (`ch341_set_flow_control`). CH341 has no
/// hardware XON/XOFF mode in Linux; software flow control remains
/// a line-discipline function there.
pub const fn flow_control_write(rts_cts: bool) -> (u16, u16) {
    let flow = if rts_cts {
        FLOW_CTL_RTSCTS
    } else {
        FLOW_CTL_NONE
    } as u16;
    (REG_FLOW_CTL, (flow << 8) | flow)
}

/// Apply a break selection to the two bytes read from
/// [`REG_BREAK`]. Entering break clears `CH341_NBREAK_BITS` in
/// byte 0 and `CH341_LCR_ENABLE_TX` in byte 1; leaving break sets
/// both. All other register bits are preserved. This is the pure
/// transform half of Linux `ch341_break_ctl` (the read and the
/// write-back are the caller's control transfers).
pub const fn apply_break(current: [u8; 2], on: bool) -> [u8; 2] {
    let mut out = current;
    if on {
        out[0] &= !NBREAK_BITS;
        out[1] &= !LCR_ENABLE_TX;
    } else {
        out[0] |= NBREAK_BITS;
        out[1] |= LCR_ENABLE_TX;
    }
    out
}

// ── Host tests ────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn divisor_words_match_the_linux_algorithm() {
        // (0x100 - div) << 8 | fact << 2 | ps, worked through
        // ch341_get_divisor by hand for each rate.
        assert_eq!(calc_divisor(9600), Some(0xB202));
        assert_eq!(calc_divisor(19_200), Some(0xD902));
        assert_eq!(calc_divisor(57_600), Some(0x9803));
        assert_eq!(calc_divisor(115_200), Some(0xCC03));
        assert_eq!(calc_divisor(921_600), Some(0xF307));
    }

    #[test]
    fn divisor_prescaler_for_9600_is_two() {
        // 9600 lies between MIN_RATES[2] = 2929 and MIN_RATES[3] = 23437.
        let word = calc_divisor(9600).unwrap();
        assert_eq!(word & 0x03, 2);
    }

    #[test]
    fn divisor_clamps_out_of_range_rates() {
        assert_eq!(calc_divisor(0), calc_divisor(MIN_BPS));
        assert_eq!(calc_divisor(3_000_000), calc_divisor(MAX_BPS));
        assert!(calc_divisor(MIN_BPS).is_some());
        assert!(calc_divisor(MAX_BPS).is_some());
    }

    #[test]
    fn min_rates_match_linux_ch341_min_rate() {
        // CH341_MIN_RATE(ps) = CH341_CLKRATE / (CH341_CLK_DIV(ps, 1) * 512)
        for (ps, &rate) in MIN_RATES.iter().enumerate() {
            let clk_div = 1u32 << (12 - 3 * ps as u32 - 1);
            assert_eq!(rate, CLKRATE / (clk_div * 512));
        }
    }

    #[test]
    fn baud_control_words_target_both_registers() {
        let [(high_reg, high), (low_reg, low)] = baud_control_words(115_200).unwrap();
        assert_eq!(high_reg, REG_BAUD_HIGH);
        assert_eq!(high, 0xCC03);
        assert_eq!(low_reg, REG_BAUD_LOW);
        assert_eq!(low, 0x0033);
    }

    #[test]
    fn baud_control_words_fold_at_compile_time() {
        const WORDS: Option<[(u16, u16); 2]> = baud_control_words(9600);
        assert_eq!(WORDS, Some([(0x1312, 0xB202), (0x0F2C, 0x0032)]));
    }

    #[test]
    fn lcr_8n1_and_its_write() {
        assert_eq!(LCR_8N1, 0xC3);
        assert_eq!(lcr_write(LCR_8N1), (0x2518, 0x00C3));
    }

    #[test]
    fn lcr_write_keeps_lcr2_zero() {
        // Every LCR value lands in the low byte; the LCR2 byte stays 0.
        for lcr in 0..=u8::MAX {
            let (reg, index) = lcr_write(lcr);
            assert_eq!(reg, REG_LCR);
            assert_eq!(index, lcr as u16);
            assert_eq!(index >> 8, 0);
        }
    }

    #[test]
    fn modem_ctrl_is_active_low() {
        assert_eq!(encode_modem_ctrl(true, true), 0x9F);
        assert_eq!(encode_modem_ctrl(true, false), 0xDF);
        assert_eq!(encode_modem_ctrl(false, true), 0xBF);
        assert_eq!(encode_modem_ctrl(false, false), 0xFF);
    }

    #[test]
    fn flow_control_and_break_encodings() {
        assert_eq!(flow_control_write(false), (0x2727, 0x0000));
        assert_eq!(flow_control_write(true), (0x2727, 0x0101));
        // Unrelated bits survive in both break-register bytes.
        assert_eq!(apply_break([0xff, 0xff], true), [0xfe, 0xbf]);
        assert_eq!(apply_break([0x00, 0x00], false), [0x01, 0x40]);
        assert_eq!(apply_break([0xaa, 0x55], true), [0xaa, 0x15]);
        assert_eq!(apply_break([0xaa, 0x15], false), [0xab, 0x55]);
        assert_eq!(REG_BREAK, 0x1805);
    }

    #[test]
    fn ids_match_the_linux_table_subset() {
        assert_eq!(
            IDS,
            [
                (0x1A86, 0x7523),
                (0x1A86, 0x5523),
                (0x1A86, 0x7522),
                (0x4348, 0x5523)
            ]
        );
    }
}
