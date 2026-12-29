// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bind + transfer layer for vendor USB-to-serial adapters (#754).
//!
//! The four chip-family modules (`ftdi`, `cp210x`, `pl2303`,
//! `ch341`) are codecs: they encode baud/line/modem settings but,
//! until this module, issued no USB transfer and had no production
//! caller — a dongle enumerated to `UnknownClass` and its slot was
//! disabled. This module is the missing layer:
//!
//! 1. **Plans.** For each family, the ordered control transfers
//!    that open and configure a port are built as pure data
//!    ([`ControlXfer`] lists) from the family codec encoders.
//!    Keeping the plans pure is what lets the fixture tests pin the
//!    exact wire bytes per family without a controller.
//! 2. **Bind.** [`try_bind_serial_already_addressed`] is the
//!    attach-cascade step: VID/PID dispatch via [`super::identify`],
//!    vendor-interface endpoint discovery, endpoint configuration,
//!    `SET_CONFIGURATION`, plan execution, bulk-IN arming, and
//!    publication as `/dev/ttyUSB<N>` through the existing
//!    [`super::devfs_bridge`].
//! 3. **Datapath.** [`pump_all`] is the supervisor pump: bulk-IN
//!    bytes move into the tty RX ring (FTDI's per-packet 2-byte
//!    status header is stripped and decoded into the modem cache),
//!    and tty TX ring bytes move out over bulk-OUT. Reconfiguration
//!    ([`set_line_settings`]) replays the family's configure plan
//!    against the live device, so baud/line/modem settings actually
//!    reach the hardware after bind.
//!
//! ## Family wire facts (from the vendor documents)
//!
//! - **FTDI** (AN120 / AN232B): control requests on
//!   `bmRequestType 0x40`; the baud divisor is computed against the
//!   3 MHz effective base (48 MHz ÷ 16) for BM/R parts and the
//!   12 MHz effective base (120 MHz ÷ 10) for H parts. Bulk-IN
//!   packets carry a 2-byte status prefix (modem status, line
//!   status) that is not payload.
//! - **CP210x** (Silicon Labs AN571): requests on `0x41` with
//!   `wIndex` = interface; `SET_BAUDRATE` (0x1E) takes the rate as
//!   a 4-byte little-endian data stage; the UART must be enabled
//!   with `IFC_ENABLE` before use.
//! - **PL2303** (Prolific datasheet / CDC PSTN): line format is the
//!   7-byte CDC line-coding structure via `SET_LINE_CODING`;
//!   DTR/RTS ride `SET_CONTROL_LINE_STATE`; two vendor writes to
//!   register 0x0404 release the chip from reset at startup.
//! - **CH341** (WCH datasheet): `SERIAL_INIT` (0xA1, wValue 0,
//!   wIndex 0 — the Linux `ch341_configure` form) followed by
//!   register writes for baud divisor and LCR via `WRITE_REG`.
//!
//! ## Scope notes
//!
//! - One port per device: multi-port chips (FT2232H, CP2105,
//!   CP2108) bind their first interface (FTDI channel A). Further
//!   channels are a follow-on, not silently claimed here.
//! - Flow control reaches the device for every family: FTDI
//!   `SET_FLOW_CTRL`, CP210x AN571 GET_FLOW/SET_FLOW
//!   read-modify-write (plus SET_CHARS for XON/XOFF), PL2303
//!   vendor-write flow selection, and CH341 WRITE_REG to its
//!   flow-control register pair. CH341 has no hardware XON/XOFF
//!   mode (Linux leaves it to the line discipline), so that one
//!   combination still returns [`PortError::Unsupported`] typed
//!   rather than silently doing nothing. PL2303 type detection
//!   (legacy/HX/HXN) remains absent as before: the flow write
//!   uses the HX form for the bound 067B:2303/2304 parts.
//! - The termios ioctl surface is #756 and suspend/resume
//!   line-state replay is #763; this module is the datapath those
//!   follow-ons compose with. The replay lives in the
//!   suspend/resume section below: an async system-PM hook whose
//!   resume rebuilds every bound port's open plan from its
//!   retained [`LineSettings`].
//! - The termios / modem ioctl surface (#756) lives in
//!   [`super::devfs_bridge`] and actuates through this module's
//!   [`set_line_settings`], [`set_modem_lines`] and
//!   [`set_break_state`]; suspend/resume line-state replay is
//!   #763.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::xhci::{EndpointConfig, EndpointKind, Xhci};

use super::devfs_bridge;
use super::{ch341, cp210x, ftdi, pl2303};
use super::{ChipFamily, DataBits, FlowControl, ModemStatus, Parity, StopBits};

// ── Errors ────────────────────────────────────────────────────────

/// Failure modes of the bind / transfer layer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortError {
    /// VID/PID is not in the serial dispatch table.
    UnknownDevice,
    /// The configuration has no vendor interface with a bulk pair.
    NoSerialInterface,
    /// The family cannot express this setting on the wire yet
    /// (named so callers can distinguish it from a transfer fault).
    Unsupported(&'static str),
    /// Baud rate the family's divisor model cannot represent.
    UnsupportedBaud(u32),
    /// A USB transfer (control or endpoint configuration) failed.
    Transfer,
}

// ── Line settings ─────────────────────────────────────────────────

/// A complete line configuration — the termios-shaped surface the
/// transfer layer programs onto the device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LineSettings {
    pub baud: u32,
    pub data_bits: DataBits,
    pub parity: Parity,
    pub stop_bits: StopBits,
    pub flow: FlowControl,
    /// Assert DTR after configuration.
    pub dtr: bool,
    /// Assert RTS after configuration.
    pub rts: bool,
}

impl Default for LineSettings {
    /// 115200 8N1, no flow control, DTR + RTS asserted — the
    /// dev-board default the CDC-ACM binder also uses.
    fn default() -> Self {
        LineSettings {
            baud: 115_200,
            data_bits: DataBits::Eight,
            parity: Parity::None,
            stop_bits: StopBits::One,
            flow: FlowControl::None,
            dtr: true,
            rts: true,
        }
    }
}

// ── Control-transfer plans ────────────────────────────────────────

/// A read-modify-write step embedded in a [`ControlXfer`]: the
/// executor first issues the described control-IN read, transforms
/// the bytes with the family codec's pure function, then issues
/// the transfer itself with the transformed result. This is how
/// CP210x flow control (GET_FLOW → SET_FLOW) and CH341 break
/// (READ_REG → WRITE_REG) preserve device bits the driver does
/// not own, exactly as Linux does, instead of guessing register
/// contents.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ControlRmw {
    /// CP210x: read GET_FLOW (16 bytes, interface-indexed), apply
    /// `cp210x::apply_flow_control`, write SET_FLOW.
    Cp210xFlow {
        flow: FlowControl,
        dtr: bool,
        rts: bool,
    },
    /// CH341: read the break register pair (2 bytes), apply
    /// `ch341::apply_break`, write it back. The write encodes the
    /// transformed bytes in `w_index`, so it has no data stage.
    Ch341Break { on: bool },
}

impl ControlRmw {
    /// The control-IN read that starts this step:
    /// `(bmRequestType, bRequest, wValue, wIndex, wLength)`.
    /// `iface` is the bound interface (CP210x indexes by it;
    /// CH341 register reads do not).
    pub fn read_request(&self, iface: u16) -> (u8, u8, u16, u16, usize) {
        match *self {
            ControlRmw::Cp210xFlow { .. } => (
                cp210x::REQTYPE_INTERFACE_TO_HOST,
                cp210x::GET_FLOW,
                0,
                iface,
                cp210x::FLOW_CTL_LEN,
            ),
            ControlRmw::Ch341Break { .. } => (
                ch341::RT_DEV_TO_HOST_VENDOR,
                ch341::REQ_READ_REG,
                ch341::REG_BREAK,
                0,
                2,
            ),
        }
    }
}

/// One host-to-device control transfer with its data stage
/// (possibly empty). Plans are ordered lists of these; executing a
/// plan means issuing the transfers in order and stopping at the
/// first failure. A transfer may carry a [`ControlRmw`] step, in
/// which case its data stage (or, for CH341 break, its `w_index`)
/// is computed from the read at execution time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlXfer {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub data: Vec<u8>,
    pub rmw: Option<ControlRmw>,
}

impl ControlXfer {
    pub fn new(bm_request_type: u8, b_request: u8, w_value: u16, w_index: u16) -> Self {
        ControlXfer {
            bm_request_type,
            b_request,
            w_value,
            w_index,
            data: Vec::new(),
            rmw: None,
        }
    }

    pub fn with_data(
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
    ) -> Self {
        let mut x = Self::new(bm_request_type, b_request, w_value, w_index);
        x.data.extend_from_slice(data);
        x
    }

    /// A read-modify-write transfer: `rmw` describes the read and
    /// transform; the executor fills in the write payload.
    pub fn rmw(
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        rmw: ControlRmw,
    ) -> Self {
        let mut x = Self::new(bm_request_type, b_request, w_value, w_index);
        x.rmw = Some(rmw);
        x
    }
}

/// The CP210x SET_FLOW read-modify-write transfer for a flow
/// selection and modem-line state (Linux
/// `cp210x_set_flow_control`, also the form its tiocmset uses
/// under CRTSCTS because SET_MHS can stall in auto-RTS mode).
fn cp210x_flow_xfer(iface: u8, flow: FlowControl, dtr: bool, rts: bool) -> ControlXfer {
    ControlXfer::rmw(
        cp210x::REQTYPE_HOST_TO_INTERFACE,
        cp210x::SET_FLOW,
        0,
        iface as u16,
        ControlRmw::Cp210xFlow { flow, dtr, rts },
    )
}

/// FTDI chip generation for a product ID. The H parts are the
/// multi-port / high-speed ones; everything else in the dispatch
/// table is a BM/R-generation part.
fn ftdi_chip_for_pid(pid: u16) -> ftdi::ChipType {
    match pid {
        // FT2232H, FT4232H, FT232H, FT4233HP — 120 MHz H generation.
        0x6010 | 0x6011 | 0x6014 | 0x6048 => ftdi::ChipType::H,
        _ => ftdi::ChipType::Bm,
    }
}

/// The transfers that initialise a family before configuration:
/// FTDI port reset, CP210x UART enable, PL2303 reset release,
/// CH341 serial init.
fn init_prefix(family: ChipFamily) -> Vec<ControlXfer> {
    match family {
        // FTDI AN232B: RESET request, wValue 0 = reset the port.
        ChipFamily::Ftdi => alloc::vec![ControlXfer::new(
            ftdi::RT_HOST_TO_DEV,
            ftdi::REQ_RESET,
            0,
            0,
        )],
        // AN571: IFC_ENABLE with UART_ENABLE before any other
        // configuration takes effect. wIndex = interface (patched
        // in by configure_plan's caller via open_plan).
        ChipFamily::Cp210x => alloc::vec![ControlXfer::new(
            cp210x::REQTYPE_HOST_TO_INTERFACE,
            cp210x::IFC_ENABLE,
            cp210x::UART_ENABLE,
            0,
        )],
        // PL2303 startup: vendor-write register 0x0404 = 0 then 1
        // to release the power-on-reset state.
        ChipFamily::Pl2303 => {
            let (rt, req, reg, val0, _) = pl2303::setup_vendor_write(pl2303::INIT_REG, 0);
            let (_, _, _, val1, _) = pl2303::setup_vendor_write(pl2303::INIT_REG, 1);
            alloc::vec![
                ControlXfer::new(rt, req, reg, val0),
                ControlXfer::new(rt, req, reg, val1),
            ]
        }
        // CH341: SERIAL_INIT with wValue = wIndex = 0 (the Linux
        // ch341_configure form), priming the register interface.
        ChipFamily::Ch341 => alloc::vec![ControlXfer::new(
            ch341::RT_HOST_TO_DEV_VENDOR,
            ch341::REQ_SERIAL_INIT,
            0,
            0,
        )],
    }
}

/// The ordered control transfers that make a device match
/// `settings` (baud, line format, modem lines, flow). Pure: the
/// same function feeds the binder, the reconfiguration path, and
/// the fixture tests. `pid` selects the FTDI divisor generation;
/// `iface` is the USB interface number the family protocols index
/// by (FTDI channel 0 = first port in this layer).
pub fn configure_plan(
    family: ChipFamily,
    pid: u16,
    iface: u8,
    settings: &LineSettings,
) -> Result<Vec<ControlXfer>, PortError> {
    let mut plan = Vec::new();
    match family {
        ChipFamily::Ftdi => {
            if settings.baud == 0 {
                return Err(PortError::UnsupportedBaud(0));
            }
            let chip = ftdi_chip_for_pid(pid);
            let packed = match chip {
                ftdi::ChipType::H => ftdi::calc_divisor_h(settings.baud),
                _ => ftdi::calc_divisor_bm(settings.baud),
            };
            let (wv, wi) = ftdi::divisor_to_wvalue_windex(packed, 0);
            plan.push(ControlXfer::new(
                ftdi::RT_HOST_TO_DEV,
                ftdi::REQ_SET_BAUD_RATE,
                wv,
                wi,
            ));
            plan.push(ControlXfer::new(
                ftdi::RT_HOST_TO_DEV,
                ftdi::REQ_SET_DATA,
                ftdi::encode_data_format(settings.data_bits, settings.parity, settings.stop_bits),
                0,
            ));
            plan.push(ControlXfer::new(
                ftdi::RT_HOST_TO_DEV,
                ftdi::REQ_MODEM_CTRL,
                ftdi::encode_modem_ctrl(settings.dtr, settings.rts),
                0,
            ));
            let flow_bits = match settings.flow {
                FlowControl::None => ftdi::FLOW_DISABLE,
                FlowControl::RtsCts => ftdi::FLOW_RTS_CTS,
                FlowControl::XonXoff => ftdi::FLOW_XON_XOFF,
            };
            plan.push(ControlXfer::new(
                ftdi::RT_HOST_TO_DEV,
                ftdi::REQ_SET_FLOW_CTRL,
                0,
                flow_bits,
            ));
        }
        ChipFamily::Cp210x => {
            let (rt, req, wv, wi, data) = cp210x::build_set_baudrate(settings.baud, iface);
            plan.push(ControlXfer::with_data(rt, req, wv, wi, &data));
            let (rt, req, wv, wi, _) = cp210x::build_set_line_ctl(
                settings.data_bits,
                settings.parity,
                settings.stop_bits,
                iface,
            );
            plan.push(ControlXfer::new(rt, req, wv, wi));
            if settings.flow == FlowControl::XonXoff {
                // Linux programs the special characters before
                // enabling auto-transmit/auto-receive.
                plan.push(ControlXfer::with_data(
                    cp210x::REQTYPE_HOST_TO_INTERFACE,
                    cp210x::SET_CHARS,
                    0,
                    iface as u16,
                    &cp210x::special_chars(),
                ));
            }
            // Always the GET_FLOW/SET_FLOW read-modify-write, even
            // for FlowControl::None: it is the only transfer that
            // turns a previously enabled flow mode back off, and
            // it carries the DTR/RTS state (Linux set_termios
            // does not also issue SET_MHS).
            plan.push(cp210x_flow_xfer(
                iface,
                settings.flow,
                settings.dtr,
                settings.rts,
            ));
        }
        ChipFamily::Pl2303 => {
            let (rt, req, wv, wi, _) = pl2303::setup_set_line_coding();
            let coding = pl2303::build_line_coding(
                settings.baud,
                settings.data_bits,
                settings.parity,
                settings.stop_bits,
            );
            plan.push(ControlXfer::with_data(rt, req, wv, wi, &coding));
            // SET_CONTROL_LINE_STATE (CDC PSTN §6.3.12, the form
            // pl2303 uses): wValue bit 0 = DTR, bit 1 = RTS.
            plan.push(ControlXfer::new(
                pl2303::SET_CONTROL_REQUEST_TYPE,
                pl2303::SET_CONTROL_REQUEST,
                pl2303::encode_control_lines(settings.dtr, settings.rts),
                iface as u16,
            ));
            // Flow selection last, as in Linux pl2303_set_termios:
            // vendor write (0, 0x61 RTS/CTS / 0xc0 XON-XOFF / 0
            // none). Always written so turning flow off works.
            let (rt, req, wv, wi, _) = pl2303::setup_vendor_write(
                0,
                pl2303::flow_control_index(
                    settings.flow == FlowControl::RtsCts,
                    settings.flow == FlowControl::XonXoff,
                ),
            );
            plan.push(ControlXfer::new(rt, req, wv, wi));
        }
        ChipFamily::Ch341 => {
            if settings.baud == 0 || ch341::calc_divisor(settings.baud).is_none() {
                return Err(PortError::UnsupportedBaud(settings.baud));
            }
            if settings.flow == FlowControl::XonXoff {
                // No hardware XON/XOFF on CH341; Linux leaves
                // software flow control to the line discipline.
                // Refuse typed rather than silently dropping it.
                return Err(PortError::Unsupported("ch341 xon/xoff (no hardware mode)"));
            }
            let words = ch341::baud_control_words(settings.baud)
                .ok_or(PortError::UnsupportedBaud(settings.baud))?;
            for (reg, word) in words {
                plan.push(ControlXfer::new(
                    ch341::RT_HOST_TO_DEV_VENDOR,
                    ch341::REQ_WRITE_REG,
                    reg,
                    word,
                ));
            }
            let (reg, word) =
                ch341::lcr_control_word(settings.data_bits, settings.parity, settings.stop_bits);
            plan.push(ControlXfer::new(
                ch341::RT_HOST_TO_DEV_VENDOR,
                ch341::REQ_WRITE_REG,
                reg,
                word,
            ));
            plan.push(ControlXfer::new(
                ch341::RT_HOST_TO_DEV_VENDOR,
                ch341::REQ_MODEM_CTRL,
                ch341::encode_modem_ctrl(settings.dtr, settings.rts),
                0,
            ));
            // Flow register last, as in Linux ch341_set_termios.
            // Always written (0x0000 for none) so turning RTS/CTS
            // back off works.
            let (reg, word) = ch341::flow_control_write(settings.flow == FlowControl::RtsCts);
            plan.push(ControlXfer::new(
                ch341::RT_HOST_TO_DEV_VENDOR,
                ch341::REQ_WRITE_REG,
                reg,
                word,
            ));
        }
    }
    Ok(plan)
}

/// The full open sequence: family init prefix followed by the
/// configure plan for `settings`.
pub fn open_plan(
    family: ChipFamily,
    pid: u16,
    iface: u8,
    settings: &LineSettings,
) -> Result<Vec<ControlXfer>, PortError> {
    let mut plan = init_prefix(family);
    // CP210x IFC_ENABLE is indexed by interface; the prefix is
    // built with wIndex 0, so patch it for the bound interface.
    if family == ChipFamily::Cp210x {
        for x in plan.iter_mut() {
            x.w_index = iface as u16;
        }
    }
    plan.extend(configure_plan(family, pid, iface, settings)?);
    Ok(plan)
}

/// The control-IN request that reads the modem status byte(s) for
/// families that poll it: `(bmRequestType, bRequest, wValue,
/// wIndex, wLength)`. FTDI and CP210x poll; PL2303 and CH341
/// deliver status on their interrupt-IN endpoints instead, so they
/// return `None`.
pub fn modem_status_request(family: ChipFamily, iface: u8) -> Option<(u8, u8, u16, u16, u16)> {
    match family {
        ChipFamily::Ftdi => Some((ftdi::RT_DEV_TO_HOST, ftdi::REQ_GET_MODEM_STATUS, 0, 0, 2)),
        ChipFamily::Cp210x => Some((
            cp210x::REQTYPE_INTERFACE_TO_HOST,
            cp210x::GET_MDMSTS,
            0,
            iface as u16,
            1,
        )),
        ChipFamily::Pl2303 | ChipFamily::Ch341 => None,
    }
}

/// Decode a modem-status byte with the family's codec. For FTDI
/// this is byte 0 of the GET_MODEM_STATUS response — the same
/// RS0 layout as the bulk-IN status prefix.
pub fn decode_modem_byte(family: ChipFamily, byte: u8) -> ModemStatus {
    match family {
        ChipFamily::Ftdi => ftdi::decode_modem_status(byte),
        ChipFamily::Cp210x => cp210x::decode_modem_status(byte),
        ChipFamily::Pl2303 => pl2303::decode_modem_status(byte),
        ChipFamily::Ch341 => ch341::decode_modem_status(byte),
    }
}

/// The single control transfer that drives the DTR/RTS output
/// lines for a family, factored out so a modem-only change
/// (TIOCMSET & friends, #756) does not reprogram baud and line
/// format along with it. Encodings are the family codecs' own:
/// FTDI `MODEM_CTRL` mask/value word, CP210x AN571 `SET_MHS`,
/// PL2303 CDC `SET_CONTROL_LINE_STATE` (wValue bit 0 = DTR,
/// bit 1 = RTS), CH341 `MODEM_CTRL` register write. The one
/// exception is CP210x under RTS/CTS flow control: Linux
/// tiocmset routes modem changes through GET_FLOW/SET_FLOW
/// there because SET_MHS can stall once RTS is device-driven,
/// so `flow` (the port's current selection) selects that form.
pub fn modem_plan(
    family: ChipFamily,
    iface: u8,
    flow: FlowControl,
    dtr: bool,
    rts: bool,
) -> Vec<ControlXfer> {
    match family {
        ChipFamily::Ftdi => alloc::vec![ControlXfer::new(
            ftdi::RT_HOST_TO_DEV,
            ftdi::REQ_MODEM_CTRL,
            ftdi::encode_modem_ctrl(dtr, rts),
            0,
        )],
        ChipFamily::Cp210x if flow == FlowControl::RtsCts => {
            alloc::vec![cp210x_flow_xfer(iface, flow, dtr, rts)]
        }
        ChipFamily::Cp210x => alloc::vec![ControlXfer::new(
            cp210x::REQTYPE_HOST_TO_INTERFACE,
            cp210x::SET_MHS,
            cp210x::encode_modem_ctrl(dtr, rts),
            iface as u16,
        )],
        ChipFamily::Pl2303 => alloc::vec![ControlXfer::new(
            pl2303::SET_CONTROL_REQUEST_TYPE,
            pl2303::SET_CONTROL_REQUEST,
            pl2303::encode_control_lines(dtr, rts),
            iface as u16,
        )],
        ChipFamily::Ch341 => alloc::vec![ControlXfer::new(
            ch341::RT_HOST_TO_DEV_VENDOR,
            ch341::REQ_MODEM_CTRL,
            ch341::encode_modem_ctrl(dtr, rts),
            0,
        )],
    }
}

/// The control transfers that raise (`on = true`) or clear a
/// break condition, given the line format currently programmed
/// (`settings` — FTDI's break rides the SET_DATA word, so the
/// current format word is rewritten with the break bit set or
/// clear, the Linux `ftdi_break_ctl` form).
///
/// All four families are grounded: FTDI (AN232B / `ftdi_sio.h`
/// `FTDI_SIO_SET_BREAK`, bit 14 of the SET_DATA wValue), CP210x
/// (AN571 §5.20 `SET_BREAK`), PL2303 (CDC PSTN `SEND_BREAK`,
/// Linux `pl2303_set_break`), and CH341 (the `REG_BREAK`
/// read-modify-write of Linux `ch341_break_ctl`, executed
/// through the plan executor's [`ControlRmw`] step). The CH341
/// simulate-break quirk subset (parts whose break register read
/// fails) is not modelled: those parts surface the read failure
/// as [`PortError::Transfer`] instead of a simulated break.
pub fn break_plan(
    family: ChipFamily,
    iface: u8,
    settings: &LineSettings,
    on: bool,
) -> Result<Vec<ControlXfer>, PortError> {
    match family {
        ChipFamily::Ftdi => {
            let mut word =
                ftdi::encode_data_format(settings.data_bits, settings.parity, settings.stop_bits);
            if on {
                word |= ftdi::DATA_BREAK;
            }
            Ok(alloc::vec![ControlXfer::new(
                ftdi::RT_HOST_TO_DEV,
                ftdi::REQ_SET_DATA,
                word,
                0,
            )])
        }
        ChipFamily::Cp210x => Ok(alloc::vec![ControlXfer::new(
            cp210x::REQTYPE_HOST_TO_INTERFACE,
            cp210x::SET_BREAK,
            if on {
                cp210x::BREAK_ON
            } else {
                cp210x::BREAK_OFF
            },
            iface as u16,
        )]),
        // Linux pl2303_set_break: SEND_BREAK on 0x21, wValue
        // 0xffff / 0x0000, wIndex 0 (the interface index Linux
        // uses for this request, as for SET_CONTROL_LINE_STATE
        // on the single-interface parts bound here).
        ChipFamily::Pl2303 => Ok(alloc::vec![ControlXfer::new(
            pl2303::BREAK_REQUEST_TYPE,
            pl2303::BREAK_REQUEST,
            if on {
                pl2303::BREAK_ON
            } else {
                pl2303::BREAK_OFF
            },
            0,
        )]),
        // Linux ch341_break_ctl: READ_REG the break pair, clear
        // or set NBREAK + LCR_ENABLE_TX, WRITE_REG it back with
        // the transformed bytes in wIndex.
        ChipFamily::Ch341 => Ok(alloc::vec![ControlXfer::rmw(
            ch341::RT_HOST_TO_DEV_VENDOR,
            ch341::REQ_WRITE_REG,
            ch341::REG_BREAK,
            0,
            ControlRmw::Ch341Break { on },
        )]),
    }
}

/// Split one received bulk-IN packet into its payload range,
/// updating `modem` from any status prefix the family carries.
/// FTDI prefixes every packet with 2 status bytes (AN232B); the
/// other families' bulk streams are raw payload. A short FTDI
/// packet (< 2 bytes) is framing garbage: the returned range is
/// empty.
pub fn ingest_rx(family: ChipFamily, packet: &[u8], modem: &mut ModemStatus) -> (usize, usize) {
    match family {
        ChipFamily::Ftdi => {
            if packet.len() < 2 {
                return (0, 0);
            }
            *modem = ftdi::decode_modem_status(packet[0]);
            (2, packet.len())
        }
        _ => (0, packet.len()),
    }
}

// ── Endpoint discovery ────────────────────────────────────────────

/// The endpoints of the first vendor-serial interface in a
/// configuration: one bulk-IN / bulk-OUT pair plus an optional
/// interrupt-IN (modem-status notifications on PL2303 / CP210x /
/// CH341; FTDI carries status in its bulk stream instead).
#[derive(Copy, Clone, Debug)]
pub struct SerialEndpoints {
    pub iface: u8,
    pub bulk_in: EndpointConfig,
    pub bulk_out: EndpointConfig,
    pub intr_in: Option<EndpointConfig>,
}

/// Walk a configuration-descriptor blob for the first interface
/// with `bInterfaceClass == 0xFF` (vendor-specific) that carries a
/// bulk pair, and return its endpoints. Interfaces of any other
/// class are walked past without their endpoints being considered
/// — a composite device's CDC data interface must never be claimed
/// as the serial port. Malformed or truncated blobs yield `None`.
pub fn find_serial_endpoints(cfg: &[u8]) -> Option<SerialEndpoints> {
    let mut i = 0usize;
    let mut cur_iface: Option<u8> = None;
    let mut cur_is_vendor = false;
    let mut bulk_in: Option<EndpointConfig> = None;
    let mut bulk_out: Option<EndpointConfig> = None;
    let mut intr_in: Option<EndpointConfig> = None;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            return None;
        }
        let dtype = cfg[i + 1];
        match dtype {
            // Interface descriptor (USB 2.0 §9.6.5): bLength 9,
            // bInterfaceNumber at +2, bInterfaceClass at +5.
            0x04 if len >= 9 => {
                // A new interface closes the previous one: if it
                // completed a vendor bulk pair, it wins (first
                // complete vendor interface is the bound port).
                if cur_is_vendor && bulk_in.is_some() && bulk_out.is_some() {
                    return Some(SerialEndpoints {
                        iface: cur_iface?,
                        bulk_in: bulk_in?,
                        bulk_out: bulk_out?,
                        intr_in,
                    });
                }
                cur_iface = Some(cfg[i + 2]);
                cur_is_vendor = cfg[i + 5] == 0xFF;
                bulk_in = None;
                bulk_out = None;
                intr_in = None;
            }
            // Endpoint descriptor (USB 2.0 §9.6.6): bLength 7,
            // bEndpointAddress at +2, bmAttributes at +3
            // (bits 1:0 transfer type: 2 = bulk, 3 = interrupt),
            // wMaxPacketSize at +4.
            0x05 if len >= 7 && cur_is_vendor => {
                let addr = cfg[i + 2];
                let xfer = cfg[i + 3] & 0x03;
                let max_packet = u16::from_le_bytes([cfg[i + 4], cfg[i + 5]]);
                let is_in = addr & 0x80 != 0;
                let interval = if len >= 9 { cfg[i + 6] } else { 0 };
                match (xfer, is_in) {
                    (2, true) => {
                        if bulk_in.is_none() {
                            bulk_in = Some(EndpointConfig {
                                ep_addr: addr,
                                max_packet,
                                kind: EndpointKind::BulkIn,
                                interval,

                                companion: None,
                            });
                        }
                    }
                    (2, false) => {
                        if bulk_out.is_none() {
                            bulk_out = Some(EndpointConfig {
                                ep_addr: addr,
                                max_packet,
                                kind: EndpointKind::BulkOut,
                                interval,

                                companion: None,
                            });
                        }
                    }
                    (3, true) => {
                        if intr_in.is_none() {
                            intr_in = Some(EndpointConfig {
                                ep_addr: addr,
                                max_packet,
                                kind: EndpointKind::InterruptIn,
                                interval,

                                companion: None,
                            });
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        i += len;
    }
    if cur_is_vendor && bulk_in.is_some() && bulk_out.is_some() {
        return Some(SerialEndpoints {
            iface: cur_iface?,
            bulk_in: bulk_in?,
            bulk_out: bulk_out?,
            intr_in,
        });
    }
    None
}

// ── Bound ports ───────────────────────────────────────────────────

/// One bound vendor-serial device. Held in [`SERIAL_PORTS`];
/// `tty_index` keys the shared devfs [`devfs_bridge::SerialPort`]
/// whose rings the pump drains and fills.
#[derive(Debug)]
pub struct BoundPort {
    pub slot_id: u8,
    pub family: ChipFamily,
    pub pid: u16,
    pub tty_index: usize,
    pub iface: u8,
    pub bulk_in_dci: u8,
    pub bulk_out_dci: u8,
    /// Last line configuration programmed onto the device.
    pub settings: LineSettings,
    /// Latest modem-status snapshot (FTDI: from the bulk-IN
    /// status prefix; polled families: via GET_MDMSTS).
    pub modem: ModemStatus,
    /// (hub registry index, downstream port) this device sits
    /// behind, when bound through a hub — the wake target for
    /// runtime hub-port resume (#763, mirroring #840 for HID).
    /// `None` for root-hub devices, which have no downstream
    /// port to suspend.
    pub hub_port: Option<(u8, u8)>,
}

/// Bound vendor-serial ports, one registry per xHCI controller,
/// mirroring `cdc_acm::ACM_DEVICES`.
static SERIAL_PORTS: crate::xhci::PerController<Vec<BoundPort>> = crate::per_controller_vec!();

/// Number of currently bound vendor-serial ports.
pub fn bound_count() -> usize {
    SERIAL_PORTS
        .each()
        .map(|(_, ports)| ports.lock().len())
        .sum()
}

/// Transport seam for executing control plans: anything that can
/// issue a host-to-device control transfer on a bound slot. The
/// production implementation is the xHCI controller; fixtures
/// implement it with a recording fake so plan execution (order,
/// stop-at-first-failure, per-slot routing) is testable without
/// silicon. Same async-trait shape as the thunderbolt `Config`
/// seam (which carries the same allow).
#[allow(async_fn_in_trait)]
pub trait ControlTransport {
    /// Issue one control-OUT transfer. `Err(PortError::Transfer)`
    /// is the typed failure — a dead or refusing slot is an error
    /// value, never a panic.
    async fn control_out(
        &self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
    ) -> Result<(), PortError>;

    /// Issue one control-IN transfer into `out`, returning the
    /// byte count. Only read-modify-write plan steps need it;
    /// the default refuses typed so out-only transports (and the
    /// CDC-ACM fixture) keep working unchanged.
    async fn control_in(
        &self,
        _slot_id: u8,
        _bm_request_type: u8,
        _b_request: u8,
        _w_value: u16,
        _w_index: u16,
        _out: &mut [u8],
    ) -> Result<usize, PortError> {
        Err(PortError::Transfer)
    }
}

impl ControlTransport for Xhci {
    async fn control_out(
        &self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
    ) -> Result<(), PortError> {
        Xhci::control_out(
            self,
            slot_id,
            bm_request_type,
            b_request,
            w_value,
            w_index,
            data,
        )
        .await
        .map(|_| ())
        .map_err(|_| PortError::Transfer)
    }

    async fn control_in(
        &self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &mut [u8],
    ) -> Result<usize, PortError> {
        Xhci::control_in(
            self,
            slot_id,
            bm_request_type,
            b_request,
            w_value,
            w_index,
            out,
        )
        .await
        .map_err(|_| PortError::Transfer)
    }
}

/// Execute a control plan against a live device, in order,
/// stopping at the first failed transfer.
pub async fn apply_plan<T: ControlTransport + ?Sized>(
    transport: &T,
    slot_id: u8,
    plan: &[ControlXfer],
) -> Result<(), PortError> {
    for x in plan {
        match x.rmw {
            None => {
                transport
                    .control_out(
                        slot_id,
                        x.bm_request_type,
                        x.b_request,
                        x.w_value,
                        x.w_index,
                        &x.data,
                    )
                    .await?;
            }
            Some(ControlRmw::Cp210xFlow { flow, dtr, rts }) => {
                let (rt, req, wv, wi, len) =
                    ControlRmw::Cp210xFlow { flow, dtr, rts }.read_request(x.w_index);
                let mut current = [0u8; cp210x::FLOW_CTL_LEN];
                let n = transport
                    .control_in(slot_id, rt, req, wv, wi, &mut current[..len])
                    .await?;
                if n != len {
                    return Err(PortError::Transfer);
                }
                let next = cp210x::apply_flow_control(
                    current,
                    flow == FlowControl::RtsCts,
                    flow == FlowControl::XonXoff,
                    dtr,
                    rts,
                );
                transport
                    .control_out(
                        slot_id,
                        x.bm_request_type,
                        x.b_request,
                        x.w_value,
                        x.w_index,
                        &next,
                    )
                    .await?;
            }
            Some(ControlRmw::Ch341Break { on }) => {
                let (rt, req, wv, wi, len) = ControlRmw::Ch341Break { on }.read_request(0);
                let mut current = [0u8; 2];
                let n = transport
                    .control_in(slot_id, rt, req, wv, wi, &mut current[..len])
                    .await?;
                if n != len {
                    return Err(PortError::Transfer);
                }
                let next = ch341::apply_break(current, on);
                transport
                    .control_out(
                        slot_id,
                        x.bm_request_type,
                        x.b_request,
                        x.w_value,
                        u16::from_le_bytes(next),
                        &[],
                    )
                    .await?;
            }
        }
    }
    Ok(())
}

/// Attach-cascade step for vendor USB-serial adapters. The caller
/// has already addressed the device; on success the port is
/// configured at the [`LineSettings::default`] line format,
/// published as `/dev/ttyUSB<N>`, and registered for the
/// supervisor pump. Returns the ttyUSB index. On failure the
/// caller keeps slot-lifecycle ownership (the dispatcher disables
/// the slot), matching the other class binders.
pub async fn try_bind_serial_already_addressed(
    xhci_dev: &Xhci,
    slot_id: u8,
    vid: u16,
    pid: u16,
    cfg: &[u8],
    hub_port: Option<(u8, u8)>,
) -> Result<usize, PortError> {
    let family = super::identify(vid, pid).ok_or(PortError::UnknownDevice)?;
    let eps = find_serial_endpoints(cfg).ok_or(PortError::NoSerialInterface)?;
    configure_endpoints(xhci_dev, slot_id, &eps).await?;

    // SET_CONFIGURATION before any class/vendor request (USB 2.0
    // §9.4.7) — the configuration value is byte 5 of the
    // configuration descriptor header.
    if cfg.len() < 9 || cfg[1] != 0x02 {
        return Err(PortError::NoSerialInterface);
    }
    xhci_dev
        .control_out(
            slot_id,
            0x00,
            crate::hid::STD_REQ_SET_CONFIGURATION,
            cfg[5] as u16,
            0,
            &[],
        )
        .await
        .map_err(|_| PortError::Transfer)?;

    let settings = LineSettings::default();
    let plan = open_plan(family, pid, eps.iface, &settings)?;
    apply_plan(xhci_dev, slot_id, &plan).await?;

    let bulk_in_dci = crate::bulk::dci_for(eps.bulk_in.ep_addr);
    let bulk_out_dci = crate::bulk::dci_for(eps.bulk_out.ep_addr);
    arm_bulk_in(xhci_dev, slot_id, &eps)?;

    let tty_index = devfs_bridge::register_tty_usb(family);
    // No lock is held across any .await above; the registry lock
    // is taken only for this final synchronous push.
    SERIAL_PORTS.of(xhci_dev.id()).lock().push(BoundPort {
        slot_id,
        family,
        pid,
        tty_index,
        iface: eps.iface,
        bulk_in_dci,
        bulk_out_dci,
        settings,
        modem: ModemStatus::default(),
        hub_port,
    });
    Ok(tty_index)
}

async fn configure_endpoints(
    xhci_dev: &Xhci,
    slot_id: u8,
    eps: &SerialEndpoints,
) -> Result<(), PortError> {
    let mut ep_list: Vec<EndpointConfig> = alloc::vec![eps.bulk_in, eps.bulk_out];
    ep_list.extend(eps.intr_in);
    xhci_dev
        .configure_endpoints(slot_id, &ep_list)
        .await
        .map_err(|_| PortError::Transfer)
}

/// Pre-arm the bulk-IN endpoint so the controller polls the
/// device for bytes — the same persistent-arm pattern the
/// CDC-ACM binder uses for its bulk-IN.
fn arm_bulk_in(xhci_dev: &Xhci, slot_id: u8, eps: &SerialEndpoints) -> Result<(), PortError> {
    let dci = crate::bulk::dci_for(eps.bulk_in.ep_addr);
    let len = u32::from(eps.bulk_in.max_packet.min(64));
    xhci_dev
        .arm_interrupt_in(slot_id, dci, len)
        .map(|_| ())
        .map_err(|_| PortError::Transfer)
}

/// Whether the port bound to `slot_id` can go on after a reset. As in Linux,
/// only the CH341 driver has a `reset_resume`.
pub(crate) fn reset_resumes(controller: u8, slot_id: u8) -> bool {
    let ports = SERIAL_PORTS.of(controller).lock();
    ports
        .iter()
        .any(|p| p.slot_id == slot_id && p.family == ChipFamily::Ch341)
}

/// `ch341_reset_resume`: the port in `slot_id` was reset. [`UsbSerialPm`] sends
/// its settings.
pub(crate) async fn reset_resume(
    xhci_dev: &Xhci,
    slot_id: u8,
    cfg: &[u8],
) -> Result<(), PortError> {
    let eps = find_serial_endpoints(cfg).ok_or(PortError::NoSerialInterface)?;
    configure_endpoints(xhci_dev, slot_id, &eps).await?;
    arm_bulk_in(xhci_dev, slot_id, &eps)
}

/// Reprogram a bound port's line configuration on the live
/// device (the production path behind future termios ioctls,
/// #756). The plan is computed from the family's codec encoders
/// and replayed in full; the cached settings update only after
/// every transfer succeeds, so a failed reconfiguration leaves
/// the cache describing the state the device is actually in.
pub async fn set_line_settings(
    xhci_dev: &Xhci,
    slot_id: u8,
    settings: LineSettings,
) -> Result<(), PortError> {
    let (family, pid, iface) = {
        let g = SERIAL_PORTS.of(xhci_dev.id()).lock();
        let p = g
            .iter()
            .find(|p| p.slot_id == slot_id)
            .ok_or(PortError::UnknownDevice)?;
        (p.family, p.pid, p.iface)
    };
    let plan = configure_plan(family, pid, iface, &settings)?;
    apply_plan(xhci_dev, slot_id, &plan).await?;
    let tty_index = {
        let mut g = SERIAL_PORTS.of(xhci_dev.id()).lock();
        let mut found = None;
        if let Some(p) = g.iter_mut().find(|p| p.slot_id == slot_id) {
            p.settings = settings;
            found = Some(p.tty_index);
        }
        found
    };
    // Keep the devfs node's cached view in step (TCGETS /
    // TIOCMGET read it) — see devfs_bridge::note_settings.
    if let Some(idx) = tty_index {
        devfs_bridge::note_settings(idx, settings);
    }
    Ok(())
}

/// Snapshot of the binding published as `ttyUSB<tty_index>`:
/// `(controller, slot_id, settings, modem)` (tty indices are global;
/// slot ids are per controller), or `None` when no device is
/// bound to that node. The devfs ioctl surface (#756) keys its
/// actuation off this lookup.
pub fn binding_for_tty(tty_index: usize) -> Option<(u8, u8, LineSettings, ModemStatus)> {
    SERIAL_PORTS.each().find_map(|(controller, ports)| {
        ports
            .lock()
            .iter()
            .find(|p| p.tty_index == tty_index)
            .map(|p| (controller, p.slot_id, p.settings, p.modem))
    })
}

/// Drive only the DTR/RTS output lines of a bound port (the
/// actuation behind TIOCMSET / TIOCMBIS / TIOCMBIC, #756). The
/// cached settings' `dtr` / `rts` fields update only after the
/// transfer succeeds, mirroring [`set_line_settings`].
pub async fn set_modem_lines(
    xhci_dev: &Xhci,
    slot_id: u8,
    dtr: bool,
    rts: bool,
) -> Result<(), PortError> {
    let (family, iface, tty_index, flow) = {
        let g = SERIAL_PORTS.of(xhci_dev.id()).lock();
        let p = g
            .iter()
            .find(|p| p.slot_id == slot_id)
            .ok_or(PortError::UnknownDevice)?;
        (p.family, p.iface, p.tty_index, p.settings.flow)
    };
    let plan = modem_plan(family, iface, flow, dtr, rts);
    apply_plan(xhci_dev, slot_id, &plan).await?;
    let settings = {
        let mut g = SERIAL_PORTS.of(xhci_dev.id()).lock();
        let mut found = None;
        if let Some(p) = g.iter_mut().find(|p| p.slot_id == slot_id) {
            p.settings.dtr = dtr;
            p.settings.rts = rts;
            found = Some(p.settings);
        }
        found
    };
    if let Some(s) = settings {
        devfs_bridge::note_settings(tty_index, s);
    }
    Ok(())
}

/// Raise or clear the break condition on a bound port (the
/// actuation behind TCSBRK / TIOCSBRK / TIOCCBRK, #756).
pub async fn set_break_state(xhci_dev: &Xhci, slot_id: u8, on: bool) -> Result<(), PortError> {
    let (family, iface, settings) = {
        let g = SERIAL_PORTS.of(xhci_dev.id()).lock();
        let p = g
            .iter()
            .find(|p| p.slot_id == slot_id)
            .ok_or(PortError::UnknownDevice)?;
        (p.family, p.iface, p.settings)
    };
    let plan = break_plan(family, iface, &settings, on)?;
    apply_plan(xhci_dev, slot_id, &plan).await
}

/// Poll a bound port's modem status over the control pipe
/// (FTDI / CP210x) and refresh the cache. Returns the fresh
/// snapshot, or `None` for families that report status on their
/// interrupt-IN endpoint instead.
pub async fn refresh_modem_status(xhci_dev: &Xhci, slot_id: u8) -> Option<ModemStatus> {
    let (family, iface) = {
        let g = SERIAL_PORTS.of(xhci_dev.id()).lock();
        let p = g.iter().find(|p| p.slot_id == slot_id)?;
        (p.family, p.iface)
    };
    let (rt, req, wv, wi, len) = modem_status_request(family, iface)?;
    let mut buf = [0u8; 2];
    let n = xhci_dev
        .control_in(slot_id, rt, req, wv, wi, &mut buf[..len as usize])
        .await
        .ok()?;
    if n == 0 {
        return None;
    }
    let status = decode_modem_byte(family, buf[0]);
    let tty_index = {
        let mut g = SERIAL_PORTS.of(xhci_dev.id()).lock();
        let mut found = None;
        if let Some(p) = g.iter_mut().find(|p| p.slot_id == slot_id) {
            p.modem = status;
            found = Some(p.tty_index);
        }
        found
    };
    if let Some(idx) = tty_index {
        devfs_bridge::note_modem(idx, status);
    }
    Some(status)
}

/// Detach the vendor-serial port bound to `slot_id`: drop the
/// binding (so the pump stops polling the dead slot) and withdraw
/// the `/dev/ttyUSB<N>` publication. Returns true when a binding
/// was removed.
pub fn detach_serial(controller: u8, slot_id: u8) -> bool {
    let removed = {
        let mut g = SERIAL_PORTS.of(controller).lock();
        let before = g.len();
        let mut indices = Vec::new();
        g.retain(|p| {
            if p.slot_id == slot_id {
                indices.push(p.tty_index);
                false
            } else {
                true
            }
        });
        if g.len() != before {
            Some(indices)
        } else {
            None
        }
    };
    match removed {
        Some(indices) => {
            for idx in indices {
                devfs_bridge::unregister_tty_usb(idx);
            }
            true
        }
        None => false,
    }
}

/// Tell the supervisor pumping tty `tty_index` that it has bytes to
/// send (Linux `usb_serial_generic_write` submits the write URB at once):
/// kick the supervisor of the controller the port is bound on.
pub fn kick_tty(tty_index: usize) {
    for (controller, ports) in SERIAL_PORTS.each() {
        if ports.lock().iter().any(|p| p.tty_index == tty_index) {
            if let Some(c) = crate::xhci::controller_by_id(controller) {
                c.kick_supervisor();
            }
            return;
        }
    }
}

/// Drop every vendor-serial binding and publication on `controller`, but those
/// of the devices in the slots `keep`. Called on a controller recovery epoch
/// change, mirroring `cdc_acm::clear_acm`.
pub fn clear_serial(controller: u8, keep: &[u8]) {
    let slots: Vec<u8> = {
        let ports = SERIAL_PORTS.of(controller).lock();
        ports.iter().map(|p| p.slot_id).collect()
    };
    for slot_id in slots.into_iter().filter(|slot| !keep.contains(slot)) {
        detach_serial(controller, slot_id);
    }
}

// ── Suspend / resume (system PM) ──────────────────────────────────
//
// #763: before this lane nothing replayed vendor-serial state
// after S3 — the bind-time open plan ran once, ever, so a dongle
// that lost power in S3 came back with its UART at power-on
// defaults and DTR dropped. The class registers an async
// system-PM hook (`narf_power::system_pm`): prepare latches the
// pump quiesced before the synchronous device fan-out gates the
// controller; resume (which runs after the fan-out restored
// xHCI) replays every bound port's open plan rebuilt from its
// retained `settings`. State is saved continuously —
// `set_line_settings` commits the cache only after the plan
// fully applies — so prepare has nothing to snapshot.

/// Pump quiesce latch: set by the PM prepare hook, cleared when
/// the resume replay settles. While set, `pump_all` leaves every
/// endpoint alone.
static PM_SUSPENDED: AtomicBool = AtomicBool::new(false);

/// True while the class is quiesced for system suspend.
pub fn pm_quiesced() -> bool {
    PM_SUSPENDED.load(Ordering::SeqCst)
}

fn pm_prepare() {
    PM_SUSPENDED.store(true, Ordering::SeqCst);
}

fn pm_finish_resume() {
    PM_SUSPENDED.store(false, Ordering::SeqCst);
}

/// The resume work list: for every bound port, its bind-time
/// open plan rebuilt from the retained settings — the exact
/// sequence bind issued (family init prefix + configure plan,
/// modem lines included), in registry order. Pure: built under
/// the registry lock, executed after it is dropped.
pub fn resume_snapshot(controller: u8) -> Vec<(u8, Result<Vec<ControlXfer>, PortError>)> {
    let g = SERIAL_PORTS.of(controller).lock();
    g.iter()
        .map(|p| (p.slot_id, open_plan(p.family, p.pid, p.iface, &p.settings)))
        .collect()
}

/// Replay the saved state of every port bound on `controller` over
/// `transport` (that controller). A
/// port that detached while suspended is absent from the
/// snapshot and gets no replay; a port whose slot refuses the
/// transfers fails typed (`DriverError`) without stopping the
/// remaining ports' replays.
pub async fn resume_replay<T: ControlTransport + ?Sized>(
    controller: u8,
    transport: &T,
) -> Result<(), narf_power::device_pm::DeviceSuspendError> {
    let mut failed = false;
    for (slot_id, plan) in resume_snapshot(controller) {
        match plan {
            Ok(plan) => {
                if apply_plan(transport, slot_id, &plan).await.is_err() {
                    failed = true;
                }
            }
            Err(_) => failed = true,
        }
    }
    if failed {
        Err(narf_power::device_pm::DeviceSuspendError::DriverError)
    } else {
        Ok(())
    }
}

struct UsbSerialPm;

impl narf_power::system_pm::AsyncSystemPm for UsbSerialPm {
    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            pm_prepare();
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            // Every controller replays its own bindings; a binding whose
            // controller is gone cannot be replayed.
            let mut result = Ok(());
            let controllers = crate::xhci::controllers();
            for xhci in &controllers {
                if let Err(e) = resume_replay(xhci.id(), xhci.as_ref()).await {
                    result = Err(e);
                }
            }
            let orphaned = SERIAL_PORTS.each().any(|(id, ports)| {
                usize::from(id) >= controllers.len() && !ports.lock().is_empty()
            });
            if orphaned {
                result = Err(narf_power::device_pm::DeviceSuspendError::DriverError);
            }
            pm_finish_resume();
            result
        })
    }
}

/// Register the class's async system-PM hook. Called once from
/// the USB crate's Stage::Subsys initcalls; registration is
/// idempotent on the hook name.
pub fn register_pm() {
    narf_power::system_pm::register_async_system_pm(
        "usb-serial",
        narf_lib::sync::shared_arc(UsbSerialPm),
    );
}

/// (hub index, port) pairs with a live vendor-serial binding —
/// the pure-filter input for the supervisor's hub-port wake
/// step.
pub fn hub_ports(controller: u8) -> Vec<(u8, u8)> {
    let mut v: Vec<(u8, u8)> = {
        let g = SERIAL_PORTS.of(controller).lock();
        g.iter().filter_map(|p| p.hub_port).collect()
    };
    v.sort_unstable();
    v.dedup();
    v
}

/// Supervisor wake step for hub-attached vendor serial, run
/// immediately before `pump_all` each cycle (#763; the #840 HID
/// pattern). A suspended hub port gates the device's endpoints,
/// so a serial dongle behind an autosuspended port would stay
/// dead even though it is bound and pumped every cycle. The
/// wake opens a fresh idle window, so a silent device
/// re-suspends after a full idle window rather than being held
/// awake.
pub async fn resume_suspended_hub_ports(xhci_dev: &Xhci) {
    // Collect binding contexts first, then snapshot the hub
    // registry — never hold HUBS across the serial registry lock
    // (the pumps nest the other way via `mark_port_activity`).
    let controller = xhci_dev.id();
    let ports = hub_ports(controller);
    let targets = {
        let g = crate::attach::HUBS.of(controller).lock();
        crate::attach::suspended_ports_among(&g[..], &ports)
    };
    for (hub_slot, port) in targets {
        crate::attach::resume_port(xhci_dev, hub_slot, port).await;
        if !crate::attach::hub_port_is_suspended(controller, hub_slot, port) {
            crate::attach::mark_port_activity(controller, hub_slot, port);
        }
    }
}

// ── Supervisor pump ───────────────────────────────────────────────

/// Drain and fill every bound port once. Called from the USB
/// supervisor cycle alongside `cdc_acm::pump_all`.
///
/// RX: completed bulk-IN packets are polled (persistent-arm,
/// non-blocking); FTDI packets have their 2-byte status prefix
/// stripped into the modem cache before the payload lands in the
/// tty RX ring. TX: up to one 64-byte chunk per port is peeked
/// from the tty TX ring and submitted as a bulk-OUT; the bytes
/// are only removed from the ring once the controller reports
/// the transfer complete, so a chunk that has not finished is
/// retried next cycle rather than dropped. All controller calls
/// here are non-blocking polls — no lock in this module is ever
/// held across an `.await` (there are none in this function).
pub fn pump_all(xhci_dev: &Xhci) -> usize {
    // Quiesced for system suspend (#763): the PM prepare hook
    // latches this before the controller fan-out; leave every
    // endpoint alone until the resume replay settles.
    if pm_quiesced() {
        return 0;
    }
    let mut moved = 0usize;
    let mut ports = SERIAL_PORTS.of(xhci_dev.id()).lock();
    for port in ports.iter_mut() {
        let tty = match devfs_bridge::get_port(port.tty_index) {
            Some(t) => t,
            None => continue,
        };
        // ── RX ──
        let mut buf = [0u8; 64];
        while let Ok(Some(n)) = xhci_dev.poll_interrupt_in(port.slot_id, port.bulk_in_dci, &mut buf)
        {
            let n = n.min(buf.len());
            let (lo, hi) = ingest_rx(port.family, &buf[..n], &mut port.modem);
            if hi > lo {
                moved += tty.lock().rx.push(&buf[lo..hi]);
            }
        }
        // Mirror the freshest modem snapshot into the devfs node
        // (FTDI status arrives in-band with RX packets; TIOCMGET
        // reads the node's copy).
        tty.lock().modem = port.modem;
        // ── TX ──
        // TCXONC's TCOOFF parks output: leave the ring untouched
        // until TCOON resumes it.
        let mut chunk = [0u8; 64];
        let pending = if tty.lock().tx_stopped {
            0
        } else {
            tty.lock().tx.peek(&mut chunk)
        };
        if pending > 0 {
            if let Some(generation) = xhci_dev.device_generation(port.slot_id) {
                if let Ok(token) = xhci_dev.begin_bulk_out(
                    port.slot_id,
                    port.bulk_out_dci,
                    generation,
                    &chunk[..pending],
                ) {
                    // Bounded non-blocking completion poll; an
                    // unfinished chunk stays queued for next cycle.
                    for _ in 0..512 {
                        match xhci_dev.poll_bulk_out(&token) {
                            Ok(Some(sent)) => {
                                let more = {
                                    let mut t = tty.lock();
                                    t.tx.skip(sent.min(pending));
                                    !t.tx.is_empty() && !t.tx_stopped
                                };
                                moved += sent;
                                // One chunk per pass: the next goes out on
                                // the pass this kick starts (Linux
                                // `usb_serial_generic_write_bulk_callback`
                                // resubmits from the completion).
                                if more {
                                    xhci_dev.kick_supervisor();
                                }
                                break;
                            }
                            Ok(None) => continue,
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    }
    moved
}

// ── Tests ─────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    // ── Descriptor blob builders (USB 2.0 §9.6 layouts) ──────

    fn cfg_header(total: u16, num_ifaces: u8) -> Vec<u8> {
        let mut v = alloc::vec![9u8, 0x02];
        v.extend_from_slice(&total.to_le_bytes());
        v.push(num_ifaces);
        v.push(1); // bConfigurationValue
        v.push(0); // iConfiguration
        v.push(0x80); // bmAttributes
        v.push(50); // bMaxPower
        v
    }

    fn iface_desc(num: u8, class: u8, num_eps: u8) -> Vec<u8> {
        alloc::vec![9, 0x04, num, 0, num_eps, class, 0, 0, 0]
    }

    fn ep_desc(addr: u8, xfer: u8, max_packet: u16) -> Vec<u8> {
        let mut v = alloc::vec![7, 0x05, addr, xfer];
        v.extend_from_slice(&max_packet.to_le_bytes());
        v.push(0);
        v
    }

    fn blob(parts: &[Vec<u8>]) -> Vec<u8> {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let mut out = cfg_header(total as u16, 0);
        // num_ifaces byte is cosmetic for the walker; leave as built.
        for p in parts {
            out.extend_from_slice(p);
        }
        out
    }

    /// FT232R-shaped blob: one vendor interface, bulk IN 0x81 /
    /// bulk OUT 0x02 (the FT232R's real endpoint addresses).
    fn ftdi_blob() -> Vec<u8> {
        blob(&[
            iface_desc(0, 0xFF, 2),
            ep_desc(0x81, 2, 64),
            ep_desc(0x02, 2, 64),
        ])
    }

    // ── Plan pinning: FTDI ───────────────────────────────────

    fn smoke_ftdi_open_plan_byte_exact() -> TestResult {
        // FT232R (0403:6001), default settings 115200 8N1, DTR+RTS.
        // Baud: AN120 divisor for 115200 against the 3 MHz
        // effective base is 26.04 → divisor3 208 → packed 0x001A
        // (the value Linux ftdi_sio programs; wValue 0x001A,
        // wIndex 0x0000 on channel 0).
        let plan = match open_plan(ChipFamily::Ftdi, 0x6001, 0, &LineSettings::default()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("FTDI open plan should build"),
        };
        let expect: [(u8, u8, u16, u16); 5] = [
            (0x40, ftdi::REQ_RESET, 0x0000, 0x0000),
            (0x40, ftdi::REQ_SET_BAUD_RATE, 0x001A, 0x0000),
            (0x40, ftdi::REQ_SET_DATA, 0x0008, 0x0000),
            (0x40, ftdi::REQ_MODEM_CTRL, 0x0303, 0x0000),
            (0x40, ftdi::REQ_SET_FLOW_CTRL, 0x0000, 0x0000),
        ];
        if plan.len() != expect.len() {
            return TestResult::Fail("FTDI open plan length wrong");
        }
        for (got, want) in plan.iter().zip(expect.iter()) {
            if got.bm_request_type != want.0
                || got.b_request != want.1
                || got.w_value != want.2
                || got.w_index != want.3
                || !got.data.is_empty()
            {
                return TestResult::Fail("FTDI open plan transfer mismatch");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/port", smoke_ftdi_open_plan_byte_exact);

    fn smoke_ftdi_h_series_baud_pinned() -> TestResult {
        // FT2232H (0403:6010) at 115200: H divisor against the
        // 12 MHz effective base is 104.17 → divisor3 833 → packed
        // 0xC068 with the 120 MHz clock-select bit 0x20000 →
        // wValue 0xC068, wIndex 0x0002.
        let plan = match configure_plan(ChipFamily::Ftdi, 0x6010, 0, &LineSettings::default()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("FTDI H configure plan should build"),
        };
        let baud = &plan[0];
        if baud.b_request != ftdi::REQ_SET_BAUD_RATE
            || baud.w_value != 0xC068
            || baud.w_index != 0x0002
        {
            return TestResult::Fail("FTDI H baud wValue/wIndex mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/port", smoke_ftdi_h_series_baud_pinned);

    // ── Plan pinning: CP210x ─────────────────────────────────

    fn smoke_cp210x_open_plan_byte_exact() -> TestResult {
        // CP2102 (10C4:EA60) on interface 0, default settings.
        // AN571: IFC_ENABLE(UART_ENABLE) → SET_BAUDRATE with the
        // rate as a 4-byte LE data stage (115200 = 00 C2 01 00) →
        // SET_LINE_CTL wValue 0x0800 (8N1) → GET_FLOW/SET_FLOW
        // read-modify-write carrying no-flow + DTR/RTS active.
        let plan = match open_plan(ChipFamily::Cp210x, 0xEA60, 0, &LineSettings::default()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("CP210x open plan should build"),
        };
        if plan.len() != 4 {
            return TestResult::Fail("CP210x open plan length wrong");
        }
        let ifc = &plan[0];
        if ifc.bm_request_type != 0x41
            || ifc.b_request != cp210x::IFC_ENABLE
            || ifc.w_value != cp210x::UART_ENABLE
            || ifc.w_index != 0
        {
            return TestResult::Fail("CP210x IFC_ENABLE mismatch");
        }
        let baud = &plan[1];
        if baud.bm_request_type != 0x41
            || baud.b_request != cp210x::SET_BAUDRATE
            || baud.w_value != 0
            || baud.w_index != 0
            || baud.data != alloc::vec![0x00, 0xC2, 0x01, 0x00]
        {
            return TestResult::Fail("CP210x SET_BAUDRATE mismatch (divisor bytes)");
        }
        let line = &plan[2];
        if line.b_request != cp210x::SET_LINE_CTL || line.w_value != 0x0800 {
            return TestResult::Fail("CP210x SET_LINE_CTL 8N1 mismatch");
        }
        let flow = &plan[3];
        if flow.bm_request_type != 0x41
            || flow.b_request != cp210x::SET_FLOW
            || flow.w_value != 0
            || flow.w_index != 0
            || flow.rmw
                != Some(ControlRmw::Cp210xFlow {
                    flow: FlowControl::None,
                    dtr: true,
                    rts: true,
                })
        {
            return TestResult::Fail("CP210x SET_FLOW RMW mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/port", smoke_cp210x_open_plan_byte_exact);

    fn smoke_cp210x_line_plan_7e2_and_baud_57600() -> TestResult {
        // The two families' framing must not share assumptions:
        // CP210x line format is one packed wValue (7E2 = 0x0722)
        // and its baud is a raw Hz data stage (57600 = 00 E1 00
        // 00), where FTDI splits a divisor across wValue/wIndex.
        let settings = LineSettings {
            baud: 57_600,
            data_bits: DataBits::Seven,
            parity: Parity::Even,
            stop_bits: StopBits::Two,
            flow: FlowControl::None,
            dtr: false,
            rts: true,
        };
        let plan = match configure_plan(ChipFamily::Cp210x, 0xEA60, 0, &settings) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("CP210x configure plan should build"),
        };
        if plan[0].data != alloc::vec![0x00, 0xE1, 0x00, 0x00] {
            return TestResult::Fail("CP210x 57600 baud data stage mismatch");
        }
        if plan[1].w_value != 0x0722 {
            return TestResult::Fail("CP210x 7E2 line-control word mismatch");
        }
        // DTR low / RTS high ride the SET_FLOW transform.
        if plan[2].b_request != cp210x::SET_FLOW
            || plan[2].rmw
                != Some(ControlRmw::Cp210xFlow {
                    flow: FlowControl::None,
                    dtr: false,
                    rts: true,
                })
        {
            return TestResult::Fail("CP210x SET_FLOW DTR-low/RTS-high mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_cp210x_line_plan_7e2_and_baud_57600
    );

    // ── Endpoint discovery ───────────────────────────────────

    fn smoke_serial_endpoints_ftdi_blob() -> TestResult {
        let eps = match find_serial_endpoints(&ftdi_blob()) {
            Some(e) => e,
            None => return TestResult::Fail("FTDI blob should yield endpoints"),
        };
        if eps.iface != 0 || eps.bulk_in.ep_addr != 0x81 || eps.bulk_out.ep_addr != 0x02 {
            return TestResult::Fail("FTDI endpoint selection wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/port", smoke_serial_endpoints_ftdi_blob);

    fn smoke_serial_endpoints_first_of_two_vendor_interfaces() -> TestResult {
        // Masking-defeating: a dual-port CP2105-shaped blob has
        // TWO vendor interfaces with bulk pairs. The binder takes
        // the first interface's pair — and must not merge the
        // second interface's endpoints into it.
        let b = blob(&[
            iface_desc(0, 0xFF, 2),
            ep_desc(0x81, 2, 64),
            ep_desc(0x01, 2, 64),
            iface_desc(1, 0xFF, 2),
            ep_desc(0x83, 2, 64),
            ep_desc(0x03, 2, 64),
        ]);
        let eps = match find_serial_endpoints(&b) {
            Some(e) => e,
            None => return TestResult::Fail("dual-interface blob should yield endpoints"),
        };
        if eps.iface != 0 || eps.bulk_in.ep_addr != 0x81 || eps.bulk_out.ep_addr != 0x01 {
            return TestResult::Fail("first vendor interface must win");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_serial_endpoints_first_of_two_vendor_interfaces
    );

    fn smoke_serial_endpoints_skips_cdc_data_pair() -> TestResult {
        // Masking-defeating: a composite blob whose FIRST bulk
        // pair belongs to a CDC Data interface (class 0x0A). The
        // vendor interface (class 0xFF) comes later; only its
        // endpoints may be selected.
        let b = blob(&[
            iface_desc(0, 0x02, 1),
            ep_desc(0x83, 3, 16),
            iface_desc(1, 0x0A, 2),
            ep_desc(0x82, 2, 64),
            ep_desc(0x03, 2, 64),
            iface_desc(2, 0xFF, 2),
            ep_desc(0x84, 2, 64),
            ep_desc(0x04, 2, 64),
        ]);
        let eps = match find_serial_endpoints(&b) {
            Some(e) => e,
            None => return TestResult::Fail("composite blob should yield vendor endpoints"),
        };
        if eps.iface != 2 || eps.bulk_in.ep_addr != 0x84 || eps.bulk_out.ep_addr != 0x04 {
            return TestResult::Fail("CDC data pair must not be claimed as serial");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_serial_endpoints_skips_cdc_data_pair
    );

    fn smoke_serial_endpoints_malformed() -> TestResult {
        // Tampered/truncated variants must fail closed.
        let mut truncated = ftdi_blob();
        truncated.truncate(20); // cut mid endpoint descriptor
        if find_serial_endpoints(&truncated).is_some() {
            return TestResult::Fail("truncated blob must yield None");
        }
        // Vendor interface with bulk IN only (no pair).
        let half = blob(&[iface_desc(0, 0xFF, 1), ep_desc(0x81, 2, 64)]);
        if find_serial_endpoints(&half).is_some() {
            return TestResult::Fail("bulk-IN-only interface must yield None");
        }
        // Zero-length descriptor would loop a naive walker.
        let mut zero_len = ftdi_blob();
        zero_len[9] = 0;
        if find_serial_endpoints(&zero_len).is_some() {
            return TestResult::Fail("zero-length descriptor must yield None");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/port", smoke_serial_endpoints_malformed);

    // ── RX framing ───────────────────────────────────────────

    fn smoke_ftdi_rx_ingest_strips_status_header() -> TestResult {
        // FTDI bulk-IN packet: [modem status 0x10 (CTS), line
        // status 0x00, 'O', 'K']. Payload is bytes 2..; the
        // status byte decodes into the modem cache.
        let mut modem = ModemStatus::default();
        let pkt = [0x10u8, 0x00, b'O', b'K'];
        let (lo, hi) = ingest_rx(ChipFamily::Ftdi, &pkt, &mut modem);
        if (lo, hi) != (2, 4) || &pkt[lo..hi] != b"OK" {
            return TestResult::Fail("FTDI payload range wrong");
        }
        if !modem.cts || modem.dsr || modem.ri || modem.dcd {
            return TestResult::Fail("FTDI status byte 0x10 must decode as CTS only");
        }
        // A 1-byte packet is framing garbage → empty range.
        let (lo, hi) = ingest_rx(ChipFamily::Ftdi, &[0x10], &mut modem);
        if lo != hi {
            return TestResult::Fail("short FTDI packet must yield empty payload");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_ftdi_rx_ingest_strips_status_header
    );

    fn smoke_cp210x_rx_ingest_is_raw() -> TestResult {
        // CP210x bulk-IN has no status prefix — the same first
        // byte that FTDI would eat as status is payload here.
        let mut modem = ModemStatus::default();
        let pkt = [0x10u8, b'A'];
        let (lo, hi) = ingest_rx(ChipFamily::Cp210x, &pkt, &mut modem);
        if (lo, hi) != (0, 2) {
            return TestResult::Fail("CP210x payload must be the raw packet");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/port", smoke_cp210x_rx_ingest_is_raw);

    // ── End-to-end conversation over a fake device ───────────

    /// A recording fake device: executes a plan into a transcript
    /// and hands back one scripted bulk-IN packet — the fixture
    /// half of the bind conversation.
    struct FakeDevice {
        transcript: Vec<ControlXfer>,
        rx_packet: Vec<u8>,
    }

    fn smoke_serial_bind_conversation_ftdi_end_to_end() -> TestResult {
        // Stage 1 — dispatch: the dongle's IDs select FTDI.
        let family = match super::super::identify(0x0403, 0x6001) {
            Some(f) => f,
            None => return TestResult::Fail("FT232R IDs must dispatch to FTDI"),
        };
        // Stage 2 — endpoint discovery on its config blob.
        let eps = match find_serial_endpoints(&ftdi_blob()) {
            Some(e) => e,
            None => return TestResult::Fail("conversation: endpoints missing"),
        };
        if eps.bulk_in.ep_addr != 0x81 || eps.bulk_out.ep_addr != 0x02 {
            return TestResult::Fail("conversation: endpoint pair wrong");
        }
        // Stage 3 — the open plan executes against the fake; the
        // transcript must be the spec-pinned sequence.
        let plan = match open_plan(family, 0x6001, eps.iface, &LineSettings::default()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("conversation: open plan failed"),
        };
        let mut fake = FakeDevice {
            transcript: Vec::new(),
            rx_packet: alloc::vec![0x10, 0x00, b'O', b'K'],
        };
        for x in &plan {
            fake.transcript.push(x.clone());
        }
        if fake.transcript.len() != 5 || fake.transcript[1].w_value != 0x001A {
            return TestResult::Fail("conversation: transcript is not the pinned plan");
        }
        // Stage 4 — RX: the fake's packet is ingested (FTDI
        // header stripped) into a published ttyUSB port's ring,
        // and reading the ring returns exactly the payload.
        devfs_bridge::__reset_for_test();
        clear_serial(0, &[]);
        let idx = devfs_bridge::register_tty_usb(family);
        let tty = match devfs_bridge::get_port(idx) {
            Some(t) => t,
            None => return TestResult::Fail("conversation: tty port not published"),
        };
        let mut modem = ModemStatus::default();
        let (lo, hi) = ingest_rx(family, &fake.rx_packet, &mut modem);
        tty.lock().rx.push(&fake.rx_packet[lo..hi]);
        let mut out = [0u8; 4];
        let n = tty.lock().rx.pop(&mut out);
        if &out[..n] != b"OK" {
            return TestResult::Fail("conversation: RX payload mismatch");
        }
        // Stage 5 — TX: bytes written to the tty TX ring are what
        // the pump would submit on bulk-OUT 0x02.
        tty.lock().tx.push(b"AT\r");
        let mut chunk = [0u8; 64];
        let pending = tty.lock().tx.peek(&mut chunk);
        if &chunk[..pending] != b"AT\r" {
            return TestResult::Fail("conversation: TX peek mismatch");
        }
        devfs_bridge::unregister_tty_usb(idx);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_serial_bind_conversation_ftdi_end_to_end
    );

    // ── Registry / detach ────────────────────────────────────

    fn smoke_serial_detach_unregisters_publication() -> TestResult {
        use narf_filesystem::sysfs::{__reset_for_test as reset_sysfs, class_register};
        reset_sysfs();
        clear_serial(0, &[]);
        clear_serial(1, &[]);
        devfs_bridge::__reset_for_test();
        for controller in 0..2 {
            let idx = devfs_bridge::register_tty_usb(ChipFamily::Cp210x);
            SERIAL_PORTS.of(controller).lock().push(BoundPort {
                slot_id: 42,
                family: ChipFamily::Cp210x,
                pid: 0xEA60,
                tty_index: idx,
                iface: 0,
                bulk_in_dci: 3,
                bulk_out_dci: 2,
                settings: LineSettings::default(),
                modem: ModemStatus::default(),
                hub_port: None,
            });
            devfs_bridge::get_port(idx)
                .unwrap()
                .lock()
                .rx
                .push(&[b'A' + controller]);
        }
        let result = (|| {
            if bound_count() != 2 || devfs_bridge::port_count() != 2 {
                return Err("identical serial adapters did not both publish");
            }
            let tty = class_register("tty");
            for (name, minor, expected) in
                [("ttyUSB0", "188:0\n", b'A'), ("ttyUSB1", "188:1\n", b'B')]
            {
                let node = tty.get_child(name).ok_or("serial sysfs node missing")?;
                if node.attr_show("dev").as_deref() != Some(minor) {
                    return Err("identical serial adapters share a device number");
                }
                let file = devfs_bridge::lookup_tty_usb(name).ok_or("serial devfs node missing")?;
                let mut byte = [0u8; 1];
                if narf_scheduler::block_on(file.read(0, &mut byte)) != Ok(1) || byte[0] != expected
                {
                    return Err("serial devfs read crossed controller bindings");
                }
            }
            if !detach_serial(0, 42) || detach_serial(0, 42) {
                return Err("serial detach was not idempotent");
            }
            if bound_count() != 1
                || devfs_bridge::lookup_tty_usb("ttyUSB0").is_some()
                || tty.get_child("ttyUSB0").is_some()
                || devfs_bridge::lookup_tty_usb("ttyUSB1").is_none()
                || tty.get_child("ttyUSB1").is_none()
            {
                return Err("detach removed the other controller's serial device");
            }
            Ok(())
        })();
        clear_serial(0, &[]);
        clear_serial(1, &[]);
        devfs_bridge::__reset_for_test();
        reset_sysfs();
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }

    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_serial_detach_unregisters_publication
    );

    // ── Typed refusals (no silent no-ops) ────────────────────

    fn smoke_serial_refusals_are_typed() -> TestResult {
        // CH341 XON/XOFF has no hardware mode: typed refusal,
        // never a silent no-op. Every other family/mode pair
        // builds a plan (pinned in the flow test below).
        let s = LineSettings {
            flow: FlowControl::XonXoff,
            ..LineSettings::default()
        };
        match configure_plan(ChipFamily::Ch341, 0x7523, 0, &s) {
            Err(PortError::Unsupported(_)) => {}
            _ => return TestResult::Fail("CH341 XonXoff must be a typed refusal"),
        }
        // Baud 0 is unrepresentable in every family's model.
        let z = LineSettings {
            baud: 0,
            ..LineSettings::default()
        };
        match configure_plan(ChipFamily::Ftdi, 0x6001, 0, &z) {
            Err(PortError::UnsupportedBaud(0)) => {}
            _ => return TestResult::Fail("FTDI baud 0 must be UnsupportedBaud"),
        }
        match configure_plan(ChipFamily::Ch341, 0x7523, 0, &z) {
            Err(PortError::UnsupportedBaud(0)) => {}
            _ => return TestResult::Fail("CH341 baud 0 must be UnsupportedBaud"),
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/port", smoke_serial_refusals_are_typed);

    fn smoke_serial_flow_plans_pinned() -> TestResult {
        // CP210x RTS/CTS: baud, line, SET_FLOW RMW (no SET_CHARS).
        let s = LineSettings {
            flow: FlowControl::RtsCts,
            ..LineSettings::default()
        };
        let plan = match configure_plan(ChipFamily::Cp210x, 0xEA60, 1, &s) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("CP210x RtsCts plan should build"),
        };
        if plan.len() != 3
            || plan[2].b_request != cp210x::SET_FLOW
            || plan[2].w_index != 1
            || plan[2].rmw
                != Some(ControlRmw::Cp210xFlow {
                    flow: FlowControl::RtsCts,
                    dtr: true,
                    rts: true,
                })
        {
            return TestResult::Fail("CP210x RtsCts must end in SET_FLOW RMW");
        }
        // CP210x XON/XOFF: SET_CHARS (DC1/DC3) before SET_FLOW.
        let s = LineSettings {
            flow: FlowControl::XonXoff,
            ..LineSettings::default()
        };
        let plan = match configure_plan(ChipFamily::Cp210x, 0xEA60, 0, &s) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("CP210x XonXoff plan should build"),
        };
        if plan.len() != 4
            || plan[2].b_request != cp210x::SET_CHARS
            || plan[2].data != alloc::vec![0, 0, 0, 0, 0x11, 0x13]
            || plan[3].b_request != cp210x::SET_FLOW
        {
            return TestResult::Fail("CP210x XonXoff must SET_CHARS then SET_FLOW");
        }
        // PL2303: flow vendor write is last for every mode.
        for (flow, want) in [
            (FlowControl::None, 0x0000u16),
            (FlowControl::RtsCts, 0x0061),
            (FlowControl::XonXoff, 0x00c0),
        ] {
            let s = LineSettings {
                flow,
                ..LineSettings::default()
            };
            let plan = match configure_plan(ChipFamily::Pl2303, 0x2303, 0, &s) {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("PL2303 flow plan should build"),
            };
            let last = &plan[plan.len() - 1];
            if plan.len() != 3
                || last.bm_request_type != 0x40
                || last.b_request != pl2303::VENDOR_WRITE_REQUEST
                || last.w_value != 0
                || last.w_index != want
            {
                return TestResult::Fail("PL2303 flow vendor write mismatch");
            }
        }
        // CH341: flow register write is last; none still writes
        // 0x0000 so RTS/CTS can be turned back off.
        for (flow, want) in [
            (FlowControl::None, 0x0000u16),
            (FlowControl::RtsCts, 0x0101),
        ] {
            let s = LineSettings {
                flow,
                ..LineSettings::default()
            };
            let plan = match configure_plan(ChipFamily::Ch341, 0x7523, 0, &s) {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("CH341 flow plan should build"),
            };
            let last = &plan[plan.len() - 1];
            if last.b_request != ch341::REQ_WRITE_REG
                || last.w_value != 0x2727
                || last.w_index != want
            {
                return TestResult::Fail("CH341 flow register write mismatch");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/serial/port", smoke_serial_flow_plans_pinned);

    // ── Suspend / resume replay (#763) ───────────────────────

    /// One recorded control-IN request:
    /// (slot, bmRequestType, bRequest, wValue, wIndex).
    type RecordedControlIn = (u8, u8, u8, u16, u16);

    /// Recording `ControlTransport` fake: logs every transfer as
    /// (slot, xfer) and refuses transfers for scripted dead
    /// slots, so the replay executor runs against a fake
    /// conversation with no silicon.
    struct FakeTransport {
        log: IrqSafeSpinLock<Vec<(u8, ControlXfer)>>,
        reads: IrqSafeSpinLock<Vec<RecordedControlIn>>,
        dead: Vec<u8>,
    }

    impl FakeTransport {
        fn new(dead: Vec<u8>) -> Self {
            FakeTransport {
                log: IrqSafeSpinLock::new(Vec::new()),
                reads: IrqSafeSpinLock::new(Vec::new()),
                dead,
            }
        }
    }

    impl ControlTransport for FakeTransport {
        async fn control_out(
            &self,
            slot_id: u8,
            bm_request_type: u8,
            b_request: u8,
            w_value: u16,
            w_index: u16,
            data: &[u8],
        ) -> Result<(), PortError> {
            if self.dead.contains(&slot_id) {
                return Err(PortError::Transfer);
            }
            let mut x = ControlXfer::new(bm_request_type, b_request, w_value, w_index);
            x.data.extend_from_slice(data);
            self.log.lock().push((slot_id, x));
            Ok(())
        }

        async fn control_in(
            &self,
            slot_id: u8,
            bm_request_type: u8,
            b_request: u8,
            w_value: u16,
            w_index: u16,
            out: &mut [u8],
        ) -> Result<usize, PortError> {
            if self.dead.contains(&slot_id) {
                return Err(PortError::Transfer);
            }
            self.reads
                .lock()
                .push((slot_id, bm_request_type, b_request, w_value, w_index));
            // Canned device state: all-ones registers, so the
            // transform's preserved bits are visible in the write.
            for b in out.iter_mut() {
                *b = 0xff;
            }
            Ok(out.len())
        }
    }

    /// Fabricate a bound port with the given retained state and
    /// return its tty index (mirror of the detach fixture's
    /// fabrication).
    fn fabricate_port(
        slot_id: u8,
        family: ChipFamily,
        pid: u16,
        settings: LineSettings,
        hub_port: Option<(u8, u8)>,
    ) -> usize {
        let idx = devfs_bridge::register_tty_usb(family);
        SERIAL_PORTS.of(0).lock().push(BoundPort {
            slot_id,
            family,
            pid,
            tty_index: idx,
            iface: 0,
            bulk_in_dci: 3,
            bulk_out_dci: 2,
            settings,
            modem: ModemStatus::default(),
            hub_port,
        });
        idx
    }

    /// `ch341_reset_resume` is the only one: after a reset of the controller a
    /// CH341 keeps its tty, and an adapter of another family is bound again.
    fn smoke_serial_only_ch341_goes_on_after_a_reset() -> TestResult {
        devfs_bridge::__reset_for_test();
        clear_serial(0, &[]);
        let port =
            |slot, family, pid| fabricate_port(slot, family, pid, LineSettings::default(), None);
        let kept = port(206, ChipFamily::Ch341, 0x7523);
        let gone = port(207, ChipFamily::Ftdi, 0x6001);
        let resumes = (reset_resumes(0, 206), reset_resumes(0, 207));
        clear_serial(0, &[206]);
        let left = (
            binding_for_tty(kept).is_some() && devfs_bridge::get_port(kept).is_some(),
            binding_for_tty(gone).is_some() || devfs_bridge::get_port(gone).is_some(),
        );
        clear_serial(0, &[]);
        if resumes != (true, false) {
            return TestResult::Fail("the wrong family goes on after a reset");
        }
        if left != (true, false) {
            return TestResult::Fail("the wrong ttyUSB went with the reset");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_serial_only_ch341_goes_on_after_a_reset
    );

    /// A write to /dev/ttyUSB<N> kicks the supervisor that pumps the
    /// port, so the bytes go out at once (Linux `usb_serial_generic_write`
    /// submits the write URB from the write itself) instead of waiting
    /// for a timer-driven cycle.
    fn smoke_serial_write_kicks_supervisor() -> TestResult {
        let Some(c) = crate::xhci::controller_by_id(0) else {
            return TestResult::Skip("no xHCI controller");
        };
        devfs_bridge::__reset_for_test();
        clear_serial(0, &[]);
        let idx = fabricate_port(
            206,
            ChipFamily::Ch341,
            0x7523,
            LineSettings::default(),
            None,
        );
        let Some(port) = devfs_bridge::get_port(idx) else {
            return TestResult::Fail("fabricated tty not registered");
        };
        let node = devfs_bridge::TtyUsbFile::new(port);
        let before = c.supervisor_kicks();
        let wrote = narf_scheduler::block_on(narf_filesystem::FileOps::write(&node, 0, b"hi"));
        let after = c.supervisor_kicks();
        clear_serial(0, &[]);
        devfs_bridge::__reset_for_test();
        if !matches!(wrote, Ok(2)) {
            return TestResult::Fail("the write did not queue its bytes");
        }
        if after == before {
            return TestResult::Fail("a write queued TX bytes without kicking the supervisor");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/supervisor",
        smoke_serial_write_kicks_supervisor
    );

    fn smoke_serial_resume_snapshot_rebuilds_open_plan() -> TestResult {
        devfs_bridge::__reset_for_test();
        clear_serial(0, &[]);
        // Non-default retained state: 9600 baud, DTR only (RTS
        // dropped) — a replay that fell back to defaults or to
        // the bind-time DTR|RTS would be visible here.
        let settings = LineSettings {
            baud: 9_600,
            dtr: true,
            rts: false,
            ..LineSettings::default()
        };
        fabricate_port(207, ChipFamily::Ftdi, 0x6001, settings, None);
        let snapshot = resume_snapshot(0);
        let expected = match open_plan(ChipFamily::Ftdi, 0x6001, 0, &settings) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("resume: open plan must build"),
        };
        if snapshot.len() != 1 || snapshot[0].0 != 207 {
            return TestResult::Fail("resume: snapshot must hold the one bound port");
        }
        match &snapshot[0].1 {
            Ok(plan) if *plan == expected => {}
            _ => return TestResult::Fail("resume: snapshot plan is not the open plan"),
        }
        // Byte-exact pin of the modem step: FTDI MODEM_CTRL
        // (AN232B) wValue packs the line values in the low byte
        // and their enable masks in the high byte — DTR asserted
        // (0x0101) + RTS deasserted (0x0200) = 0x0301. A replay
        // that re-asserted RTS would read 0x0303 here.
        let modem_step = expected
            .iter()
            .find(|x| x.b_request == ftdi::REQ_MODEM_CTRL)
            .expect("FTDI plan carries a modem step");
        if modem_step.w_value != 0x0301 {
            return TestResult::Fail("resume: modem step lost the DTR-only state");
        }
        clear_serial(0, &[]);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_serial_resume_snapshot_rebuilds_open_plan
    );

    fn smoke_serial_resume_replay_fake_conversation() -> TestResult {
        devfs_bridge::__reset_for_test();
        clear_serial(0, &[]);
        fabricate_port(207, ChipFamily::Ftdi, 0x6001, LineSettings::default(), None);
        let cp_settings = LineSettings {
            baud: 9_600,
            ..LineSettings::default()
        };
        fabricate_port(208, ChipFamily::Cp210x, 0xEA60, cp_settings, None);
        let fake = FakeTransport::new(Vec::new());
        let result = narf_scheduler::block_on_spin(resume_replay(0, &fake));
        if result.is_err() {
            return TestResult::Fail("resume: replay over a healthy fake must succeed");
        }
        // The transcript must be port 207's full open plan
        // followed by port 208's, each transfer tagged with its
        // own slot — the masking-defeating property is that the
        // two ports' different bauds/ifaces never cross (FTDI
        // carries its divisor in wValue, CP210x its baud in a
        // data stage; a crossed replay would still "succeed"
        // against the fake but mismatch the expected sequence).
        let mut expected: Vec<(u8, ControlXfer)> = Vec::new();
        for (slot, family, pid, settings) in [
            (207u8, ChipFamily::Ftdi, 0x6001u16, LineSettings::default()),
            (208u8, ChipFamily::Cp210x, 0xEA60u16, cp_settings),
        ] {
            let plan = match open_plan(family, pid, 0, &settings) {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("resume: open plan must build"),
            };
            for mut x in plan {
                // The fake serves all-ones RMW reads and logs the
                // executed write, so the expected SET_FLOW entry
                // is the transformed structure, not the plan step.
                if let Some(ControlRmw::Cp210xFlow { flow, dtr, rts }) = x.rmw.take() {
                    x.data = cp210x::apply_flow_control(
                        [0xff; 16],
                        flow == FlowControl::RtsCts,
                        flow == FlowControl::XonXoff,
                        dtr,
                        rts,
                    )
                    .into();
                }
                expected.push((slot, x));
            }
        }
        let log = fake.log.lock();
        if *log != expected {
            return TestResult::Fail("resume: transcript is not the two open plans in order");
        }
        drop(log);
        clear_serial(0, &[]);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_serial_resume_replay_fake_conversation
    );

    fn smoke_serial_resume_replay_dead_slot_typed() -> TestResult {
        devfs_bridge::__reset_for_test();
        clear_serial(0, &[]);
        fabricate_port(207, ChipFamily::Ftdi, 0x6001, LineSettings::default(), None);
        fabricate_port(
            208,
            ChipFamily::Cp210x,
            0xEA60,
            LineSettings::default(),
            None,
        );
        // Slot 208's device vanished across the sleep: every
        // transfer to it fails. The replay must surface a typed
        // DriverError, still deliver 207's full plan, and never
        // panic or half-program 208.
        let fake = FakeTransport::new(alloc::vec![208]);
        let result = narf_scheduler::block_on_spin(resume_replay(0, &fake));
        match result {
            Err(narf_power::device_pm::DeviceSuspendError::DriverError) => {}
            _ => return TestResult::Fail("resume: dead slot must fail typed DriverError"),
        }
        let log = fake.log.lock();
        if log.iter().any(|(slot, _)| *slot == 208) {
            return TestResult::Fail("resume: dead slot must receive no transfers");
        }
        let plan207 = match open_plan(ChipFamily::Ftdi, 0x6001, 0, &LineSettings::default()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("resume: open plan must build"),
        };
        if log.len() != plan207.len()
            || !log
                .iter()
                .zip(plan207.iter())
                .all(|((slot, got), want)| *slot == 207 && got == want)
        {
            return TestResult::Fail("resume: surviving port's plan must replay in full");
        }
        drop(log);
        clear_serial(0, &[]);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_serial_resume_replay_dead_slot_typed
    );

    fn smoke_serial_hub_ports_filter_and_pm_latch() -> TestResult {
        devfs_bridge::__reset_for_test();
        clear_serial(0, &[]);
        fabricate_port(
            207,
            ChipFamily::Ftdi,
            0x6001,
            LineSettings::default(),
            Some((1, 3)),
        );
        fabricate_port(
            208,
            ChipFamily::Cp210x,
            0xEA60,
            LineSettings::default(),
            None,
        );
        fabricate_port(
            209,
            ChipFamily::Pl2303,
            0x2303,
            LineSettings::default(),
            Some((1, 4)),
        );
        if hub_ports(0) != alloc::vec![(1u8, 3u8), (1u8, 4u8)] {
            return TestResult::Fail("hub_ports must list only hub-bound ports, sorted");
        }
        clear_serial(0, &[]);
        // The PM latch the prepare/resume hooks drive: the pump
        // consults `pm_quiesced` before touching any endpoint.
        if pm_quiesced() {
            return TestResult::Fail("pm latch must start clear");
        }
        pm_prepare();
        if !pm_quiesced() {
            return TestResult::Fail("pm_prepare must latch the quiesce");
        }
        pm_finish_resume();
        if pm_quiesced() {
            return TestResult::Fail("pm_finish_resume must clear the quiesce");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_serial_hub_ports_filter_and_pm_latch
    );

    // ── Modem / break plans (#756 actuation) ─────────────────

    fn smoke_modem_plan_matches_configure_plan() -> TestResult {
        // The modem-only plan must be exactly the modem transfer
        // embedded in each family's full configure plan — two
        // independent derivations of the same wire bytes, compared.
        // FTDI: MODEM_CTRL is transfer index 2 of configure_plan.
        // The configure settings must carry the same (dtr, rts)
        // the modem plan is asked for below — the default asserts
        // both lines, which encodes a different MODEM_CTRL word
        // (0x0303, not 0x0301) and is not the same derivation.
        let s = LineSettings {
            dtr: true,
            rts: false,
            ..LineSettings::default()
        };
        let full = match configure_plan(ChipFamily::Ftdi, 0x6001, 0, &s) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("FTDI configure plan should build"),
        };
        let only = modem_plan(ChipFamily::Ftdi, 0, FlowControl::None, true, false);
        if only.len() != 1 || only[0] != full[2] {
            return TestResult::Fail("FTDI modem plan must equal configure plan's MODEM_CTRL");
        }
        if only[0].w_value != ftdi::encode_modem_ctrl(true, false) {
            return TestResult::Fail("FTDI modem plan wValue must be DTR-high/RTS-low encoding");
        }
        // CP210x without flow control: modem-only is SET_MHS,
        // indexed by iface. Under RTS/CTS it is the SET_FLOW RMW
        // embedded in the configure plan (Linux tiocmset form).
        let only = modem_plan(ChipFamily::Cp210x, 3, FlowControl::None, false, true);
        if only.len() != 1
            || only[0].b_request != cp210x::SET_MHS
            || only[0].w_value != cp210x::encode_modem_ctrl(false, true)
            || only[0].w_index != 3
        {
            return TestResult::Fail("CP210x modem plan must be SET_MHS without flow");
        }
        let s = LineSettings {
            flow: FlowControl::RtsCts,
            dtr: false,
            rts: true,
            ..LineSettings::default()
        };
        let full = match configure_plan(ChipFamily::Cp210x, 0xEA60, 3, &s) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("CP210x configure plan should build"),
        };
        let only = modem_plan(ChipFamily::Cp210x, 3, FlowControl::RtsCts, false, true);
        if only.len() != 1 || only[0] != full[2] || only[0].w_index != 3 {
            return TestResult::Fail("CP210x RtsCts modem plan must equal configure SET_FLOW");
        }
        // PL2303: SET_CONTROL_LINE_STATE is transfer index 1;
        // DTR bit 0 / RTS bit 1 of wValue.
        let full = match configure_plan(ChipFamily::Pl2303, 0x2303, 0, &LineSettings::default()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("PL2303 configure plan should build"),
        };
        let only = modem_plan(ChipFamily::Pl2303, 0, FlowControl::None, true, true);
        if only.len() != 1 || only[0] != full[1] || only[0].w_value != 0x0003 {
            return TestResult::Fail("PL2303 modem plan must equal configure plan's line-state");
        }
        // CH341: MODEM_CTRL precedes the flow register write.
        let full = match configure_plan(ChipFamily::Ch341, 0x7523, 0, &LineSettings::default()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("CH341 configure plan should build"),
        };
        let only = modem_plan(ChipFamily::Ch341, 0, FlowControl::None, true, true);
        if only.len() != 1 || only[0] != full[full.len() - 2] {
            return TestResult::Fail("CH341 modem plan must equal configure plan's MODEM_CTRL");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_modem_plan_matches_configure_plan
    );

    fn smoke_break_plan_ftdi_and_cp210x_pinned() -> TestResult {
        // FTDI break ON: the current SET_DATA word (8N1 = 0x0008)
        // with the SET_BREAK bit (bit 14) set → 0x4008. OFF
        // rewrites the plain word.
        let plan = match break_plan(ChipFamily::Ftdi, 0, &LineSettings::default(), true) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("FTDI break plan should build"),
        };
        if plan.len() != 1
            || plan[0].bm_request_type != 0x40
            || plan[0].b_request != ftdi::REQ_SET_DATA
            || plan[0].w_value != 0x4008
        {
            return TestResult::Fail("FTDI break-on must be SET_DATA 0x4008");
        }
        let plan = match break_plan(ChipFamily::Ftdi, 0, &LineSettings::default(), false) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("FTDI break-off plan should build"),
        };
        if plan[0].w_value != 0x0008 {
            return TestResult::Fail("FTDI break-off must rewrite the plain SET_DATA word");
        }
        // The break bit ORs into the CURRENT format word: 7E2
        // (0x1207) with break → 0x5207.
        let s = LineSettings {
            data_bits: DataBits::Seven,
            parity: Parity::Even,
            stop_bits: StopBits::Two,
            ..LineSettings::default()
        };
        let plan = match break_plan(ChipFamily::Ftdi, 0, &s, true) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("FTDI 7E2 break plan should build"),
        };
        if plan[0].w_value != 0x5207 {
            return TestResult::Fail("FTDI break must preserve the current line format word");
        }
        // CP210x: AN571 SET_BREAK (0x05) on 0x41, wValue 0x0001 /
        // 0x0000, wIndex = interface.
        let plan = match break_plan(ChipFamily::Cp210x, 2, &LineSettings::default(), true) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("CP210x break plan should build"),
        };
        if plan.len() != 1
            || plan[0].bm_request_type != 0x41
            || plan[0].b_request != cp210x::SET_BREAK
            || plan[0].w_value != 0x0001
            || plan[0].w_index != 2
        {
            return TestResult::Fail("CP210x break-on must be SET_BREAK wValue 1 on the interface");
        }
        let plan = match break_plan(ChipFamily::Cp210x, 2, &LineSettings::default(), false) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("CP210x break-off plan should build"),
        };
        if plan[0].w_value != 0x0000 {
            return TestResult::Fail("CP210x break-off must be SET_BREAK wValue 0");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_break_plan_ftdi_and_cp210x_pinned
    );

    fn smoke_break_plan_pl2303_and_ch341_pinned() -> TestResult {
        // PL2303: SEND_BREAK 0x21/0x23, wValue 0xffff / 0x0000.
        for (on, want) in [(true, 0xffffu16), (false, 0x0000)] {
            let plan = match break_plan(ChipFamily::Pl2303, 0, &LineSettings::default(), on) {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("PL2303 break plan should build"),
            };
            if plan.len() != 1
                || plan[0].bm_request_type != 0x21
                || plan[0].b_request != pl2303::BREAK_REQUEST
                || plan[0].w_value != want
                || plan[0].w_index != 0
            {
                return TestResult::Fail("PL2303 SEND_BREAK mismatch");
            }
        }
        // CH341: WRITE_REG break pair carrying the RMW step.
        for on in [true, false] {
            let plan = match break_plan(ChipFamily::Ch341, 0, &LineSettings::default(), on) {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("CH341 break plan should build"),
            };
            if plan.len() != 1
                || plan[0].bm_request_type != 0x40
                || plan[0].b_request != ch341::REQ_WRITE_REG
                || plan[0].w_value != ch341::REG_BREAK
                || plan[0].rmw != Some(ControlRmw::Ch341Break { on })
            {
                return TestResult::Fail("CH341 break RMW mismatch");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_break_plan_pl2303_and_ch341_pinned
    );

    fn smoke_rmw_plan_execution_transforms_reads() -> TestResult {
        // CP210x flow RMW against the fake's all-ones GET_FLOW:
        // the SET_FLOW write must preserve unrelated bits while
        // encoding RTS/CTS + DTR/RTS active.
        let fake = FakeTransport::new(alloc::vec![]);
        let s = LineSettings {
            flow: FlowControl::RtsCts,
            ..LineSettings::default()
        };
        let plan = match configure_plan(ChipFamily::Cp210x, 0xEA60, 2, &s) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("CP210x RtsCts plan should build"),
        };
        if narf_scheduler::block_on_spin(apply_plan(&fake, 7, &plan)).is_err() {
            return TestResult::Fail("CP210x flow plan must execute against fake");
        }
        {
            let reads = fake.reads.lock();
            if reads.len() != 1 || reads[0] != (7, 0xc1, cp210x::GET_FLOW, 0, 2) {
                return TestResult::Fail("CP210x flow must GET_FLOW on the interface first");
            }
            let log = fake.log.lock();
            let last = &log[log.len() - 1].1;
            let want = cp210x::apply_flow_control([0xff; 16], true, false, true, true);
            if last.b_request != cp210x::SET_FLOW || last.data.as_slice() != want.as_slice() {
                return TestResult::Fail("CP210x SET_FLOW write must be the transformed read");
            }
        }
        // CH341 break RMW: all-ones read, break-on clears NBREAK
        // and LCR_ENABLE_TX, write-back rides wIndex little-endian.
        let fake = FakeTransport::new(alloc::vec![]);
        let plan = match break_plan(ChipFamily::Ch341, 0, &LineSettings::default(), true) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("CH341 break plan should build"),
        };
        if narf_scheduler::block_on_spin(apply_plan(&fake, 9, &plan)).is_err() {
            return TestResult::Fail("CH341 break plan must execute against fake");
        }
        {
            let reads = fake.reads.lock();
            if reads.len() != 1 || reads[0] != (9, 0xc0, ch341::REQ_READ_REG, ch341::REG_BREAK, 0) {
                return TestResult::Fail("CH341 break must READ_REG the break pair first");
            }
            let log = fake.log.lock();
            if log.len() != 1
                || log[0].1.b_request != ch341::REQ_WRITE_REG
                || log[0].1.w_value != ch341::REG_BREAK
                || log[0].1.w_index != 0xbffe
                || !log[0].1.data.is_empty()
            {
                return TestResult::Fail("CH341 break write-back mismatch");
            }
        }
        // A dead slot fails the read and stops the plan: no write.
        let fake = FakeTransport::new(alloc::vec![9]);
        if narf_scheduler::block_on_spin(apply_plan(&fake, 9, &plan)).is_ok() {
            return TestResult::Fail("CH341 break on a dead slot must fail");
        }
        if !fake.log.lock().is_empty() {
            return TestResult::Fail("failed RMW read must not write");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/serial/port",
        smoke_rmw_plan_execution_transforms_reads
    );
}
