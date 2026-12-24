// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CDC-ACM gadget function (issue #1061).
//!
//! The serial gadget is the standard headless bring-up tool
//! and the first gadget function to build. Its shape is fixed:
//! control interface with interrupt endpoint, data interface
//! with bulk pair, line coding the host sets. This module pins
//! that layout and validates line coding.

/// CDC-ACM function layout.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CdcAcmLayout {
    pub control_interface: u8,
    pub data_interface: u8,
    pub interrupt_endpoint: u8,
    pub bulk_in_endpoint: u8,
    pub bulk_out_endpoint: u8,
}

impl CdcAcmLayout {
    /// Layout starting at `first_interface` / `first_endpoint`:
    /// control then data interface, interrupt IN, bulk IN/OUT.
    pub fn new(first_interface: u8, first_endpoint: u8) -> Option<Self> {
        if first_interface > 253 || first_endpoint == 0 || first_endpoint > 13 {
            return None;
        }
        Some(Self {
            control_interface: first_interface,
            data_interface: first_interface + 1,
            interrupt_endpoint: 0x80 | first_endpoint,
            bulk_in_endpoint: 0x80 | (first_endpoint + 1),
            bulk_out_endpoint: first_endpoint + 2,
        })
    }
}

/// Line coding the host sets via SET_LINE_CODING.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LineCoding {
    pub baud: u32,
    /// 0 = 1 stop bit, 1 = 1.5, 2 = 2.
    pub stop_bits: u8,
    /// 0 none, 1 odd, 2 even, 3 mark, 4 space.
    pub parity: u8,
    pub data_bits: u8,
}

impl LineCoding {
    pub fn validate(&self) -> Result<(), LineCodingError> {
        if self.baud == 0 || self.baud > 4_000_000 {
            return Err(LineCodingError::BadBaud);
        }
        if self.stop_bits > 2 {
            return Err(LineCodingError::BadStopBits);
        }
        if self.parity > 4 {
            return Err(LineCodingError::BadParity);
        }
        if !(5..=8).contains(&self.data_bits) {
            return Err(LineCodingError::BadDataBits);
        }
        Ok(())
    }

    /// The 115200 8N1 default a console gadget advertises.
    pub fn console_default() -> Self {
        Self {
            baud: 115_200,
            stop_bits: 0,
            parity: 0,
            data_bits: 8,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LineCodingError {
    BadBaud,
    BadStopBits,
    BadParity,
    BadDataBits,
}

/// Control-line state (SET_CONTROL_LINE_STATE): DTR/RTS.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlLines {
    pub dtr: bool,
    pub rts: bool,
}

impl ControlLines {
    pub fn from_value(value: u16) -> Self {
        Self {
            dtr: value & 0x1 != 0,
            rts: value & 0x2 != 0,
        }
    }
    /// Host has opened the port: data may flow.
    pub fn port_open(&self) -> bool {
        self.dtr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_line_coding() {
        let layout = CdcAcmLayout::new(0, 1).expect("layout");
        assert_eq!(layout.control_interface, 0);
        assert_eq!(layout.data_interface, 1);
        assert_eq!(layout.interrupt_endpoint, 0x81);
        assert_eq!(layout.bulk_in_endpoint, 0x82);
        assert_eq!(layout.bulk_out_endpoint, 3);
        assert_eq!(CdcAcmLayout::new(0, 0), None);
        assert_eq!(LineCoding::console_default().validate(), Ok(()));
        let mut bad = LineCoding::console_default();
        bad.data_bits = 9;
        assert_eq!(bad.validate(), Err(LineCodingError::BadDataBits));
        bad = LineCoding::console_default();
        bad.baud = 0;
        assert_eq!(bad.validate(), Err(LineCodingError::BadBaud));
    }

    #[test]
    fn control_lines() {
        let lines = ControlLines::from_value(0x3);
        assert!(lines.dtr && lines.rts && lines.port_open());
        assert!(!ControlLines::from_value(0).port_open());
    }
}
