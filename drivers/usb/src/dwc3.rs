// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DWC3 (Synopsys DesignWare USB3) controller identification and
//! mode decode (issue #1061, slice 1).
//!
//! DWC3 is the USB controller on the majority of ARM SoCs: host
//! mode fronts an xHCI-compatible core behind SoC glue (PHY,
//! clocks, resets), and device mode is the gadget/UDC half. This
//! module is the pure identification/mode layer a probe needs
//! before either half can bind: the GSNPSID identity check, the
//! GCTL port-capability direction, and the DCFG device speed.
//! Register offsets are from the DWC3 databook global/device
//! register maps (GSNPSID 0xC120, GCTL 0xC110, DCFG 0xC700).
//! Host glue, the UDC half, and the gadget framework are the
//! #1061 remainder; DWC2 lives in [`super::dwc2`].

/// Global register offsets (DWC3 databook).
pub mod regs {
    pub const GSBUSCFG0: usize = 0xc100;
    pub const GCTL: usize = 0xc110;
    pub const GSNPSID: usize = 0xc120;
    pub const GHWPARAMS0: usize = 0xc140;
    pub const DCFG: usize = 0xc700;
    pub const DCTL: usize = 0xc704;
    pub const DEVTEN: usize = 0xc708;
    pub const DSTS: usize = 0xc70c;
}

/// GSNPSID identity: the high halfword is the ASCII-ish "U3"
/// marker (0x5533) on every DWC3 revision; the low halfword is
/// the revision (e.g. 0x310a for 3.10a).
pub fn is_dwc3(gsnpsid: u32) -> bool {
    gsnpsid >> 16 == 0x5533
}

pub fn revision(gsnpsid: u32) -> Option<(u8, u8)> {
    if !is_dwc3(gsnpsid) {
        return None;
    }
    // Revision nibbles: major.minor + letter, e.g. 0x310a = 3.10a;
    // report (major, minor) decimal-ish nibbles as stored.
    let rev = gsnpsid & 0xffff;
    Some((((rev >> 12) & 0xf) as u8, ((rev >> 8) & 0xf) as u8))
}

/// GCTL PrtCapDir field (bits 13:12): which role the port runs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortCapability {
    Host,
    Device,
    Otg,
}

pub fn port_capability(gctl: u32) -> Option<PortCapability> {
    Some(match (gctl >> 12) & 0x3 {
        1 => PortCapability::Host,
        2 => PortCapability::Device,
        3 => PortCapability::Otg,
        _ => return None,
    })
}

/// DCFG DevSpd field (bits 2:0): negotiated device-mode speed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeviceSpeed {
    High,
    Full,
    Low,
    Super,
    SuperPlus,
}

pub fn device_speed(dcfg: u32) -> Option<DeviceSpeed> {
    Some(match dcfg & 0x7 {
        0 => DeviceSpeed::High,
        1 => DeviceSpeed::Full,
        2 => DeviceSpeed::Low,
        4 => DeviceSpeed::Super,
        5 => DeviceSpeed::SuperPlus,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dwc3_identity_mode_and_speed_decode() {
        assert!(is_dwc3(0x5533_310a));
        assert!(!is_dwc3(0x4f54_4743)); // DWC2 GSNPSID "OTGC"
        assert_eq!(revision(0x5533_310a), Some((3, 1)));
        assert_eq!(revision(0x1234_5678), None);

        assert_eq!(port_capability(1 << 12), Some(PortCapability::Host));
        assert_eq!(port_capability(2 << 12), Some(PortCapability::Device));
        assert_eq!(port_capability(3 << 12), Some(PortCapability::Otg));
        assert_eq!(port_capability(0), None);

        assert_eq!(device_speed(4), Some(DeviceSpeed::Super));
        assert_eq!(device_speed(0), Some(DeviceSpeed::High));
        assert_eq!(device_speed(3), None);
    }
}

// ── DSTS decode (#1061) ──────────────────────────────────────────

/// Decoded DSTS (device status, 0xC70C): negotiated connect
/// speed (bits 2:0, same encoding as DCFG DevSpd), SOF frame
/// number (bits 24:3), and the device-controller halted bit
/// (bit 29) a gadget driver polls after RUN_STOP.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DeviceStatus {
    pub speed: Option<DeviceSpeed>,
    pub sof_frame: u32,
    pub halted: bool,
}

pub fn decode_dsts(dsts: u32) -> DeviceStatus {
    DeviceStatus {
        speed: device_speed(dsts & 0x7),
        sof_frame: (dsts >> 3) & 0x3f_ffff,
        halted: dsts & (1 << 29) != 0,
    }
}

#[cfg(test)]
mod dwc3_dsts_tests {
    use super::*;

    #[test]
    fn dsts_fields() {
        let dsts = (1 << 29) | (0x1234 << 3) | 4;
        let status = decode_dsts(dsts);
        assert_eq!(status.speed, Some(DeviceSpeed::Super));
        assert_eq!(status.sof_frame, 0x1234);
        assert!(status.halted);
        assert_eq!(decode_dsts(0).speed, Some(DeviceSpeed::High));
        assert!(!decode_dsts(0).halted);
    }
}
