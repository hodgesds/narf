// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A device's Binary device Object Store (USB 3.2 §9.6.2), read at
//! enumeration for devices with bcdUSB 0x0201 and later as
//! drivers/usb/core/config.c `usb_get_bos_descriptor` reads it, and the
//! answers usbcore takes from it: `usb_device_supports_ltm` (the
//! `ltm_capable` file) and `usb_device_supports_lpm` (kept as
//! [`Bos::lpm_capable`] for LPM; LINUX-GAP: NARF enables no USB LPM, so
//! nothing reads it yet).

use alloc::vec::Vec;

use crate::device::USBDevice;
use crate::usb_quirks::flags as quirks;
use crate::xhci::{PortSpeed, Xhci, USB_REQ_GET_DESCRIPTOR};

/// `USB_DT_BOS` / `USB_DT_BOS_SIZE`.
const DT_BOS: u16 = 0x0f;
const DT_BOS_SIZE: usize = 5;
/// `USB_DT_DEVICE_CAPABILITY`.
const DT_DEVICE_CAPABILITY: u8 = 0x10;

/// `bDevCapabilityType` values usbcore keeps.
const CAP_WIRELESS_USB: u8 = 0x01;
const CAP_EXT: u8 = 0x02;
const CAP_SS: u8 = 0x03;
const CAP_CONTAINER_ID: u8 = 0x04;
const CAP_SSP: u8 = 0x0a;
const CAP_PTM: u8 = 0x0b;

/// `USB_LPM_SUPPORT` in the USB 2.0 extension's bmAttributes.
const LPM_SUPPORT: u32 = 1 << 1;
/// `USB_LTM_SUPPORT` in the SuperSpeed capability's bmAttributes.
const LTM_SUPPORT: u8 = 1 << 1;
/// `USB_SSP_SUBLINK_SPEED_ATTRIBS`: sublink speed attribute count - 1.
const SSP_SUBLINK_SPEED_ATTRIBS: u32 = 0x1f;

/// `USB_DT_USB_SSP_CAP_SIZE(ssac)`.
const fn ssp_cap_size(ssac: u32) -> usize {
    12 + (ssac as usize + 1) * 4
}

/// `bos_desc_len`: the shortest capability of each kept type; a shorter
/// one ends the walk.
fn min_len(cap_type: u8) -> usize {
    match cap_type {
        CAP_WIRELESS_USB => 11,
        CAP_EXT => 7,
        CAP_SS => 10,
        CAP_SSP => ssp_cap_size(1),
        CAP_CONTAINER_ID => 20,
        CAP_PTM => 3,
        _ => 0,
    }
}

/// `struct usb_host_bos`: the descriptor set and where each capability
/// usbcore keeps starts in it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bos {
    /// The set as read, cut after the last capability walked
    /// (`wTotalLength` rewritten to that length, as Linux does).
    pub raw: Vec<u8>,
    pub ext_cap: Option<usize>,
    pub ss_cap: Option<usize>,
    pub ssp_cap: Option<usize>,
    pub ss_id: Option<usize>,
    pub ptm_cap: Option<usize>,
    /// `udev->lpm_capable` (`usb_device_supports_lpm`).
    pub lpm_capable: bool,
}

impl Bos {
    fn cap(&self, at: Option<usize>) -> Option<&[u8]> {
        let at = at?;
        let len = usize::from(*self.raw.get(at)?);
        self.raw.get(at..at + len)
    }

    /// The USB 2.0 extension's bmAttributes.
    pub fn ext_attributes(&self) -> Option<u32> {
        let c = self.cap(self.ext_cap)?;
        Some(u32::from_le_bytes([c[3], c[4], c[5], c[6]]))
    }

    /// The SuperSpeed capability: (bmAttributes, bU1DevExitLat,
    /// wU2DevExitLat).
    pub fn ss(&self) -> Option<(u8, u8, u16)> {
        let c = self.cap(self.ss_cap)?;
        Some((c[3], c[7], u16::from_le_bytes([c[8], c[9]])))
    }
}

/// Walk a full BOS set (`usb_get_bos_descriptor` after its reads).
/// `None` when the set is shorter than its own header says.
pub fn parse(mut raw: Vec<u8>) -> Option<Bos> {
    if raw.len() < DT_BOS_SIZE {
        return None;
    }
    let length = usize::from(raw[0]);
    let total = usize::from(u16::from_le_bytes([raw[2], raw[3]]));
    let num = raw[4];
    if total < length || raw.len() < total || length < DT_BOS_SIZE {
        return None;
    }
    raw.truncate(total);
    let mut bos = Bos::default();
    let mut at = length;
    let mut left = total - length;
    for i in 0..num {
        let len = raw.get(at).map_or(0, |&l| usize::from(l));
        if left < 3 || left < len {
            raw[4] = i;
            break;
        }
        let cap_type = raw[at + 2];
        let min = min_len(cap_type);
        if min != 0 && len < min {
            raw[4] = i;
            break;
        }
        if raw[at + 1] == DT_DEVICE_CAPABILITY {
            match cap_type {
                CAP_EXT => bos.ext_cap = Some(at),
                CAP_SS => bos.ss_cap = Some(at),
                CAP_SSP => {
                    let attrs =
                        u32::from_le_bytes([raw[at + 4], raw[at + 5], raw[at + 6], raw[at + 7]]);
                    if len >= ssp_cap_size(attrs & SSP_SUBLINK_SPEED_ATTRIBS) {
                        bos.ssp_cap = Some(at);
                    }
                }
                CAP_CONTAINER_ID => bos.ss_id = Some(at),
                CAP_PTM => bos.ptm_cap = Some(at),
                _ => {}
            }
        }
        // A zero-length capability does not move the walk, as in Linux.
        left -= len;
        at += len;
    }
    raw.truncate(at);
    let walked = (at as u16).to_le_bytes();
    raw[2..4].copy_from_slice(&walked);
    bos.raw = raw;
    Some(bos)
}

/// `usb_device_supports_ltm`.
pub fn supports_ltm(speed: PortSpeed, bos: Option<&Bos>) -> bool {
    matches!(speed, PortSpeed::Super | PortSpeed::SuperPlus)
        && bos
            .and_then(Bos::ss)
            .is_some_and(|(attrs, _, _)| attrs & LTM_SUPPORT != 0)
}

/// `usb_device_supports_lpm`: `parent_lpm` is the parent hub's own
/// answer, `true` for a device on a root port.
pub fn supports_lpm(speed: PortSpeed, quirks: u32, bos: Option<&Bos>, parent_lpm: bool) -> bool {
    if quirks & quirks::NO_LPM != 0 {
        return false;
    }
    let Some(bos) = bos else {
        return false;
    };
    match speed {
        PortSpeed::High | PortSpeed::Full => {
            bos.ext_attributes().is_some_and(|a| a & LPM_SUPPORT != 0)
        }
        PortSpeed::Low => false,
        PortSpeed::Super | PortSpeed::SuperPlus => match bos.ss() {
            Some((_, 0, 0)) | None => false,
            Some(_) => parent_lpm,
        },
    }
}

/// Read the device's BOS (`usb_get_bos_descriptor`): the 5-byte header,
/// then the whole set. `None` when `USB_QUIRK_NO_BOS` skips it or a read
/// fails or comes back short.
pub async fn fetch(xhci: &Xhci, slot: u8, quirks: u32) -> Option<Bos> {
    fetch_from(Source::Xhci(xhci, slot), quirks).await
}

/// [`fetch`] for a device on an EHCI, OHCI or UHCI controller.
pub(crate) async fn fetch_legacy(usb: &USBDevice, quirks: u32) -> Option<Bos> {
    fetch_from(Source::Legacy(usb), quirks).await
}

#[derive(Copy, Clone)]
enum Source<'a> {
    Xhci(&'a Xhci, u8),
    Legacy(&'a USBDevice),
}

async fn fetch_from(source: Source<'_>, quirks: u32) -> Option<Bos> {
    if quirks & quirks::NO_BOS != 0 {
        return None;
    }
    let mut header = [0u8; DT_BOS_SIZE];
    let n = get(source, &mut header).await?;
    if n < DT_BOS_SIZE || usize::from(header[0]) < DT_BOS_SIZE {
        return None;
    }
    let total = usize::from(u16::from_le_bytes([header[2], header[3]]));
    // A control transfer moves at most one page on xHCI.
    if total < usize::from(header[0]) || total > 4096 {
        return None;
    }
    let mut raw = alloc::vec![0u8; total];
    if get(source, &mut raw).await? < total {
        return None;
    }
    parse(raw)
}

/// `usb_get_descriptor(dev, USB_DT_BOS, 0, buf, buf.len())`.
async fn get(source: Source<'_>, buf: &mut [u8]) -> Option<usize> {
    let value = DT_BOS << 8;
    match source {
        Source::Xhci(xhci, slot) => xhci
            .control_in(slot, 0x80, USB_REQ_GET_DESCRIPTOR, value, 0, buf)
            .await
            .ok(),
        Source::Legacy(usb) => usb
            .control_in(0x80, USB_REQ_GET_DESCRIPTOR, value, 0, buf)
            .await
            .ok(),
    }
}
