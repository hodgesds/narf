// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Isochronous-transfer wrapper.
//!
//! Isochronous transfers are the fixed-cadence streaming mode used by
//! UVC webcams, USB audio (UAC1/2/3), and certain DECT phone dongles.
//! xHCI implements them with a stream of Isoch TRBs on a Transfer
//! Ring, each tagged with a Frame ID (or SIA = "Start Isoch ASAP").
//!
//! Delegates to [`USBDevice::isoch_in`] / [`USBDevice::isoch_out`],
//! which route to xHCI or the legacy EHCI/OHCI/UHCI schedules
//! (#749) depending on the device's controller.

#![allow(dead_code)]

use crate::bulk::dci_for;
use crate::device::{USBDevice, UsbError};

/// Isoch SIA bit — Start Isoch As Soon As Possible (xHCI 1.2 §6.4.1.3
/// Table 6-49). When set, the controller picks the next available
/// frame; otherwise the Frame ID field selects an explicit one.
pub const TRB_SIA: u32 = 1 << 31;

/// Issue an isochronous OUT transfer (typically UAC audio playback).
pub async fn isoch_out(dev: &USBDevice, ep_addr: u8, data: &[u8]) -> Result<usize, UsbError> {
    dev.isoch_out(dci_for(ep_addr), data).await
}

/// Issue an isochronous IN transfer (typically UVC video capture).
pub async fn isoch_in(dev: &USBDevice, ep_addr: u8, out: &mut [u8]) -> Result<usize, UsbError> {
    dev.isoch_in(dci_for(ep_addr), out).await
}
