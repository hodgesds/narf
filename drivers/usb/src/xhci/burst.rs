// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The bursts of an isochronous transfer (xHCI 1.2 §4.11.2.3).

use super::PortSpeed;

/// The most that an isochronous endpoint sends in one service interval at SuperSpeed:
/// three bursts of 16 packets of 1024 bytes.
pub(crate) const MAX_INTERVAL: usize = narf_bus::module_usb::MAX_INTERVAL;

/// Transfer Burst Count and Transfer Last Burst Packet Count of an Isoch TRB with
/// `packets` packets in bursts of up to `max_burst` + 1, as
/// `xhci_get_burst_count` and `xhci_get_last_burst_packet_count` of Linux have them
/// for a controller of version 1.0 on.
pub(super) fn trb_bits(speed: PortSpeed, max_burst: u8, packets: u32) -> u32 {
    let last = packets.saturating_sub(1);
    let (bursts, in_last) = if matches!(speed, PortSpeed::Super | PortSpeed::SuperPlus) {
        let size = u32::from(max_burst) + 1;
        (last / size, last % size)
    } else {
        (0, last)
    };
    ((bursts & 0x3) << 7) | ((in_last & 0xf) << 16)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::xhci::companion_after;
    use narf_drivers_video::uvc::negotiate::{interval_payload, streaming_alts};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A SuperSpeed camera's endpoint is used with all packets of its bursts.
    fn smoke_xhci_isochronous_bursts() -> TestResult {
        // 45 packets in bursts of 16: three, the last with 13.
        if trb_bits(PortSpeed::Super, 15, 45) != (2 << 7) | (12 << 16) {
            return TestResult::Fail("the bursts of a SuperSpeed transfer are wrong");
        }
        if trb_bits(PortSpeed::Super, 15, 16) != 15 << 16 || trb_bits(PortSpeed::Super, 0, 1) != 0 {
            return TestResult::Fail("one full burst or one packet is wrong");
        }
        if trb_bits(PortSpeed::High, 0, 3) != 2 << 16 {
            return TestResult::Fail("the packets of a microframe are wrong");
        }
        let mut config = alloc::vec![9, 4, 1, 1, 1, 0x0E, 0x02, 0x00, 0];
        config.extend_from_slice(&[7, 5, 0x81, 0x05, 0x00, 0x04, 1]);
        config.extend_from_slice(&[6, 0x30, 15, 2, 0x00, 0xB4]);
        // This one says more than its bursts hold.
        config.extend_from_slice(&[9, 4, 1, 2, 1, 0x0E, 0x02, 0x00, 0]);
        config.extend_from_slice(&[7, 5, 0x81, 0x05, 0x00, 0x04, 1]);
        config.extend_from_slice(&[6, 0x30, 1, 0, 0xFF, 0xFF]);
        let payloads: alloc::vec::Vec<u32> = streaming_alts(&config, 1)
            .iter()
            .map(|alt| alt.payload)
            .collect();
        if payloads != [45 * 1024, 2048] {
            return TestResult::Fail("wBytesPerInterval does not say what a setting carries");
        }
        let companions = [9, 31].map(|at| companion_after(&config, at));
        let bytes = companions.map(|one| one.map(|one| one.bytes_per_interval));
        if bytes != [Some(45 * 1024), Some(2048)] {
            return TestResult::Fail("the companion descriptor is not held to its bursts");
        }
        let high_speed = [7, 5, 0x81, 0x05, 0x00, 0x14, 1, 7, 5, 0x82, 0x02, 0, 2, 0];
        if interval_payload(&high_speed) != 3 * 1024 {
            return TestResult::Fail("a high-speed endpoint has three transactions");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/xhci", smoke_xhci_isochronous_bursts);
}
