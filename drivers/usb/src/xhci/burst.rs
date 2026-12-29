// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The bursts of an isochronous transfer (xHCI 1.2 §4.11.2.3).

use super::probe::VL805_TRB_OVERFETCH_TRBS;
use super::{
    PortSpeed, Xhci, CTRL_TR_TRBS, ISOCH_PIPELINE_DEPTH, TRB_CH, TRB_IOC, TRB_ISP, TRB_TYPE_NORMAL,
    TRB_TYPE_SHIFT,
};

/// The most that an isochronous endpoint sends in one service interval.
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

/// No TRB's buffer crosses a boundary of so many bytes (xHCI 1.2 §6.4.1), and no segment
/// of a ring does.
pub(super) const WINDOW: u32 = 0x1_0000;

/// The TRB Transfer Length in the third word of a TRB (xHCI 1.2 §6.4.1.1), without its TD
/// Size.
pub(super) const LENGTH: u32 = 0x1_ffff;

/// How many TRBs the ring of an endpoint with transfers of up to `most` bytes has: room
/// for all that are in flight at once and for the Link TRB, and never fewer than other
/// rings.
pub(super) fn ring_trbs(most: usize) -> usize {
    // One TRB more if the buffer does not begin at a boundary.
    let each = most.div_ceil(WINDOW as usize) + 1;
    (each * ISOCH_PIPELINE_DEPTH + 1).max(CTRL_TR_TRBS)
}

/// How much memory a ring of `trbs` TRBs takes. What a controller reads behind its last
/// TRB is part of that (`transfer_ring_overfetch_safe`).
pub(super) fn ring_bytes(trbs: usize) -> usize {
    let bytes = (trbs + VL805_TRB_OVERFETCH_TRBS) * 16;
    bytes.next_power_of_two().max(4096)
}

/// An isochronous TD: `len` bytes at `phys` in packets of `max_packet` bytes.
#[derive(Clone, Copy, Debug)]
pub(super) struct Td {
    pub phys: u64,
    pub len: u32,
    pub max_packet: u16,
    /// HCIVERSION, on which the TD Size depends.
    pub version: u16,
    /// Of [`trb_bits`].
    pub bursts: u32,
    /// Whether the device sends.
    pub input: bool,
}

impl Td {
    /// The TRBs of the TD without their cycle bits, as `xhci_queue_isoc_tx` makes them:
    /// none crosses a 64 KiB boundary, the first one is an Isoch TRB and the others are
    /// Normal ones, all but the last are chained, and a short packet is told at each.
    pub fn trbs(&self) -> impl Iterator<Item = [u32; 4]> + '_ {
        let mut sent = 0;
        core::iter::from_fn(move || {
            let left = self.len - sent;
            if left == 0 {
                return None;
            }
            let at = self.phys + u64::from(sent);
            let bytes = left.min(WINDOW - (at as u32 & (WINDOW - 1)));
            let mut words = if sent == 0 {
                let mut words = Xhci::isoch_trb_words(at, bytes, 0);
                words[3] |= self.bursts;
                words
            } else {
                let kind = (TRB_TYPE_NORMAL << TRB_TYPE_SHIFT) | TRB_IOC;
                [at as u32, (at >> 32) as u32, bytes, kind]
            };
            words[2] |= self.size_behind(sent, bytes).min(31) << 17;
            if bytes < left {
                words[3] = (words[3] & !TRB_IOC) | TRB_CH;
            }
            if self.input && bytes < self.len {
                words[3] |= TRB_ISP;
            }
            sent += bytes;
            Some(words)
        })
    }

    /// The TD Size of a TRB of `bytes` bytes behind `sent` others (`xhci_td_remainder`).
    fn size_behind(&self, sent: u32, bytes: u32) -> u32 {
        if self.version < 0x100 {
            return (self.len - sent) >> 10;
        }
        if sent + bytes == self.len {
            return 0;
        }
        let packet = u32::from(self.max_packet).max(1);
        self.len.div_ceil(packet) - (sent + bytes) / packet
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::xhci::{companion_after, context_params, EndpointConfig, EndpointKind};
    use narf_drivers_video::uvc::negotiate::{interval_payload, streaming_alts, Link};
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
        let payloads = payloads(&config, Link::default());
        if payloads != [45 * 1024, 2048] {
            return TestResult::Fail("wBytesPerInterval does not say what a setting carries");
        }
        let companions = [9, 31].map(|at| companion_after(&config, at));
        let bytes = companions.map(|one| one.map(|one| one.bytes_per_interval));
        if bytes != [Some(45 * 1024), Some(2048)] {
            return TestResult::Fail("the companion descriptor is not held to its bursts");
        }
        let high_speed = [7, 5, 0x81, 0x05, 0x00, 0x14, 1, 7, 5, 0x82, 0x02, 0, 2, 0];
        if interval_payload(&high_speed, Link::default()) != 3 * 1024 {
            return TestResult::Fail("a high-speed endpoint has three transactions");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/xhci", smoke_xhci_isochronous_bursts);

    /// What the settings of interface 1 carry on `link`.
    fn payloads(config: &[u8], link: Link) -> alloc::vec::Vec<u32> {
        let alts = streaming_alts(config, 1, link);
        alts.iter().map(|alt| alt.payload).collect()
    }

    /// The settings of a SuperSpeedPlus camera, 96 KiB in an interval, and of an eUSB2
    /// one, with double bandwidth.
    fn long_intervals() -> alloc::vec::Vec<u8> {
        let mut config = alloc::vec![9, 4, 1, 1, 1, 0x0E, 0x02, 0x00, 0];
        config.extend_from_slice(&[7, 5, 0x81, 0x05, 0x00, 0x04, 1]);
        config.extend_from_slice(&[6, 0x30, 15, 0x80, 1, 0]);
        // 96 KiB.
        config.extend_from_slice(&[8, 0x31, 0, 0, 0x00, 0x80, 0x01, 0x00]);
        config.extend_from_slice(&[9, 4, 1, 2, 1, 0x0E, 0x02, 0x00, 0]);
        config.extend_from_slice(&[7, 5, 0x81, 0x05, 0x00, 0x00, 1]);
        // A descriptor of the class comes first; then six packets of 1024 bytes.
        config.extend_from_slice(&[5, 0x25, 1, 0, 0]);
        config.extend_from_slice(&[8, 0x12, 0x00, 0x04, 0x00, 0x18, 0x00, 0x00]);
        config
    }

    /// The interval of a SuperSpeedPlus or eUSB2 endpoint is what its own companion
    /// says, in the choice of a setting and in the Endpoint Context.
    fn smoke_xhci_long_intervals() -> TestResult {
        const LARGE: u32 = 1 << 4;
        const DOUBLE: u32 = 1 << 11;
        let config = long_intervals();
        let link = Link {
            plus: true,
            double: true,
        };
        if payloads(&config, link) != [96 * 1024, 6 * 1024] {
            return TestResult::Fail("a companion does not say what its setting carries");
        }
        let found = crate::uvc::find_video_streaming_endpoints(&config, link);
        let packets: alloc::vec::Vec<u16> = found.iter().map(|e| e.max_packet_size).collect();
        if packets != [1024, 1024] {
            return TestResult::Fail("both settings of the camera should be found");
        }
        let endpoint = |at: usize, max_packet| EndpointConfig {
            ep_addr: 0x81,
            max_packet,
            kind: EndpointKind::IsochIn,
            interval: 1,
            companion: companion_after(&config, at),
        };
        let says = |speed, endpoint, params2, intel| {
            context_params(speed, endpoint, params2, intel)
                .map(|p| (p.max_esit_payload, p.max_burst, p.mult, p.max_packet))
        };
        let plus = endpoint(9, 1024);
        if says(PortSpeed::SuperPlus, plus, LARGE, false) != Some((96 * 1024, 15, 0, 1024)) {
            return TestResult::Fail("the SuperSpeedPlus interval is not in the context");
        }
        if says(PortSpeed::Super, plus, LARGE, false) != Some((1, 15, 0, 1024)) {
            return TestResult::Fail("a link at SuperSpeed has wBytesPerInterval");
        }
        let double = endpoint(39, 0);
        if says(PortSpeed::High, double, DOUBLE, false) != Some((6 * 1024, 2, 1, 1024)) {
            return TestResult::Fail("double bandwidth is not in the context");
        }
        let large = says(PortSpeed::High, double, DOUBLE | LARGE, false);
        let intel = says(PortSpeed::High, double, DOUBLE | LARGE, true);
        if [large, intel].map(|p| p.map(|p| p.2)) != [Some(0), Some(1)] {
            return TestResult::Fail("Mult is for controllers without large intervals");
        }
        if says(PortSpeed::High, double, LARGE, true).is_some() {
            return TestResult::Fail("a controller without double bandwidth took it");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/xhci", smoke_xhci_long_intervals);

    /// The companion of a SuperSpeedPlus endpoint counts at that speed alone, and that of
    /// an eUSB2 one for a high-speed device of USB 2.20 (`usb_endpoint_max_periodic_payload`).
    fn smoke_uvc_a_setting_goes_by_the_link() -> TestResult {
        use crate::uvc::{find_video_streaming_endpoints, link_of};
        let config = long_intervals();
        let plus = link_of(PortSpeed::SuperPlus, 0x0320);
        let super_speed = link_of(PortSpeed::Super, 0x0320);
        let double = link_of(PortSpeed::High, 0x0220);
        let high_speed = link_of(PortSpeed::High, 0x0210);
        // `wBytesPerInterval` is 1 where another descriptor says it.
        let expected = [
            (plus, [96 * 1024, 0]),
            (super_speed, [1, 0]),
            (double, [1, 6 * 1024]),
            (high_speed, [1, 0]),
        ];
        if expected
            .iter()
            .any(|(link, carried)| payloads(&config, *link) != *carried)
        {
            return TestResult::Fail("a setting carries what the link does not");
        }
        let settings = [double, high_speed].map(|link| {
            let found = find_video_streaming_endpoints(&config, link);
            found.iter().any(|found| found.alternate_setting == 2)
        });
        if settings != [true, false] {
            return TestResult::Fail("double bandwidth is for a device of USB 2.20");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_a_setting_goes_by_the_link);

    /// No TRB of a transfer crosses a 64 KiB boundary.
    fn smoke_xhci_isochronous_transfer_of_several_trbs() -> TestResult {
        let td = Td {
            phys: 0x1_2345_F000,
            len: 96 * 1024,
            max_packet: 1024,
            version: 0x110,
            bursts: 15 << 16,
            input: true,
        };
        let (isoch, normal): (u32, u32) = ((5 << 10) | (1 << 31) | (15 << 16), 1 << 10);
        let (chain, short, end): (u32, u32, u32) = (1 << 4, 1 << 2, 1 << 5);
        let trbs: alloc::vec::Vec<[u32; 4]> = td.trbs().collect();
        let expected: [[u32; 4]; 3] = [
            // 92 and 28 packets are to come.
            [0x2345_F000, 1, 4096 | (31 << 17), isoch | chain | short],
            [0x2346_0000, 1, 65536 | (28 << 17), normal | chain | short],
            [0x2347_0000, 1, 28 * 1024, normal | short | end],
        ];
        if trbs != expected {
            return TestResult::Fail("the TRBs are not those of xhci_queue_isoc_tx");
        }
        let small = Td {
            len: 48 * 1024,
            phys: 0x2_0000,
            ..td
        };
        let one: alloc::vec::Vec<[u32; 4]> = small.trbs().collect();
        if one != [[0x2_0000, 0, 48 * 1024, isoch | end]] {
            return TestResult::Fail("a transfer within one window has one TRB");
        }
        let old = Td {
            version: 0x96,
            ..small
        };
        let one: alloc::vec::Vec<[u32; 4]> = old.trbs().collect();
        if one != [[0x2_0000, 0, (48 * 1024) | (31 << 17), isoch | end]] {
            return TestResult::Fail("a controller before 1.0 has the size of what is left");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/xhci",
        smoke_xhci_isochronous_transfer_of_several_trbs
    );

    /// What a SuperSpeedPlus endpoint says that it sends in an interval counts, for as many
    /// bytes as an Endpoint Context has room for. Its ring takes the transfers of a whole
    /// pipeline, and every TRB of theirs is told from the others.
    fn smoke_xhci_an_interval_is_as_long_as_it_says() -> TestResult {
        const LONG: u32 = 1024 * 1024;
        const LARGE: u32 = 1 << 4;
        let config = |bytes: u32| {
            let mut config = alloc::vec![9, 4, 1, 1, 1, 0x0E, 0x02, 0x00, 0];
            config.extend_from_slice(&[7, 5, 0x81, 0x05, 0x00, 0x04, 1]);
            config.extend_from_slice(&[6, 0x30, 15, 0x80, 1, 0]);
            config.extend_from_slice(&[8, 0x31, 0, 0]);
            config.extend_from_slice(&bytes.to_le_bytes());
            config
        };
        let told = |bytes: u32| {
            let endpoint = EndpointConfig {
                ep_addr: 0x81,
                max_packet: 1024,
                kind: EndpointKind::IsochIn,
                interval: 1,
                companion: companion_after(&config(bytes), 9),
            };
            let params = context_params(PortSpeed::SuperPlus, endpoint, LARGE, false);
            params.map(|params| params.max_esit_payload)
        };
        let most = MAX_INTERVAL as u32;
        if [LONG, most, most + 1].map(told) != [Some(LONG), Some(most), None] {
            return TestResult::Fail("an Endpoint Context has 24 bits for an interval");
        }
        let link = Link {
            plus: true,
            double: false,
        };
        if payloads(&config(LONG), link) != [LONG] {
            return TestResult::Fail("a setting carries what its companion says");
        }
        let fits = |bytes: usize| {
            let trbs = ring_trbs(bytes);
            let overfetch =
                crate::xhci::probe::transfer_ring_overfetch_safe(trbs, ring_bytes(trbs));
            overfetch && ring_bytes(trbs) <= WINDOW as usize
        };
        if ring_trbs(48 * 1024) != CTRL_TR_TRBS || !fits(48 * 1024) || !fits(MAX_INTERVAL) {
            return TestResult::Fail("a ring is one segment, with room for what is read ahead");
        }
        the_trbs_of_a_long_transfer(LONG)
    }
    kernel_test_in!(
        "drivers/usb/xhci",
        smoke_xhci_an_interval_is_as_long_as_it_says
    );

    /// A driver may ask for as much as an endpoint sends in an interval, and is told that
    /// the slot has no device, not that this is too much.
    fn smoke_xhci_a_receive_is_as_long_as_an_interval() -> TestResult {
        let Some(controller) = crate::xhci::first_controller() else {
            return TestResult::Skip("no xHCI controller");
        };
        let ask = |len: usize| {
            let mut out = alloc::vec![0u8; len];
            narf_scheduler::block_on(controller.isoch_in(255, 3, &mut out)).err()
        };
        let none = Some(crate::xhci::XhciError::CmdFailed(0xFD));
        if ask(48 * 1024) != none || ask(1024) != none {
            return TestResult::Fail("an interval of a SuperSpeed camera is too long");
        }
        if ask(0) != Some(crate::xhci::XhciError::CmdFailed(0xF9)) {
            return TestResult::Fail("nothing is no transfer");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/xhci",
        smoke_xhci_a_receive_is_as_long_as_an_interval
    );

    /// A transfer of `len` bytes that goes on behind the Link TRB of its ring.
    fn the_trbs_of_a_long_transfer(len: u32) -> TestResult {
        let trbs = ring_trbs(len as usize);
        let host = narf_lib::id::DomainId::HOST;
        let Ok(ring) = narf_io::alloc_coherent(ring_bytes(trbs), host) else {
            return TestResult::Skip("no memory for a ring");
        };
        let td = Td {
            phys: 0x1_2345_F000,
            len,
            max_packet: 1024,
            version: 0x110,
            bursts: 0,
            input: true,
        };
        let (mut cycle, mut enqueue) = (1, trbs - 6);
        let posted = crate::xhci::enqueue_isoch_on(&ring, trbs, &mut cycle, &mut enqueue, &td);
        // 4 KiB up to a boundary, 15 times 64 KiB and the rest: five of them before the
        // Link TRB.
        if (posted.before, cycle, enqueue) != (16, 0, 12) {
            return TestResult::Fail("the TRBs of a long transfer are not where they belong");
        }
        let base = ring.dma_addr().raw();
        let at = |index: usize| base + (index * 16) as u64;
        let place = |index: usize| posted.place(at(index), len as usize);
        let places = [
            (trbs - 6, Some((0, 4096))),
            (trbs - 5, Some((4096, 65536))),
            (0, Some((4096 + 4 * 65536, 65536))),
            (11, Some((4096 + 15 * 65536, 61440))),
            // The Link TRB, and those before and behind the transfer.
            (trbs - 1, None),
            (trbs - 7, None),
            (12, None),
        ];
        if places.iter().any(|&(index, told)| place(index) != told) {
            return TestResult::Fail("a TRB does not say which bytes of the transfer it has");
        }
        TestResult::Pass
    }
}
