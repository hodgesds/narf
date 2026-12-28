// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Hub firmware model: configuration starts on alternate setting zero.
//! A multiple-TT capability does not switch the device's active TT mode.

use super::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

// Device + Configuration descriptors captured from the physical VIA hub.
const VIA_DESCRIPTORS: &[u8] = include_bytes!("hid/fixtures/via-2817.bin");

// Configuration tree of the 2109:0822 SuperSpeed companion at 5000 Mb/s.
const VIA_SS_CONFIG: &[u8] = &[
    9, 2, 31, 0, 1, 1, 0, 0xe0, 0, 9, 4, 0, 0, 1, 9, 0, 0, 0, 7, 5, 0x81, 0x13, 2, 0, 8, 6, 0x30,
    0, 0, 2, 0,
];
const USB2_DESC: &[u8] = &[9, 0x29, 4, 0x60, 0, 50, 0, 0, 0xff];
const SS_DESC: &[u8] = &[12, 0x2a, 4, 0, 0, 10, 0, 4, 0, 0, 0, 0];
// BOS with symmetric 5 Gb/s (ID 1, SS) and 10 Gb/s (ID 3, SSP) RX attributes.
const SSP_BOS: &[u8] = &[
    5, 0x0f, 25, 0, 1, 20, 0x10, 0x0a, 0, 0x21, 0, 0, 0, 0, 0, 0, 0, 0x31, 0, 5, 0, 0x33, 0x40, 10,
    0,
];

struct HubFirmware {
    alternate: AtomicU16,
    wanted_alternate: u16,
    interface: u16,
    powered: AtomicU16,
    reject_select: bool,
    descriptor: &'static [u8],
    depth: Option<u16>,
    port_reply: Option<&'static [u8]>,
    bos: Option<&'static [u8]>,
    requests: IrqSafeSpinLock<Vec<HubRequest>>,
    /// GET_STATUS reads of `LATE_PORT`; it connects on the second.
    late_reads: AtomicU16,
    /// C_PORT_CONNECTION of `LATE_PORT` is set.
    late_change: AtomicBool,
    /// The status-change endpoint as configured and submitted.
    status_ep: IrqSafeSpinLock<Option<(EndpointConfig, u8, u32)>>,
    /// Ports whose C_PORT_SUSPEND is set (bit N = port N).
    suspend_change: AtomicU16,
}

/// The downstream port whose device connects only after the first walk.
const LATE_PORT: u16 = 2;

impl HubFirmware {
    fn new(reject_select: bool) -> Self {
        Self {
            alternate: AtomicU16::new(0),
            wanted_alternate: 1,
            interface: 0,
            powered: AtomicU16::new(0),
            reject_select,
            descriptor: USB2_DESC,
            depth: None,
            port_reply: None,
            bos: Some(SSP_BOS),
            requests: IrqSafeSpinLock::new(Vec::new()),
            late_reads: AtomicU16::new(0),
            late_change: AtomicBool::new(false),
            status_ep: IrqSafeSpinLock::new(None),
            suspend_change: AtomicU16::new(0),
        }
    }
}

impl HubTransport for HubFirmware {
    async fn read<'a>(
        &'a self,
        slot: u8,
        request: HubRequest,
        data: &'a mut [u8],
    ) -> Result<usize, xhci::XhciError> {
        if slot == 7
            && request
                == (HubRequest {
                    kind: 0x80,
                    code: 6,
                    value: 0xf00,
                    index: 0,
                })
        {
            let bos = self.bos.ok_or(xhci::XhciError::CmdFailed(6))?;
            let bytes = &bos[..data.len().min(bos.len())];
            data[..bytes.len()].copy_from_slice(bytes);
            return Ok(bytes.len());
        }
        if let Some(reply) = self.port_reply {
            if slot == 7
                && request.kind == 0xa3
                && request.code == 0
                && ((data.len() == 4 && request.value == 0)
                    || (data.len() == 8 && request.value == 2))
            {
                let n = reply.len().min(data.len());
                data[..n].copy_from_slice(&reply[..n]);
                return Ok(n);
            }
        }
        if slot == 7 && request.kind == 0xa3 && request.code == 0 && data.len() == 4 {
            // GET_STATUS(port): LATE_PORT's device connects between the
            // first and second read, latching C_PORT_CONNECTION.
            let mut status = 0u32;
            if request.index == LATE_PORT {
                if self.late_reads.fetch_add(1, Ordering::AcqRel) == 1 {
                    self.late_change.store(true, Ordering::Release);
                }
                if self.late_reads.load(Ordering::Acquire) >= 2 {
                    status |= u32::from(PSTAT_CONNECTION);
                }
                if self.late_change.load(Ordering::Acquire) {
                    status |= 1 << 16;
                }
            }
            if self.suspend_change.load(Ordering::Acquire) & (1 << request.index) != 0 {
                status |= 1 << 18;
            }
            data.copy_from_slice(&status.to_le_bytes());
            return Ok(4);
        }
        if slot != 7
            || request
                != (HubRequest {
                    kind: 0xa0,
                    code: 6,
                    value: if self.depth.is_some() { 0x2a00 } else { 0x2900 },
                    index: 0,
                })
        {
            return Err(xhci::XhciError::CmdFailed(6));
        }
        if self.depth.is_some() && data.len() != 12 {
            return Err(xhci::XhciError::CmdFailed(6));
        }
        self.requests.lock().push(request);
        let n = self.descriptor.len().min(data.len());
        data[..n].copy_from_slice(&self.descriptor[..n]);
        Ok(n)
    }

    async fn write(&self, slot: u8, request: HubRequest) -> Result<usize, xhci::XhciError> {
        if slot != 7 {
            return Err(xhci::XhciError::CmdFailed(6));
        }
        self.requests.lock().push(request);
        match request {
            HubRequest {
                kind: 0x20,
                code: 12,
                value,
                index: 0,
            } if self.depth == Some(value) => Ok(0),
            HubRequest {
                kind: 1,
                code: 11,
                value,
                index,
            } if !self.reject_select
                && value == self.wanted_alternate
                && index == self.interface =>
            {
                self.alternate.store(value, Ordering::Release);
                Ok(0)
            }
            HubRequest {
                kind: 0x23,
                code: 3,
                value: 8,
                index: port @ 1..=4,
            } if self.alternate.load(Ordering::Acquire) == self.wanted_alternate => {
                self.powered.fetch_or(1 << port, Ordering::AcqRel);
                Ok(0)
            }
            HubRequest {
                kind: 0x23,
                code: 1,
                value: C_PORT_CONNECTION,
                index: LATE_PORT,
            } => {
                self.late_change.store(false, Ordering::Release);
                Ok(0)
            }
            HubRequest {
                kind: 0x23,
                code: 1,
                value: C_PORT_SUSPEND,
                index: port @ 1..=4,
            } => {
                self.suspend_change
                    .fetch_and(!(1 << port), Ordering::AcqRel);
                Ok(0)
            }
            HubRequest {
                kind: 0x23,
                code: 1,
                ..
            } => Ok(0),
            _ => Err(xhci::XhciError::CmdFailed(6)),
        }
    }

    async fn configure_status(
        &self,
        slot: u8,
        endpoint: EndpointConfig,
    ) -> Result<(), xhci::XhciError> {
        if slot != 7 {
            return Err(xhci::XhciError::CmdFailed(0xfd));
        }
        *self.status_ep.lock() = Some((endpoint, 0, 0));
        Ok(())
    }

    fn arm_status(&self, slot: u8, dci: u8, len: u32) -> Result<(), xhci::XhciError> {
        let mut g = self.status_ep.lock();
        match g.as_mut() {
            Some(entry) if slot == 7 => {
                entry.1 = dci;
                entry.2 = len;
                Ok(())
            }
            // Submitting before the endpoint exists fails on hardware.
            _ => Err(xhci::XhciError::NotReady),
        }
    }
}

// Note: HubFirmware mock transports emit no hardware IRQs, and attach_transport
// awaits sleep_ms(settle_ms). Under kernel-test BSP leaves its timer masked and
// timer_pump uninitialized while APs install arm_hrtimer_event globally, so
// mock attaches bridge via block_on_spin (which drives hrtimer_run_softirq).
fn smoke_hub_negotiates_multiple_tt() -> TestResult {
    let firmware = HubFirmware::new(false);
    let hub = match narf_scheduler::block_on_spin(UsbHub::attach_transport(
        &firmware,
        7,
        0,
        HUB_PROTOCOL_MULTI_TT,
        PortSpeed::High,
        &VIA_DESCRIPTORS[18..],
        0,
    )) {
        Ok(hub) => hub,
        Err(_) => return TestResult::Fail("multiple-TT hub attach failed"),
    };
    if !hub.is_multi_tt()
        || firmware.alternate.load(Ordering::Acquire) != 1
        || firmware.powered.load(Ordering::Acquire) != 0x1e
    {
        return TestResult::Fail("xHCI multiple-TT mode disagrees with the hub's active alternate");
    }
    if hub.interface_alt != 1 || hub.interface_protocol != 2 {
        return TestResult::Fail("hub did not retain the negotiated alternate/protocol");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/hub", smoke_hub_negotiates_multiple_tt);

/// `hub_configure`: a hub that refuses its multiple-TT alternate keeps
/// working single-TT ("Using single TT") instead of failing to attach.
fn smoke_hub_falls_back_to_single_tt_when_switch_fails() -> TestResult {
    let firmware = HubFirmware::new(true);
    let hub = match narf_scheduler::block_on_spin(UsbHub::attach_transport(
        &firmware,
        7,
        0,
        HUB_PROTOCOL_MULTI_TT,
        PortSpeed::High,
        &VIA_DESCRIPTORS[18..],
        0,
    )) {
        Ok(hub) => hub,
        Err(_) => return TestResult::Fail("hub rejected after a refused multiple-TT alternate"),
    };
    if hub.is_multi_tt() || hub.interface_alt != 0 {
        return TestResult::Fail("refused multiple-TT switch still programmed multiple TT");
    }
    if firmware.alternate.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("failed SET_INTERFACE changed the firmware's active alternate");
    }
    if firmware.requests.lock().len() < 2 {
        return TestResult::Fail("fallback did not continue with hub class requests");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_hub_falls_back_to_single_tt_when_switch_fails
);

fn smoke_hub_single_tt_does_not_switch_alternate() -> TestResult {
    let mut firmware = HubFirmware::new(true);
    firmware.wanted_alternate = 0;
    let hub = match narf_scheduler::block_on_spin(UsbHub::attach_transport(
        &firmware,
        7,
        0,
        HUB_PROTOCOL_SINGLE_TT,
        PortSpeed::High,
        &VIA_DESCRIPTORS[18..],
        0,
    )) {
        Ok(hub) => hub,
        Err(_) => return TestResult::Fail("single-TT hub attach failed"),
    };
    if hub.is_multi_tt()
        || hub.interface_alt != 0
        || firmware.powered.load(Ordering::Acquire) != 0x1e
        || firmware.requests.lock().iter().any(|r| r.code == 11)
    {
        return TestResult::Fail("single-TT hub incorrectly selected a multiple-TT alternate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_hub_single_tt_does_not_switch_alternate
);

fn smoke_hub_rejects_missing_multiple_tt_alternate() -> TestResult {
    let firmware = HubFirmware::new(false);
    // Configuration header + alternate-zero interface/endpoint only. Device
    // protocol 2 cannot justify publishing multiple-TT mode without alt 1.
    let config = &VIA_DESCRIPTORS[18..18 + 25];
    if !matches!(
        narf_scheduler::block_on_spin(UsbHub::attach_transport(
            &firmware,
            7,
            0,
            HUB_PROTOCOL_MULTI_TT,
            PortSpeed::High,
            config,
            0,
        )),
        Err(HubError::BadDescriptor)
    ) || !firmware.requests.lock().is_empty()
    {
        return TestResult::Fail("missing multiple-TT alternate was accepted or touched hardware");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_hub_rejects_missing_multiple_tt_alternate
);

fn smoke_hub_selects_advertised_interface_and_alternate() -> TestResult {
    let mut config = VIA_DESCRIPTORS[18..].to_vec();
    config[9 + 2] = 2;
    config[25 + 2] = 2;
    config[25 + 3] = 3;
    let mut firmware = HubFirmware::new(false);
    firmware.interface = 2;
    firmware.wanted_alternate = 3;
    let hub = match narf_scheduler::block_on_spin(UsbHub::attach_transport(
        &firmware,
        7,
        2,
        HUB_PROTOCOL_MULTI_TT,
        PortSpeed::High,
        &config,
        0,
    )) {
        Ok(hub) => hub,
        Err(_) => return TestResult::Fail("advertised hub interface/alternate was not selected"),
    };
    if !hub.is_multi_tt()
        || hub.interface_alt != 3
        || firmware.alternate.load(Ordering::Acquire) != 3
        || firmware.powered.load(Ordering::Acquire) != 0x1e
    {
        return TestResult::Fail("hub mode selection hard-coded an interface or alternate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_hub_selects_advertised_interface_and_alternate
);

fn single_tt_hub(firmware: &mut HubFirmware) -> Option<UsbHub> {
    firmware.wanted_alternate = 0;
    narf_scheduler::block_on_spin(UsbHub::attach_transport(
        firmware,
        7,
        0,
        HUB_PROTOCOL_SINGLE_TT,
        PortSpeed::High,
        &VIA_DESCRIPTORS[18..],
        0,
    ))
    .ok()
}

/// Linux `hub_activate` submits the hub's status-change interrupt URB,
/// so a port change arrives as a Transfer Event (`hub_irq` →
/// `kick_hub_wq`) rather than waiting for a timer-driven walk. The VIA
/// hub's first interface endpoint is that endpoint (0x81, interrupt,
/// 1-byte bitmap, bInterval 12): it is added to the slot, then armed.
fn smoke_hub_activate_submits_status_change_endpoint() -> TestResult {
    let mut firmware = HubFirmware::new(true);
    let Some(mut hub) = single_tt_hub(&mut firmware) else {
        return TestResult::Fail("single-TT hub attach failed");
    };
    let Some(status) = hub.status else {
        return TestResult::Fail("hub's status-change endpoint not found");
    };
    if status.endpoint.ep_addr != 0x81
        || status.endpoint.kind != EndpointKind::InterruptIn
        || status.endpoint.interval != 12
        || status.dci != 3
        || status.len != 1
    {
        return TestResult::Fail("status-change endpoint decoded wrong");
    }
    if narf_scheduler::block_on_spin(hub.activate_transport(&firmware)).is_err() {
        return TestResult::Fail("hub activation failed");
    }
    match *firmware.status_ep.lock() {
        Some((endpoint, 3, 1)) if endpoint == status.endpoint => {}
        _ => return TestResult::Fail("status-change endpoint was not configured and submitted"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_hub_activate_submits_status_change_endpoint
);

/// A device that connects only after the hub's first walk is found by
/// the next walk, and its C_PORT_CONNECTION is acknowledged (Linux
/// `port_event` / `hub_port_connect_change`): a change bit left set
/// keeps the hub reporting the port on its status-change endpoint every
/// interval. No controller event is involved — only GET_STATUS.
fn smoke_hub_late_connect_is_found_and_acknowledged() -> TestResult {
    let mut firmware = HubFirmware::new(true);
    let Some(hub) = single_tt_hub(&mut firmware) else {
        return TestResult::Fail("single-TT hub attach failed");
    };
    let first =
        narf_scheduler::block_on_spin(hub.connected_downstream_ports_transport(&firmware, 0));
    if !first.is_empty() {
        return TestResult::Fail("a port reported connected before its device arrived");
    }
    let second =
        narf_scheduler::block_on_spin(hub.connected_downstream_ports_transport(&firmware, 0));
    if second != [LATE_PORT as u8] {
        return TestResult::Fail("the late-connecting port was not found by the next walk");
    }
    if firmware.late_change.load(Ordering::Acquire) {
        return TestResult::Fail("C_PORT_CONNECTION was never acknowledged");
    }
    let third =
        narf_scheduler::block_on_spin(hub.connected_downstream_ports_transport(&firmware, 0));
    if third != [LATE_PORT as u8] {
        return TestResult::Fail("a connected port dropped out after its change was acknowledged");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_hub_late_connect_is_found_and_acknowledged
);

/// A host resume ends with the hub setting C_PORT_SUSPEND (USB 2.0
/// §11.24.2.7.2.3): on a port the host considers awake that change is
/// only the resume completing, and the walk acknowledges it (Linux
/// `port_event` clears C_SUSPEND); left set, the hub would report the port
/// on its status-change endpoint every interval and the supervisor would
/// walk it forever. A suspended port's C_PORT_SUSPEND is a remote wakeup
/// and stays for the wake watches (`suspend_change_set`).
fn smoke_hub_walk_acks_resume_completion_on_awake_port() -> TestResult {
    let mut firmware = HubFirmware::new(true);
    let Some(hub) = single_tt_hub(&mut firmware) else {
        return TestResult::Fail("single-TT hub attach failed");
    };
    firmware
        .suspend_change
        .store((1 << 3) | (1 << 4), Ordering::Release);
    let suspended = 1u64 << 4;
    let _ = narf_scheduler::block_on_spin(
        hub.connected_downstream_ports_transport(&firmware, suspended),
    );
    let left = firmware.suspend_change.load(Ordering::Acquire);
    if left & (1 << 3) != 0 {
        return TestResult::Fail("an awake port's C_PORT_SUSPEND was left set");
    }
    if left & (1 << 4) == 0 {
        return TestResult::Fail("a suspended port's remote-wakeup change was cleared");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_hub_walk_acks_resume_completion_on_awake_port
);

/// A port that is connected but went off had its device replaced between
/// two walks, or lost its power in a sleep. The connection bit alone does
/// not show this. After a new connection on a port that is still enabled the
/// device has to be looked at (Linux `hub_port_connect_change`).
fn smoke_hub_walk_reports_a_port_that_went_off() -> TestResult {
    let mut firmware = HubFirmware::new(true);
    let Some(hub) = single_tt_hub(&mut firmware) else {
        return TestResult::Fail("single-TT hub attach failed");
    };
    for (status, dropped, enabled, reconnected) in [
        // Connected and powered, with C_PORT_CONNECTION.
        (&[0x01, 0x01, 0x01, 0x00], 0b1_1110, 0, 0b1_1110),
        // The same with C_PORT_ENABLE.
        (&[0x01, 0x01, 0x02, 0x00], 0b1_1110, 0, 0),
        // The port is enabled, with C_PORT_CONNECTION and with C_PORT_ENABLE.
        (&[0x03, 0x01, 0x01, 0x00], 0, 0b1_1110, 0b1_1110),
        (&[0x03, 0x01, 0x02, 0x00], 0, 0b1_1110, 0),
        // No change: the device never got a slot.
        (&[0x01, 0x01, 0x00, 0x00], 0, 0, 0),
    ] {
        firmware.port_reply = Some(status);
        let walk = narf_scheduler::block_on_spin(hub.walk_downstream_ports_transport(&firmware, 0));
        if walk.connected != [1, 2, 3, 4]
            || (walk.dropped, walk.enabled, walk.reconnected) != (dropped, enabled, reconnected)
        {
            return TestResult::Fail("the walk missed or invented a port that went off");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_hub_walk_reports_a_port_that_went_off
);

fn smoke_superspeed_hub_attach_and_child_speed() -> TestResult {
    let mut firmware = HubFirmware::new(false);
    firmware.descriptor = SS_DESC;
    firmware.wanted_alternate = 0;
    for (route, depth, speed) in [(0, 0, PortSpeed::Super), (0x32, 2, PortSpeed::SuperPlus)] {
        firmware.depth = Some(depth);
        firmware.requests.lock().clear();
        let Ok(hub) = narf_scheduler::block_on_spin(UsbHub::attach_transport(
            &firmware,
            7,
            0,
            3,
            speed,
            VIA_SS_CONFIG,
            route,
        )) else {
            return TestResult::Fail("SuperSpeed descriptor/depth request stalled");
        };
        if hub.is_multi_tt()
            || hub.descriptor.num_ports != 4
            || hub.status.map(|s| (s.dci, s.len)) != Some((3, 2))
        {
            return TestResult::Fail("SuperSpeed hub port count, TT or status endpoint wrong");
        }
        let reqs = firmware.requests.lock();
        if reqs.len() != 6
            || reqs[0].value != 0x2a00
            || reqs[1].code != 12
            || reqs[1].value != depth
            || reqs[2..].iter().any(|r| r.value != PORT_POWER)
        {
            return TestResult::Fail("SuperSpeed hub depth must precede powering the ports");
        }
        drop(reqs);
        // Connected and powered. Bit 9 is power on SuperSpeed hubs.
        firmware.port_reply = Some(&[3, 2, 0, 0, 3, 0, 0, 0]);
        if narf_scheduler::block_on_spin(hub.port_speed_transport(&firmware, 1)) != Ok(speed) {
            return TestResult::Fail("wrong negotiated downstream speed");
        }
        if speed == PortSpeed::SuperPlus {
            for reply in [&[3, 2, 0, 0, 1, 0, 0, 0][..], &[3, 2, 0, 0, 2, 0, 0, 0]] {
                firmware.port_reply = Some(reply);
                if narf_scheduler::block_on_spin(hub.port_speed_transport(&firmware, 1))
                    != Ok(PortSpeed::Super)
                {
                    return TestResult::Fail("5 Gb/s or unknown speed ID must remain SuperSpeed");
                }
            }
            firmware.bos = None;
            firmware.port_reply = Some(&[3, 2, 0, 0, 3, 0, 0, 0]);
            if narf_scheduler::block_on_spin(hub.port_speed_transport(&firmware, 1))
                != Ok(PortSpeed::Super)
            {
                return TestResult::Fail("unavailable BOS must leave the child at SuperSpeed");
            }
            // Extended port status: Rx lanes in bits 11:8, Tx in 15:12,
            // both zero-based (hub_port_wait_reset).
            firmware.port_reply = Some(&[3, 2, 0, 0, 3, 0x21, 0, 0]);
            if narf_scheduler::block_on_spin(hub.port_link_transport(&firmware, 1))
                != Ok((PortSpeed::Super, (2, 3)))
            {
                return TestResult::Fail("lane counts must come from the extended port status");
            }
        } else if narf_scheduler::block_on_spin(hub.port_link_transport(&firmware, 1))
            != Ok((PortSpeed::Super, (1, 1)))
        {
            return TestResult::Fail("a SuperSpeed hub's child runs one lane each way");
        }
        firmware.port_reply = Some(&[3, 2]);
        if narf_scheduler::block_on_spin(hub.port_speed_transport(&firmware, 1))
            != Err(HubError::BadDescriptor)
        {
            return TestResult::Fail("short port status accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_superspeed_hub_attach_and_child_speed
);

fn smoke_hub_rejects_wrong_short_and_stalled_descriptors() -> TestResult {
    let mut firmware = HubFirmware::new(false);
    for (speed, descriptor, depth, expected) in [
        (
            PortSpeed::Super,
            USB2_DESC,
            Some(0),
            HubError::BadDescriptor,
        ),
        (
            PortSpeed::Super,
            &SS_DESC[..11],
            Some(0),
            HubError::BadDescriptor,
        ),
        (
            PortSpeed::Super,
            SS_DESC,
            Some(1),
            HubError::Xhci(xhci::XhciError::CmdFailed(6)),
        ),
        (
            PortSpeed::Super,
            SS_DESC,
            None,
            HubError::Xhci(xhci::XhciError::CmdFailed(6)),
        ),
        (PortSpeed::High, SS_DESC, None, HubError::BadDescriptor),
        (
            PortSpeed::High,
            &USB2_DESC[..8],
            None,
            HubError::BadDescriptor,
        ),
    ] {
        firmware.depth = depth;
        firmware.descriptor = descriptor;
        if narf_scheduler::block_on_spin(UsbHub::attach_transport(
            &firmware,
            7,
            0,
            0,
            speed,
            VIA_SS_CONFIG,
            0,
        ))
        .err()
            != Some(expected)
            || firmware.powered.load(Ordering::Acquire) != 0
        {
            return TestResult::Fail("wrong/truncated descriptor or depth failure published a hub");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_hub_rejects_wrong_short_and_stalled_descriptors
);

/// Five hubs may stand in a row at every speed (Linux `MAX_TOPO_LEVEL`).
/// The sixth is refused before it is asked anything.
fn hub_nesting_ends_at_the_topology_limit() -> TestResult {
    for (speed, descriptor) in [(PortSpeed::High, USB2_DESC), (PortSpeed::Super, SS_DESC)] {
        for (route, depth, expected) in [(0x1111, 4, None), (0x1_1111, 5, Some(HubError::TooDeep))]
        {
            let mut firmware = HubFirmware::new(false);
            firmware.descriptor = descriptor;
            firmware.wanted_alternate = 0;
            // The firmware answers as a SuperSpeed hub if it knows a depth.
            firmware.depth = (speed == PortSpeed::Super).then_some(depth);
            let got = narf_scheduler::block_on_spin(UsbHub::attach_transport(
                &firmware,
                7,
                0,
                0,
                speed,
                VIA_SS_CONFIG,
                route,
            ))
            .err();
            if got != expected {
                return TestResult::Fail("wrong answer at the topology limit");
            }
            if expected.is_some() && !firmware.requests.lock().is_empty() {
                return TestResult::Fail("a hub that is too deep was asked something");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/hub", hub_nesting_ends_at_the_topology_limit);

fn smoke_hub_tt_request_encodings() -> TestResult {
    // CLEAR_TT_BUFFER: bulk IN endpoint 2 of device 5 behind TT
    // port 3. wValue = dir(1<<15) | bulk(2<<11) | device(5<<4) | 2.
    let req = match clear_tt_buffer_request(5, 2, TtEndpointType::Bulk, true, 3) {
        Some(r) => r,
        None => return TestResult::Fail("valid CLEAR_TT_BUFFER refused"),
    };
    if req.kind != RT_HOST_TO_DEV_CLASS_OTHER
        || req.code != REQ_CLEAR_TT_BUFFER
        || req.code != 8
        || req.value != (1 << 15) | (2 << 11) | (5 << 4) | 2
        || req.index != 3
    {
        return TestResult::Fail("CLEAR_TT_BUFFER encoding wrong");
    }
    // Control OUT endpoint 0: only the device address remains.
    match clear_tt_buffer_request(1, 0, TtEndpointType::Control, false, 1) {
        Some(r) if r.value == 1 << 4 && r.index == 1 => {}
        _ => return TestResult::Fail("CLEAR_TT_BUFFER control encoding wrong"),
    }
    // Refusals: address overflow, endpoint overflow, TT port 0.
    if clear_tt_buffer_request(128, 1, TtEndpointType::Bulk, false, 1).is_some()
        || clear_tt_buffer_request(5, 16, TtEndpointType::Bulk, false, 1).is_some()
        || clear_tt_buffer_request(5, 1, TtEndpointType::Bulk, false, 0).is_some()
    {
        return TestResult::Fail("invalid CLEAR_TT_BUFFER accepted");
    }
    // RESET_TT/STOP_TT are OUT, GET_TT_STATE is IN, wValue 0.
    match tt_port_request(REQ_RESET_TT, 2) {
        Some(r) if r.kind == RT_HOST_TO_DEV_CLASS_OTHER && r.value == 0 && r.index == 2 => {}
        _ => return TestResult::Fail("RESET_TT encoding wrong"),
    }
    match tt_port_request(REQ_GET_TT_STATE, 2) {
        Some(r) if r.kind == RT_DEV_TO_HOST_CLASS_OTHER && r.code == 10 => {}
        _ => return TestResult::Fail("GET_TT_STATE encoding wrong"),
    }
    if tt_port_request(REQ_STOP_TT, 0).is_some()
        || tt_port_request(REQ_CLEAR_FEATURE, 1).is_some()
        || REQ_RESET_TT != 9
        || REQ_STOP_TT != 11
    {
        return TestResult::Fail("TT port request refusals/codes wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/hub", smoke_hub_tt_request_encodings);

fn plain_hub(speed: PortSpeed) -> UsbHub {
    UsbHub {
        slot_id: 7,
        iface_num: 0,
        descriptor: HubDescriptor {
            num_ports: 4,
            characteristics: 0,
            poweron_time_2ms: 50,
            controller_current: 0,
            device_removable: 0,
            wakeup_delay_ns: 0,
        },
        speed,
        device_protocol: 0,
        interface_alt: 0,
        interface_protocol: 0,
        status: None,
    }
}

fn smoke_hub_tt_port_selection() -> TestResult {
    let hub = |speed, interface_protocol| UsbHub {
        device_protocol: interface_protocol,
        interface_protocol,
        ..plain_hub(speed)
    };
    // Multiple-TT high-speed hub: TT port is the downstream port.
    let multi = hub(PortSpeed::High, HUB_PROTOCOL_MULTI_TT);
    if !multi.is_multi_tt() || multi.tt_port(3) != 3 || multi.tt_port(1) != 1 {
        return TestResult::Fail("multi-TT tt_port wrong");
    }
    // Single-TT hub: every port names translator 1.
    let single = hub(PortSpeed::High, 1);
    if single.is_multi_tt() || single.tt_port(3) != 1 || single.tt_port(4) != 1 {
        return TestResult::Fail("single-TT tt_port wrong");
    }
    // A SuperSpeed hub has no TT at all; tt_port stays 1 and the
    // request encoders still refuse port 0 on multi-TT.
    let ss = hub(PortSpeed::Super, HUB_PROTOCOL_MULTI_TT);
    if ss.is_multi_tt() || ss.tt_port(2) != 1 {
        return TestResult::Fail("SuperSpeed tt_port wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/hub", smoke_hub_tt_port_selection);

fn smoke_hub_port_test_encoding() -> TestResult {
    if PORT_TEST != 21
        || port_test_index(1, PortTestMode::J) != Some(0x0101)
        || port_test_index(4, PortTestMode::Packet) != Some(0x0404)
        || port_test_index(2, PortTestMode::ForceEnable) != Some(0x0502)
        || port_test_index(0, PortTestMode::K).is_some()
    {
        return TestResult::Fail("PORT_TEST wIndex encoding wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/hub", smoke_hub_port_test_encoding);

/// USB 3.2, tables 10-9 and 10-17: a SuperSpeed port has a link state in place
/// of PORT_SUSPEND.
fn smoke_hub_super_speed_link_state() -> TestResult {
    if link_state_index(4, LINK_U3) != 0x0304 || link_state_index(4, LINK_U0) != 0x0004 {
        return TestResult::Fail("the index of PORT_LINK_STATE is wrong");
    }
    // Connected, enabled and powered, with the link in U3, U0 and U2.
    if !link_in_u3(0x0263) || link_in_u3(0x0203) || link_in_u3(0x0243) {
        return TestResult::Fail("the link state was read wrongly");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/hub", smoke_hub_super_speed_link_state);

/// A hub with one port that matters. Its status changes with each reset.
struct ResetPort {
    status: IrqSafeSpinLock<u32>,
    after_hot: u32,
    after_warm: u32,
    /// The features set and cleared, in order.
    features: IrqSafeSpinLock<Vec<(u8, u16)>>,
}

impl ResetPort {
    fn new(status: u32, after_hot: u32, after_warm: u32) -> Self {
        Self {
            status: IrqSafeSpinLock::new(status),
            after_hot,
            after_warm,
            features: IrqSafeSpinLock::new(Vec::new()),
        }
    }

    fn sets(&self) -> Vec<u16> {
        let features = self.features.lock();
        let set = features.iter().filter(|f| f.0 == REQ_SET_FEATURE);
        set.map(|f| f.1).collect()
    }
}

impl HubTransport for ResetPort {
    async fn read<'a>(
        &'a self,
        _slot: u8,
        request: HubRequest,
        data: &'a mut [u8],
    ) -> Result<usize, xhci::XhciError> {
        if request.code != REQ_GET_STATUS || data.len() != 4 {
            return Err(xhci::XhciError::CmdFailed(6));
        }
        data.copy_from_slice(&self.status.lock().to_le_bytes());
        Ok(4)
    }

    async fn write(&self, _slot: u8, request: HubRequest) -> Result<usize, xhci::XhciError> {
        self.features.lock().push((request.code, request.value));
        match (request.code, request.value) {
            (REQ_SET_FEATURE, PORT_RESET) => *self.status.lock() = self.after_hot,
            (REQ_SET_FEATURE, BH_PORT_RESET) => *self.status.lock() = self.after_warm,
            (REQ_CLEAR_FEATURE, C_PORT_CONNECTION) => *self.status.lock() &= !(1 << 16),
            _ => {}
        }
        Ok(0)
    }

    async fn configure_status(&self, _: u8, _: EndpointConfig) -> Result<(), xhci::XhciError> {
        Ok(())
    }

    fn arm_status(&self, _: u8, _: u8, _: u32) -> Result<(), xhci::XhciError> {
        Ok(())
    }
}

/// `hub_port_reset`: a SuperSpeed port that hangs in SS.Inactive or in
/// compliance mode gets a warm reset, also when a hot reset left it so. A
/// port of a USB 2 hub never does.
fn smoke_hub_port_reset_is_warm_when_the_link_hangs() -> TestResult {
    use PortSpeed::{High, Super};
    let inactive = u32::from(LINK_INACTIVE) << PSTAT_LINK_SHIFT;
    let compliance = u32::from(LINK_COMPLIANCE) << PSTAT_LINK_SHIFT;
    // Connected and enabled, in U0.
    let good = 0b11;
    type Case = (PortSpeed, u32, u32, u32, &'static [u16], bool);
    let cases: [Case; 7] = [
        (Super, 1 | inactive, good, good, &[28], true),
        (Super, compliance, good, good, &[28], true),
        (Super, 1, good, 0, &[4], true),
        (Super, 1, 1 | compliance, good, &[4, 28], true),
        // The device went away with the reset.
        (Super, 1 | inactive, good, 0, &[28], false),
        (High, 1 | inactive, good, 0, &[4], true),
        // A connection that keeps bouncing.
        (High, 1, good | 1 << 16, 0, &[4; 5], false),
    ];
    for (speed, status, after_hot, after_warm, sets, works) in cases {
        let port = ResetPort::new(status, after_hot, after_warm);
        let hub = plain_hub(speed);
        let result = narf_scheduler::block_on_spin(hub.port_reset_transport(
            &port,
            1,
            SHORT_RESET_MS,
            false,
        ));
        if port.sets() != sets || result.is_ok() != works {
            return TestResult::Fail("the wrong reset for the state of the link");
        }
        let acked = |change| port.features.lock().contains(&(REQ_CLEAR_FEATURE, change));
        if works && (!acked(C_PORT_RESET) || acked(C_BH_PORT_RESET) != hub.is_super_speed()) {
            return TestResult::Fail("the changes of the reset stayed set");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/hub",
    smoke_hub_port_reset_is_warm_when_the_link_hangs
);

/// `port_event`: a port that hangs without a device is freed by the walk,
/// which then sees the device. One that hangs with its device has the device
/// enumerated again.
fn smoke_hub_walk_frees_a_hanging_port() -> TestResult {
    let mut hub = plain_hub(PortSpeed::Super);
    hub.descriptor.num_ports = 1;
    let compliance = u32::from(LINK_COMPLIANCE) << PSTAT_LINK_SHIFT;
    let port = ResetPort::new(compliance, 0, 0b11 | 1 << 16);
    let walk = narf_scheduler::block_on_spin(hub.walk_downstream_ports_transport(&port, 0));
    if port.sets() != [BH_PORT_RESET] || walk.connected != [1] || walk.reconnected != 1 << 1 {
        return TestResult::Fail("the walk left a port in compliance mode");
    }
    let port = ResetPort::new(1 | u32::from(LINK_INACTIVE) << PSTAT_LINK_SHIFT, 0, 0);
    let walk = narf_scheduler::block_on_spin(hub.walk_downstream_ports_transport(&port, 0));
    if !port.sets().is_empty() || walk.dropped != 1 << 1 {
        return TestResult::Fail("a device behind a hanging link stayed attached");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/hub", smoke_hub_walk_frees_a_hanging_port);
