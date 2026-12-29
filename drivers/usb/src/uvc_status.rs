// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The status endpoint of a camera: an interrupt endpoint of its VideoControl
//! interface, at which it says that one of its controls has another value.
//!
//! Linux reference: `drivers/media/usb/uvc/uvc_status.c`, `uvc_parse_control` in
//! `uvc_driver.c` and `uvc_ctrl_status_event` in `uvc_ctrl.c`.

use alloc::vec::Vec;

use narf_drivers_video::uvc::quirks::{BUILTIN_ISIGHT, STATUS_INTERVAL};
use narf_drivers_video::uvc::{route_control, ControlId};
use narf_drivers_video::v4l2_ioctl::control_changed;

use crate::xhci::{EndpointConfig, EndpointKind, Xhci};

/// `struct uvc_status`: type, originator, event, selector, attribute, and up to
/// [`MAX_VALUE`] bytes of the control.
const STATUS_LEN: usize = 16;
const MAX_VALUE: usize = 11;

/// `UVC_STATUS_TYPE_CONTROL`.
const TYPE_CONTROL: u8 = 1;
/// `UVC_CTRL_VALUE_CHANGE`.
const VALUE_CHANGE: u8 = 0;

/// After so many failures in a row the endpoint is left alone.
const MAX_ERRORS: u8 = 16;

/// The status endpoint of interface `vc_iface`, which has it alone. The built-in
/// iSight cameras say something else there.
pub(crate) fn endpoint(
    config: &[u8],
    vc_iface: u8,
    quirks: u32,
    high_speed: bool,
) -> Option<EndpointConfig> {
    if quirks & BUILTIN_ISIGHT != 0 {
        return None;
    }
    let mut rest = config;
    let mut inside = false;
    while let [len, kind, ..] = *rest {
        let len = usize::from(len);
        if len < 2 {
            return None;
        }
        let descriptor = rest.get(..len)?;
        rest = &rest[len..];
        match (kind, descriptor) {
            // The interface, in its first setting, with one endpoint.
            (0x04, &[_, _, number, 0, endpoints, ..]) => {
                inside = number == vc_iface && endpoints == 1;
            }
            (0x04, _) => inside = false,
            (0x05, &[_, _, address, attributes, low, high, interval, ..]) if inside => {
                let max_packet = u16::from_le_bytes([low, high]);
                let interrupt_in = address & 0x80 != 0 && attributes & 3 == 3;
                if !interrupt_in || max_packet & 0x7ff < 8 || interval == 0 {
                    return None;
                }
                // At high speed the interval is an exponent, which not every
                // camera knows.
                let interval = match interval {
                    17.. if high_speed && quirks & STATUS_INTERVAL != 0 => interval.ilog2() as u8,
                    17.. if high_speed => 16,
                    _ => interval,
                };
                return Some(EndpointConfig {
                    ep_addr: address,
                    max_packet,
                    kind: EndpointKind::InterruptIn,
                    interval,
                    companion: None,
                });
            }
            _ => {}
        }
    }
    None
}

/// `uvc_event_control`: the unit, the selector and the value of a control that
/// changed, from what the camera sent. `None` for all else that it may say.
fn changed_control(status: &[u8]) -> Option<(u8, u8, [u8; MAX_VALUE])> {
    let &[kind, unit, 0, selector, VALUE_CHANGE, ref value @ ..] = status else {
        return None;
    };
    // Too short a value is none.
    if kind & 0x0f != TYPE_CONTROL || value.is_empty() {
        return None;
    }
    let mut data = [0; MAX_VALUE];
    let len = value.len().min(MAX_VALUE);
    data[..len].copy_from_slice(&value[..len]);
    Some((unit, selector, data))
}

/// Tell the files of `/dev/video<node>` what `status` says. `bound` has the
/// camera's controls with their lengths, and `units` the ids of its Processing
/// Unit and Camera Terminal.
pub(crate) async fn handle(node: usize, status: &[u8], bound: &[(ControlId, u8)], units: (u8, u8)) {
    let Some((unit, selector, data)) = changed_control(status) else {
        return;
    };
    let own = bound.iter().filter_map(|&(control, _)| {
        let route = route_control(control, units.0, units.1);
        let ours = route == Some((unit, selector)) && control.has_value();
        let value = crate::uvc_ctrl::value_of(control, &data).filter(|_| ours)?;
        Some((control.v4l2_id(), value))
    });
    let own: Vec<(u32, i32)> = own.collect();
    control_changed(node, (unit, selector), &data, own).await;
}

/// Have the controller ask at `endpoint`.
async fn open(controller: &Xhci, slot: u8, endpoint: EndpointConfig) -> bool {
    // It is there already after a failure of a transfer.
    let _ = controller.configure_endpoints(slot, &[endpoint]).await;
    let len = STATUS_LEN as u32;
    let armed = controller.arm_interrupt_in(slot, endpoint.dci(), len);
    armed.is_ok()
}

/// Listen to the camera of index `idx` until it is gone. While nobody has its nodes
/// open, what it says is of no interest (`uvc_status_get`).
pub(crate) async fn listen(idx: usize, slot: u8, endpoint: EndpointConfig) {
    let mut errors = 0;
    let mut opened = false;
    while errors < MAX_ERRORS {
        let Some((node, controller)) = crate::uvc::node_and_controller(idx) else {
            return;
        };
        let used = narf_drivers_video::devfs_bridge::is_open(node);
        let mut status = [0u8; STATUS_LEN];
        let heard = if crate::uvc::pm_quiesced() {
            Ok(None)
        } else if opened {
            controller.poll_interrupt_in(slot, endpoint.dci(), &mut status)
        } else {
            opened = open(&controller, slot, endpoint).await;
            errors += u8::from(!opened);
            Ok(None)
        };
        match heard {
            Ok(Some(len)) => {
                errors = 0;
                let len = len.min(STATUS_LEN);
                if let (true, Some((bound, units))) = (used, crate::uvc::bound_controls(idx)) {
                    handle(node, &status[..len], &bound, units).await;
                }
                // A camera that never stops does not keep others from working.
                narf_scheduler::yield_now().await;
            }
            Ok(None) => narf_time::sleep_ms(if used { 10 } else { 100 }).await,
            Err(_) => {
                (errors, opened) = (errors + 1, false);
                narf_time::sleep_ms(100).await;
            }
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::uvc_ctrl::value_of;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The endpoint is the only one of the VideoControl interface, and the
    /// interval of one that is known to count frames becomes an exponent.
    fn smoke_uvc_status_endpoint_is_found() -> TestResult {
        let config = |endpoints: u8, address: u8, size: u8, interval: u8| {
            let mut config = alloc::vec![9, 2, 0, 0, 2, 1, 0, 0x80, 50];
            config.extend([9, 4, 0, 0, endpoints, 14, 1, 0, 0, 5, 0x24, 1, 0, 1]);
            config.extend([7, 5, address, 3, size, 0, interval, 5, 0x25, 3, 16, 0]);
            // One of another interface.
            config.extend([9, 4, 1, 0, 1, 14, 2, 0, 0, 7, 5, 0x82, 3, 16, 0, 6]);
            config
        };
        let found = |config: &[u8], quirks: u32, high_speed: bool| {
            let found = endpoint(config, 0, quirks, high_speed);
            found.map(|found| (found.ep_addr, found.max_packet, found.interval))
        };
        let usual = config(1, 0x83, 16, 32);
        if found(&usual, STATUS_INTERVAL, true) != Some((0x83, 16, 5))
            || found(&usual, 0, true) != Some((0x83, 16, 16))
            || found(&usual, STATUS_INTERVAL, false) != Some((0x83, 16, 32))
        {
            return TestResult::Fail("the endpoint should be found with its interval");
        }
        if found(&usual, BUILTIN_ISIGHT, true).is_some() {
            return TestResult::Fail("an iSight has no status endpoint");
        }
        let others = [
            config(2, 0x83, 16, 6),
            config(1, 0x03, 16, 6),
            config(1, 0x83, 7, 6),
            config(1, 0x83, 16, 0),
            alloc::vec![9, 4, 0, 0, 1, 14, 1, 0, 0, 7, 5, 0x83],
            alloc::vec![0, 0, 0],
        ];
        if others.iter().any(|config| found(config, 0, true).is_some()) {
            return TestResult::Fail("nothing else is a status endpoint");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_status_endpoint_is_found);

    /// `uvc_event_control`: only the value of a control is news, and what the
    /// camera leaves out of it is zero.
    fn smoke_uvc_status_names_a_control() -> TestResult {
        let Some((unit, selector, data)) = changed_control(&[0xf1, 2, 0, 2, 0, 0xfe, 0xff]) else {
            return TestResult::Fail("a new value should be told");
        };
        if (unit, selector, &data[..3]) != (2, 2, &[0xfe, 0xff, 0][..]) {
            return TestResult::Fail("the value should be the camera's");
        }
        if value_of(ControlId::Brightness, &data) != Some(-2) {
            return TestResult::Fail("the brightness should have its sign");
        }
        let long = [1, 2, 0, 2, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
        if changed_control(&long).map(|(_, _, data)| data[10]) != Some(11) {
            return TestResult::Fail("a value has up to 11 bytes");
        }
        let others: [&[u8]; 7] = [
            &[],
            &[1, 2, 0, 2, 0],
            // Another event, another attribute, one that there is none of.
            &[1, 2, 1, 2, 0, 5],
            &[1, 2, 0, 2, 1, 5],
            &[1, 2, 0, 2, 9, 5],
            // Of a stream, and of nothing.
            &[2, 1, 0, 1, 0, 5],
            &[0, 2, 0, 2, 0, 5],
        ];
        if others
            .iter()
            .any(|status| changed_control(status).is_some())
        {
            return TestResult::Fail("all else says nothing about a value");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_status_names_a_control);
}
