// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The status endpoint of a camera: an interrupt endpoint of its VideoControl
//! interface, at which it says that one of its controls has another value or that
//! its button is pressed.
//!
//! Linux reference: `drivers/media/usb/uvc/uvc_status.c`, `uvc_parse_control` in
//! `uvc_driver.c` and `uvc_ctrl_status_event` in `uvc_ctrl.c`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;

use narf_drivers_video::devfs_bridge::is_open;
use narf_drivers_video::uvc::quirks::{BUILTIN_ISIGHT, STATUS_INTERVAL};
use narf_drivers_video::uvc::{route_control, ControlId};
use narf_drivers_video::v4l2_ioctl::control_changed;

use crate::device::USBDevice;
use crate::uvc_button::Button;
use crate::xhci::{EndpointConfig, EndpointKind};

/// `struct uvc_status`: type, originator, event, selector, attribute, and up to
/// [`MAX_VALUE`] bytes of the control.
const STATUS_LEN: usize = 16;
const MAX_VALUE: usize = 11;

/// `UVC_STATUS_TYPE_CONTROL`.
const TYPE_CONTROL: u8 = 1;
/// `UVC_STATUS_TYPE_STREAMING`.
const TYPE_STREAMING: u8 = 2;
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

/// `uvc_event_streaming`: whether the button is down, if `status` says that. The other
/// events of a stream are errors, of which nobody hears.
fn button_state(status: &[u8]) -> Option<bool> {
    match *status {
        [kind, _, 0, state, ..] if kind & 0x0f == TYPE_STREAMING => Some(state != 0),
        _ => None,
    }
}

/// Tell the files of `/dev/video<node>` what `status` says. `bound` has the
/// camera's controls with their lengths, and `units` the ids of its Processing
/// Unit and Camera Terminal.
async fn handle(node: usize, status: &[u8], bound: &[(ControlId, u8)], units: (u8, u8)) {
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

/// A camera as [`listen`] reaches it. The built-in driver has it at its controller,
/// and a module's camera is there as the USB device that the module was offered.
pub(crate) trait Camera: Send + Sync {
    /// Its nodes; `None` once it is gone.
    fn nodes(&self) -> Option<Vec<usize>>;
    /// The controls of `node` with their lengths, and the ids of its Processing
    /// Unit and its Camera Terminal.
    fn controls(&self, node: usize) -> Option<BoundControls>;
    /// Have the controller ask at `endpoint`, for `len` bytes at a time.
    fn open(&self, endpoint: EndpointConfig, len: u32) -> impl Future<Output = bool> + Send;
    /// What the camera said since the last time, if it said anything.
    fn hear(&self, dci: u8, status: &mut [u8]) -> Result<Option<usize>, ()>;
    /// Nobody listens any more.
    fn close(&self, dci: u8) -> impl Future<Output = ()> + Send;
}

/// Controls with their lengths, and the ids of a Processing Unit and a Camera
/// Terminal.
pub(crate) type BoundControls = (Vec<(ControlId, u8)>, (u8, u8));

/// Listen to `camera` at `endpoint` until it is gone. While nobody has its nodes
/// open, what it says is of no interest (`uvc_status_get`). Its `button`, if it has
/// one, is an input device as long as the camera is there.
pub(crate) async fn listen(camera: impl Camera, endpoint: EndpointConfig, button: Option<Button>) {
    let mut errors = 0;
    let mut opened = false;
    while errors < MAX_ERRORS {
        let Some(nodes) = camera.nodes() else {
            break;
        };
        let used = nodes.iter().any(|node| is_open(*node));
        let mut status = [0u8; STATUS_LEN];
        let heard = if crate::uvc::pm_quiesced() {
            Ok(None)
        } else if opened {
            camera.hear(endpoint.dci(), &mut status)
        } else {
            opened = camera.open(endpoint, STATUS_LEN as u32).await;
            errors += u8::from(!opened);
            Ok(None)
        };
        match heard {
            Ok(Some(len)) => {
                errors = 0;
                let len = len.min(STATUS_LEN);
                let state = button_state(&status[..len]).filter(|_| used);
                if let (Some(button), Some(down)) = (&button, state) {
                    button.report(down);
                }
                for node in nodes.into_iter().filter(|_| used) {
                    if let Some((bound, units)) = camera.controls(node) {
                        handle(node, &status[..len], &bound, units).await;
                    }
                }
                // A camera that never stops does not keep others from working.
                narf_scheduler::yield_now().await;
            }
            Ok(None) => narf_time::sleep_ms(if used { 10 } else { 100 }).await,
            Err(()) => {
                (errors, opened) = (errors + 1, false);
                narf_time::sleep_ms(100).await;
            }
        }
    }
    // A camera that says nothing any more keeps its button.
    while button.is_some() && camera.nodes().is_some() {
        narf_time::sleep_ms(100).await;
    }
    camera.close(endpoint.dci()).await;
}

/// The camera of a module, on the USB device that its driver was offered.
pub(crate) struct ModuleCamera {
    pub(crate) owner: u64,
    pub(crate) token: u64,
    /// Its VideoControl interface.
    pub(crate) control: u8,
    pub(crate) device: Arc<USBDevice>,
}

/// Have the controller of `device` know `endpoint`. Its driver may have the slot for
/// a moment, for a request of its own.
pub(crate) async fn configure(device: &USBDevice, endpoint: EndpointConfig) -> bool {
    for _ in 0..OPEN_TRIES {
        let there = device.endpoint_kind(endpoint.dci()).is_some();
        if there || device.configure_endpoints(&[endpoint]).await.is_ok() {
            return true;
        }
        narf_time::sleep_ms(1).await;
    }
    false
}

impl Camera for ModuleCamera {
    fn nodes(&self) -> Option<Vec<usize>> {
        // The next device of the slot is offered with the same token.
        let there = self.device.is_current();
        let nodes = || crate::module_video::nodes_of(self.owner, self.token, self.control);
        there.then(nodes).flatten()
    }

    fn controls(&self, node: usize) -> Option<BoundControls> {
        let own = self.nodes()?.contains(&node);
        own.then(|| crate::module_video::bound_controls(node))?
    }

    async fn open(&self, endpoint: EndpointConfig, len: u32) -> bool {
        let there = configure(&self.device, endpoint).await;
        there && self.device.arm_interrupt_in(endpoint.dci(), len).is_ok()
    }

    fn hear(&self, dci: u8, status: &mut [u8]) -> Result<Option<usize>, ()> {
        self.device.poll_interrupt_in(dci, status).map_err(|_| ())
    }

    async fn close(&self, dci: u8) {
        // The next driver of the device may want the endpoint.
        self.device.disarm_interrupt(dci).await;
        for _ in 0..OPEN_TRIES {
            if !self.device.is_current()
                || self.device.endpoint_kind(dci).is_none()
                || self.device.drop_endpoints(&[dci]).await.is_ok()
            {
                return;
            }
            narf_time::sleep_ms(1).await;
        }
    }
}

/// How often the endpoint is asked for while the slot has other commands, a
/// millisecond apart.
const OPEN_TRIES: u32 = 100;

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::uvc_ctrl::value_of;
    use alloc::collections::VecDeque;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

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

    /// A camera that says what it is made to.
    struct Fake<'a> {
        node: usize,
        said: &'a IrqSafeSpinLock<VecDeque<Result<Vec<u8>, ()>>>,
        /// How often its endpoint was opened, and closed.
        opened: &'a IrqSafeSpinLock<(u32, u32)>,
    }

    impl Camera for Fake<'_> {
        fn nodes(&self) -> Option<Vec<usize>> {
            // It goes once it has said everything.
            let more = !self.said.lock().is_empty();
            more.then(|| alloc::vec![self.node])
        }

        fn controls(&self, _node: usize) -> Option<BoundControls> {
            Some((alloc::vec![(ControlId::Brightness, 2)], (2, 1)))
        }

        async fn open(&self, endpoint: EndpointConfig, _len: u32) -> bool {
            self.opened.lock().0 += 1;
            endpoint.dci() == 7
        }

        fn hear(&self, _dci: u8, status: &mut [u8]) -> Result<Option<usize>, ()> {
            let Some(said) = self.said.lock().pop_front() else {
                return Ok(None);
            };
            let said = said?;
            status[..said.len()].copy_from_slice(&said);
            Ok(Some(said.len()))
        }

        async fn close(&self, _dci: u8) {
            self.opened.lock().1 += 1;
        }
    }

    /// The listener opens the endpoint once, and again after a failure, passes on
    /// what the camera says while a node is open, and lets go when it is gone.
    fn smoke_uvc_status_listens_until_the_camera_goes() -> TestResult {
        use narf_drivers_video::devfs_bridge::{
            __set_open_for_test, get_device, register_video, unregister_video,
        };
        use narf_drivers_video::v4l2_ioctl::ControlState;
        let node = register_video("status test camera");
        let name = ControlId::Brightness.name();
        let id = ControlId::Brightness.v4l2_id();
        let control = ControlState::integer(id, name, -10, 10, 1, 0, 0);
        narf_drivers_video::devfs_bridge::set_controls(node, alloc::vec![control]);
        let endpoint = EndpointConfig {
            ep_addr: 0x83,
            max_packet: 16,
            kind: EndpointKind::InterruptIn,
            interval: 5,
            companion: None,
        };
        let value = |value: u8| Ok(alloc::vec![1, 2, 0, 2, 0, value, 0]);
        let run = |said: [Result<Vec<u8>, ()>; 3]| {
            let said = IrqSafeSpinLock::new(VecDeque::from(said));
            let opened = IrqSafeSpinLock::new((0, 0));
            let camera = Fake {
                node,
                said: &said,
                opened: &opened,
            };
            narf_scheduler::block_on_spin(listen(camera, endpoint, None));
            let counts = *opened.lock();
            let shown = get_device(node).map(|dev| dev.lock().controls[0].value);
            (counts, shown)
        };
        let unheard = run([value(3), value(4), value(5)]);
        __set_open_for_test(node, true);
        let heard = run([value(6), Err(()), value(7)]);
        __set_open_for_test(node, false);
        unregister_video(node);
        if unheard != ((1, 1), Some(0)) {
            return TestResult::Fail("without an open node nobody listens");
        }
        if heard != ((2, 1), Some(7)) {
            return TestResult::Fail("a value should reach the node, after a failure too");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/uvc",
        smoke_uvc_status_listens_until_the_camera_goes
    );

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
        let states = [
            &[2, 1, 0, 1][..],
            &[0xf2, 1, 0, 0],
            // An error, too short, and of a control.
            &[2, 1, 1, 1],
            &[2, 1, 0],
            &[1, 1, 0, 1],
        ];
        if states.map(button_state) != [Some(true), Some(false), None, None, None] {
            return TestResult::Fail("the state of the button should be told");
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
