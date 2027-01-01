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

use narf_drivers_video::devfs_bridge::camera_uses;
use narf_drivers_video::uvc::quirks::BUILTIN_ISIGHT;
use narf_drivers_video::v4l2_ioctl::control_changed;

use crate::device::{BulkToken, USBDevice};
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

/// `usb_parse_endpoint`: the interval of an interrupt endpoint that says `interval`.
/// At high speed that is an exponent from 1 to 16, and what is none counts frames.
/// Without an interval it is 8 ms, or 10 ms on a slower bus.
fn legal_interval(interval: u8, high_speed: bool) -> u8 {
    match interval {
        0 if high_speed => 7,
        0 => 10,
        17.. if high_speed => interval.ilog2() as u8 + 4,
        _ => interval,
    }
}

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
                if !interrupt_in || max_packet < 8 {
                    return None;
                }
                return Some(EndpointConfig {
                    ep_addr: address,
                    max_packet,
                    kind: EndpointKind::InterruptIn,
                    interval: legal_interval(interval, high_speed),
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

/// What `trace` has the log say of an event (`uvc_status_complete`).
pub(crate) fn tell(status: &[u8]) {
    use narf_drivers_video::uvc_dbg;
    const ATTRIBUTES: [&str; 5] = ["value", "info", "failure", "min", "max"];
    let len = status.len();
    let Some(kind) = status.first().map(|kind| kind & 0x0f) else {
        return;
    };
    match (kind, status) {
        (TYPE_CONTROL, &[_, unit, 0, selector, attribute, _, ..])
            if usize::from(attribute) < ATTRIBUTES.len() =>
        {
            let what = ATTRIBUTES[usize::from(attribute)];
            uvc_dbg!(Status, "Control {unit}/{selector} {what} change len {len}");
        }
        (TYPE_CONTROL, _) => uvc_dbg!(Status, "Invalid control status event received"),
        (TYPE_STREAMING, &[_, stream, 0, down, ..]) => {
            let what = if down != 0 { "pressed" } else { "released" };
            uvc_dbg!(Status, "Button (intf {stream}) {what} len {len}");
        }
        // It does not say which way the button went.
        (TYPE_STREAMING, &[_, _, 0]) => {}
        (TYPE_STREAMING, &[_, stream, event, ..]) => {
            uvc_dbg!(Status, "Stream {stream} error event {event:02x} len {len}");
        }
        (TYPE_STREAMING, _) => uvc_dbg!(Status, "Invalid streaming status event received"),
        _ => uvc_dbg!(Status, "Unknown status event type {}", status[0]),
    }
}

/// A camera as [`listen`] reaches it. The built-in driver has it at its controller,
/// and a module's camera is there as the USB device that the module was offered.
pub(crate) trait Camera: Send + Sync {
    /// A transfer that waits for what the camera says.
    type Transfer: Send + Sync;
    /// Its nodes; `None` once it is gone.
    fn nodes(&self) -> Option<Vec<usize>>;
    /// How often it was reset and went on, which ends every transfer.
    fn resets(&self) -> u32 {
        0
    }
    /// Have the controller ask for up to `len` bytes at `endpoint`.
    fn begin(
        &self,
        endpoint: EndpointConfig,
        len: usize,
    ) -> impl Future<Output = Option<Self::Transfer>> + Send;
    /// What the camera said, if it said anything, which ends the transfer.
    fn hear(&self, transfer: &Self::Transfer, status: &mut [u8]) -> Result<Option<usize>, ()>;
    /// Take the transfer back.
    fn stop(&self, transfer: Self::Transfer) -> impl Future<Output = ()> + Send;
    /// Nobody listens any more.
    fn close(&self, dci: u8) -> impl Future<Output = ()> + Send;
}

/// Whether any of `nodes` needs its camera, and how often they did so far.
fn uses(nodes: &[usize]) -> (bool, u32) {
    let uses = nodes.iter().map(|node| camera_uses(*node));
    uses.fold((false, 0), |(used, count), (now, times)| {
        (used || now, count.wrapping_add(times))
    })
}

/// Listen to `camera` at `endpoint` until it is gone, as long as it is in use
/// (`uvc_status_get`, `uvc_status_put`): a transfer waits there, and is taken back
/// when the last use ends. After one that fails nobody listens before the next use.
/// The `button` of the camera, if it has one, is an input device as long as the
/// camera is there.
pub(crate) async fn listen<C: Camera>(camera: C, endpoint: EndpointConfig, button: Option<Button>) {
    narf_drivers_video::uvc_dbg!(
        Descr,
        "Found a Status endpoint (addr {:02x})",
        endpoint.ep_addr
    );
    let mut transfer: Option<C::Transfer> = None;
    let (mut failed, mut seen) = (false, 0);
    let mut resets = camera.resets();
    while let Some(nodes) = camera.nodes() {
        let (used, times) = uses(&nodes);
        // What the camera has to say is heard after a use too that is over already.
        let wanted = (used || times != seen) && !crate::uvc::pm_quiesced();
        seen = times;
        failed &= wanted;
        let now = camera.resets();
        if now != resets {
            // `uvc_status_resume`: what waited is gone, and the next one is as good as
            // the first.
            (resets, failed) = (now, false);
            if let Some(transfer) = transfer.take() {
                camera.stop(transfer).await;
            }
        }
        if wanted && !failed && transfer.is_none() {
            transfer = camera.begin(endpoint, STATUS_LEN).await;
            failed = transfer.is_none();
        }
        let mut status = [0u8; STATUS_LEN];
        let heard = match &transfer {
            Some(transfer) => camera.hear(transfer, &mut status),
            None => Ok(None),
        };
        if let Ok(Some(len)) = heard {
            transfer = None;
            let status = &status[..len.min(STATUS_LEN)];
            tell(status);
            if let (Some(button), Some(down)) = (&button, button_state(status)) {
                button.report(down);
            }
            if let Some((unit, selector, data)) = changed_control(status) {
                for node in nodes {
                    control_changed(node, (unit, selector), &data).await;
                }
            }
            // A camera that never stops does not keep others from working.
            narf_scheduler::yield_now().await;
            continue;
        }
        failed |= heard.is_err();
        if failed || !wanted {
            if let Some(transfer) = transfer.take() {
                camera.stop(transfer).await;
            }
        }
        narf_time::sleep_ms(if transfer.is_some() { 10 } else { 100 }).await;
    }
    if let Some(transfer) = transfer.take() {
        camera.stop(transfer).await;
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
    type Transfer = BulkToken;

    fn nodes(&self) -> Option<Vec<usize>> {
        // The next device of the slot is offered with the same token.
        let there = self.device.is_current();
        let nodes = || crate::module_video::nodes_of(self.owner, self.token, self.control);
        there.then(nodes).flatten()
    }

    async fn begin(&self, endpoint: EndpointConfig, len: usize) -> Option<BulkToken> {
        if !configure(&self.device, endpoint).await {
            return None;
        }
        for _ in 0..OPEN_TRIES {
            if let Ok(transfer) = self.device.begin_interrupt_in(endpoint.dci(), len) {
                return Some(transfer);
            }
            narf_time::sleep_ms(1).await;
        }
        None
    }

    fn hear(&self, transfer: &BulkToken, status: &mut [u8]) -> Result<Option<usize>, ()> {
        self.device.poll_bulk_in(transfer, status).map_err(|_| ())
    }

    async fn stop(&self, transfer: BulkToken) {
        let _ = self.device.retire_bulk(&transfer).await;
    }

    async fn close(&self, dci: u8) {
        // The next driver of the device may want the endpoint.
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
pub(crate) const OPEN_TRIES: u32 = 100;

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_drivers_video::uvc::ControlId;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    /// The endpoint is the only one of the VideoControl interface, and an interval
    /// that is no exponent at high speed counts frames.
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
        // What the endpoint says, and what it is at high speed and at another.
        let intervals = [
            (0, 7, 10),
            (1, 1, 1),
            (16, 16, 16),
            (17, 8, 17),
            (32, 9, 32),
            (255, 11, 255),
        ];
        for (says, high, full) in intervals {
            let config = config(1, 0x83, 16, says);
            if found(&config, 0, true) != Some((0x83, 16, high))
                || found(&config, 0, false) != Some((0x83, 16, full))
            {
                return TestResult::Fail("the endpoint should be found with its interval");
            }
        }
        let usual = config(1, 0x83, 16, 6);
        if found(&usual, BUILTIN_ISIGHT, true).is_some() {
            return TestResult::Fail("an iSight has no status endpoint");
        }
        let others = [
            config(2, 0x83, 16, 6),
            config(1, 0x03, 16, 6),
            config(1, 0x83, 7, 6),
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
        /// Whether it is in use, each time that somebody looks. Then it is gone.
        used: &'a IrqSafeSpinLock<VecDeque<bool>>,
        said: &'a IrqSafeSpinLock<VecDeque<Result<Vec<u8>, ()>>>,
        /// How many transfers were begun, and how many taken back.
        transfers: &'a IrqSafeSpinLock<(u32, u32)>,
        /// How often somebody still asks for its resets before there is one.
        until_reset: &'a AtomicU32,
    }

    impl Camera for Fake<'_> {
        type Transfer = ();

        fn nodes(&self) -> Option<Vec<usize>> {
            let used = self.used.lock().pop_front()?;
            narf_drivers_video::devfs_bridge::__use_for_test(self.node, used);
            Some(alloc::vec![self.node])
        }

        fn resets(&self) -> u32 {
            let left = self.until_reset.load(Ordering::Relaxed);
            self.until_reset
                .store(left.saturating_sub(1), Ordering::Relaxed);
            u32::from(left == 0)
        }

        async fn begin(&self, endpoint: EndpointConfig, len: usize) -> Option<()> {
            self.transfers.lock().0 += 1;
            (endpoint.dci() == 7 && len == STATUS_LEN).then_some(())
        }

        fn hear(&self, _transfer: &(), status: &mut [u8]) -> Result<Option<usize>, ()> {
            let Some(said) = self.said.lock().pop_front() else {
                return Ok(None);
            };
            let said = said?;
            status[..said.len()].copy_from_slice(&said);
            Ok(Some(said.len()))
        }

        async fn stop(&self, _transfer: ()) {
            self.transfers.lock().1 += 1;
        }

        async fn close(&self, _dci: u8) {}
    }

    /// A transfer waits at the endpoint as long as the camera is in use, and is
    /// taken back when the last use ends. After a failure there is none before the
    /// next use, or the reset that caused it.
    fn smoke_uvc_status_listens_while_the_camera_is_used() -> TestResult {
        use narf_drivers_video::devfs_bridge::{
            __use_for_test, get_device, register_video, unregister_video,
        };
        use narf_drivers_video::v4l2_ioctl::ControlState;
        let node = register_video("status test camera");
        let name = ControlId::Brightness.name();
        let id = ControlId::Brightness.v4l2_id();
        let control = ControlState::integer(id, name, -10, 10, 1, 0, 0);
        let control = control.of(2, ControlId::Brightness);
        narf_drivers_video::devfs_bridge::set_controls(node, alloc::vec![control]);
        let endpoint = EndpointConfig {
            ep_addr: 0x83,
            max_packet: 16,
            kind: EndpointKind::InterruptIn,
            interval: 5,
            companion: None,
        };
        let value = |value: u8| Ok(alloc::vec![1, 2, 0, 2, 0, value, 0]);
        let until_reset = AtomicU32::new(u32::MAX);
        let run = |used: &[bool], said: Vec<Result<Vec<u8>, ()>>| {
            let used = IrqSafeSpinLock::new(used.iter().copied().collect());
            let said = IrqSafeSpinLock::new(VecDeque::from(said));
            let transfers = IrqSafeSpinLock::new((0, 0));
            let camera = Fake {
                node,
                used: &used,
                said: &said,
                transfers: &transfers,
                until_reset: &until_reset,
            };
            narf_scheduler::block_on_spin(listen(camera, endpoint, None));
            let counts = *transfers.lock();
            let shown = get_device(node).map(|dev| dev.lock().controls[0].value);
            (counts, shown)
        };
        let unused = run(&[false; 2], alloc::vec![value(3)]);
        let ends = run(&[true, false, false], Vec::new());
        let fails = run(&[true; 3], alloc::vec![value(6), Err(()), value(7)]);
        let again = run(&[true, true, false, true], alloc::vec![Err(()), value(8)]);
        // Once before the first transfer, and once with it.
        until_reset.store(2, Ordering::Relaxed);
        let reset = run(&[true; 3], alloc::vec![Err(()), value(9)]);
        __use_for_test(node, false);
        unregister_video(node);
        if unused != ((0, 0), Some(0)) {
            return TestResult::Fail("nobody listens to a camera that is not used");
        }
        if ends != ((1, 1), Some(0)) {
            return TestResult::Fail("the end of the last use should take the transfer back");
        }
        if fails != ((2, 1), Some(6)) {
            return TestResult::Fail("a value should reach the node, and none after a failure");
        }
        if again != ((2, 1), Some(8)) {
            return TestResult::Fail("the next use should listen anew");
        }
        if reset != ((3, 2), Some(9)) {
            return TestResult::Fail("a camera that was reset should be heard again");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/uvc",
        smoke_uvc_status_listens_while_the_camera_is_used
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
        if ControlId::Brightness.value_in(&data) != Some(-2) {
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
