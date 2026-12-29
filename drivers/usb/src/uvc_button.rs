// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The button of a camera, as an input device with the key `KEY_CAMERA`.
//!
//! Linux reference: `uvc_input_init` and `uvc_input_report_key` in
//! `drivers/media/usb/uvc/uvc_status.c` (v7.4).

use alloc::format;
use alloc::sync::Arc;

use narf_drivers_video::uvc::topology;
use narf_input::evdev::{
    bus, key, DeviceCaps, DeviceId, DeviceNode, EvdevEvent, EventType, InputId, ROUTER,
};

/// The input device; it goes when this is dropped.
pub(crate) struct Button {
    id: DeviceId,
    node: Arc<DeviceNode>,
}

impl Button {
    /// The button of the camera with VideoControl interface `control` in slot
    /// `slot`, whose configuration is `config`. `None` if it has none, or one that
    /// the camera sees to itself.
    pub(crate) fn of(place: (u8, u8), config: &[u8], control: u8) -> Option<Self> {
        let cameras = topology::cameras(config);
        let mut own = cameras.iter().filter(|camera| camera.control == control);
        own.any(|camera| camera.streams.iter().any(topology::Stream::has_button))
            .then(|| Self::new(identity(place, config, control)))
    }

    fn new(mut caps: DeviceCaps) -> Self {
        caps.add_key(key::KEY_CAMERA);
        let (id, node) = ROUTER.register_device(caps);
        Button { id, node }
    }

    /// The button is `down` now.
    pub(crate) fn report(&self, down: bool) {
        let time = narf_time::monotonic_ns();
        let changed = self.node.dispatch_change(EvdevEvent {
            time,
            type_: EventType::Key,
            code: key::KEY_CAMERA,
            value: i32::from(down),
        });
        if changed {
            self.node.dispatch(EvdevEvent::syn_report(time));
        }
    }
}

impl Drop for Button {
    fn drop(&mut self) {
        ROUTER.unregister_device(self.id);
    }
}

/// The input device has the name and the ids of its camera.
fn identity((controller, slot): (u8, u8), config: &[u8], control: u8) -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    let Some(device) = crate::usbdev::find(controller, slot) else {
        caps.set_identity("USB Video Device", "", "", InputId::new(bus::USB, 0, 0, 0));
        return caps;
    };
    let name = crate::uvc_names::name(&device, config, control);
    let phys = crate::usb_sysfs::bus_name_of(controller)
        .map(|bus| format!("usb-{bus}-{}/button", device.devpath))
        .unwrap_or_default();
    let (vendor, product) = (device.vendor(), device.product_id());
    let id = InputId::new(bus::USB, vendor, product, device.bcd_device());
    caps.set_identity(&name, &phys, "", id);
    caps
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The input device comes with the camera and goes with it, and has one event
    /// for each change of the button.
    fn smoke_uvc_button_is_a_key() -> TestResult {
        // A camera whose stream has the trigger bits 1 and 1, or not.
        let config = |support: u8, usage: u8| {
            let mut config = alloc::vec![9, 2, 0, 0, 2, 1, 0, 0x80, 50];
            config.extend([9, 4, 0, 0, 0, 14, 1, 0, 0]);
            config.extend([13, 0x24, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1]);
            // An input that is no camera, and what streams it.
            config.extend([8, 0x24, 2, 1, 0x00, 0x02, 0, 0]);
            config.extend([9, 0x24, 3, 3, 0x01, 0x01, 0, 1, 0]);
            config.extend([9, 4, 1, 0, 0, 14, 2, 0, 0]);
            config.extend([13, 0x24, 1, 0, 13, 0, 0x81, 0, 3, 0, support, usage, 0]);
            config
        };
        // No device has this slot.
        let place = (0xee, 0xee);
        let none = [(0, 0), (1, 0), (0, 1)].map(|(s, u)| Button::of(place, &config(s, u), 0));
        if none.iter().any(Option::is_some) || Button::of(place, &config(1, 1), 1).is_some() {
            return TestResult::Fail("only a button that is left to the host is one");
        }
        let Some(button) = Button::of(place, &config(1, 1), 0) else {
            return TestResult::Fail("the camera should have a button");
        };
        let id = button.id;
        let Some(reader) = ROUTER.open_reader(id) else {
            return TestResult::Fail("the button should be an input device");
        };
        for down in [false, true, true, false] {
            button.report(down);
        }
        let mut heard = Vec::new();
        while let Some(event) = reader.poll_event() {
            heard.push((event.type_ == EventType::Key, event.code, event.value));
        }
        let key = |value: i32| (true, 212, value);
        let end = (false, 0, 0);
        drop(button);
        if heard != [key(1), end, key(0), end] {
            return TestResult::Fail("each change of the button should be one event");
        }
        if ROUTER.node(id).is_some() {
            return TestResult::Fail("the input device should go with the camera");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_button_is_a_key);
}
