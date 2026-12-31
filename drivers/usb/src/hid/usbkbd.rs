// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/hid/usbhid/usbkbd.c (GPL-2.0-or-later): usb_kbd_keycode,
//   usb_kbd_irq, usb_kbd_event, usb_kbd_probe, usb_kbd_disconnect.
// Linux kernel credits: see LICENSES.md.

//! usbkbd: a keyboard by the boot protocol.
//!
//! It gets the boot keyboards that usbhid cannot use, because their report
//! descriptor cannot be read or makes no sense. A report always has eight
//! bytes: the modifiers, one that is reserved, and six keys. There is an evdev
//! node and no `/dev/hidrawN`. The endpoint, the claim and the unbinding are
//! those of [`super::raw`].

use alloc::format;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_input::evdev::{
    bus, led, DeviceCaps, DeviceId, DeviceNode, EvdevEvent, EventType, InputId, ROUTER,
};
use narf_lib::sync::IrqSafeSpinLock;

use super::raw;
use crate::usbdev::UsbDev;
use crate::usbnet::Wakers;
use crate::xhci::{EndpointConfig, EndpointKind};

/// The length of a report.
pub(super) const REPORT_LEN: usize = 8;

/// The key code of each key of a report, 0 for none (`usb_kbd_keycode`). From
/// 224 on they are the modifiers.
#[rustfmt::skip]
const KEYCODES: [u8; 256] = [
      0,  0,  0,  0, 30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38,
     50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44,  2,  3,
      4,  5,  6,  7,  8,  9, 10, 11, 28,  1, 14, 15, 57, 12, 13, 26,
     27, 43, 43, 39, 40, 41, 51, 52, 53, 58, 59, 60, 61, 62, 63, 64,
     65, 66, 67, 68, 87, 88, 99, 70,119,110,102,104,111,107,109,106,
    105,108,103, 69, 98, 55, 74, 78, 96, 79, 80, 81, 75, 76, 77, 71,
     72, 73, 82, 83, 86,127,116,117,183,184,185,186,187,188,189,190,
    191,192,193,194,134,138,130,132,128,129,131,137,133,135,136,113,
    115,114,  0,  0,  0,121,  0, 89, 93,124, 92, 94, 95,  0,  0,  0,
    122,123, 90, 91, 85,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     29, 42, 56,125, 97, 54,100,126,164,166,165,163,161,115,114,113,
    150,158,159,128,136,177,178,176,142,152,173,140,  0,  0,  0,  0,
];
/// Where the modifiers start in [`KEYCODES`].
const MODIFIERS: usize = 224;
/// The key numbers up to this one tell of errors.
const LAST_ERROR: u8 = 3;

const LEDS: [u16; 5] = [
    led::LED_NUML,
    led::LED_CAPSL,
    led::LED_SCROLLL,
    led::LED_COMPOSE,
    led::LED_KANA,
];

/// The interface at `offset` of `cfg`, if it is one for this driver
/// (`usb_kbd_id_table` and the checks of `usb_kbd_probe`): its number, and its
/// one endpoint.
pub(super) fn parse_interface(cfg: &[u8], offset: usize) -> Option<(u8, EndpointConfig)> {
    let head = cfg.get(offset..offset + 9)?;
    // The class, the boot subclass and the protocol of a keyboard.
    if head[1] != 0x04 || head[4] != 1 || head[5..8] != [3, 1, 1] {
        return None;
    }
    let mut at = offset + usize::from(head[0]);
    loop {
        let len = usize::from(*cfg.get(at)?);
        let descriptor = cfg.get(at..at + len).filter(|_| len >= 2)?;
        match descriptor[1] {
            0x04 => return None,
            0x05 => {
                let interrupt_in =
                    len >= 7 && descriptor[2] & 0x80 != 0 && descriptor[3] & 0x03 == 0x03;
                return interrupt_in.then(|| {
                    let endpoint = EndpointConfig {
                        ep_addr: descriptor[2],
                        max_packet: u16::from_le_bytes([descriptor[4], descriptor[5]]) & 0x7ff,
                        kind: EndpointKind::InterruptIn,
                        interval: descriptor[6],
                        companion: None,
                    };
                    (head[2], endpoint)
                });
            }
            _ => at += len,
        }
    }
}

/// The LEDs of a keyboard changed, or it is gone.
pub(super) static CHANGED: Wakers = Wakers::new();

/// The input device of a keyboard.
#[derive(Debug)]
pub(super) struct Keyboard {
    id: DeviceId,
    node: Arc<DeviceNode>,
    /// The last report.
    old: IrqSafeSpinLock<[u8; REPORT_LEN]>,
    /// The LEDs that it was told of.
    leds: AtomicU8,
}

impl Keyboard {
    /// The second half of `usb_kbd_probe`.
    pub(super) fn register(dev: &UsbDev, bus_name: &str) -> Self {
        let mut name = raw::maker_and_product(dev);
        if name.is_empty() {
            name = format!(
                "USB HIDBP Keyboard {:04x}:{:04x}",
                dev.vendor(),
                dev.product_id()
            );
        }
        let mut caps = DeviceCaps::new();
        let id = InputId::new(bus::USB, dev.vendor(), dev.product_id(), dev.bcd_device());
        caps.set_identity(&name, &raw::hid_phys(bus_name, dev, 0), "", id);
        for &code in KEYCODES.iter().filter(|&&code| code != 0) {
            caps.add_key(u16::from(code));
        }
        for led in LEDS {
            caps.add_led(led);
        }
        caps.add_rep();
        let (id, node) = ROUTER.register_device(caps);
        node.set_led_sink(|_| CHANGED.wake());
        Self {
            id,
            node,
            old: IrqSafeSpinLock::new([0; REPORT_LEN]),
            leds: AtomicU8::new(0),
        }
    }

    /// `usb_kbd_irq`. Only the reader of the endpoint calls it.
    pub(super) fn report(&self, data: &[u8]) {
        let mut new = [0u8; REPORT_LEN];
        let len = data.len().min(REPORT_LEN);
        new[..len].copy_from_slice(&data[..len]);
        let old = core::mem::replace(&mut *self.old.lock(), new);
        for bit in 0..8 {
            let down = |report: [u8; REPORT_LEN]| (report[0] >> bit) & 1 != 0;
            if down(old) != down(new) {
                self.key(KEYCODES[MODIFIERS + bit], down(new));
            }
        }
        for i in 2..REPORT_LEN {
            if old[i] > LAST_ERROR && !new[2..].contains(&old[i]) {
                self.key(KEYCODES[usize::from(old[i])], false);
            }
            if new[i] > LAST_ERROR && !old[2..].contains(&new[i]) {
                self.key(KEYCODES[usize::from(new[i])], true);
            }
        }
        self.event(EventType::Syn, 0, 0);
    }

    fn key(&self, code: u8, down: bool) {
        if code == 0 {
            return;
        }
        let code = u16::from(code);
        // Asked before the event and told after it.
        let console = self.node.console_key(code);
        self.event(EventType::Key, code, i32::from(down));
        narf_input::push_key(console, down);
    }

    fn event(&self, type_: EventType, code: u16, value: i32) {
        self.node.dispatch(EvdevEvent {
            time: narf_time::monotonic_ns(),
            type_,
            code,
            value,
        });
    }

    /// `usb_kbd_event`: the LEDs, if the keyboard was not told of them.
    pub(super) fn leds_due(&self) -> Option<u8> {
        // The bits of the report are in the order of the LED codes.
        let lit = self.node.led_state().to_le_bytes()[0] & 0x1f;
        (self.leds.swap(lit, Ordering::AcqRel) != lit).then_some(lit)
    }

    /// `usb_kbd_disconnect`, once nobody reads the endpoint. The keys that are
    /// down go up.
    pub(super) fn unregister(&self) {
        self.report(&[]);
        ROUTER.unregister_device(self.id);
        CHANGED.wake();
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::usbdev::{self, UsbDevSpec};
    use crate::xhci::PortSpeed;

    /// A configuration with a keyboard's interface and `endpoints`.
    fn config(class: [u8; 3], endpoints: &[[u8; 7]]) -> Vec<u8> {
        let count = endpoints.len() as u8;
        let mut cfg = alloc::vec![9, 2, 0, 0, 1, 1, 0, 0xa0, 50];
        cfg.extend_from_slice(&[9, 4, 2, 0, count, class[0], class[1], class[2], 0]);
        // A HID descriptor without a report descriptor.
        cfg.extend_from_slice(&[6, 0x21, 0x10, 0x01, 0, 0]);
        endpoints.iter().for_each(|ep| cfg.extend_from_slice(ep));
        cfg[2] = cfg.len() as u8;
        cfg
    }

    /// usbkbd takes a boot keyboard whose one endpoint is an interrupt IN, also
    /// if usbhid finds no report descriptor.
    fn smoke_usbkbd_takes_boot_keyboards() -> TestResult {
        const IN: [u8; 7] = [7, 5, 0x81, 3, 8, 0, 10];
        const OUT: [u8; 7] = [7, 5, 0x02, 3, 8, 0, 10];
        const BULK: [u8; 7] = [7, 5, 0x81, 2, 8, 0, 0];
        let takes = |class, endpoints: &[[u8; 7]]| {
            let found = parse_interface(&config(class, endpoints), 9);
            found.map(|(iface, ep)| (iface, ep.ep_addr, ep.max_packet, ep.interval))
        };
        let keyboard = config([3, 1, 1], &[IN]);
        if raw::parse_interface(&keyboard, 9).is_some() {
            return TestResult::Fail("usbhid takes an interface without a report descriptor");
        }
        if takes([3, 1, 1], &[IN]) != Some((2, 0x81, 8, 10)) {
            return TestResult::Fail("a boot keyboard was not found");
        }
        let others = [
            takes([3, 1, 2], &[IN]),
            takes([3, 0, 1], &[IN]),
            takes([3, 1, 1], &[]),
            takes([3, 1, 1], &[OUT]),
            takes([3, 1, 1], &[BULK]),
            takes([3, 1, 1], &[IN, OUT]),
        ];
        if others.iter().any(Option::is_some) {
            return TestResult::Fail("usbkbd took an interface that is not for it");
        }
        // One that ends too early.
        if (0..keyboard.len()).any(|end| parse_interface(&keyboard[..end], 9).is_some()) {
            return TestResult::Fail("a short configuration was read past its end");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/hid/usbkbd", smoke_usbkbd_takes_boot_keyboards);

    fn device() -> UsbDev {
        let mut descriptor = [0u8; 18];
        descriptor[8..10].copy_from_slice(&0x04d9u16.to_le_bytes());
        descriptor[10..12].copy_from_slice(&0x1203u16.to_le_bytes());
        usbdev::__spec_for_test(UsbDevSpec {
            controller: 3,
            slot: 2,
            busnum: 7,
            devnum: 2,
            root_port: 1,
            route: 0,
            devpath: String::from("1"),
            speed: PortSpeed::Low,
            descriptor,
            configs: alloc::vec![config([3, 1, 1], &[[7, 5, 0x81, 3, 8, 0, 10]])],
            config: 1,
        })
    }

    /// The keys of a report, the LEDs, and the end of the keyboard.
    fn smoke_usbkbd_keys_and_leds() -> TestResult {
        narf_input::__reset_modifiers_for_test();
        let keyboard = Keyboard::register(&device(), "0000:00:1d.0");
        let result = keys_and_leds(&keyboard);
        keyboard.report(&[2, 0, 4]);
        keyboard.unregister();
        let released = [KEYCODES[4], KEYCODES[MODIFIERS + 1]]
            .iter()
            .all(|&code| !keyboard.node.is_key_down(u16::from(code)));
        let gone = !ROUTER.device_ids().contains(&keyboard.id);
        let modifiers = narf_input::current_modifiers().bits();
        narf_input::__reset_modifiers_for_test();
        match result {
            Err(why) => TestResult::Fail(why),
            Ok(()) if !released || !gone || modifiers != 0 => {
                TestResult::Fail("a keyboard that is gone holds keys")
            }
            Ok(()) => TestResult::Pass,
        }
    }
    kernel_test_in!("drivers/usb/hid/usbkbd", smoke_usbkbd_keys_and_leds);

    fn keys_and_leds(keyboard: &Keyboard) -> Result<(), &'static str> {
        let down = |code: u16| keyboard.node.is_key_down(code);
        let (a, b, shift) = (30, 48, 42);
        keyboard.report(&[2, 0, 4, 0, 0, 0, 0, 0]);
        if !down(a) || !down(shift) || down(b) {
            return Err("a key or a modifier is not down");
        }
        // The keys move in the report.
        keyboard.report(&[0, 0, 5, 4, 0, 0, 0, 0]);
        if !down(a) || !down(b) || down(shift) {
            return Err("a key that is still held went up");
        }
        // Too many keys: no number is one.
        keyboard.report(&[0, 0, 1, 1, 1, 1, 1, 1]);
        if down(a) || down(b) {
            return Err("an error is a key");
        }
        if keyboard.leds_due().is_some() {
            return Err("an LED changed by itself");
        }
        for (code, value, want) in [
            (led::LED_KANA, 1, 0x10),
            (led::LED_NUML, 1, 0x11),
            (led::LED_KANA, 0, 0x01),
        ] {
            keyboard.event(EventType::Led, code, value);
            if keyboard.leds_due() != Some(want) || keyboard.leds_due().is_some() {
                return Err("the keyboard gets a wrong LED report");
            }
        }
        Ok(())
    }
}
