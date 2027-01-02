// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `gpio-keys` consumer (Refs #5685, Pixel 7 programme
//! tracker #5676, Wave B).
//!
//! DT parsing lives in the GS201 pinctrl model
//! (`narf_pinctrl::gs201::parse_gpio_keys`, #5699): buttons,
//! GPIO specifiers, wakeup flags and the pinmux states the
//! node references, all read generically from the merged tree.
//! This module is the input-side consumer of that parse:
//! admission (fail-closed), polarity, debounce, and evdev
//! rendering. [`crate::gpio_keys_wire`] owns EINT routing
//! and pinmux application; nothing here touches hardware.
//!
//! Panther facts (stock DTBO, M0 audit): volume-down and
//! volume-up are `gpio-keys` buttons (`linux,code` 114/115,
//! both `wakeup-source`); the power key is **not** a GPIO key
//! on this board — it is a PMIC key (`s2mpg12-keys`,
//! `linux,code` 116) owned by the PMIC lane. This consumer is
//! code-generic and would admit a GPIO power key on a board
//! that describes one, but it never invents a power GPIO for
//! panther: [`power_key_source`] reports where power actually
//! comes from so the gap stays named, not papered over.

use alloc::vec::Vec;

use narf_input::evdev::{key, EvdevEvent, EventType};
use narf_pinctrl::gs201::{DtController, GpioKeys};

/// Default debounce when DT omits `debounce-interval`
/// (Linux gpio-keys default).
pub const DEFAULT_DEBOUNCE_MS: u32 = 5;
/// Ceiling on buttons one consumer admits; a larger node is a
/// description error, not a keyboard.
pub const MAX_KEYS: usize = 16;

/// Why admission was refused. Fail-closed throughout: a button
/// that cannot be fully resolved is not half-registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmitError {
    /// Node describes no buttons.
    NoKeys,
    /// More buttons than [`MAX_KEYS`].
    TooManyKeys {
        /// Buttons described.
        count: usize,
    },
    /// Button without `linux,code`.
    MissingCode {
        /// Button index in DT order.
        index: usize,
    },
    /// `linux,code` outside the evdev key range.
    BadCode {
        /// Button index in DT order.
        index: usize,
        /// Code described.
        code: u32,
    },
    /// Two buttons claim the same evdev code.
    DuplicateCode {
        /// Code claimed twice.
        code: u16,
    },
    /// Two buttons claim the same GPIO pin.
    DuplicateGpio {
        /// Bank phandle.
        phandle: u32,
        /// Pin within the bank.
        pin: u32,
    },
    /// GPIO phandle does not resolve against the parsed
    /// pinctrl controllers (merged-tree fixup missing, or the
    /// controller lane has not described the bank).
    UnresolvedGpio {
        /// Button index in DT order.
        index: usize,
        /// Phandle that did not resolve.
        phandle: u32,
    },
    /// `debounce-interval` implausibly large; a stuck-key
    /// generator, not debounce.
    BadDebounce {
        /// Button index in DT order.
        index: usize,
        /// Interval described, ms.
        ms: u32,
    },
}

/// One admitted button.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedKey {
    /// Evdev key code (`linux,code`).
    pub code: u16,
    /// GPIO bank phandle as described (kept so duplicate
    /// detection and wiring use the described identity, not
    /// just a bank name two controllers could share).
    pub gpio_phandle: u32,
    /// Resolved controller base address.
    pub controller_base: u64,
    /// Resolved bank name (e.g. `gpa10`).
    pub bank: alloc::string::String,
    /// Pin within the bank.
    pub pin: u32,
    /// Active-low polarity (flags cell bit 0; remaining flag
    /// bits are bank-defined pull/drive encoding owned by the
    /// pinctrl states, not polarity).
    pub active_low: bool,
    /// `wakeup-source`: the EINT must be armed as a wakeup
    /// interrupt by the wiring slice.
    pub wakeup_source: bool,
    /// Debounce interval, ms.
    pub debounce_ms: u32,
    /// DT label, when present.
    pub label: Option<alloc::string::String>,
}

/// Where the power key comes from on a given description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerKeySource {
    /// A `gpio-keys` button carries `KEY_POWER`; this
    /// consumer owns it.
    Gpio,
    /// No GPIO button carries `KEY_POWER`. On panther this is
    /// correct: power is a PMIC key (`s2mpg12-keys`) and the
    /// PMIC lane owns it. Reported, never invented here.
    NotGpio,
}

/// Report whether `KEY_POWER` is among the described buttons.
pub fn power_key_source(keys: &GpioKeys) -> PowerKeySource {
    if keys
        .keys
        .iter()
        .any(|k| k.code == Some(u32::from(key::KEY_POWER)))
    {
        PowerKeySource::Gpio
    } else {
        PowerKeySource::NotGpio
    }
}

/// Admit a parsed `gpio-keys` node against parsed pinctrl
/// controllers. Every button must resolve to a bank; codes
/// and pins must be unique.
pub fn admit(
    keys: &GpioKeys,
    controllers: &[DtController],
) -> Result<Vec<AdmittedKey>, AdmitError> {
    if keys.keys.is_empty() {
        return Err(AdmitError::NoKeys);
    }
    if keys.keys.len() > MAX_KEYS {
        return Err(AdmitError::TooManyKeys {
            count: keys.keys.len(),
        });
    }
    let mut admitted: Vec<AdmittedKey> = Vec::with_capacity(keys.keys.len());
    for (index, button) in keys.keys.iter().enumerate() {
        let code = button.code.ok_or(AdmitError::MissingCode { index })?;
        if code == 0 || code > u32::from(key::KEY_MAX) {
            return Err(AdmitError::BadCode { index, code });
        }
        let code = code as u16;
        if admitted.iter().any(|k| k.code == code) {
            return Err(AdmitError::DuplicateCode { code });
        }
        let (controller_base, bank) =
            keys.resolve(button, controllers)
                .ok_or(AdmitError::UnresolvedGpio {
                    index,
                    phandle: button.gpio_phandle,
                })?;
        if admitted
            .iter()
            .any(|k| k.pin == button.pin && k.controller_base == controller_base && k.bank == bank)
        {
            return Err(AdmitError::DuplicateGpio {
                phandle: button.gpio_phandle,
                pin: button.pin,
            });
        }
        let debounce_ms = button.debounce_ms.unwrap_or(DEFAULT_DEBOUNCE_MS);
        if debounce_ms > 1_000 {
            return Err(AdmitError::BadDebounce {
                index,
                ms: debounce_ms,
            });
        }
        admitted.push(AdmittedKey {
            code,
            gpio_phandle: button.gpio_phandle,
            controller_base,
            bank: alloc::string::String::from(bank),
            pin: button.pin,
            active_low: button.flags & 1 != 0,
            wakeup_source: button.wakeup_source,
            debounce_ms,
            label: button.label.clone(),
        });
    }
    Ok(admitted)
}

/// Per-button debounce + reported-state machine. Raw edges go
/// in with a millisecond clock; evdev events come out only
/// once a level has been stable for the debounce interval, so
/// contact bounce never reaches userspace as phantom presses.
#[derive(Debug, Clone)]
pub struct KeyState {
    key: AdmittedKey,
    /// Last raw pressed level seen.
    raw_pressed: bool,
    /// Level already reported to evdev.
    reported_pressed: bool,
    /// When the raw level last changed, ms.
    changed_ms: u64,
    /// A change is waiting out its debounce interval.
    pending: bool,
}

impl KeyState {
    /// Fresh state; `initial_raw_high` is the pin level read
    /// at probe so a button held during boot is not lost.
    pub fn new(key: AdmittedKey, initial_raw_high: bool, now_ms: u64) -> Self {
        let pressed = pressed_level(&key, initial_raw_high);
        Self {
            key,
            raw_pressed: pressed,
            reported_pressed: false,
            changed_ms: now_ms,
            pending: pressed,
        }
    }

    /// The admitted button.
    pub fn key(&self) -> &AdmittedKey {
        &self.key
    }

    /// Whether the button is currently reported pressed.
    pub fn reported_pressed(&self) -> bool {
        self.reported_pressed
    }

    /// Feed one raw pin level (EINT handler or poll).
    pub fn on_raw_level(&mut self, raw_high: bool, now_ms: u64) {
        let pressed = pressed_level(&self.key, raw_high);
        if pressed != self.raw_pressed {
            self.raw_pressed = pressed;
            self.changed_ms = now_ms;
            self.pending = pressed != self.reported_pressed;
        }
    }

    /// Emit the debounced transition, if one has stabilised
    /// by `now_ms`. Returns at most one press/release plus
    /// SYN_REPORT.
    pub fn poll(&mut self, now_ms: u64, now_ns: u64) -> Vec<EvdevEvent> {
        if !self.pending {
            return Vec::new();
        }
        if now_ms.saturating_sub(self.changed_ms) < u64::from(self.key.debounce_ms) {
            return Vec::new();
        }
        self.pending = false;
        if self.raw_pressed == self.reported_pressed {
            return Vec::new();
        }
        self.reported_pressed = self.raw_pressed;
        alloc::vec![
            EvdevEvent {
                time: now_ns,
                type_: EventType::Key,
                code: self.key.code,
                value: i32::from(self.reported_pressed),
            },
            EvdevEvent::syn_report(now_ns),
        ]
    }

    /// Resume with the pin level read now: a button still
    /// held across suspend is reported again after debounce,
    /// instead of being lost until the next edge.
    pub fn resume(&mut self, raw_high: bool, now_ms: u64) {
        self.raw_pressed = pressed_level(&self.key, raw_high);
        self.changed_ms = now_ms;
        self.pending = self.raw_pressed != self.reported_pressed;
    }

    /// Force-release (suspend): a button reported pressed must
    /// not stick across the power transition.
    pub fn force_release(&mut self, now_ns: u64) -> Vec<EvdevEvent> {
        self.pending = false;
        self.raw_pressed = false;
        if !self.reported_pressed {
            return Vec::new();
        }
        self.reported_pressed = false;
        alloc::vec![
            EvdevEvent {
                time: now_ns,
                type_: EventType::Key,
                code: self.key.code,
                value: 0,
            },
            EvdevEvent::syn_report(now_ns),
        ]
    }
}

fn pressed_level(key: &AdmittedKey, raw_high: bool) -> bool {
    raw_high != key.active_low
}

/// The whole consumer: admitted buttons with their state
/// machines, indexed in DT order.
#[derive(Debug, Clone)]
pub struct GpioKeysConsumer {
    states: Vec<KeyState>,
    suspended: bool,
}

impl GpioKeysConsumer {
    /// Bind admitted buttons with probe-time raw pin levels
    /// (DT order). A length mismatch is a wiring error and
    /// refuses rather than guessing levels.
    pub fn new(admitted: Vec<AdmittedKey>, initial_raw_high: &[bool], now_ms: u64) -> Option<Self> {
        if admitted.len() != initial_raw_high.len() {
            return None;
        }
        Some(Self {
            suspended: false,
            states: admitted
                .into_iter()
                .zip(initial_raw_high.iter())
                .map(|(k, &high)| KeyState::new(k, high, now_ms))
                .collect(),
        })
    }

    /// Buttons in DT order.
    pub fn keys(&self) -> impl Iterator<Item = &AdmittedKey> {
        self.states.iter().map(KeyState::key)
    }

    /// Whether any button must be armed as a wakeup EINT.
    pub fn any_wakeup_source(&self) -> bool {
        self.states.iter().any(|s| s.key.wakeup_source)
    }

    /// Evdev key codes this device advertises (`EVIOCGBIT`
    /// shape), in DT order.
    pub fn key_codes(&self) -> Vec<u16> {
        self.states.iter().map(|s| s.key.code).collect()
    }

    pub fn suspended(&self) -> bool {
        self.suspended
    }

    /// Buttons admitted, in DT order.
    pub fn len(&self) -> usize {
        self.states.len()
    }

    /// Whether no buttons were admitted.
    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    /// Whether any button has a transition waiting out its
    /// debounce interval; the wiring pump sleeps a tick and
    /// polls again instead of parking on the EINT wake.
    pub fn any_pending(&self) -> bool {
        self.states.iter().any(|s| s.pending)
    }

    /// Feed a raw level for button `index`; out-of-range
    /// indices are dropped (a misrouted EINT must not panic
    /// the input path), and edges while suspended are
    /// dropped (the EINT is masked; resume re-reads levels).
    pub fn on_raw_level(&mut self, index: usize, raw_high: bool, now_ms: u64) {
        if self.suspended {
            return;
        }
        if let Some(state) = self.states.get_mut(index) {
            state.on_raw_level(raw_high, now_ms);
        }
    }

    /// Collect every stabilised transition as evdev events,
    /// one SYN_REPORT for the whole batch.
    pub fn poll(&mut self, now_ms: u64, now_ns: u64) -> Vec<EvdevEvent> {
        if self.suspended {
            return Vec::new();
        }
        let mut out = Vec::new();
        for state in &mut self.states {
            for event in state.poll(now_ms, now_ns) {
                if event.code != narf_input::evdev::syn::SYN_REPORT {
                    out.push(event);
                }
            }
        }
        if !out.is_empty() {
            out.push(EvdevEvent::syn_report(now_ns));
        }
        out
    }

    /// Suspend: force-release every reported button.
    pub fn suspend(&mut self, now_ns: u64) -> Vec<EvdevEvent> {
        self.suspended = true;
        let mut out = Vec::new();
        for state in &mut self.states {
            for event in state.force_release(now_ns) {
                if event.code != narf_input::evdev::syn::SYN_REPORT {
                    out.push(event);
                }
            }
        }
        if !out.is_empty() {
            out.push(EvdevEvent::syn_report(now_ns));
        }
        out
    }

    /// Resume with probe-style raw levels (DT order). A
    /// length mismatch refuses and stays suspended.
    pub fn resume(&mut self, raw_high: &[bool], now_ms: u64) -> bool {
        if raw_high.len() != self.states.len() {
            return false;
        }
        for (state, &high) in self.states.iter_mut().zip(raw_high.iter()) {
            state.resume(high, now_ms);
        }
        self.suspended = false;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use narf_pinctrl::gs201::{DtBank, GpioKey};

    fn controllers() -> Vec<DtController> {
        // Banks per the GS201 model: volume-down gpa10-1,
        // volume-up gpa8-5. Phandles/bases are fixture values;
        // resolution logic is what is under test.
        vec![DtController {
            node: String::from("pinctrl@180d0000"),
            path: String::from("/pinctrl@180d0000"),
            base: 0x180d_0000,
            size: 0x1000,
            phandle: Some(1),
            wakeup_eint: true,
            nr_interrupts: 0,
            banks: vec![
                DtBank {
                    name: String::from("gpa10"),
                    path: String::from("/pinctrl@180d0000/gpa10"),
                    phandle: Some(0x10),
                    gpio_cells: Some(2),
                    interrupt_cells: Some(3),
                    nr_interrupts: 0,
                    desc: None,
                },
                DtBank {
                    name: String::from("gpa8"),
                    path: String::from("/pinctrl@180d0000/gpa8"),
                    phandle: Some(0x11),
                    gpio_cells: Some(2),
                    interrupt_cells: Some(3),
                    nr_interrupts: 0,
                    desc: None,
                },
            ],
            states: vec![],
            desc: None,
        }]
    }

    fn panther_keys() -> GpioKeys {
        // Stock panther overlay: flags cell 15, wakeup-source.
        GpioKeys {
            keys: vec![
                GpioKey {
                    label: Some(String::from("gpio-keys: KEY_VOLUMEDOWN")),
                    code: Some(114),
                    gpio_phandle: 0x10,
                    pin: 1,
                    flags: 15,
                    wakeup_source: true,
                    debounce_ms: None,
                },
                GpioKey {
                    label: Some(String::from("gpio-keys: KEY_VOLUMEUP")),
                    code: Some(115),
                    gpio_phandle: 0x11,
                    pin: 5,
                    flags: 15,
                    wakeup_source: true,
                    debounce_ms: None,
                },
            ],
            pinctrl_names: vec![String::from("default")],
            pinctrl_0: vec![],
        }
    }

    #[test]
    fn panther_volume_keys_admit_power_is_pmic() {
        let keys = panther_keys();
        assert_eq!(power_key_source(&keys), PowerKeySource::NotGpio);
        let admitted = admit(&keys, &controllers()).unwrap();
        assert_eq!(admitted.len(), 2);
        assert_eq!(admitted[0].code, key::KEY_VOLUMEDOWN);
        assert_eq!(admitted[0].bank, "gpa10");
        assert_eq!(admitted[0].pin, 1);
        assert!(admitted[0].active_low);
        assert!(admitted[0].wakeup_source);
        assert_eq!(admitted[0].debounce_ms, DEFAULT_DEBOUNCE_MS);
        assert_eq!(admitted[1].code, key::KEY_VOLUMEUP);
        assert_eq!(admitted[1].bank, "gpa8");
        assert_eq!(admitted[1].pin, 5);
    }

    #[test]
    fn gpio_power_key_admits_on_boards_that_describe_one() {
        let mut keys = panther_keys();
        keys.keys.push(GpioKey {
            label: Some(String::from("gpio-keys: KEY_POWER")),
            code: Some(116),
            gpio_phandle: 0x11,
            pin: 6,
            flags: 1,
            wakeup_source: true,
            debounce_ms: Some(10),
        });
        assert_eq!(power_key_source(&keys), PowerKeySource::Gpio);
        let admitted = admit(&keys, &controllers()).unwrap();
        assert_eq!(admitted[2].code, key::KEY_POWER);
        assert_eq!(admitted[2].debounce_ms, 10);
    }

    #[test]
    fn admission_fails_closed() {
        let ctrls = controllers();

        let mut keys = panther_keys();
        keys.keys.clear();
        assert_eq!(admit(&keys, &ctrls), Err(AdmitError::NoKeys));

        let mut keys = panther_keys();
        keys.keys[0].code = None;
        assert_eq!(
            admit(&keys, &ctrls),
            Err(AdmitError::MissingCode { index: 0 })
        );

        let mut keys = panther_keys();
        keys.keys[0].code = Some(0x9999);
        assert!(matches!(
            admit(&keys, &ctrls),
            Err(AdmitError::BadCode { .. })
        ));

        let mut keys = panther_keys();
        keys.keys[1].code = Some(114);
        assert_eq!(
            admit(&keys, &ctrls),
            Err(AdmitError::DuplicateCode { code: 114 })
        );

        let mut keys = panther_keys();
        keys.keys[1].gpio_phandle = 0x10;
        keys.keys[1].pin = 1;
        assert!(matches!(
            admit(&keys, &ctrls),
            Err(AdmitError::DuplicateGpio { .. })
        ));

        let mut keys = panther_keys();
        keys.keys[0].gpio_phandle = 0xdead;
        assert_eq!(
            admit(&keys, &ctrls),
            Err(AdmitError::UnresolvedGpio {
                index: 0,
                phandle: 0xdead
            })
        );

        let mut keys = panther_keys();
        keys.keys[0].debounce_ms = Some(60_000);
        assert!(matches!(
            admit(&keys, &ctrls),
            Err(AdmitError::BadDebounce { .. })
        ));
    }

    #[test]
    fn debounce_swallows_bounce_and_reports_stable_press() {
        let admitted = admit(&panther_keys(), &controllers()).unwrap();
        // Active-low: idle high.
        let mut consumer = GpioKeysConsumer::new(admitted, &[true, true], 0).unwrap();
        assert!(consumer.any_wakeup_source());
        assert!(consumer.poll(100, 100).is_empty());

        // Bounce: low-high-low inside the debounce window.
        consumer.on_raw_level(0, false, 200);
        consumer.on_raw_level(0, true, 202);
        consumer.on_raw_level(0, false, 204);
        assert!(consumer.poll(208, 208).is_empty(), "not yet stable");
        let events = consumer.poll(210, 210);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].code, key::KEY_VOLUMEDOWN);
        assert_eq!(events[0].value, 1);
        assert_eq!(events[1].code, narf_input::evdev::syn::SYN_REPORT);

        // Release after stable high.
        consumer.on_raw_level(0, true, 300);
        let events = consumer.poll(306, 306);
        assert_eq!(events[0].value, 0);

        // Misrouted EINT index is dropped, not a panic.
        consumer.on_raw_level(99, false, 400);
        assert!(consumer.poll(500, 500).is_empty());
    }

    #[test]
    fn held_at_probe_and_suspend_force_release() {
        let admitted = admit(&panther_keys(), &controllers()).unwrap();
        // Volume-up held (active-low => raw low) at probe.
        let mut consumer = GpioKeysConsumer::new(admitted, &[true, false], 0).unwrap();
        let events = consumer.poll(10, 10);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].code, key::KEY_VOLUMEUP);
        assert_eq!(events[0].value, 1);

        let events = consumer.suspend(20);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].value, 0);
        assert!(consumer.suspend(30).is_empty());
    }

    #[test]
    fn level_count_mismatch_refuses() {
        let admitted = admit(&panther_keys(), &controllers()).unwrap();
        assert!(GpioKeysConsumer::new(admitted, &[true], 0).is_none());
    }
    #[test]
    fn suspend_resume_held_button_and_single_syn_batch() {
        let admitted = admit(&panther_keys(), &controllers()).unwrap();
        assert_eq!(admitted[0].gpio_phandle, 0x10);
        let mut consumer = GpioKeysConsumer::new(admitted, &[true, true], 0).unwrap();
        assert_eq!(
            consumer.key_codes(),
            vec![key::KEY_VOLUMEDOWN, key::KEY_VOLUMEUP]
        );
        // Both pressed at once: one SYN for the batch.
        consumer.on_raw_level(0, false, 100);
        consumer.on_raw_level(1, false, 100);
        let events = consumer.poll(110, 110);
        assert_eq!(events.len(), 3);
        assert_eq!(
            events
                .iter()
                .filter(|e| e.code == narf_input::evdev::syn::SYN_REPORT)
                .count(),
            1
        );
        // Suspend releases both in one batch; edges while
        // suspended are dropped.
        let events = consumer.suspend(120);
        assert_eq!(events.len(), 3);
        consumer.on_raw_level(0, true, 130);
        assert!(consumer.poll(200, 200).is_empty());
        // Resume with volume-down still held: re-reported
        // after debounce; wrong level count refuses.
        assert!(!consumer.resume(&[false], 210));
        assert!(consumer.suspended());
        assert!(consumer.resume(&[false, true], 210));
        assert!(consumer.poll(212, 212).is_empty());
        let events = consumer.poll(220, 220);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].code, key::KEY_VOLUMEDOWN);
        assert_eq!(events[0].value, 1);
    }
}
