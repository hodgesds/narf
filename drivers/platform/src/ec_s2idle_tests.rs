// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the SCI wakes the machine for, against a model of the SCI and of the
//! embedded controller's events. No register of the machine is touched.

use super::*;
use core::cell::{Cell, RefCell};
use narf_bus::wakeup;
use narf_bus::wakeup_count::{pm_system_wakeup, pm_wakeup_clear};
use narf_kernel_test::{kernel_test_in, TestResult};

/// An event of the modelled EC.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Event {
    Battery,
    Temperature,
    LidOpened,
}

/// An SCI that fires once for each of `rounds`, whose events the EC has then.
struct Model {
    rounds: RefCell<Vec<Vec<Event>>>,
    /// What [`Sci::dispatch_gpe`] fetched and [`Sci::run_events`] has to run.
    queued: RefCell<Vec<Event>>,
    handled: RefCell<Vec<Event>>,
    armed: Cell<bool>,
    fixed: bool,
    /// A device that shares the SCI's line.
    shared: bool,
    other_gpe: bool,
    rearmed: Cell<u32>,
}

impl Model {
    fn new(rounds: &[&[Event]]) -> Self {
        Self {
            rounds: RefCell::new(rounds.iter().map(|events| events.to_vec()).collect()),
            queued: RefCell::new(Vec::new()),
            handled: RefCell::new(Vec::new()),
            armed: Cell::new(true),
            fixed: false,
            shared: false,
            other_gpe: false,
            rearmed: Cell::new(0),
        }
    }

    /// `irq_pm_handle_wakeup`.
    fn fire(&self) {
        self.armed.set(false);
        pm_system_wakeup();
    }
}

impl Sci for Model {
    fn armed(&self) -> bool {
        self.armed.get()
    }
    fn fixed_event(&self) -> bool {
        self.fixed
    }
    fn custom_handler(&self) -> bool {
        self.shared
    }
    fn dispatch_gpe(&self) -> bool {
        if self.other_gpe {
            return true;
        }
        pm_system_cancel_wakeup();
        let mut rounds = self.rounds.borrow_mut();
        if !rounds.is_empty() {
            self.queued.borrow_mut().extend(rounds.remove(0));
        }
        false
    }
    fn run_events(&self) -> bool {
        for event in self.queued.take() {
            self.handled.borrow_mut().push(event);
            if event == Event::LidOpened {
                pm_system_wakeup();
            }
        }
        pm_wakeup_pending()
    }
    fn rearm(&self) {
        self.rearmed.set(self.rearmed.get() + 1);
        self.armed.set(true);
        // A level interrupt with more behind it comes again at once.
        if !self.rounds.borrow().is_empty() {
            self.fire();
        }
    }
}

/// A wakeup event that `pm_wakeup_pending` tells of only once, to the look for
/// events, as it does of one behind an armed `/sys/power/wakeup_count`.
struct ToldOnce;

impl Sci for ToldOnce {
    fn armed(&self) -> bool {
        true
    }
    fn fixed_event(&self) -> bool {
        false
    }
    fn custom_handler(&self) -> bool {
        false
    }
    fn dispatch_gpe(&self) -> bool {
        false
    }
    fn run_events(&self) -> bool {
        true
    }
    fn rearm(&self) {}
}

/// [`wake_up`] for a model, from a clean wakeup state: whether it wakes.
fn wakes(model: &Model, fired: bool) -> bool {
    pm_wakeup_clear();
    if fired {
        model.fire();
    }
    let wakes = wake_up(model);
    pm_wakeup_clear();
    wakes
}

/// Battery and temperature events are handled and the machine sleeps on. An
/// opened lid wakes it, also behind others.
fn smoke_s2idle_ec_events_wake_only_when_they_should() -> TestResult {
    use Event::{Battery, LidOpened, Temperature};
    if wakeup::events_check_enabled() {
        return TestResult::Skip("a suspend is being prepared");
    }
    let quiet = Model::new(&[&[Battery], &[Temperature, Battery]]);
    if wakes(&quiet, true) {
        return TestResult::Fail("the battery or a temperature woke the machine");
    }
    if *quiet.handled.borrow() != [Battery, Temperature, Battery] {
        return TestResult::Fail("the EC's events were not handled in the loop");
    }
    if quiet.rearmed.get() != 2 || !quiet.armed.get() {
        return TestResult::Fail("the SCI was not armed again after events that wake nothing");
    }
    let lid = Model::new(&[&[Battery], &[Temperature, LidOpened]]);
    if !wakes(&lid, true) || lid.rearmed.get() != 1 {
        return TestResult::Fail("an opened lid did not wake the machine");
    }
    if wakes(&Model::new(&[&[LidOpened]]), false) {
        return TestResult::Fail("the machine woke up without an interrupt");
    }
    TestResult::Pass
}
kernel_test_in!(
    "platform/ec",
    smoke_s2idle_ec_events_wake_only_when_they_should
);

/// The power button and the RTC alarm (fixed events), another GPE, and an
/// interrupt that is not the SCI wake the machine, and leave the EC alone.
fn smoke_s2idle_other_wakeups_need_no_ec() -> TestResult {
    if wakeup::events_check_enabled() {
        return TestResult::Skip("a suspend is being prepared");
    }
    let mut button = Model::new(&[&[Event::Battery]]);
    button.fixed = true;
    let mut gpe = Model::new(&[&[Event::Battery]]);
    gpe.other_gpe = true;
    if !wakes(&button, true) || !wakes(&gpe, true) {
        return TestResult::Fail("a fixed event or another GPE did not wake the machine");
    }
    let mut touchpad = Model::new(&[&[Event::Battery]]);
    touchpad.shared = true;
    if !wakes(&touchpad, true) {
        return TestResult::Fail("a device that shares the SCI's line did not wake the machine");
    }
    // A key: the keyboard's own interrupt, with the SCI still armed.
    let key = Model::new(&[&[Event::Battery]]);
    pm_wakeup_clear();
    pm_system_wakeup();
    let key_wakes = wake_up(&key);
    pm_wakeup_clear();
    if !key_wakes {
        return TestResult::Fail("an interrupt that is not the SCI did not wake the machine");
    }
    if !wake_up(&ToldOnce) {
        return TestResult::Fail("an event that the first look consumed was lost");
    }
    if [&button, &gpe, &touchpad, &key]
        .iter()
        .any(|model| !model.handled.borrow().is_empty())
    {
        return TestResult::Fail("the EC was asked for a wakeup that is not its own");
    }
    TestResult::Pass
}
kernel_test_in!("platform/ec", smoke_s2idle_other_wakeups_need_no_ec);

/// `acpi_ec_no_wakeup`: every string of an entry has to match, as a part.
fn smoke_ec_no_wakeup_machines() -> TestResult {
    type Strings = &'static [(DmiField, &'static str)];
    let check = |machine: Strings| {
        never_wakes(|field| {
            machine
                .iter()
                .find(|(f, _)| *f == field)
                .map(|(_, value)| value.as_bytes())
        })
    };
    let listed: Strings = &[
        (DmiField::SysVendor, "LENOVO"),
        (DmiField::ProductFamily, "ThinkPad X1 Yoga 3rd"),
        (DmiField::ProductName, "20LD"),
    ];
    let other: Strings = &[
        (DmiField::SysVendor, "LENOVO"),
        (DmiField::ProductFamily, "ThinkPad T14s Gen 4"),
        (DmiField::BoardVendor, "LENOVO"),
        (DmiField::ProductName, "21F8"),
    ];
    if !check(listed) || !check(&[(DmiField::BoardName, "GXxHRXx-1")]) {
        return TestResult::Fail("a listed machine's EC may wake it");
    }
    if check(other) || check(&[]) {
        return TestResult::Fail("an unlisted machine lost the EC's wakeups");
    }
    TestResult::Pass
}
kernel_test_in!("platform/ec", smoke_ec_no_wakeup_machines);
