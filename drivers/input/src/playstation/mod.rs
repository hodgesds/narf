// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2020-2022 Sony Interactive Entertainment
// Linux sources for this file:
// - drivers/hid/hid-playstation.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/hid/hid-playstation.c
// Modified 2026-12-24: rewritten in Rust for NARF; the start-up runs as a
// task on any `HidDevice`, and what it registers goes with one value.
// Linux kernel credits: see LICENSES.md.

//! hid-playstation: Sony's DualShock 4 and DualSense game controllers, over
//! USB and Bluetooth, and the USB dongle for a DualShock 4.
//!
//! The driver sits on a [`HidDevice`], whatever carries its reports: usbhid
//! finds controllers on every USB host controller, and over Bluetooth BlueZ makes them
//! through `/dev/uhid`. A controller becomes three evdev nodes (the game pad
//! with its two motors, the motion sensors, the touch pad), a battery, LEDs
//! and two attributes of the HID device.
//!
//! - [`report`]: what the bytes mean.
//! - [`nodes`]: the evdev nodes and what goes to them.
//! - [`publish`]: LEDs, battery and attributes.
//! - this file: which devices, starting, output, and going away.
//!
//! Starting asks the device for its address, versions and calibration, and
//! those answers may come from a process, so it is a task. Reports that come
//! before it is done are left to hidraw, as Linux does while a driver
//! probes. A controller that is connected twice, by cable and by radio, is
//! driven once: the second one is refused by its address.
//!
//! LINUX-GAPs:
//! - The HID device's own `uniq` stays what the transport gave; the evdev
//!   nodes have the controller's address there, as in Linux.
//! - `led_classdev::blink_set` on the "global" LED follows the timer
//!   trigger, but what the hardware rounded the times to is not read back.
//! - A click of a DualShock 4's touch pad comes with the report it is in,
//!   where Linux 6.8 holds it back until the next one's frame.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_hid::quirks::{self, Id};
use narf_input::evdev::bus;
use narf_input::hid_device::{HidDevice, HidDriver, HidInfo, HidIoError, ReportType};
use narf_lib::mutex::Mutex;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

mod nodes;
mod publish;
mod report;
pub mod tests;

use nodes::{Decoder, Nodes};
use publish::{Lights, Supply};
use report::{Battery, Calibration, Changes, GyroOrder};

const SONY: u32 = 0x054c;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Model {
    DualShock4,
    /// The USB dongle, which is there whether a controller is or not.
    Dongle,
    DualSense,
    DualSenseEdge,
}

impl Model {
    /// `ps_devices`.
    fn of(info: &HidInfo) -> Option<Self> {
        if info.vendor != SONY || !matches!(info.bus, bus::USB | bus::BLUETOOTH) {
            return None;
        }
        match info.product {
            0x05c4 | 0x09cc => Some(Self::DualShock4),
            0x0ba0 if info.bus == bus::USB => Some(Self::Dongle),
            0x0ce6 => Some(Self::DualSense),
            0x0df2 => Some(Self::DualSenseEdge),
            _ => None,
        }
    }

    fn is_dualsense(self) -> bool {
        matches!(self, Self::DualSense | Self::DualSenseEdge)
    }

    fn name(self) -> &'static str {
        if self.is_dualsense() {
            "DualSense"
        } else {
            "DualShock4"
        }
    }
}

/// Whether the device is for this driver and not for hid-generic
/// (`hid_check_device_match`): `hid.ignore_special_drivers` and a quirk keep
/// it from every driver of its own.
pub(crate) fn handles(info: &HidInfo) -> bool {
    let id = Id {
        bus: info.bus,
        vendor: info.vendor as u16,
        product: info.product as u16,
    };
    Model::of(info).is_some() && quirks::takes_special_driver(id)
}

/// `ps_probe`; `None` for a device that is not one of these.
pub(crate) fn probe(hid: &Arc<HidDevice>) -> Option<Arc<dyn HidDriver>> {
    let model = Model::of(hid.info())?;
    // Its LEDs are class devices, which every domain calls and drops.
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    let pad = Arc::new_cyclic(|this| Pad {
        this: this.clone(),
        hid: hid.clone(),
        model,
        bluetooth: hid.info().bus == bus::BLUETOOTH,
        state: IrqSafeSpinLock::new(State::new(model)),
        queued: AtomicBool::new(false),
        sending: Mutex::new(()),
        removed: AtomicBool::new(false),
        work: IrqSafeSpinLock::new(Work {
            stage: Stage::Starting,
            waiting: VecDeque::new(),
        }),
        made: IrqSafeSpinLock::new(None),
    });
    hid.hw_open();
    // Built-in domain scoping (#4011 S4): pad service tasks declare
    // DRIVER_3 ("input"); they talk to their own device over its
    // transport and the input core's FRAME-heap state.
    // What it registers is read from every domain.
    narf_scheduler::spawn_in_domain(
        narf_lib::shared_alloc::SharedAllocFuture::new(pad.clone().start()),
        narf_lib::id::DomainId::DRIVER_3,
    );
    Some(Arc::new(Binding(pad)))
}

/// Why a controller cannot be used.
#[derive(Debug, PartialEq, Eq)]
enum Fault {
    /// `hid_hw_raw_request` failed for this report.
    Request(u8, HidIoError),
    /// The report came with this length, not the one after it.
    Length(u8, usize, usize),
    /// Another report came.
    OtherReport(u8, u8),
    Checksum(u8),
    /// Bluetooth did not say what the address is.
    NoAddress,
    /// The same controller is there already.
    Duplicate(String),
    /// There is a power supply of the battery's name.
    BatteryName,
    /// It was unplugged meanwhile.
    Gone,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(id, why) => write!(f, "feature report {id:#04x} failed: {why:?}"),
            Self::Length(id, got, want) => {
                write!(f, "feature report {id:#04x} has {got} bytes, not {want}")
            }
            Self::OtherReport(id, got) => {
                write!(f, "feature report {got:#04x} came for {id:#04x}")
            }
            Self::Checksum(id) => write!(f, "feature report {id:#04x} has a wrong checksum"),
            Self::NoAddress => f.write_str("the Bluetooth address is missing"),
            Self::Duplicate(address) => write!(f, "{address} is connected already"),
            Self::BatteryName => f.write_str("the battery's name is taken"),
            Self::Gone => f.write_str("it is gone"),
        }
    }
}

// ── Addresses and players ─────────────────────────────────────────────

/// `ps_devices_list`: the controllers there are, by address.
static ADDRESSES: SharedRegistryLock<Vec<[u8; 6]>> = SharedRegistryLock::new(Vec::new());

/// A controller's place in that list.
struct Claim([u8; 6]);

impl Claim {
    /// `ps_devices_list_add`: "Return error on duplicate device, which can
    /// happen if the same device is connected using both Bluetooth and USB."
    fn new(address: [u8; 6]) -> Result<Self, Fault> {
        let mut addresses = ADDRESSES.lock();
        if addresses.contains(&address) {
            return Err(Fault::Duplicate(text(&address)));
        }
        addresses.push(address);
        Ok(Self(address))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        ADDRESSES.lock().retain(|address| *address != self.0);
    }
}

/// `%pMR`: the device has the last byte first.
fn text(address: &[u8; 6]) -> String {
    let [f, e, d, c, b, a] = *address;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

/// The address `uniq` has as "aa:bb:cc:dd:ee:ff", last byte first.
fn parse_address(uniq: &str) -> Option<[u8; 6]> {
    if uniq.len() != 17 {
        return None;
    }
    let mut address = [0; 6];
    let mut parts = uniq.split(':');
    for byte in address.iter_mut().rev() {
        *byte = u8::from_str_radix(parts.next().filter(|part| part.len() == 2)?, 16).ok()?;
    }
    Some(address)
}

/// `ps_player_id_allocator`: which player ids are taken.
static PLAYERS: SharedRegistryLock<Vec<bool>> = SharedRegistryLock::new(Vec::new());

/// The lowest player id that was free.
struct Player(usize);

impl Player {
    fn next() -> Self {
        let mut players = PLAYERS.lock();
        let id = match players.iter().position(|taken| !taken) {
            Some(free) => free,
            None => {
                players.push(false);
                players.len() - 1
            }
        };
        players[id] = true;
        Self(id)
    }

    /// `dualsense_set_player_leds`: "Behavior on the PlayStation 5 console is
    /// to center the player id across the LEDs."
    fn leds(&self) -> u8 {
        [0b00100, 0b01010, 0b10101, 0b11011, 0b11111][self.0 % 5]
    }
}

impl Drop for Player {
    fn drop(&mut self) {
        PLAYERS.lock()[self.0] = false;
    }
}

/// `dualshock4_set_default_lightbar_colors`: blue, red, green and pink.
fn player_colour(player: usize) -> [u8; 3] {
    [
        [0x00, 0x00, 0x40],
        [0x40, 0x00, 0x00],
        [0x00, 0x40, 0x00],
        [0x20, 0x00, 0x20],
    ][player % 4]
}

// ── One controller ────────────────────────────────────────────────────

/// `enum dualshock4_dongle_state`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Link {
    Disconnected,
    Calibrating,
    Connected,
    /// Calibration failed. The next controller to connect gets another try.
    Disabled,
}

/// What the parts of the driver tell each other (`ps_device::lock`).
struct State {
    /// What the next output report has to say.
    changes: Changes,
    /// The next Bluetooth output report's number, modulo 16.
    sequence: u8,
    /// `use_vibration_v2`.
    new_vibration: bool,
    /// The lightbar's colour, and for a DualShock 4 whether it shows it.
    colour: [u8; 3],
    lit: bool,
    players: u8,
    muted: bool,
    player: usize,
    link: Link,
    calibration: Calibration,
    battery: Battery,
}

impl State {
    fn new(model: Model) -> Self {
        Self {
            changes: Changes::default(),
            sequence: 0,
            new_vibration: false,
            colour: [0; 3],
            lit: false,
            players: 0,
            muted: false,
            player: 0,
            link: if model == Model::Dongle {
                Link::Disconnected
            } else {
                Link::Connected
            },
            calibration: Calibration::NONE,
            battery: Battery::UNREAD,
        }
    }

    /// "The global LED maps to lightbar_enabled."
    fn show_colour(&mut self) {
        self.changes.colour = Some(if self.lit { self.colour } else { [0; 3] });
    }
}

/// Reports that came while one was decoded: a second's worth and more.
const MAX_WAITING: usize = 256;

/// Who has the decoder.
enum Stage {
    /// The start is not done. Linux drops reports while a driver probes.
    Starting,
    Idle(Decoder),
    /// A report is being decoded; others wait.
    Decoding,
    Gone,
}

struct Work {
    stage: Stage,
    waiting: VecDeque<Vec<u8>>,
}

/// What a controller has registered. Dropping it takes everything back, in
/// this order.
struct Made {
    _claim: Claim,
    _player: Player,
    _lights: Lights,
    _supply: Supply,
    _nodes: Nodes,
}

struct Pad {
    this: Weak<Pad>,
    hid: Arc<HidDevice>,
    model: Model,
    bluetooth: bool,
    state: IrqSafeSpinLock<State>,
    /// A task will send `state.changes` as they then are.
    queued: AtomicBool,
    /// Held while sending, so that reports go out one after the other.
    sending: Mutex<()>,
    removed: AtomicBool,
    work: IrqSafeSpinLock<Work>,
    made: IrqSafeSpinLock<Option<Made>>,
}

/// What the HID device holds; it lets go of it when the device goes away.
struct Binding(Arc<Pad>);

impl HidDriver for Binding {
    fn report(&self, data: &[u8]) {
        self.0.receive(data);
    }
}

impl Drop for Binding {
    /// `ps_remove`.
    fn drop(&mut self) {
        let made = {
            // With the lock, so that a start under way sees it or is seen.
            let mut made = self.0.made.lock();
            self.0.removed.store(true, Ordering::Release);
            made.take()
        };
        drop(made);
        let work = {
            let mut work = self.0.work.lock();
            work.waiting.clear();
            core::mem::replace(&mut work.stage, Stage::Gone)
        };
        drop(work);
    }
}

/// `DS_FEATURE_REPORT_*` and `DS4_FEATURE_REPORT_*` with their sizes.
const DUALSENSE_CALIBRATION: (u8, usize) = (0x05, 41);
const DUALSENSE_PAIRING: (u8, usize) = (0x09, 20);
const DUALSENSE_FIRMWARE: (u8, usize) = (0x20, 64);
const DUALSHOCK4_CALIBRATION: (u8, usize) = (0x02, 37);
const DUALSHOCK4_CALIBRATION_BT: (u8, usize) = (0x05, 41);
const DUALSHOCK4_PAIRING: (u8, usize) = (0x12, 16);
const DUALSHOCK4_FIRMWARE: (u8, usize) = (0xa3, 49);

/// `DS_FEATURE_VERSION(2, 21)`: "Feature version 2.21 introduced new
/// vibration method."
const NEW_VIBRATION: u16 = 2 << 8 | 21;

/// `DS4_BT_DEFAULT_POLL_INTERVAL_MS`: "same as USB (not adjustable)".
const DUALSHOCK4_BT_INTERVAL_MS: u8 = 4;

impl Pad {
    fn say(&self, what: fmt::Arguments<'_>) {
        use fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "playstation {}: {what}",
            self.hid.sysfs_name()
        );
    }

    // ── Starting ──────────────────────────────────────────────────────

    async fn start(self: Arc<Self>) {
        let (made, decoder) = match self.make().await {
            Ok(all) => all,
            Err(fault) => {
                if !self.removed.load(Ordering::Acquire) {
                    self.say(format_args!("{}: {fault}", self.model.name()));
                }
                self.hid.hw_close();
                return;
            }
        };
        let gone = {
            let mut slot = self.made.lock();
            if self.removed.load(Ordering::Acquire) {
                Some(made)
            } else {
                *slot = Some(made);
                self.work.lock().stage = Stage::Idle(decoder);
                None
            }
        };
        // Outside the lock: it takes the nodes and all the rest away.
        drop(gone);
    }

    /// Unplugged while it starts, it need not appear any more.
    fn still_there(&self) -> Result<(), Fault> {
        match self.removed.load(Ordering::Acquire) {
            true => Err(Fault::Gone),
            false => Ok(()),
        }
    }

    /// `dualsense_create` and `dualshock4_create`.
    async fn make(&self) -> Result<(Made, Decoder), Fault> {
        let address = self.address().await?;
        let (hardware, firmware) = self.versions().await?;
        self.still_there()?;
        let claim = Claim::new(address)?;
        self.calibrate().await?;
        self.still_there()?;

        let address = text(&address);
        let nodes = Nodes::new(self, &address);
        let supply = Supply::new(self, &address)?;
        if self.model.is_dualsense() {
            // "The hardware may have control over the LEDs (e.g. in Bluetooth
            // on startup). Reset the LEDs (lightbar, mute, player leds), so
            // we can control them from software."
            let changes = Changes {
                light_out: true,
                ..Changes::default()
            };
            self.send(|_| changes).await;
            self.still_there()?;
        }
        let lights = Lights::new(self, &nodes.name());
        publish::add_versions(&self.hid, hardware, firmware);

        let player = Player::next();
        self.change(|state| {
            state.player = player.0;
            if self.model.is_dualsense() {
                state.colour = [0, 0, 128];
                state.changes.colour = Some(state.colour);
                state.players = player.leds();
                state.changes.players = Some(state.players);
            } else {
                state.changes.interval = Some(DUALSHOCK4_BT_INTERVAL_MS);
                state.lit = true;
                state.colour = player_colour(player.0);
                state.show_colour();
            }
        });
        self.say(format_args!(
            "Registered {} controller hw_version={hardware:#010x} fw_version={firmware:#010x}",
            self.model.name(),
        ));
        let decoder = Decoder::new(&nodes);
        let made = Made {
            _claim: claim,
            _player: player,
            _lights: lights,
            _supply: supply,
            _nodes: nodes,
        };
        Ok((made, decoder))
    }

    /// `ps_get_report`.
    async fn feature(&self, (id, size): (u8, usize), checked: bool) -> Result<Vec<u8>, Fault> {
        let mut report = vec![0; size];
        report[0] = id;
        let got = self
            .hid
            .transport()
            .raw_request(id, &mut report, ReportType::Feature, false)
            .await
            .map_err(|why| Fault::Request(id, why))?;
        if got != size {
            return Err(Fault::Length(id, got, size));
        }
        if report[0] != id {
            return Err(Fault::OtherReport(id, report[0]));
        }
        if checked && self.bluetooth && !report::is_intact(report::FEATURE_SEED, &report) {
            return Err(Fault::Checksum(id));
        }
        Ok(report)
    }

    /// `dualsense_get_mac_address` and `dualshock4_get_mac_address`.
    async fn address(&self) -> Result<[u8; 6], Fault> {
        let report = if self.model.is_dualsense() {
            self.feature(DUALSENSE_PAIRING, true).await?
        } else if self.bluetooth {
            // "Rely on HIDP for Bluetooth"
            return parse_address(&self.hid.info().uniq).ok_or(Fault::NoAddress);
        } else {
            self.feature(DUALSHOCK4_PAIRING, false).await?
        };
        let mut address = [0; 6];
        address.copy_from_slice(&report[1..7]);
        Ok(address)
    }

    /// The hardware's and the firmware's version (`*_get_firmware_info`).
    async fn versions(&self) -> Result<(u32, u32), Fault> {
        let word = |report: &[u8], at: usize| u16::from_le_bytes([report[at], report[at + 1]]);
        if !self.model.is_dualsense() {
            // "This report lacks CRC support."
            let report = self.feature(DUALSHOCK4_FIRMWARE, false).await?;
            return Ok((word(&report, 35).into(), word(&report, 41).into()));
        }
        let report = self.feature(DUALSENSE_FIRMWARE, true).await?;
        let long =
            |at: usize| u32::from(word(&report, at + 2)) << 16 | u32::from(word(&report, at));
        // The Edge, whose versions count on their own, always could.
        self.state.lock().new_vibration =
            self.model == Model::DualSenseEdge || word(&report, 44) >= NEW_VIBRATION;
        Ok((long(24), long(28)))
    }

    /// `dualsense_get_calibration_data` and `dualshock4_get_calibration_data`.
    async fn calibrate(&self) -> Result<(), Fault> {
        let (report, order) = if self.model.is_dualsense() {
            let report = self.feature(DUALSENSE_CALIBRATION, true).await?;
            (report, GyroOrder::ByAxis)
        } else if self.bluetooth {
            let report = self.feature(DUALSHOCK4_CALIBRATION_BT, true).await?;
            (report, GyroOrder::BySign)
        } else {
            // "In particular for Dongle reconnects, Steam and this function
            // are competing resulting in often receiving data for a different
            // HID report, so retry a few times."
            let mut report = self.feature(DUALSHOCK4_CALIBRATION, true).await;
            for _ in 0..2 {
                if report.is_err() {
                    report = self.feature(DUALSHOCK4_CALIBRATION, true).await;
                }
            }
            (report?, GyroOrder::ByAxis)
        };
        self.state.lock().calibration = Calibration::parse(&report, order);
        Ok(())
    }

    // ── Output ────────────────────────────────────────────────────────

    /// Change what the controller shows or does, and have that sent.
    fn change(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.lock());
        // `schedule_work(&output_worker)`: sending may wait.
        if self.removed.load(Ordering::Acquire) || self.queued.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(pad) = self.this.upgrade() {
            narf_scheduler::spawn_in_domain(
                async move {
                    pad.send(|state| core::mem::take(&mut state.changes)).await;
                },
                narf_lib::id::DomainId::DRIVER_3,
            );
        }
    }

    /// `dualsense_output_worker` and `dualshock4_output_worker`: one report
    /// with what `changes` takes.
    async fn send(&self, changes: impl FnOnce(&mut State) -> Changes) {
        let _turn = self.sending.lock().await;
        // One operation, so that a change that saw `queued` still set is in
        // what is taken after it.
        self.queued.swap(false, Ordering::AcqRel);
        if self.removed.load(Ordering::Acquire) {
            return;
        }
        let (changes, sequence, new_vibration) = {
            let mut state = self.state.lock();
            let sequence = state.sequence;
            state.sequence = (sequence + 1) % 16;
            (changes(&mut state), sequence, state.new_vibration)
        };
        let report = if self.model.is_dualsense() {
            changes.for_dualsense(self.bluetooth, sequence, new_vibration)
        } else {
            changes.for_dualshock4(self.bluetooth)
        };
        let _ = self.hid.transport().output_report(&report).await;
    }

    // ── Input ─────────────────────────────────────────────────────────

    /// `ps_raw_event`. Decoding is with interrupts on; a report that comes
    /// meanwhile waits for it.
    fn receive(&self, data: &[u8]) {
        let mut decoder = {
            let mut work = self.work.lock();
            match core::mem::replace(&mut work.stage, Stage::Decoding) {
                Stage::Idle(decoder) => decoder,
                Stage::Decoding => {
                    if work.waiting.len() < MAX_WAITING {
                        work.waiting.push_back(data.to_vec());
                    }
                    return;
                }
                other => {
                    work.stage = other;
                    return;
                }
            }
        };
        self.decode(&mut decoder, data);
        loop {
            let next = {
                let mut work = self.work.lock();
                match work.waiting.pop_front() {
                    Some(next) => next,
                    None => {
                        if matches!(work.stage, Stage::Decoding) {
                            work.stage = Stage::Idle(decoder);
                        }
                        return;
                    }
                }
            };
            self.decode(&mut decoder, &next);
        }
    }

    fn decode(&self, decoder: &mut Decoder, data: &[u8]) {
        if self.model == Model::Dongle && !self.follow_dongle(data) {
            return;
        }
        let input = if self.model.is_dualsense() {
            report::Input::of_dualsense(data, self.bluetooth)
        } else {
            report::Input::of_dualshock4(data, self.bluetooth)
        };
        let Some(input) = input else {
            return;
        };
        let calibration = {
            let mut state = self.state.lock();
            state.battery = input.battery;
            state.calibration
        };
        let mute = decoder.dispatch(&input, &calibration, self.model.is_dualsense());
        if mute {
            // "The driver is expected to read the button state and program
            // the device to mute/unmute audio at the hardware level."
            self.change(|state| {
                state.muted = !state.muted;
                state.changes.mute = Some(state.muted);
            });
        }
    }

    /// `dualshock4_dongle_parse_report`: whether the report is a calibrated
    /// controller's. "The dongle reports data using the main USB report (0x1)
    /// no matter whether a controller is connected with mostly zeros."
    fn follow_dongle(&self, data: &[u8]) -> bool {
        let Some(connected) = report::dongle_connected(data) else {
            return false;
        };
        let appeared = {
            let mut state = self.state.lock();
            match (state.link, connected) {
                (Link::Connected, true) => return true,
                (Link::Connected | Link::Disabled, false) => {
                    state.link = Link::Disconnected;
                    false
                }
                (Link::Disconnected, true) => {
                    state.link = Link::Calibrating;
                    true
                }
                _ => return false,
            }
        };
        if !appeared {
            self.say(format_args!("dongle: controller disconnected"));
            return false;
        }
        self.say(format_args!("dongle: controller connected"));
        self.change(|state| {
            state.lit = true;
            state.colour = player_colour(state.player);
            state.show_colour();
        });
        if let Some(pad) = self.this.upgrade() {
            narf_scheduler::spawn_in_domain(
                pad.calibrate_dongle(),
                narf_lib::id::DomainId::DRIVER_3,
            );
        }
        false
    }

    /// `dualshock4_dongle_calibration_work`.
    async fn calibrate_dongle(self: Arc<Self>) {
        let link = match self.calibrate().await {
            Ok(()) => Link::Connected,
            Err(fault) => {
                if !self.removed.load(Ordering::Acquire) {
                    self.say(format_args!("dongle: calibration failed: {fault}"));
                }
                Link::Disabled
            }
        };
        self.state.lock().link = link;
    }
}
