// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PlayStation driver against a controller in software: what it asks,
//! what it sends, and what a client of its nodes reads. What is expected is
//! what Linux `drivers/hid/hid-playstation.c` makes of the same bytes. Event
//! codes are written out from `include/uapi/linux/input-event-codes.h`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_drivers_leds::class::lookup_led_by_name;
use narf_drivers_leds::multicolor::lookup_multicolor_led;
use narf_filesystem::sysfs::{class_register, Kobject};
use narf_filesystem::FsError;
use narf_hid::quirks;
use narf_input::evdev::{bus, prop, DeviceId, EvdevEvent, EventType, InputId, Reader, ROUTER};
use narf_input::ff::FfEffect;
use narf_input::hid_device::{self, HidDevice, HidInfo, HidIoError, HidTransport, ReportType};
use narf_input::{abs, btn};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::report::{
    checksum, is_intact, Battery, Calibration, Changes, Charge, GyroOrder, Input, Scale,
    SensorClock, FEATURE_SEED, INPUT_SEED, OUTPUT_SEED,
};
use super::Model;
use narf_lib::tcb_arena::TcbArc;

type Record = (u16, u16, i32);

const EV_KEY: u16 = 1;
const EV_ABS: u16 = 3;
const SYN: Record = (0, 0, 0);
/// `EV_MSC`, `MSC_TIMESTAMP`
const fn stamp(micros: i32) -> Record {
    (4, 5, micros)
}

const PS4: u32 = 0x09cc;
const DONGLE: u32 = 0x0ba0;
const PS5: u32 = 0x0ce6;
const EDGE: u32 = 0x0df2;

// ── A controller in software ──────────────────────────────────────────

#[derive(Debug, Default)]
struct Device {
    /// Feature reports by id, as they go over the wire.
    features: Vec<Vec<u8>>,
    /// Requests of this report that fail before one succeeds.
    stalls: (u8, u32),
    asked: Vec<u8>,
    sent: Vec<Vec<u8>>,
    open: bool,
}

#[derive(Debug)]
struct Wire(IrqSafeSpinLock<Device>);

#[async_trait]
impl HidTransport for Wire {
    async fn output_report(&self, data: &[u8]) -> Result<usize, HidIoError> {
        self.0.lock().sent.push(data.to_vec());
        Ok(data.len())
    }

    async fn raw_request(
        &self,
        id: u8,
        buf: &mut [u8],
        kind: ReportType,
        set: bool,
    ) -> Result<usize, HidIoError> {
        let mut device = self.0.lock();
        if kind != ReportType::Feature || set {
            return Err(HidIoError::Unsupported);
        }
        device.asked.push(id);
        if device.stalls.0 == id && device.stalls.1 != 0 {
            device.stalls.1 -= 1;
            return Err(HidIoError::Stall);
        }
        let report = device.features.iter().find(|report| report[0] == id);
        let report = report.ok_or(HidIoError::Stall)?;
        let n = report.len().min(buf.len());
        buf[..n].copy_from_slice(&report[..n]);
        Ok(n)
    }

    fn open(&self) {
        self.0.lock().open = true;
    }

    fn close(&self) {
        self.0.lock().open = false;
    }
}

fn put(report: &mut [u8], at: usize, words: &[i16]) {
    for (place, word) in report[at..].chunks_exact_mut(2).zip(words) {
        place.copy_from_slice(&word.to_le_bytes());
    }
}

/// `report` with its checksum, if it goes over Bluetooth.
fn sealed(mut report: Vec<u8>, seed: u8, bluetooth: bool) -> Vec<u8> {
    if bluetooth {
        let at = report.len() - 4;
        let crc = checksum(seed, &report[..at]);
        report[at..].copy_from_slice(&crc.to_le_bytes());
    }
    report
}

/// 540 degrees a second is 8640 on each axis and 1 g is 8192, except on X,
/// which stands at -100 and reads 200 more at 1 g than it should.
fn calibration(id: u8, size: usize, order: GyroOrder, bluetooth: bool) -> Vec<u8> {
    let mut report = vec![0; size];
    report[0] = id;
    let gyro = match order {
        GyroOrder::ByAxis => [8640, -8640, 8640, -8640, 8640, -8640],
        GyroOrder::BySign => [8640, 8640, 8640, -8640, -8640, -8640],
    };
    put(&mut report, 7, &gyro);
    put(&mut report, 19, &[540, 540]);
    put(&mut report, 23, &[8292, -8492, 8192, -8192, 8192, -8192]);
    sealed(report, FEATURE_SEED, bluetooth)
}

/// The address `last` is the lowest byte of, as text.
fn address(last: u8) -> String {
    format!("a4:ae:11:22:33:{last:02x}")
}

impl Wire {
    fn dualsense(last: u8, bluetooth: bool) -> Self {
        let mut pairing = vec![0; 20];
        pairing[..7].copy_from_slice(&[0x09, last, 0x33, 0x22, 0x11, 0xae, 0xa4]);
        let mut firmware = vec![0; 64];
        firmware[0] = 0x20;
        firmware[24..28].copy_from_slice(&0x0000_0616u32.to_le_bytes());
        firmware[28..32].copy_from_slice(&0x0110_002au32.to_le_bytes());
        firmware[44..46].copy_from_slice(&0x0224u16.to_le_bytes());
        Self(IrqSafeSpinLock::new(Device {
            features: vec![
                sealed(pairing, FEATURE_SEED, bluetooth),
                sealed(firmware, FEATURE_SEED, bluetooth),
                calibration(0x05, 41, GyroOrder::ByAxis, bluetooth),
            ],
            ..Device::default()
        }))
    }

    fn dualshock4(last: u8, bluetooth: bool) -> Self {
        let mut firmware = vec![0; 49];
        firmware[0] = 0xa3;
        firmware[35..37].copy_from_slice(&0x0100u16.to_le_bytes());
        firmware[41..43].copy_from_slice(&0xa00bu16.to_le_bytes());
        let mut features = vec![firmware];
        if bluetooth {
            features.push(calibration(0x05, 41, GyroOrder::BySign, true));
        } else {
            let mut pairing = vec![0; 16];
            pairing[..7].copy_from_slice(&[0x12, last, 0x33, 0x22, 0x11, 0xae, 0xa4]);
            features.push(pairing);
            features.push(calibration(0x02, 37, GyroOrder::ByAxis, false));
        }
        Self(IrqSafeSpinLock::new(Device {
            features,
            ..Device::default()
        }))
    }

    fn sent(&self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.0.lock().sent)
    }
}

/// Let the driver's tasks run until `done`, for `ms` milliseconds at most.
fn run_until(mut done: impl FnMut() -> bool, ms: u64) -> bool {
    let step = || {
        narf_scheduler::poll_one_round();
        done()
    };
    narf_scheduler::responsive_spin_until(step, narf_time::Deadline::after_ms(ms))
}

fn until(done: impl FnMut() -> bool) -> bool {
    run_until(done, 2000)
}

/// Let them run where nothing is expected to happen.
fn settle() {
    let _ = run_until(|| false, 20);
}

/// A controller that is plugged in.
struct Rig {
    wire: Arc<Wire>,
    hid: Arc<HidDevice>,
    before: Vec<DeviceId>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        hid_device::unregister(&self.hid);
    }
}

impl Rig {
    fn plug(wire: Wire, product: u32, bus: u16, uniq: &str) -> Self {
        hid_device::set_probe(crate::hid_generic::probe);
        let wire = Arc::new(wire);
        let before = ROUTER.device_ids();
        let info = HidInfo {
            bus,
            vendor: 0x054c,
            product,
            version: 0x0111,
            name: String::from("Wireless Controller"),
            uniq: String::from(uniq),
            // One vendor-defined byte: the driver goes by the ids alone.
            report_descriptor: vec![
                0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02, 0xc0,
            ],
            ..HidInfo::default()
        };
        let hid = hid_device::register(info, wire.clone());
        let _ = hid.bind();
        Self { wire, hid, before }
    }

    fn usb(wire: Wire, product: u32) -> Self {
        Self::plug(wire, product, bus::USB, "")
    }

    fn nodes(&self) -> Vec<DeviceId> {
        let mut nodes = ROUTER.device_ids();
        nodes.retain(|id| !self.before.contains(id));
        nodes
    }

    /// Whether the driver has finished with the controller: it has all three
    /// nodes and got its colour.
    fn is_up(&self) -> bool {
        until(|| self.nodes().len() == 3 && !self.wire.0.lock().sent.is_empty()) && {
            settle();
            true
        }
    }

    /// Readers of the game pad, the sensors and the touch pad.
    fn clients(&self) -> Option<[Reader; 3]> {
        let nodes = self.nodes();
        let [gamepad, sensors, touchpad] = nodes.as_slice() else {
            return None;
        };
        Some([
            ROUTER.open_reader(*gamepad)?,
            ROUTER.open_reader(*sensors)?,
            ROUTER.open_reader(*touchpad)?,
        ])
    }

    /// The name of the game pad's directory in sysfs.
    fn input(&self) -> String {
        self.nodes()
            .first()
            .map(|id| format!("input{}", id.0))
            .unwrap_or_default()
    }
}

fn read(client: &Reader) -> Vec<Record> {
    core::iter::from_fn(|| client.poll_event())
        .map(|ev| (ev.type_ as u16, ev.code, ev.value))
        .collect()
}

fn supply(last: u8) -> Option<TcbArc<Kobject>> {
    let name = format!("ps-controller-battery-{}", address(last));
    let class = class_register("power_supply");
    let link = class.get_symlink(&name)?;
    // "../../devices/…"
    let mut node = narf_filesystem::sysfs::get_root();
    for part in link.trim_start_matches("../").split('/') {
        node = node.get_child(part)?;
    }
    Some(node)
}

// ── Reports ───────────────────────────────────────────────────────────

/// A DualSense's report over USB with nothing pressed or touched.
fn dualsense_idle() -> Vec<u8> {
    let mut report = vec![0; 64];
    report[0] = 0x01;
    report[1..5].fill(0x80);
    // The hat switch at rest.
    report[8] = 0x08;
    // Two fingers that are not there.
    report[33] = 0x80;
    report[37] = 0x80;
    report[53] = 0x08;
    report
}

fn dualshock4_idle() -> Vec<u8> {
    let mut report = vec![0; 64];
    report[0] = 0x01;
    report[1..5].fill(0x80);
    report[5] = 0x08;
    report[30] = 0x08;
    report[33] = 1;
    report[35] = 0x80;
    report[39] = 0x80;
    report
}

/// The same over Bluetooth, where `header` bytes go before the common part.
fn over_bluetooth(usb: &[u8], id: u8, header: usize) -> Vec<u8> {
    let mut report = vec![0; 78];
    report[0] = id;
    let n = (usb.len() - 1).min(78 - 4 - header);
    report[header..header + n].copy_from_slice(&usb[1..1 + n]);
    sealed(report, INPUT_SEED, true)
}

fn smoke_playstation_devices() -> TestResult {
    let model = |vendor, product, bus| {
        Model::of(&HidInfo {
            bus,
            vendor,
            product,
            ..HidInfo::default()
        })
    };
    for bus in [bus::USB, bus::BLUETOOTH] {
        kt_assert_eq!(model(0x054c, 0x05c4, bus), Some(Model::DualShock4));
        kt_assert_eq!(model(0x054c, PS4, bus), Some(Model::DualShock4));
        kt_assert_eq!(model(0x054c, PS5, bus), Some(Model::DualSense));
        kt_assert_eq!(model(0x054c, EDGE, bus), Some(Model::DualSenseEdge));
        // A DualShock 3, and somebody else's.
        kt_assert_eq!(model(0x054c, 0x0268, bus), None);
        kt_assert_eq!(model(0x054d, PS5, bus), None);
    }
    kt_assert_eq!(model(0x054c, DONGLE, bus::USB), Some(Model::Dongle));
    kt_assert_eq!(model(0x054c, DONGLE, bus::BLUETOOTH), None);
    kt_assert_eq!(model(0x054c, PS5, bus::VIRTUAL), None);
    TestResult::Pass
}
kernel_test_in!("drivers/input/playstation", smoke_playstation_devices);

/// `hid.ignore_special_drivers` leaves a controller to hid-generic, for which
/// the descriptor of [`Rig::plug`] has nothing.
fn smoke_playstation_ignored_as_special() -> TestResult {
    let was = quirks::ignore_special_drivers();
    quirks::set_ignore_special_drivers(true);
    let rig = Rig::usb(Wire::dualsense(0x0f, false), PS5);
    quirks::set_ignore_special_drivers(was);
    settle();
    kt_assert!(rig.wire.0.lock().asked.is_empty());
    kt_assert!(!rig.wire.0.lock().open);
    kt_assert!(rig.nodes().is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_ignored_as_special
);

fn smoke_playstation_dualsense_report() -> TestResult {
    let mut usb = dualsense_idle();
    usb[1..7].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
    usb[8..11].copy_from_slice(&[0x23, 0x45, 0x07]);
    put(&mut usb, 16, &[1, -2, 3, -4, 5, -6]);
    usb[28..32].copy_from_slice(&0x0403_0201u32.to_le_bytes());
    // At 0x456, 0x789.
    usb[33..37].copy_from_slice(&[0x05, 0x56, 0x94, 0x78]);
    usb[53] = 0x15;
    let expected = Input {
        axes: [1, 2, 3, 4, 5, 6],
        buttons: [0x23, 0x45, 0x07],
        gyro: [1, -2, 3],
        accel: [-4, 5, -6],
        clock: 0x0403_0201,
        touches: vec![[Some((0x456, 0x789)), None]],
        battery: Battery {
            percent: 55,
            charge: Charge::Charging,
        },
    };
    kt_assert_eq!(Input::of_dualsense(&usb, false), Some(expected.clone()));
    let bt = over_bluetooth(&usb, 0x31, 2);
    kt_assert_eq!(Input::of_dualsense(&bt, true), Some(expected));

    // The other transport's report, one that is cut short, another report,
    // and one that was garbled on the air.
    kt_assert!(Input::of_dualsense(&usb, true).is_none());
    kt_assert!(Input::of_dualsense(&bt, false).is_none());
    kt_assert!(Input::of_dualsense(&usb[..63], false).is_none());
    kt_assert!(Input::of_dualsense(&[], false).is_none());
    kt_assert!(Input::of_dualsense(&[0x01; 10], true).is_none());
    usb[0] = 0x02;
    kt_assert!(Input::of_dualsense(&usb, false).is_none());
    let mut garbled = bt;
    garbled[20] ^= 0x10;
    kt_assert!(Input::of_dualsense(&garbled, true).is_none());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_dualsense_report
);

fn smoke_playstation_dualshock4_report() -> TestResult {
    let mut usb = dualshock4_idle();
    usb[1..5].copy_from_slice(&[1, 2, 3, 4]);
    usb[5..8].copy_from_slice(&[0x23, 0x45, 0x03]);
    usb[8..10].copy_from_slice(&[5, 6]);
    usb[10..12].copy_from_slice(&0x0201u16.to_le_bytes());
    put(&mut usb, 13, &[1, -2, 3, -4, 5, -6]);
    usb[30] = 0x03;
    // Two readings of the touch pad: a finger comes, and a second one.
    usb[33] = 2;
    usb[34..43].copy_from_slice(&[7, 0x01, 0x10, 0x00, 0x02, 0x80, 0, 0, 0]);
    usb[43..52].copy_from_slice(&[8, 0x01, 0x11, 0x00, 0x02, 0x02, 0xff, 0x17, 0x03]);
    let expected = Input {
        axes: [1, 2, 3, 4, 5, 6],
        buttons: [0x23, 0x45, 0x03],
        gyro: [1, -2, 3],
        accel: [-4, 5, -6],
        clock: 0x0201,
        touches: vec![
            [Some((0x10, 0x20)), None],
            [Some((0x11, 0x20)), Some((0x7ff, 0x31))],
        ],
        battery: Battery {
            percent: 35,
            charge: Charge::Discharging,
        },
    };
    kt_assert_eq!(Input::of_dualshock4(&usb, false), Some(expected.clone()));
    let bt = over_bluetooth(&usb, 0x11, 3);
    kt_assert_eq!(Input::of_dualshock4(&bt, true), Some(expected));

    // Three readings fit over USB, four over Bluetooth.
    usb[33] = 3;
    kt_assert!(Input::of_dualshock4(&usb, false).is_some_and(|input| input.touches.len() == 3));
    usb[33] = 4;
    kt_assert!(Input::of_dualshock4(&usb, false).is_none());
    let bt = over_bluetooth(&usb, 0x11, 3);
    kt_assert!(Input::of_dualshock4(&bt, true).is_some_and(|input| input.touches.len() == 4));
    usb[33] = 5;
    let bt = over_bluetooth(&usb, 0x11, 3);
    kt_assert!(Input::of_dualshock4(&bt, true).is_none());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_dualshock4_report
);

fn smoke_playstation_calibration() -> TestResult {
    let by_axis = calibration(0x05, 41, GyroOrder::ByAxis, false);
    let one = Calibration::parse(&by_axis, GyroOrder::ByAxis);
    let by_sign = calibration(0x05, 41, GyroOrder::BySign, false);
    kt_assert_eq!(Calibration::parse(&by_sign, GyroOrder::BySign), one);
    // 540 degrees a second, at 1024 for one.
    kt_assert_eq!(one.gyro[0].apply(8640), 540 * 1024);
    kt_assert_eq!(one.gyro[2].apply(-16), -1024);
    // 1 g up, down and none, at 8192 for one, through X's error.
    kt_assert_eq!(one.accel[0].bias, -100);
    kt_assert_eq!(one.accel[0].apply(8292), 8192);
    kt_assert_eq!(one.accel[0].apply(-8492), -8192);
    kt_assert_eq!(one.accel[0].apply(-100), 0);
    kt_assert_eq!(one.accel[1].apply(1234), 1234);

    // A clone that has nothing to say: the whole range, as it is.
    let none = Calibration::parse(&[0; 41], GyroOrder::ByAxis);
    kt_assert_eq!(none, Calibration::NONE);
    kt_assert_eq!(none.gyro[1].apply(32767), 2048 * 1024);
    kt_assert_eq!(none.accel[1].apply(-32767), -4 * 8192);
    // One axis of it alone.
    let mut partly = by_axis;
    put(&mut partly, 27, &[50, 50]);
    let partly = Calibration::parse(&partly, GyroOrder::ByAxis);
    kt_assert_eq!(partly.accel[1], Calibration::NONE.accel[1]);
    kt_assert_eq!(partly.accel[2], one.accel[2]);

    // `mult_frac` keeps the remainder, towards zero, and what would not fit
    // is the end of the range.
    let third = Scale {
        bias: 0,
        numer: 10,
        denom: 3,
    };
    kt_assert_eq!(third.apply(4), 13);
    kt_assert_eq!(third.apply(-4), -13);
    let wild = Scale {
        bias: 0,
        numer: i32::MAX,
        denom: 1,
    };
    kt_assert_eq!(wild.apply(-3), i32::MIN);
    TestResult::Pass
}
kernel_test_in!("drivers/input/playstation", smoke_playstation_calibration);

fn smoke_playstation_sensor_clock() -> TestResult {
    let mut clock = SensorClock::default();
    kt_assert_eq!(clock.advance(3_000, 1, 32), 1_000);
    kt_assert_eq!(clock.advance(3_000, 1, 32), 1_000);
    // 5/3 are 2, 4/3 are 1.
    kt_assert_eq!(clock.advance(3_005, 1, 32), 1_002);
    kt_assert_eq!(clock.advance(3_009, 1, 32), 1_003);
    let mut clock = SensorClock::default();
    let _ = clock.advance(u32::MAX - 2, 1, 32);
    let late = clock.advance(u32::MAX, 1, 32);
    // Past the end: 3000 more.
    kt_assert_eq!(clock.advance(2_999, 1, 32), late + 1_000);
    let mut clock = SensorClock::default();
    kt_assert_eq!(clock.advance(0xfff0, 16, 16), 0xfff0 * 16 / 3);
    kt_assert_eq!(clock.advance(0x0020, 16, 16), 0xfff0 * 16 / 3 + 256);
    TestResult::Pass
}
kernel_test_in!("drivers/input/playstation", smoke_playstation_sensor_clock);

fn smoke_playstation_battery() -> TestResult {
    let dualsense = |status| {
        let mut report = dualsense_idle();
        report[53] = status;
        Input::of_dualsense(&report, false).map(|i| (i.battery.percent, i.battery.charge))
    };
    for (status, expected) in [
        (0x00, (5, Charge::Discharging)),
        (0x09, (95, Charge::Discharging)),
        (0x0a, (100, Charge::Discharging)),
        (0x0f, (100, Charge::Discharging)),
        (0x14, (45, Charge::Charging)),
        (0x25, (100, Charge::Full)),
        (0xa5, (0, Charge::NotCharging)),
        (0xb5, (0, Charge::NotCharging)),
        (0xf5, (0, Charge::Unknown)),
        (0x35, (0, Charge::Unknown)),
    ] {
        kt_assert_eq!(dualsense(status), Some(expected));
    }
    let dualshock4 = |status| {
        let mut report = dualshock4_idle();
        report[30] = status;
        Input::of_dualshock4(&report, false).map(|i| (i.battery.percent, i.battery.charge))
    };
    for (status, expected) in [
        (0x00, (5, Charge::Discharging)),
        (0x0a, (100, Charge::Discharging)),
        (0x0b, (100, Charge::Discharging)),
        (0x19, (95, Charge::Charging)),
        (0x1a, (100, Charge::Charging)),
        (0x1b, (100, Charge::Full)),
        (0x1e, (0, Charge::Unknown)),
        (0x1f, (0, Charge::Unknown)),
    ] {
        kt_assert_eq!(dualshock4(status), Some(expected));
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/playstation", smoke_playstation_battery);

fn smoke_playstation_dualsense_output() -> TestResult {
    let all = Changes {
        rumble: Some((0x11, 0x22)),
        colour: Some([1, 2, 3]),
        players: Some(0x15),
        mute: Some(true),
        light_out: true,
        ..Changes::default()
    };
    let usb = all.for_dualsense(false, 5, true);
    kt_assert_eq!(usb.len(), 63);
    kt_assert_eq!(
        usb[..11],
        [0x02, 0x02, 0x17, 0x22, 0x11, 0, 0, 0, 0, 1, 0x10]
    );
    kt_assert!(usb[11..39].iter().all(|byte| *byte == 0));
    kt_assert_eq!(usb[39..48], [0x06, 0, 0, 0x02, 0, 0x15, 1, 2, 3]);
    kt_assert!(usb[48..].iter().all(|byte| *byte == 0));

    let bt = all.for_dualsense(true, 5, true);
    kt_assert_eq!(bt.len(), 78);
    kt_assert_eq!(bt[..3], [0x31, 0x50, 0x10]);
    kt_assert_eq!(bt[3..50], usb[1..48]);
    kt_assert!(is_intact(OUTPUT_SEED, &bt));
    // zlib.crc32(b"\xa2\x31\x50\x10" + bytes(71))
    let nothing = Changes::default().for_dualsense(true, 5, true);
    kt_assert_eq!(nothing[74..], CRC_DUALSENSE.to_le_bytes());

    // Firmware before 2.21 vibrates the old way; the microphone on again.
    let old = Changes {
        rumble: Some((1, 2)),
        mute: Some(false),
        ..Changes::default()
    };
    let old = old.for_dualsense(false, 0, false);
    kt_assert_eq!(old[..5], [0x02, 0x03, 0x03, 2, 1]);
    kt_assert_eq!((old[9], old[10], old[39]), (0, 0, 0));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_dualsense_output
);

const CRC_DUALSENSE: u32 = 0x74ab_21f9;
const CRC_DUALSHOCK4: u32 = 0x1d61_684b;

fn smoke_playstation_dualshock4_output() -> TestResult {
    let all = Changes {
        rumble: Some((0x11, 0x22)),
        colour: Some([1, 2, 3]),
        blink: Some((50, 60)),
        interval: Some(4),
        ..Changes::default()
    };
    let usb = all.for_dualshock4(false);
    kt_assert_eq!(usb.len(), 32);
    kt_assert_eq!(usb[..11], [0x05, 0x07, 0, 0, 0x22, 0x11, 1, 2, 3, 50, 60]);
    kt_assert!(usb[11..].iter().all(|byte| *byte == 0));
    let bt = all.for_dualshock4(true);
    kt_assert_eq!(bt.len(), 78);
    kt_assert_eq!(bt[..3], [0x11, 0xc4, 0]);
    kt_assert_eq!(bt[3..13], usb[1..11]);
    kt_assert!(is_intact(OUTPUT_SEED, &bt));
    // zlib.crc32(b"\xa2\x11\xc4\0\3\0\0\x22\x11\0\0\x40\0\0" + bytes(61))
    let start = Changes {
        rumble: Some((0x11, 0x22)),
        colour: Some([0, 0, 0x40]),
        interval: Some(4),
        ..Changes::default()
    };
    kt_assert_eq!(
        start.for_dualshock4(true)[74..],
        CRC_DUALSHOCK4.to_le_bytes()
    );
    // Without a new interval the device keeps its own.
    kt_assert_eq!(Changes::default().for_dualshock4(true)[1], 0xc0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_dualshock4_output
);

// ── The driver ────────────────────────────────────────────────────────

fn smoke_playstation_dualsense_nodes() -> TestResult {
    let rig = Rig::usb(Wire::dualsense(0x01, false), PS5);
    kt_assert!(rig.is_up());
    kt_assert!(rig.wire.0.lock().open);
    kt_assert_eq!(rig.wire.0.lock().asked, [0x09, 0x20, 0x05]);
    let Some(clients) = rig.clients() else {
        return TestResult::Fail("three nodes");
    };
    let names = [
        "Wireless Controller",
        "Wireless Controller Motion Sensors",
        "Wireless Controller Touchpad",
    ];
    for (client, name) in clients.iter().zip(names) {
        let caps = &client.node().caps;
        kt_assert_eq!(caps.name, name);
        kt_assert_eq!(caps.uniq, address(0x01));
        // The version says whose mapping it is.
        kt_assert_eq!(caps.id, InputId::new(bus::USB, 0x054c, PS5 as u16, 0x8111));
    }
    let [gamepad, sensors, touchpad] = &clients;
    let caps = &gamepad.node().caps;
    for code in [0x130, 0x131, 0x133, 0x134, 0x136, 0x139, 0x13a, 0x13e] {
        kt_assert!(caps.keybit.get(code));
    }
    kt_assert!(!caps.keybit.get(0x110) && !caps.keybit.get(0x132));
    kt_assert!(caps.ffbit.get(0x50));
    // Sticks rest in the middle, triggers at the end.
    kt_assert_eq!(gamepad.node().abs_value(abs::ABS_RY), 128);
    kt_assert_eq!(gamepad.node().abs_value(abs::ABS_RZ), 0);
    let caps = &sensors.node().caps;
    kt_assert!(caps.has_prop(prop::ACCELEROMETER));
    for (code, max, res) in [
        (abs::ABS_Z, 4 * 8192, 8192),
        (abs::ABS_RX, 2048 * 1024, 1024),
    ] {
        let range = caps.abs_info(code).unwrap_or_default();
        kt_assert_eq!(
            (range.min, range.max, range.fuzz, range.res),
            (-max, max, 16, res)
        );
    }
    let caps = &touchpad.node().caps;
    kt_assert!(caps.has_prop(prop::BUTTONPAD) && caps.has_prop(prop::POINTER));
    kt_assert!(caps.keybit.get(btn::BTN_LEFT) && caps.keybit.get(btn::BTN_TOOL_DOUBLETAP));
    let range = |code| caps.abs_info(code).map(|info| (info.min, info.max));
    kt_assert_eq!(range(abs::ABS_MT_POSITION_X), Some((0, 1919)));
    kt_assert_eq!(range(abs::ABS_MT_POSITION_Y), Some((0, 1079)));
    kt_assert_eq!(range(abs::ABS_Y), Some((0, 1079)));
    kt_assert_eq!(range(abs::ABS_MT_SLOT), Some((0, 1)));

    // Everything goes with the controller.
    let input = rig.input();
    let wire = rig.wire.clone();
    kt_assert!(supply(0x01).is_some());
    kt_assert!(lookup_led_by_name(&format!("{input}:white:player-5")).is_some());
    drop(rig);
    kt_assert!(clients
        .iter()
        .all(|c| ROUTER.open_reader(c.node().id).is_none()));
    kt_assert!(supply(0x01).is_none());
    kt_assert!(lookup_led_by_name(&format!("{input}:white:player-5")).is_none());
    kt_assert!(lookup_led_by_name(&format!("{input}:rgb:indicator")).is_none());
    kt_assert!(!wire.0.lock().open);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_dualsense_nodes
);

fn smoke_playstation_dualsense_events() -> TestResult {
    let rig = Rig::usb(Wire::dualsense(0x02, false), PS5);
    kt_assert!(rig.is_up());
    let Some([gamepad, sensors, touchpad]) = rig.clients() else {
        return TestResult::Fail("three nodes");
    };
    let mut report = dualsense_idle();
    report[28..32].copy_from_slice(&3000u32.to_le_bytes());
    // X's error, so that it lies still.
    put(&mut report, 22, &[-100]);
    rig.hid.report_in(&report);
    kt_assert!(read(&gamepad).is_empty());
    kt_assert_eq!(read(&sensors), [stamp(1000), SYN]);
    kt_assert!(read(&touchpad).is_empty());

    // The left stick, the hat down and left, Cross and Options, R2 half way.
    report[1] = 0;
    report[6] = 0x7f;
    report[8] = 0x20 | 5;
    report[9] = 0x20 | 0x08;
    report[28..32].copy_from_slice(&15_000u32.to_le_bytes());
    // 10 degrees a second about Y, and 1 g along Z.
    put(&mut report, 16, &[0, 160, 0, -100, 0, 8192]);
    // The first finger, and a click.
    report[33..37].copy_from_slice(&[0x07, 0x64, 0x80, 0x0c]);
    report[10] = 0x02;
    rig.hid.report_in(&report);
    kt_assert_eq!(
        read(&gamepad),
        [
            (EV_ABS, 0x00, 0),
            (EV_ABS, 0x05, 0x7f),
            (EV_ABS, 0x10, -1),
            (EV_ABS, 0x11, 1),
            // BTN_SOUTH, BTN_TR2, BTN_START
            (EV_KEY, 0x130, 1),
            (EV_KEY, 0x139, 1),
            (EV_KEY, 0x13b, 1),
            SYN,
        ]
    );
    kt_assert_eq!(
        read(&sensors),
        [
            (EV_ABS, 0x04, 10 * 1024),
            (EV_ABS, 0x02, 8192),
            stamp(5000),
            SYN,
        ]
    );
    let events = read(&touchpad);
    for expected in [
        (EV_ABS, 0x39, 0),
        (EV_ABS, 0x35, 100),
        (EV_ABS, 0x36, 200),
        (EV_ABS, 0x00, 100),
        (EV_ABS, 0x01, 200),
        (EV_KEY, btn::BTN_TOUCH, 1),
        (EV_KEY, btn::BTN_TOOL_FINGER, 1),
        (EV_KEY, btn::BTN_LEFT, 1),
    ] {
        kt_assert!(events.contains(&expected));
    }
    kt_assert_eq!(events.last(), Some(&SYN));

    // The finger lifts, the hat is centred by any value past the last.
    let mut report = dualsense_idle();
    report[8] = 0x0f;
    rig.hid.report_in(&report);
    let events = read(&gamepad);
    kt_assert!(events.contains(&(EV_ABS, 0x10, 0)) && events.contains(&(EV_ABS, 0x11, 0)));
    let events = read(&touchpad);
    for expected in [
        (EV_ABS, 0x39, -1),
        (EV_KEY, btn::BTN_TOUCH, 0),
        (EV_KEY, btn::BTN_LEFT, 0),
    ] {
        kt_assert!(events.contains(&expected));
    }
    // The next one is another finger.
    report[33] = 0x08;
    rig.hid.report_in(&report);
    kt_assert!(read(&touchpad).contains(&(EV_ABS, 0x39, 1)));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_dualsense_events
);

fn smoke_playstation_dualsense_output_flow() -> TestResult {
    let rig = Rig::usb(Wire::dualsense(0x03, false), PS5);
    kt_assert!(rig.is_up());
    let Some([gamepad, ..]) = rig.clients() else {
        return TestResult::Fail("three nodes");
    };
    let sent = rig.wire.sent();
    // First the light is taken over from the firmware.
    kt_assert!(sent
        .first()
        .is_some_and(|r| r[39] == 0x02 && r[42] == 0x02 && r[2] == 0));
    // Then dark blue, and the player's LEDs.
    let last = sent.last().cloned().unwrap_or_default();
    kt_assert!(last.len() == 63 && last[2] & 0x14 == 0x14);
    kt_assert_eq!(last[45..48], [0, 0, 128]);
    let input = rig.input();
    let lit: Vec<u32> = (1..=5)
        .filter_map(|at| lookup_led_by_name(&format!("{input}:white:player-{at}")))
        .map(|led| led.brightness())
        .collect();
    let bits = lit.iter().zip(0..).fold(0, |all, (on, at)| all | on << at);
    kt_assert_eq!(bits, u32::from(last[44]));
    kt_assert!([4, 10, 21, 27, 31].contains(&bits));

    // The microphone's button turns it off when it goes down, and on again
    // when it goes down again.
    let mut report = dualsense_idle();
    for (down, muted) in [
        (true, Some(1)),
        (true, None),
        (false, None),
        (true, Some(0)),
    ] {
        report[10] = if down { 0x04 } else { 0 };
        rig.hid.report_in(&report);
        settle();
        let sent = rig.wire.sent();
        match muted {
            Some(muted) => {
                let mute = sent.first().cloned().unwrap_or_default();
                kt_assert!(mute.len() == 63 && mute[2] == 0x03);
                kt_assert_eq!((mute[9], mute[10]), (muted, muted << 4));
            }
            None => kt_assert!(sent.is_empty()),
        }
    }

    // An effect that a client plays, and its end.
    let Some(ff) = gamepad.node().ff() else {
        return TestResult::Fail("the game pad rumbles");
    };
    let mut effect = FfEffect::rumble(0xffff, 0x4000, 0, 0);
    effect.set_id(-1);
    let id = match narf_scheduler::block_on_spin(ff.upload(effect, 1)) {
        Ok(id) => id as u16,
        Err(_) => return TestResult::Fail("the effect was refused"),
    };
    for (value, left, right) in [(1, 0xff, 0x40), (0, 0, 0)] {
        gamepad.node().dispatch(EvdevEvent {
            time: 0,
            type_: EventType::Ff,
            code: id,
            value,
        });
        settle();
        let sent = rig.wire.sent();
        let rumble = sent.last().cloned().unwrap_or_default();
        // The new way: this firmware is 2.36.
        kt_assert!(rumble.len() == 63 && rumble[1] == 0x02 && rumble[39] == 0x04);
        kt_assert_eq!((rumble[4], rumble[3]), (left, right));
    }

    // The lightbar as one LED of three colours.
    let Some(bar) = lookup_multicolor_led(&format!("{input}:rgb:indicator")) else {
        return TestResult::Fail("the lightbar has an LED");
    };
    kt_assert_eq!(bar.multi_index(), "red green blue");
    kt_assert_eq!(bar.multi_intensity(), "0 0 0");
    kt_assert!(bar.set_intensity(&[255, 128, 0]).is_ok());
    settle();
    let sent = rig.wire.sent().pop().unwrap_or_default();
    kt_assert!(sent.len() == 63 && sent[2] == 0x04);
    kt_assert_eq!(sent[45..48], [255, 128, 0]);
    // One white LED, which leaves the others.
    if let Some(led) = lookup_led_by_name(&format!("{input}:white:player-1")) {
        led.set_brightness(1);
        kt_assert_eq!(led.brightness(), 1);
    }
    settle();
    let sent = rig.wire.sent().pop().unwrap_or_default();
    kt_assert!(sent.len() == 63 && sent[2] == 0x10);
    kt_assert_eq!(u32::from(sent[44]), bits | 1);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_dualsense_output_flow
);

fn smoke_playstation_sysfs() -> TestResult {
    let rig = Rig::usb(Wire::dualsense(0x04, false), EDGE);
    kt_assert!(rig.is_up());
    let Some(battery) = supply(0x04) else {
        return TestResult::Fail("the battery is a power supply");
    };
    let show = |attr: &str| battery.attr_show(attr).unwrap_or_default();
    kt_assert_eq!(show("type"), "Battery\n");
    kt_assert_eq!(show("scope"), "Device\n");
    kt_assert_eq!(show("present"), "1\n");
    // Before the first report.
    kt_assert_eq!(show("status"), "Unknown\n");
    kt_assert_eq!(show("capacity"), "100\n");
    let mut report = dualsense_idle();
    report[53] = 0x16;
    rig.hid.report_in(&report);
    kt_assert_eq!(show("status"), "Charging\n");
    kt_assert_eq!(show("capacity"), "65\n");
    let env = show("uevent");
    for line in [
        "POWER_SUPPLY_NAME=ps-controller-battery-a4:ae:11:22:33:04\n",
        "POWER_SUPPLY_TYPE=Battery\n",
        "POWER_SUPPLY_STATUS=Charging\n",
        "POWER_SUPPLY_CAPACITY=65\n",
        "POWER_SUPPLY_SCOPE=Device\n",
    ] {
        kt_assert!(env.contains(line));
    }
    if let Some(kobj) = narf_filesystem::hidraw::kobject_of(&rig.hid) {
        let show = |attr: &str| kobj.attr_show(attr).unwrap_or_default();
        kt_assert_eq!(show("hardware_version"), "0x00000616\n");
        kt_assert_eq!(show("firmware_version"), "0x0110002a\n");
    }
    // A file that is still open outlives the controller, but has nothing to
    // read any more (`kernfs_get_active`).
    drop(rig);
    kt_assert_eq!(battery.attr_show_result("status"), Err(FsError::NoDevice));
    TestResult::Pass
}
kernel_test_in!("drivers/input/playstation", smoke_playstation_sysfs);

fn smoke_playstation_dualshock4_bluetooth() -> TestResult {
    let wire = Wire::dualshock4(0x05, true);
    let rig = Rig::plug(wire, PS4, bus::BLUETOOTH, &address(0x05));
    kt_assert!(rig.is_up());
    // The address is from Bluetooth, and nothing is reset.
    kt_assert_eq!(rig.wire.0.lock().asked, [0xa3, 0x05]);
    let sent = rig.wire.sent();
    let last = sent.last().cloned().unwrap_or_default();
    kt_assert!(last.len() == 78 && is_intact(OUTPUT_SEED, &last));
    kt_assert!(sent.iter().any(|report| report[1] == 0xc4));
    // The colour of whichever player this is.
    let colour = [last[8], last[9], last[10]];
    kt_assert!(last[3] == 0x02 && colour != [0; 3]);

    let Some([gamepad, sensors, touchpad]) = rig.clients() else {
        return TestResult::Fail("three nodes");
    };
    let range = touchpad.node().caps.abs_info(abs::ABS_MT_POSITION_Y);
    kt_assert_eq!(range.unwrap_or_default().max, 941);
    let mut report = dualshock4_idle();
    // Triangle, 540 degrees a second about Z, and X at rest.
    report[5] = 0x88;
    put(&mut report, 13, &[0, 0, 8640, -100, 0, 0]);
    report[10..12].copy_from_slice(&750u16.to_le_bytes());
    // A finger comes in the first of two readings and moves in the second.
    report[33] = 2;
    report[34..38].copy_from_slice(&[0, 0x03, 0x10, 0x00]);
    report[43..52].copy_from_slice(&[1, 0x03, 0x20, 0x00, 0x01, 0x80, 0, 0, 0]);
    rig.hid.report_in(&over_bluetooth(&report, 0x11, 3));
    kt_assert_eq!(read(&gamepad), [(EV_KEY, 0x133, 1), SYN]);
    kt_assert_eq!(
        read(&sensors),
        [(EV_ABS, 0x05, 540 * 1024), stamp(4000), SYN]
    );
    let events = read(&touchpad);
    kt_assert_eq!(events.iter().filter(|event| **event == SYN).count(), 2);
    kt_assert!(events.contains(&(EV_ABS, 0x35, 0x10)));
    kt_assert!(events.contains(&(EV_ABS, 0x35, 0x20)));
    // The short report that a controller sends until it was asked for the
    // calibration, and a garbled one.
    rig.hid.report_in(&[0x01; 10]);
    let mut garbled = over_bluetooth(&dualshock4_idle(), 0x11, 3);
    garbled[9] ^= 1;
    rig.hid.report_in(&garbled);
    kt_assert!(read(&gamepad).is_empty());

    // The LEDs: a channel each, and one that turns them off and blinks.
    let input = rig.input();
    let led = |name: &str| lookup_led_by_name(&format!("{input}:{name}"));
    let (Some(red), Some(green), Some(global)) = (led("red"), led("green"), led("global")) else {
        return TestResult::Fail("a DualShock 4 has four LEDs");
    };
    kt_assert_eq!((red.max_brightness(), global.max_brightness()), (255, 1));
    kt_assert_eq!(red.brightness(), u32::from(colour[0]));
    kt_assert_eq!(global.brightness(), 1);
    red.set_brightness(200);
    settle();
    let sent = rig.wire.sent().pop().unwrap_or_default();
    kt_assert_eq!(sent[8..11], [200, colour[1], colour[2]]);
    global.set_brightness(0);
    settle();
    let sent = rig.wire.sent().pop().unwrap_or_default();
    kt_assert_eq!(sent[8..11], [0, 0, 0]);
    kt_assert_eq!((red.brightness(), global.brightness()), (200, 0));
    kt_assert!(!green.blink_set(100, 100));
    for (on, off, expected) in [(0, 0, (50, 50)), (250, 10_000, (25, 255))] {
        kt_assert!(global.blink_set(on, off));
        settle();
        let sent = rig.wire.sent().pop().unwrap_or_default();
        kt_assert_eq!(
            (sent[3], sent[11], sent[12]),
            (0x04, expected.0, expected.1)
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_dualshock4_bluetooth
);

fn smoke_playstation_same_controller_twice() -> TestResult {
    // Two of them are two players.
    let first = Rig::usb(Wire::dualsense(0x06, false), PS5);
    kt_assert!(first.is_up());
    let other = Rig::usb(Wire::dualshock4(0x07, false), PS4);
    kt_assert!(other.is_up());
    // The first one again, by radio.
    let wire = Wire::dualsense(0x06, true);
    let again = Rig::plug(wire, PS5, bus::BLUETOOTH, &address(0x06));
    kt_assert!(until(|| again.wire.0.lock().asked.len() == 2));
    kt_assert!(until(|| !again.wire.0.lock().open));
    kt_assert!(again.nodes().is_empty());
    kt_assert!(supply(0x06).is_some());
    // Refused, it took nothing from the one that is there.
    drop(again);
    kt_assert!(supply(0x06).is_some());
    kt_assert_eq!(first.nodes().len(), 6);
    // Without the cable it is welcome.
    drop(first);
    kt_assert!(supply(0x06).is_none());
    let wire = Wire::dualsense(0x06, true);
    let again = Rig::plug(wire, PS5, bus::BLUETOOTH, &address(0x06));
    kt_assert!(again.is_up());
    kt_assert!(supply(0x06).is_some());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_same_controller_twice
);

fn smoke_playstation_refused() -> TestResult {
    let garbled = |wire: &Wire, id: u8| {
        for report in &mut wire.0.lock().features {
            if report[0] == id {
                report[3] ^= 1;
            }
        }
    };
    // A checksum that is wrong, a report that is short, and none at all.
    let wire = Wire::dualsense(0x08, true);
    garbled(&wire, 0x05);
    let checksum = Rig::plug(wire, PS5, bus::BLUETOOTH, &address(0x08));
    let wire = Wire::dualsense(0x09, false);
    wire.0.lock().features[1].truncate(60);
    let short = Rig::usb(wire, PS5);
    let none = Rig::usb(Wire(IrqSafeSpinLock::new(Device::default())), PS4);
    // Bluetooth that does not name the controller.
    let anonymous = Rig::plug(Wire::dualshock4(0x0a, true), PS4, bus::BLUETOOTH, "a4:ae");
    for rig in [&checksum, &short, &none, &anonymous] {
        kt_assert!(until(|| !rig.wire.0.lock().open));
    }
    kt_assert!(checksum.nodes().is_empty());
    kt_assert!(supply(0x08).is_none());
    // Its reports go nowhere, and its address is free again.
    checksum
        .hid
        .report_in(&over_bluetooth(&dualsense_idle(), 0x31, 2));
    drop(checksum);
    let rig = Rig::usb(Wire::dualsense(0x08, false), PS5);
    kt_assert!(rig.is_up());

    // A DualShock 4 on a cable gets three tries for its calibration.
    let wire = Wire::dualshock4(0x0b, false);
    wire.0.lock().stalls = (0x02, 2);
    let patient = Rig::usb(wire, PS4);
    kt_assert!(patient.is_up());
    kt_assert_eq!(patient.wire.0.lock().asked, [0x12, 0xa3, 0x02, 0x02, 0x02]);
    let wire = Wire::dualshock4(0x0c, false);
    wire.0.lock().stalls = (0x02, 3);
    let broken = Rig::usb(wire, PS4);
    kt_assert!(until(|| !broken.wire.0.lock().open));
    kt_assert!(broken.nodes().is_empty());
    TestResult::Pass
}
kernel_test_in!("drivers/input/playstation", smoke_playstation_refused);

fn smoke_playstation_dongle() -> TestResult {
    let rig = Rig::usb(Wire::dualshock4(0x0d, false), DONGLE);
    kt_assert!(rig.is_up());
    let Some([gamepad, ..]) = rig.clients() else {
        return TestResult::Fail("three nodes");
    };
    rig.wire.0.lock().asked.clear();
    // Nobody there, with a button that is not one.
    let mut away = dualshock4_idle();
    away[31] = 0x04;
    away[5] = 0x28;
    rig.hid.report_in(&away);
    kt_assert!(read(&gamepad).is_empty());
    let _ = rig.wire.sent();

    // A controller comes: it is asked for its calibration before a report
    // of it counts, and gets its colour.
    let mut there = dualshock4_idle();
    there[5] = 0x28;
    rig.hid.report_in(&there);
    kt_assert!(read(&gamepad).is_empty());
    settle();
    kt_assert_eq!(rig.wire.0.lock().asked, [0x02]);
    kt_assert!(rig.wire.sent().iter().any(|report| report[1] & 0x02 != 0));
    rig.hid.report_in(&there);
    kt_assert_eq!(read(&gamepad), [(EV_KEY, 0x130, 1), SYN]);

    // It goes, and one comes that does not calibrate: silence, until the
    // next one.
    rig.hid.report_in(&away);
    rig.wire.0.lock().stalls = (0x02, 3);
    rig.hid.report_in(&there);
    settle();
    let idle = dualshock4_idle();
    rig.hid.report_in(&idle);
    kt_assert!(read(&gamepad).is_empty());
    rig.hid.report_in(&away);
    rig.hid.report_in(&there);
    settle();
    rig.hid.report_in(&idle);
    kt_assert_eq!(read(&gamepad), [(EV_KEY, 0x130, 0), SYN]);
    TestResult::Pass
}
kernel_test_in!("drivers/input/playstation", smoke_playstation_dongle);

fn smoke_playstation_unplugged_while_starting() -> TestResult {
    // Gone before the driver's task has had a turn, and in the middle.
    let wire = {
        let rig = Rig::usb(Wire::dualsense(0x0e, false), PS5);
        rig.wire.clone()
    };
    settle();
    kt_assert!(wire.0.lock().sent.is_empty());
    kt_assert!(supply(0x0e).is_none());
    let before = ROUTER.device_ids().len();
    let rig = Rig::usb(Wire::dualsense(0x0e, false), PS5);
    let _ = until(|| !rig.wire.0.lock().asked.is_empty());
    drop(rig);
    settle();
    kt_assert!(supply(0x0e).is_none());
    kt_assert_eq!(ROUTER.device_ids().len(), before);
    // And its address is not taken.
    let rig = Rig::usb(Wire::dualsense(0x0e, false), PS5);
    kt_assert!(rig.is_up());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/playstation",
    smoke_playstation_unplugged_while_starting
);
