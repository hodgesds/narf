// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/uinput` and the devices it makes, from both ends: the process that
//! implements a device and the client that opened its `eventN`. Request
//! numbers and layouts are written out from `include/uapi/linux/uinput.h`.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use narf_input::evdev::{bus, key, led, prop, DeviceId, InputId, ROUTER};
use narf_input::ff::code::{FF_GAIN, FF_PERIODIC, FF_RUMBLE, FF_SINE, FF_SQUARE, FF_TRIANGLE};
use narf_input::ff::{Envelope, FfEffect, Memless, RumbleSink};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::evdev_ioctl as evdev;
use super::evdev_tests::{check, packed, records, run, Memory, Record, ARG};
use super::uinput::{self as uapi, UinputControlFile, USER_DEV_SIZE};
use super::{DeviceKind, InputEventFile, LINUX_INPUT_EVENT_SIZE};
use crate::{wait_sync, FileOps, FsError, FsFuture, POLL_IN, POLL_OUT};

const EV_KEY: u16 = 1;
const EV_ABS: u16 = 3;
const EV_LED: u16 = 0x11;
const EV_FF: u16 = 0x15;
const EV_UINPUT: u16 = 0x0101;

/// Where a second structure goes in the caller's memory.
const OTHER: u64 = 512;

/// The process behind a device.
struct Daemon {
    file: UinputControlFile,
    memory: Memory,
}

impl Daemon {
    fn new() -> Self {
        Self {
            file: UinputControlFile::new(),
            memory: Memory::new(),
        }
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Result<u64, FsError> {
        wait_sync(self.file.ioctl_user_scoped(cmd, arg, &self.memory))
    }

    fn set_up(&self, name: &[u8], ff_effects_max: u32) -> Result<u64, FsError> {
        let mut setup = [0u8; 92];
        setup[0..2].copy_from_slice(&bus::VIRTUAL.to_ne_bytes());
        setup[2..4].copy_from_slice(&0x1234u16.to_ne_bytes());
        setup[4..6].copy_from_slice(&0x5678u16.to_ne_bytes());
        setup[6..8].copy_from_slice(&1u16.to_ne_bytes());
        setup[8..8 + name.len()].copy_from_slice(name);
        setup[88..92].copy_from_slice(&ff_effects_max.to_ne_bytes());
        self.memory.put(ARG, &setup);
        self.ioctl(uapi::UI_DEV_SETUP, ARG)
    }

    /// `UI_DEV_CREATE`, and the client's end of the new device.
    fn create(&self) -> Result<(DeviceId, Client), &'static str> {
        let before = ROUTER.device_ids();
        check(self.ioctl(uapi::UI_DEV_CREATE, 0) == Ok(0), "UI_DEV_CREATE")?;
        let id = ROUTER
            .device_ids()
            .into_iter()
            .find(|id| !before.contains(id))
            .ok_or("no device registered")?;
        let file = InputEventFile::open(id, DeviceKind::Hardware).ok_or("eventN does not open")?;
        Ok((
            id,
            Client {
                file,
                memory: Memory::new(),
            },
        ))
    }

    fn read(&self) -> Result<Vec<Record>, FsError> {
        read(&self.file)
    }

    /// `UI_BEGIN_FF_*` for request `id`: the structure it fills in.
    fn begin(&self, cmd: u32, id: i32, len: usize) -> Result<Vec<u8>, FsError> {
        self.memory.put(ARG, &id.to_ne_bytes());
        self.ioctl(cmd, ARG)?;
        Ok(self.memory.get(ARG, len))
    }

    fn end(&self, cmd: u32, id: i32, retval: i32) -> Result<u64, FsError> {
        self.memory.put(ARG, &id.to_ne_bytes());
        self.memory.put(ARG + 4, &retval.to_ne_bytes());
        self.ioctl(cmd, ARG)
    }
}

/// A program with the device's `eventN` open.
struct Client {
    file: InputEventFile,
    memory: Memory,
}

impl Client {
    fn ioctl(&self, cmd: u32, arg: u64) -> Result<u64, FsError> {
        wait_sync(self.file.ioctl_user_scoped(cmd, arg, &self.memory))
    }

    /// `EVIOCSFF`, started and not waited for.
    fn upload(&self, effect: &FfEffect) -> FsFuture<'_, u64> {
        self.memory.put(ARG, effect.as_bytes());
        self.file
            .ioctl_user_scoped(evdev::eviocsff(48), ARG, &self.memory)
    }

    fn uploaded_id(&self) -> i16 {
        let id = self.memory.get(ARG + 2, 2);
        i16::from_ne_bytes([id[0], id[1]])
    }

    fn write(&self, events: &[Record]) -> Result<usize, FsError> {
        wait_sync(self.file.write(0, &packed(events)))
    }
}

fn read(file: &dyn FileOps) -> Result<Vec<Record>, FsError> {
    let mut buf = [0u8; LINUX_INPUT_EVENT_SIZE * 8];
    let n = wait_sync(file.read(0, &mut buf))?;
    Ok(records(&buf[..n]))
}

/// Run a call until it finishes or waits.
fn step<T>(call: &mut FsFuture<'_, T>) -> Option<Result<T, FsError>> {
    match Pin::new(call).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    }
}

fn smoke_uinput_uapi_numbers() -> TestResult {
    run(|| {
        check(uapi::UI_DEV_CREATE == 0x5501, "UI_DEV_CREATE")?;
        check(uapi::UI_DEV_DESTROY == 0x5502, "UI_DEV_DESTROY")?;
        check(uapi::UI_DEV_SETUP == 0x405c_5503, "UI_DEV_SETUP")?;
        check(uapi::ui_abs_setup(28) == 0x401c_5504, "UI_ABS_SETUP")?;
        check(uapi::ui_get_sysname(64) == 0x8040_552c, "UI_GET_SYSNAME")?;
        check(uapi::UI_GET_VERSION == 0x8004_552d, "UI_GET_VERSION")?;
        check(uapi::UI_SET_EVBIT == 0x4004_5564, "UI_SET_EVBIT")?;
        check(uapi::UI_SET_PHYS == 0x4008_556c, "UI_SET_PHYS")?;
        check(uapi::UI_SET_PROPBIT == 0x4004_556e, "UI_SET_PROPBIT")?;
        check(uapi::UI_BEGIN_FF_UPLOAD == 0xc068_55c8, "BEGIN_FF_UPLOAD")?;
        check(uapi::UI_END_FF_UPLOAD == 0x4068_55c9, "END_FF_UPLOAD")?;
        check(uapi::UI_BEGIN_FF_ERASE == 0xc00c_55ca, "BEGIN_FF_ERASE")?;
        check(uapi::UI_END_FF_ERASE == 0x400c_55cb, "END_FF_ERASE")?;
        check(USER_DEV_SIZE == 1116, "struct uinput_user_dev")
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_uinput_uapi_numbers);

/// Describe a device, create it, send a key press through it, and destroy
/// it, checking what each stage refuses.
fn smoke_uinput_loopback() -> TestResult {
    run(|| {
        let daemon = Daemon::new();
        check(
            daemon.ioctl(uapi::UI_GET_VERSION, ARG) == Ok(0) && daemon.memory.get_u32(ARG) == 5,
            "version 5",
        )?;
        check(
            daemon.read() == Err(FsError::NoDevice),
            "nothing to read before there is a device",
        )?;
        check(
            daemon.ioctl(uapi::UI_DEV_CREATE, 0) == Err(FsError::InvalidData),
            "create needs a setup first",
        )?;
        let bits = [
            (uapi::UI_SET_EVBIT, u64::from(EV_KEY)),
            (uapi::UI_SET_KEYBIT, u64::from(key::KEY_A)),
            (uapi::UI_SET_LEDBIT, u64::from(led::LED_CAPSL)),
            (uapi::UI_SET_PROPBIT, u64::from(prop::POINTER)),
        ];
        for (cmd, code) in bits {
            check(daemon.ioctl(cmd, code) == Ok(0), "UI_SET_*BIT")?;
        }
        check(
            daemon.ioctl(uapi::UI_SET_KEYBIT, 0x300) == Err(FsError::InvalidData),
            "no key past KEY_MAX",
        )?;
        daemon.memory.put(ARG, b"virtual/input0\0");
        check(daemon.ioctl(uapi::UI_SET_PHYS, ARG) == Ok(0), "phys")?;
        check(
            daemon.set_up(b"", 0) == Err(FsError::InvalidData),
            "a device needs a name",
        )?;
        check(daemon.set_up(b"Test Pad", 0) == Ok(0), "UI_DEV_SETUP")?;
        let (id, client) = daemon.create()?;

        let caps = ROUTER.caps(id).ok_or("no capabilities")?;
        check(
            caps.name == "Test Pad"
                && caps.phys == "virtual/input0"
                && caps.id == InputId::new(bus::VIRTUAL, 0x1234, 0x5678, 1),
            "identity",
        )?;
        check(
            caps.evbit == 0b11 && !caps.ledbit.get(led::LED_CAPSL),
            "only declared types, and no codes of others",
        )?;
        check(
            daemon.ioctl(uapi::UI_DEV_CREATE, 0) == Err(FsError::InvalidData),
            "one device per file",
        )?;
        check(
            daemon.ioctl(uapi::UI_SET_KEYBIT, 31) == Err(FsError::InvalidData),
            "a created device is settled",
        )?;
        let name = alloc::format!("input{}\0", id.0 - 1);
        check(
            daemon.ioctl(uapi::ui_get_sysname(64), ARG) == Ok(name.len() as u64)
                && daemon.memory.get(ARG, name.len()) == name.as_bytes(),
            "UI_GET_SYSNAME",
        )?;

        // An event the device did not declare is dropped.
        let events = packed(&[(EV_KEY, 31, 1), (EV_KEY, key::KEY_A, 1), (0, 0, 0)]);
        check(
            wait_sync(daemon.file.write(0, &events)) == Ok(events.len()),
            "write",
        )?;
        check(
            read(&client.file) == Ok(vec![(EV_KEY, key::KEY_A, 1), (0, 0, 0)]),
            "the client sees the key",
        )?;
        check(
            wait_sync(daemon.file.write(0, &events[..10])) == Err(FsError::InvalidData),
            "less than an event",
        )?;

        // An idle device is would-block, never the 0 bytes that would mean
        // it hung up.
        check(daemon.read() == Err(FsError::WouldBlock), "idle")?;

        check(daemon.ioctl(uapi::UI_DEV_DESTROY, 0) == Ok(0), "destroy")?;
        check(!ROUTER.device_ids().contains(&id), "gone")?;
        check(
            daemon.ioctl(uapi::ui_get_sysname(64), ARG) == Err(FsError::NotFound),
            "no name after that",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_uinput_loopback);

fn smoke_uinput_axes_and_close() -> TestResult {
    run(|| {
        // UI_ABS_SETUP: { code, { value, min, max, fuzz, flat, res } }.
        let daemon = Daemon::new();
        let axis = |code: u16, info: [i32; 6]| {
            daemon.memory.put(ARG, &u32::from(code).to_ne_bytes());
            for (i, field) in info.iter().enumerate() {
                daemon
                    .memory
                    .put(ARG + 4 + 4 * i as u64, &field.to_ne_bytes());
            }
            daemon.ioctl(uapi::ui_abs_setup(28), ARG)
        };
        check(
            daemon.ioctl(uapi::UI_SET_EVBIT, u64::from(EV_ABS)) == Ok(0),
            "EV_ABS",
        )?;
        check(axis(0, [7, -10, 10, 1, 2, 3]) == Ok(0), "UI_ABS_SETUP")?;
        check(
            axis(0x40, [0; 6]) == Err(FsError::OutOfRange),
            "no such axis",
        )?;
        check(
            axis(1, [0, 10, -10, 0, 0, 0]) == Err(FsError::InvalidData),
            "a range the wrong way round",
        )?;
        check(
            daemon.ioctl(uapi::ui_abs_setup(32), ARG) == Err(FsError::ArgumentListTooLong),
            "too long a structure",
        )?;
        check(daemon.set_up(b"Axes", 0) == Ok(0), "setup")?;
        let (id, client) = daemon.create()?;
        check(client.ioctl(0x8018_4540, ARG) == Ok(0), "EVIOCGABS(0)")?;
        let got: Vec<u32> = (0..6).map(|i| client.memory.get_u32(ARG + 4 * i)).collect();
        let want: Vec<u32> = [7i32, -10, 10, 1, 2, 3].iter().map(|v| *v as u32).collect();
        check(got == want, "the axis as set up")?;
        drop(daemon);
        check(
            !ROUTER.device_ids().contains(&id),
            "closing the file removes the device",
        )?;
        check(
            read(&client.file) == Err(FsError::NoDevice),
            "and its clients hear of it",
        )?;

        // The older way: write a struct uinput_user_dev.
        let daemon = Daemon::new();
        for (cmd, code) in [
            (uapi::UI_SET_EVBIT, u64::from(EV_ABS)),
            (uapi::UI_SET_ABSBIT, 1),
        ] {
            check(daemon.ioctl(cmd, code) == Ok(0), "UI_SET_*BIT")?;
        }
        let mut user_dev = vec![0u8; USER_DEV_SIZE];
        user_dev[..6].copy_from_slice(b"Legacy");
        // absmax[1] and absmin[1].
        user_dev[96..100].copy_from_slice(&255i32.to_ne_bytes());
        user_dev[92 + 256 + 4..92 + 256 + 8].copy_from_slice(&(-255i32).to_ne_bytes());
        check(
            wait_sync(daemon.file.write(0, &user_dev[1..])) == Err(FsError::InvalidData),
            "the wrong length",
        )?;
        check(
            wait_sync(daemon.file.write(0, &user_dev)) == Ok(USER_DEV_SIZE),
            "legacy setup",
        )?;
        let (id, _client) = daemon.create()?;
        let caps = ROUTER.caps(id).ok_or("no capabilities")?;
        check(caps.name == "Legacy", "legacy name")?;
        check(
            caps.abs_info(1)
                .is_some_and(|info| info.min == -255 && info.max == 255)
                && caps.abs_info(0).is_none(),
            "legacy axes",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_uinput_axes_and_close);

fn smoke_uinput_reads_led_changes() -> TestResult {
    const EV_SND: u16 = 0x12;
    const SND_TONE: u16 = 2;
    run(|| {
        let daemon = Daemon::new();
        for (cmd, code) in [
            (uapi::UI_SET_EVBIT, u64::from(EV_LED)),
            (uapi::UI_SET_LEDBIT, u64::from(led::LED_NUML)),
            (uapi::UI_SET_EVBIT, u64::from(EV_SND)),
            (uapi::UI_SET_SNDBIT, u64::from(SND_TONE)),
        ] {
            check(daemon.ioctl(cmd, code) == Ok(0), "UI_SET_*BIT")?;
        }
        check(daemon.set_up(b"Lights", 0) == Ok(0), "setup")?;
        let (_, client) = daemon.create()?;
        check(daemon.file.poll_readiness() & POLL_IN == 0, "idle")?;
        let on = [(EV_LED, led::LED_NUML, 1)];
        check(client.write(&on) == Ok(24), "light it")?;
        check(client.write(&on) == Ok(24), "light it again")?;
        check(
            daemon.file.poll_readiness() & (POLL_IN | POLL_OUT) == POLL_IN | POLL_OUT,
            "readable",
        )?;
        check(daemon.read() == Ok(on.to_vec()), "one change, one event")?;
        check(daemon.file.poll_readiness() & POLL_IN == 0, "drained")?;
        let tune = [(EV_SND, SND_TONE, 440), (EV_SND, SND_TONE, 880)];
        check(client.write(&tune) == Ok(48), "two notes")?;
        check(
            client.write(&[(EV_SND, 1, 1)]) == Err(FsError::PermissionDenied),
            "a sound it does not have",
        )?;
        check(daemon.read() == Ok(tune.to_vec()), "both notes")
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_uinput_reads_led_changes);

/// `input_event` stands between the process and its clients: no repeats of
/// what they know, contacts compared slot by slot, noise smoothed.
fn smoke_uinput_reports_changes_only() -> TestResult {
    const EV_REL: u16 = 2;
    const ABS_MT_SLOT: u16 = 0x2f;
    const ABS_MT_POSITION_X: u16 = 0x35;
    const REPORT: Record = (0, 0, 0);
    run(|| {
        let daemon = Daemon::new();
        for (cmd, code) in [
            (uapi::UI_SET_EVBIT, EV_KEY),
            (uapi::UI_SET_KEYBIT, key::KEY_A),
            (uapi::UI_SET_EVBIT, EV_REL),
            (uapi::UI_SET_RELBIT, 0),
            (uapi::UI_SET_EVBIT, EV_ABS),
        ] {
            check(daemon.ioctl(cmd, u64::from(code)) == Ok(0), "UI_SET_*BIT")?;
        }
        for (axis, max, fuzz) in [
            (0, 1000, 16),
            (ABS_MT_SLOT, 1, 0),
            (ABS_MT_POSITION_X, 99, 0),
        ] {
            let mut setup = [0u8; 28];
            setup[0..2].copy_from_slice(&u16::to_ne_bytes(axis));
            setup[12..16].copy_from_slice(&i32::to_ne_bytes(max));
            setup[16..20].copy_from_slice(&i32::to_ne_bytes(fuzz));
            daemon.memory.put(ARG, &setup);
            check(
                daemon.ioctl(uapi::ui_abs_setup(28), ARG) == Ok(0),
                "UI_ABS_SETUP",
            )?;
        }
        check(daemon.set_up(b"Filtered", 0) == Ok(0), "setup")?;
        let (_, client) = daemon.create()?;
        let through = |events: &[Record]| {
            let sent = wait_sync(daemon.file.write(0, &packed(events)));
            check(sent == Ok(events.len() * 24), "write")?;
            match read(&client.file) {
                Err(FsError::WouldBlock) => Ok(Vec::new()),
                got => got.map_err(|_| "read"),
            }
        };

        let press = [(EV_KEY, key::KEY_A, 1), REPORT];
        check(through(&press)? == press, "a press")?;
        check(through(&press)?.is_empty(), "pressed already")?;
        let repeat = [(EV_KEY, key::KEY_A, 2), REPORT];
        check(through(&repeat)? == repeat, "a repeat of the key counts")?;
        check(
            through(&[(EV_REL, 0, 0), (0, 3, 0), REPORT])?.is_empty(),
            "no movement, and no SYN_DROPPED of its own",
        )?;

        let both = [
            (EV_ABS, ABS_MT_POSITION_X, 50),
            (EV_ABS, ABS_MT_SLOT, 1),
            (EV_ABS, ABS_MT_POSITION_X, 50),
            REPORT,
        ];
        check(through(&both)? == both, "two contacts at one place")?;
        let resent = [
            (EV_ABS, ABS_MT_SLOT, 0),
            (EV_ABS, ABS_MT_POSITION_X, 50),
            (EV_ABS, ABS_MT_SLOT, 1),
            (EV_ABS, ABS_MT_POSITION_X, 50),
            REPORT,
        ];
        check(through(&resent)?.is_empty(), "nor do slots alone count")?;
        check(
            through(&[
                (EV_ABS, ABS_MT_SLOT, 2),
                (EV_ABS, ABS_MT_POSITION_X, 50),
                REPORT,
            ])?
            .is_empty(),
            "there is no slot 2, and slot 1 is there already",
        )?;

        // Fuzz 16: under 8 off is nothing, under 16 counts a quarter, under 32
        // half.
        for (value, reported) in [
            (100, Some(100)),
            (120, Some(110)),
            (117, None),
            (121, Some(112)),
            (300, Some(300)),
        ] {
            let got = through(&[(EV_ABS, 0, value), REPORT])?;
            let want = reported.map_or(Vec::new(), |value| vec![(EV_ABS, 0, value), REPORT]);
            check(got == want, "an axis with a fuzz of 16")?;
        }
        Ok(())
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_uinput_reports_changes_only);

fn rumble_daemon(slots: u32) -> Result<(Daemon, Client), &'static str> {
    let daemon = Daemon::new();
    for (cmd, code) in [
        (uapi::UI_SET_EVBIT, EV_FF),
        (uapi::UI_SET_FFBIT, FF_RUMBLE),
        (uapi::UI_SET_FFBIT, FF_GAIN),
    ] {
        check(daemon.ioctl(cmd, u64::from(code)) == Ok(0), "UI_SET_*BIT")?;
    }
    check(daemon.set_up(b"Rumbler", slots) == Ok(0), "setup")?;
    let (_, client) = daemon.create()?;
    Ok((daemon, client))
}

fn smoke_uinput_force_feedback() -> TestResult {
    run(|| {
        // EV_FF with nowhere to put an effect is refused.
        let daemon = Daemon::new();
        let _ = daemon.ioctl(uapi::UI_SET_EVBIT, u64::from(EV_FF));
        let _ = daemon.set_up(b"None", 0);
        check(
            daemon.ioctl(uapi::UI_DEV_CREATE, 0) == Err(FsError::InvalidData),
            "EV_FF without ff_effects_max",
        )?;

        let (daemon, client) = rumble_daemon(2)?;
        check(
            client.ioctl(evdev::EVIOCGEFFECTS, ARG) == Ok(0) && client.memory.get_u32(ARG) == 2,
            "two effects",
        )?;

        // The upload waits for the daemon's word.
        let effect = FfEffect::rumble(0x1111, 0x2222, 500, 0);
        let mut upload = client.upload(&effect);
        check(step(&mut upload).is_none(), "the upload waits")?;
        let request = daemon.read().map_err(|_| "no request")?;
        check(
            request.len() == 1 && (request[0].0, request[0].1) == (EV_UINPUT, 1),
            "EV_UINPUT, UI_FF_UPLOAD",
        )?;
        let id = request[0].2;
        check(
            daemon.begin(uapi::UI_BEGIN_FF_ERASE, id, 12) == Err(FsError::InvalidData),
            "it is no erase",
        )?;
        check(
            daemon.begin(uapi::UI_BEGIN_FF_UPLOAD, id + 1, 104) == Err(FsError::InvalidData),
            "no such request",
        )?;
        let got = daemon
            .begin(uapi::UI_BEGIN_FF_UPLOAD, id, 104)
            .map_err(|_| "UI_BEGIN_FF_UPLOAD")?;
        let mut numbered = effect;
        numbered.set_id(0);
        check(
            got[4..8] == [0; 4] && got[8..56] == numbered.as_bytes()[..] && got[56..] == [0; 48],
            "retval, effect, no old one",
        )?;
        check(step(&mut upload).is_none(), "still waiting")?;
        check(
            daemon.end(uapi::UI_END_FF_UPLOAD, id, 0) == Ok(0),
            "UI_END_FF_UPLOAD",
        )?;
        check(step(&mut upload) == Some(Ok(0)), "the upload is done")?;
        drop(upload);
        check(client.uploaded_id() == 0, "its slot number is written back")?;

        // Play it, set the gain, and try one that is not there: the daemon
        // gets the events as they are.
        let plays = [(EV_FF, 0, 3), (EV_FF, FF_GAIN, 0x4000), (EV_FF, 1, 1)];
        check(client.write(&plays) == Ok(72), "play")?;
        check(client.write(&[(0, 0, 0)]) == Ok(24), "SYN_REPORT")?;
        check(
            client.write(&[(EV_FF, 0, 1), (EV_KEY, 30, 1)]) == Err(FsError::PermissionDenied),
            "nothing but output",
        )?;
        check(daemon.read() == Ok(plays.to_vec()), "the daemon plays it")?;
        check(
            read(&client.file) == Ok([&plays[..], &[(0, 0, 0)][..]].concat()),
            "clients hear of it as well",
        )?;

        // The daemon's refusal is the client's errno.
        let mut second = client.upload(&effect);
        check(step(&mut second).is_none(), "second upload")?;
        let id = daemon.read().map_err(|_| "no second request")?[0].2;
        check(
            daemon.end(uapi::UI_END_FF_UPLOAD, id, -12) == Ok(0),
            "ENOMEM",
        )?;
        check(
            step(&mut second) == Some(Err(FsError::OutOfMemory)),
            "the client gets ENOMEM",
        )?;
        drop(second);

        // The last close of the client's file erases what it uploaded; one
        // of several, such as a forked child's, does not.
        check(!client.file.has_flush(), "a close alone does nothing")?;
        let Client { mut file, .. } = client;
        let erased = file.take_effects().ok_or("a release has work to do")?;
        drop(file);
        let mut erased: FsFuture<'static, ()> = Box::pin(async move {
            erased.await;
            Ok(())
        });
        check(step(&mut erased).is_none(), "the erase waits")?;
        let request = daemon.read().map_err(|_| "no erase")?;
        check(
            request.len() == 2
                && request[0] == (EV_FF, 0, 0)
                && (request[1].0, request[1].1) == (EV_UINPUT, 2),
            "stopped, then UI_FF_ERASE",
        )?;
        let id = request[1].2;
        let got = daemon
            .begin(uapi::UI_BEGIN_FF_ERASE, id, 12)
            .map_err(|_| "UI_BEGIN_FF_ERASE")?;
        check(got[4..] == [0; 8], "retval and effect 0")?;
        check(
            daemon.end(uapi::UI_END_FF_ERASE, id, 0) == Ok(0),
            "UI_END_FF_ERASE",
        )?;
        check(step(&mut erased) == Some(Ok(())), "erased")
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_uinput_force_feedback);

/// The close of a client's file returns when its effects are erased
/// (`evdev_release`, `input_ff_flush`): here, when the daemon has said so.
fn smoke_evdev_close_waits_for_its_effects() -> TestResult {
    use core::sync::atomic::{AtomicBool, Ordering};
    run(|| {
        let (daemon, client) = rumble_daemon(1)?;
        let effect = FfEffect::rumble(1, 1, 0, 0);
        let mut upload = client.upload(&effect);
        check(step(&mut upload).is_none(), "waits")?;
        let id = daemon.read().map_err(|_| "no request")?[0].2;
        let _ = daemon.end(uapi::UI_END_FF_UPLOAD, id, 0);
        check(step(&mut upload) == Some(Ok(0)), "the upload is done")?;
        drop(upload);

        let Client { file, .. } = client;
        let closed = alloc::sync::Arc::new(AtomicBool::new(false));
        let task = closed.clone();
        narf_scheduler::spawn_stackful_with_spec(
            async move {
                drop(file);
                task.store(true, Ordering::Release);
            },
            narf_scheduler::TaskSpec::kernel_any(),
            narf_scheduler::StackfulOptions::default(),
        );
        let turn = || {
            let _ = narf_scheduler::poll_one_round();
            core::hint::spin_loop();
        };
        let end = narf_time::Deadline::after_ms(2_000);
        let mut events = Vec::new();
        while !events.iter().any(|event: &Record| event.0 == EV_UINPUT) {
            check(!end.expired(), "no erase")?;
            turn();
            events.extend(daemon.read().unwrap_or_default());
        }
        for _ in 0..100 {
            turn();
        }
        check(
            !closed.load(Ordering::Acquire),
            "the close left the effect to somebody else",
        )?;
        let id = events.last().ok_or("no erase")?.2;
        check(
            daemon.end(uapi::UI_END_FF_ERASE, id, 0) == Ok(0),
            "UI_END_FF_ERASE",
        )?;
        while !closed.load(Ordering::Acquire) {
            check(!end.expired(), "the close does not return")?;
            turn();
        }
        Ok(())
    })
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_evdev_close_waits_for_its_effects
);

fn smoke_uinput_destroy_ends_waiting_upload() -> TestResult {
    run(|| {
        let (daemon, client) = rumble_daemon(1)?;
        let effect = FfEffect::rumble(1, 1, 0, 0);
        // A client that gives up takes its request along.
        let mut given_up = client.upload(&effect);
        check(step(&mut given_up).is_none(), "waits")?;
        let id = daemon.read().map_err(|_| "no request")?[0].2;
        drop(given_up);
        check(
            daemon.begin(uapi::UI_BEGIN_FF_UPLOAD, id, 104) == Err(FsError::InvalidData),
            "an abandoned request is gone",
        )?;

        let mut upload = client.upload(&effect);
        check(step(&mut upload).is_none(), "waits again")?;
        check(daemon.ioctl(uapi::UI_DEV_DESTROY, 0) == Ok(0), "destroy")?;
        check(
            step(&mut upload) == Some(Err(FsError::NoDevice)),
            "ENODEV for whoever was waiting",
        )
    })
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_uinput_destroy_ends_waiting_upload
);

/// The evdev side on a gamepad: motors, no effect memory.
fn smoke_evdev_force_feedback_ioctls() -> TestResult {
    struct Motors(IrqSafeSpinLock<Vec<(u16, u16)>>);
    impl RumbleSink for Motors {
        fn rumble(&self, strong: u16, weak: u16) {
            self.0.lock().push((strong, weak));
        }
    }
    struct Registered(DeviceId);
    impl Drop for Registered {
        fn drop(&mut self) {
            ROUTER.unregister_device(self.0);
        }
    }
    run(|| {
        use narf_input::evdev::{DeviceCaps, DeviceOutputs};
        let motors = alloc::sync::Arc::new(Motors(IrqSafeSpinLock::new(Vec::new())));
        let mut caps = DeviceCaps::new();
        caps.add_key(narf_input::btn::BTN_SOUTH);
        let ff = Memless::attach(&mut caps, motors.clone());
        let (id, _node) = ROUTER.register_device_with(
            caps,
            DeviceOutputs {
                ff: Some(ff),
                ..DeviceOutputs::default()
            },
        );
        let _registered = Registered(id);
        let open = || {
            InputEventFile::open(id, DeviceKind::Hardware)
                .map(|file| Client {
                    file,
                    memory: Memory::new(),
                })
                .ok_or("eventN does not open")
        };
        let client = open()?;

        check(
            client.ioctl(evdev::eviocgbit(0x15, 64), ARG) == Ok(16),
            "EVIOCGBIT(EV_FF)",
        )?;
        let bits = client.memory.get(ARG, 16);
        for code in [
            FF_RUMBLE,
            FF_PERIODIC,
            FF_SQUARE,
            FF_TRIANGLE,
            FF_SINE,
            FF_GAIN,
        ] {
            check(
                bits[usize::from(code / 8)] & (1 << (code % 8)) != 0,
                "an effect is missing",
            )?;
        }

        let effect = FfEffect::rumble(0x100, 0x200, 0, 0);
        check(wait_sync(client.upload(&effect)) == Ok(0), "EVIOCSFF")?;
        check(client.uploaded_id() == 0, "slot 0")?;
        let sine = FfEffect::periodic(FF_SINE, 0x7fff, 0, Envelope::default());
        client.memory.put(OTHER, sine.as_bytes());
        check(
            client.ioctl(evdev::eviocsff(48), OTHER) == Ok(0),
            "a second one",
        )?;
        check(
            client.ioctl(evdev::eviocsff(44), OTHER) == Err(FsError::BadAddress),
            "a size that is not the structure's",
        )?;

        check(client.write(&[(EV_FF, 0, 1)]) == Ok(24), "play")?;
        let other = open()?;
        check(
            other.ioctl(evdev::EVIOCRMFF, 0) == Err(FsError::PermissionDenied),
            "EVIOCRMFF of someone else's",
        )?;
        check(
            client.ioctl(evdev::EVIOCRMFF, 9) == Err(FsError::InvalidData),
            "EVIOCRMFF of nothing",
        )?;
        check(client.ioctl(evdev::EVIOCRMFF, 0) == Ok(0), "EVIOCRMFF")?;
        check(
            *motors.0.lock() == [(0x100, 0x200), (0, 0)],
            "erasing it stops the motors",
        )?;

        // Another client's grab is no matter for events sent: evdev grabs
        // for all its clients.
        check(other.ioctl(evdev::EVIOCGRAB, 1) == Ok(0), "grab")?;
        check(client.write(&[(EV_FF, 1, 1)]) == Ok(24), "play the sine")?;
        check(motors.0.lock().len() == 3, "it plays")?;
        check(other.ioctl(evdev::EVIOCGRAB, 0) == Ok(0), "ungrab")?;

        // A revoked client loses its effects at once.
        check(client.ioctl(evdev::EVIOCREVOKE, 0) == Ok(0), "revoke")?;
        let levels = motors.0.lock().clone();
        check(
            levels.len() == 4 && levels[2..] == [(0xffff, 0xffff), (0, 0)],
            "stopped by the revoke",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_evdev_force_feedback_ioctls);

fn smoke_evdev_without_force_feedback() -> TestResult {
    run(|| {
        let daemon = Daemon::new();
        let _ = daemon.ioctl(uapi::UI_SET_EVBIT, u64::from(EV_KEY));
        let _ = daemon.ioctl(uapi::UI_SET_KEYBIT, u64::from(key::KEY_A));
        let _ = daemon.set_up(b"Plain", 0);
        let (_, client) = daemon.create()?;
        check(
            client.ioctl(evdev::EVIOCGEFFECTS, ARG) == Ok(0) && client.memory.get_u32(ARG) == 0,
            "no effects",
        )?;
        check(
            wait_sync(client.upload(&FfEffect::rumble(1, 1, 0, 0))) == Err(FsError::NotImplemented),
            "EVIOCSFF is ENOSYS",
        )?;
        check(
            client.ioctl(evdev::EVIOCRMFF, 0) == Err(FsError::NotImplemented),
            "EVIOCRMFF is ENOSYS",
        )?;
        check(
            client.write(&[(EV_FF, 0, 1)]) == Err(FsError::PermissionDenied),
            "nothing to play",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_evdev_without_force_feedback);
