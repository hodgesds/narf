// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/input/js*`, `mouse*` and `mice` through their names and file
//! operations. Request numbers, structure layouts and errnos are Linux's
//! (`include/uapi/linux/joystick.h`, `drivers/input/joydev.c`,
//! `drivers/input/mousedev.c`), written out.

use narf_lib::tcb_arena::TcbArc;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_input::evdev::{key, rel, DeviceCaps, EventType, InputId, ROUTER};
use narf_input::{abs, btn, AxisInfo};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::evdev_tests::{check, run, Device, Memory, ARG};
use super::DevInputDir;
use crate::uevent::{UeventAction, UeventEnv, UeventReader};
use crate::{wait_sync, DirOps, FileOps, FsError, POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT};

const JSIOCGVERSION: u32 = 0x8004_6a01;
const JSIOCGAXES: u32 = 0x8001_6a11;
const JSIOCGBUTTONS: u32 = 0x8001_6a12;
const JSIOCGNAME_64: u32 = 0x8040_6a13;
const JSIOCSCORR: u32 = 0x4024_6a21;
const JSIOCGCORR: u32 = 0x8024_6a22;
const JSIOCSAXMAP: u32 = 0x4040_6a31;
const JSIOCGAXMAP: u32 = 0x8040_6a32;
const JSIOCSBTNMAP: u32 = 0x4400_6a33;
const JSIOCGBTNMAP: u32 = 0x8400_6a34;

/// A gamepad of two axes, 0 to 255, and two buttons.
fn pad() -> Device {
    let range = AxisInfo {
        max: 255,
        ..AxisInfo::default()
    };
    let mut caps = DeviceCaps::new();
    caps.set_identity("Test Pad", "test-pad", "", InputId::new(3, 0x1234, 1, 1));
    caps.add_key(btn::BTN_SOUTH);
    caps.add_key(btn::BTN_EAST);
    caps.add_abs_info(abs::ABS_X, range);
    caps.add_abs_info(abs::ABS_Y, range);
    Device::new(caps)
}

fn mouse() -> Device {
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "Test Mouse",
        "test-mouse",
        "",
        InputId::new(3, 0x1234, 2, 1),
    );
    caps.add_key(key::BTN_LEFT);
    caps.add_rel(rel::REL_X);
    caps.add_rel(rel::REL_Y);
    Device::new(caps)
}

fn joystick_name(device: &Device) -> Result<String, &'static str> {
    let joystick = device.node.joystick();
    let number = joystick.ok_or("the pad must be a joystick")?.number();
    Ok(format!("js{number}"))
}

fn mouse_name(device: &Device) -> Result<String, &'static str> {
    let number = device.node.mouse().ok_or("the mouse must be one")?.number();
    Ok(format!("mouse{number}"))
}

fn open(name: &str) -> Result<TcbArc<dyn FileOps>, &'static str> {
    let node = DevInputDir.lookup(name).ok_or("the node must exist")?;
    node.open_instance_checked(true)
        .ok()
        .flatten()
        .ok_or("the node must open")
}

fn read(file: &TcbArc<dyn FileOps>, len: usize) -> Result<Vec<u8>, FsError> {
    let mut buf = alloc::vec![0u8; len];
    let read = wait_sync(file.read(0, &mut buf))?;
    buf.truncate(read);
    Ok(buf)
}

/// `(type, number, value)` of each `struct js_event`.
fn events(bytes: &[u8]) -> Vec<(u8, u8, i16)> {
    bytes
        .chunks_exact(8)
        .map(|e| (e[6], e[7], i16::from_ne_bytes([e[4], e[5]])))
        .collect()
}

fn smoke_js_file() -> TestResult {
    run(|| {
        let pad = pad();
        let name = joystick_name(&pad)?;
        let node = DevInputDir.lookup(&name).ok_or("the node must exist")?;
        check(
            node.rdev() == u64::from(13u32 << 8) + u64::from(pad_minor(&pad)),
            "a joystick's minor is its number",
        )?;
        check(node.stat().mode.perms == 0o600, "root's alone at first")?;

        let file = open(&name)?;
        check(file.poll_readiness() & POLL_IN != 0, "events at once")?;
        check(file.poll_readiness() & POLL_OUT == 0, "never writable")?;
        check(
            read(&file, 7) == Err(FsError::InvalidData),
            "less than an event",
        )?;
        // Two whole ones fit in 20 bytes.
        let first = read(&file, 20).map_err(|_| "the opening events")?;
        check(events(&first) == [(0x81, 0, 0), (0x81, 1, 0)], "buttons")?;
        let rest = read(&file, 64).map_err(|_| "the rest of them")?;
        check(
            events(&rest) == [(0x82, 0, -32767), (0x82, 1, -32767)],
            "then axes",
        )?;
        check(read(&file, 64) == Err(FsError::WouldBlock), "then nothing")?;
        check(
            wait_sync(file.write(0, &[0; 8])) == Err(FsError::InvalidData),
            "nothing to write",
        )?;

        // 12 bytes are the state, as `struct JS_DATA_TYPE`: buttons, x, y.
        pad.emit(EventType::Key, btn::BTN_EAST, 1);
        pad.emit(EventType::Abs, abs::ABS_X, 255);
        pad.sync();
        let state = read(&file, 12).map_err(|_| "the state")?;
        check(
            state == [2, 0, 0, 0, 255, 0, 0, 0, 1, 0, 0, 0],
            "the second button, X at one end and Y at the other",
        )?;
        let again = read(&file, 64).map_err(|_| "events after it")?;
        check(events(&again).len() == 4, "which start over")?;

        ROUTER.unregister_device(pad.id);
        check(read(&file, 64) == Err(FsError::NoDevice), "ENODEV")?;
        let gone = POLL_HUP | POLL_ERR;
        check(file.poll_readiness() & gone == gone, "a hangup")?;
        check(
            node.open_instance_checked(false).err() == Some(FsError::NoDevice),
            "a node looked up before cannot be opened",
        )?;
        check(DevInputDir.lookup(&name).is_none(), "nor looked up again")
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_js_file);

fn pad_minor(pad: &Device) -> u32 {
    pad.node.joystick().map_or(u32::MAX, |js| js.number())
}

fn smoke_js_ioctls() -> TestResult {
    run(|| {
        let pad = pad();
        let file = open(&joystick_name(&pad)?)?;
        let mem = Memory::new();
        let ioctl = |cmd| wait_sync(file.ioctl_user(cmd, ARG, &mem));

        check(ioctl(JSIOCGVERSION) == Ok(0), "JSIOCGVERSION")?;
        check(mem.get_u32(ARG) == 0x02_0100, "2.1.0")?;
        check(ioctl(JSIOCGAXES) == Ok(0), "JSIOCGAXES")?;
        check(mem.get(ARG, 2) == [2, 1], "two, in one byte")?;
        check(ioctl(JSIOCGBUTTONS) == Ok(0), "JSIOCGBUTTONS")?;
        check(mem.get(ARG, 1) == [2], "two buttons")?;
        check(ioctl(JSIOCGNAME_64) == Ok(9), "its length with the NUL")?;
        check(mem.get(ARG, 9) == b"Test Pad\0", "the name")?;

        check(ioctl(JSIOCGAXMAP) == Ok(64), "JSIOCGAXMAP")?;
        check(mem.get(ARG, 3) == [0, 1, 0], "ABS_X and ABS_Y")?;
        check(ioctl(JSIOCGBTNMAP) == Ok(1024), "JSIOCGBTNMAP")?;
        check(mem.get(ARG, 4) == [0x30, 1, 0x31, 1], "BTN_SOUTH, BTN_EAST")?;
        // The size is what the program's headers had.
        check(ioctl(0x8004_6a32) == Ok(4), "a short JSIOCGAXMAP")?;
        check(
            ioctl(JSIOCSBTNMAP) == Err(FsError::InvalidData),
            "0 is no button",
        )?;
        check(
            ioctl(0x4003_6a33) == Err(FsError::InvalidData),
            "half a code",
        )?;
        mem.put(ARG, &[1, 0]);
        check(ioctl(JSIOCSAXMAP) == Ok(0), "the axes swapped")?;

        // Two `struct js_corr`, though the request says one: middle 127,
        // nothing flat, 2^29 over 127 on both sides, JS_CORR_BROKEN.
        check(ioctl(JSIOCGCORR) == Ok(0), "JSIOCGCORR")?;
        let mut corr = [0u8; 36];
        for (at, coef) in [(0, 127u32), (4, 127), (8, 4_227_330), (12, 4_227_330)] {
            corr[at..at + 4].copy_from_slice(&coef.to_ne_bytes());
        }
        corr[34] = 1;
        check(
            mem.get(ARG, 36) == corr && mem.get(ARG + 36, 36) == corr,
            "what the range gives",
        )?;
        mem.put(ARG, &[0; 72]);
        check(ioctl(JSIOCSCORR) == Ok(0), "JSIOCSCORR")?;
        let _ = read(&file, 64);
        pad.emit(EventType::Abs, abs::ABS_X, 200);
        let moved = read(&file, 64).map_err(|_| "a move")?;
        check(events(&moved) == [(2, 1, 200)], "as it is, as axis 1")?;

        // Version 0.x: a shift for x and y, 8 bits otherwise.
        mem.put(ARG, &[0, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0]);
        check(ioctl(1) == Ok(0), "JS_SET_CAL")?;
        check(
            read(&file, 12) == Ok(alloc::vec![0, 0, 0, 0, 32, 0, 0, 0, 16, 0, 0, 0]),
            "128 shifted by 2 and by 3",
        )?;
        check(
            ioctl(0x6a77) == Err(FsError::InvalidData),
            "no such request",
        )?;
        check(
            wait_sync(file.ioctl_user(JSIOCGVERSION, 1 << 20, &mem)) == Err(FsError::BadAddress),
            "a bad address",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_js_ioctls);

fn smoke_mouse_files() -> TestResult {
    run(|| {
        let mice = open("mice")?;
        let mouse = mouse();
        let name = mouse_name(&mouse)?;
        let file = open(&name)?;
        check(file.rdev() >= (13 << 8) + 32, "minors from 32")?;
        check(mice.rdev() == (13 << 8) + 63, "and mice at 63")?;
        check(read(&file, 3) == Err(FsError::WouldBlock), "no packet yet")?;
        check(
            file.poll_readiness() & (POLL_IN | POLL_OUT) == POLL_OUT,
            "writable alone",
        )?;

        mouse.emit(EventType::Rel, rel::REL_X, 3);
        mouse.emit(EventType::Rel, rel::REL_Y, 2);
        mouse.sync();
        for file in [&file, &mice] {
            check(file.poll_readiness() & POLL_IN != 0, "a packet")?;
            check(read(file, 2) == Ok(alloc::vec![0x28, 3]), "part of it")?;
            check(read(file, 64) == Ok(alloc::vec![0xfe]), "and the rest")?;
        }
        check(wait_sync(file.write(0, &[0xf4])) == Ok(1), "a command")?;
        check(read(&file, 64) == Ok(alloc::vec![0xfa]), "its answer")?;
        check(read(&mice, 64) == Err(FsError::WouldBlock), "to one file")?;
        let mem = Memory::new();
        check(
            wait_sync(file.ioctl_user(JSIOCGVERSION, ARG, &mem)) == Err(FsError::NotATty),
            "no requests at all",
        )?;

        ROUTER.unregister_device(mouse.id);
        check(read(&file, 3) == Err(FsError::NoDevice), "ENODEV")?;
        check(read(&mice, 3) == Err(FsError::WouldBlock), "not for mice")
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_mouse_files);

fn smoke_legacy_names() -> TestResult {
    run(|| {
        let (pad, mouse) = (pad(), mouse());
        let (js, mouse_n) = (joystick_name(&pad)?, mouse_name(&mouse)?);
        let names: Vec<String> = DevInputDir
            .enumerate(0, usize::MAX)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        check(
            [&*js, &*mouse_n, "mice"]
                .iter()
                .all(|name| names.iter().any(|n| n == *name)),
            "each is listed",
        )?;
        check(
            DevInputDir.lookup("js00").is_none() && DevInputDir.lookup("mouse").is_none(),
            "a number is written one way",
        )?;

        let by_id = DevInputDir.lookup_dir("by-id").ok_or("by-id")?;
        for (alias, node) in [
            ("usb-1234-0001-Test_Pad-joystick", &js),
            ("usb-1234-0002-Test_Mouse-mouse", &mouse_n),
        ] {
            let link = by_id.lookup(alias).ok_or("the alias must exist")?;
            let target = read(&link, 64).map_err(|_| "the alias must read")?;
            check(target == format!("../{node}").as_bytes(), "its target")?;
        }

        // udev's owner and mode go with the device, not with the number.
        let node = DevInputDir.lookup(&js).ok_or("the joystick's node")?;
        let done =
            wait_sync(node.set_perms(0o664)).is_ok() && wait_sync(node.set_owners(0, 104)).is_ok();
        let node = DevInputDir.lookup(&js).ok_or("the joystick's node")?;
        check(
            done && node.stat().mode.perms == 0o664 && node.owners() == (0, 104),
            "they stay for the next lookup",
        )?;
        drop(pad);
        let next = self::pad();
        check(joystick_name(&next)? == js, "the number is used again")?;
        let node = DevInputDir.lookup(&js).ok_or("the next one's node")?;
        check(
            node.stat().mode.perms == 0o600 && node.owners() == (0, 0),
            "and is root's again",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_legacy_names);

fn smoke_legacy_sysfs() -> TestResult {
    run(|| {
        crate::sysfs::populate_input_class();
        let mut uevents = UeventReader::new();
        let pad = pad();
        let (n, js) = (pad.id.0 - 1, joystick_name(&pad)?);
        let device = format!("13:{}", pad_minor(&pad));
        let root = crate::sysfs::get_root();
        let link = |dir: [&str; 2], name: &str| {
            let dir = dir.iter().try_fold(root.clone(), |dir, n| dir.get_child(n));
            dir.and_then(|dir| dir.get_symlink(name))
        };
        let path = format!("../../devices/platform/narf-input/input{n}/{js}");
        check(
            link(["class", "input"], &js).as_deref() == Some(&*path),
            "/sys/class/input/js*",
        )?;
        check(
            link(["dev", "char"], &device).as_deref() == Some(&*path),
            "/sys/dev/char/13:*",
        )?;
        check(
            root.get_child("devices")
                .and_then(|dir| dir.get_child("platform"))
                .and_then(|dir| dir.get_child("narf-input"))
                .and_then(|dir| dir.get_child(&format!("input{n}")))
                .and_then(|dir| dir.get_child(&js))
                .and_then(|dir| dir.get_symlink("device"))
                .as_deref()
                == Some(&*format!("../../input{n}")),
            "a link to its device",
        )?;
        let mice = "../../devices/virtual/input/mice";
        check(
            link(["class", "input"], "mice").as_deref() == Some(mice)
                && link(["dev", "char"], "13:63").as_deref() == Some(mice),
            "mice is there without a mouse",
        )?;
        let end = format!("/input{n}/{js}");
        let told = |uevents: Vec<UeventEnv>, action| {
            uevents
                .iter()
                .any(|u| u.action == action && u.devpath.ends_with(&*end))
        };
        check(told(uevents.drain(16), UeventAction::Add), "udev is told")?;
        ROUTER.unregister_device(pad.id);
        check(told(uevents.drain(16), UeventAction::Remove), "both times")?;
        check(
            link(["class", "input"], &js).is_none() && link(["dev", "char"], &device).is_none(),
            "nothing of it is left",
        )
    })
}
kernel_test_in!("filesystem/input-hotplug", smoke_legacy_sysfs);
