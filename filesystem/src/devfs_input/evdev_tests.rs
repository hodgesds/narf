// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/input/eventN` through its file operations: reads, poll and the
//! `EVIOC*` ioctls. Request numbers, structure layouts and errnos are
//! Linux's (`include/uapi/linux/input.h`, `drivers/input/evdev.c`), written
//! out here rather than taken from the implementation.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_input::evdev::{
    dispatch_key_with_scan_to_node, key, msc, rel, DeviceCaps, DeviceId, DeviceNode, EvdevEvent,
    EventType, Keymap, ROUTER,
};
use narf_input::{abs, AxisInfo};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{evdev_ioctl as uapi, DevInputDir, DeviceKind, InputEventFile, LINUX_INPUT_EVENT_SIZE};
use crate::{
    wait_sync, DirOps, FileOps, FsError, IoctlContext, POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT,
};

/// `EVIOCGABS(abs)` and `EVIOCSABS(abs)`, `struct input_absinfo`.
const fn eviocgabs(axis: u16) -> u32 {
    0x8018_4540 + axis as u32
}
const fn eviocsabs(axis: u16) -> u32 {
    0x4018_45c0 + axis as u32
}

/// A flat stretch of caller memory; an ioctl argument is an offset into it.
/// Offset 0 is a real address here, so arguments start at [`ARG`].
pub(super) struct Memory(IrqSafeSpinLock<Vec<u8>>);

pub(super) const ARG: u64 = 64;

impl Memory {
    pub(super) fn new() -> Self {
        Self(IrqSafeSpinLock::new(vec![0xaa; 2048]))
    }

    pub(super) fn put(&self, address: u64, bytes: &[u8]) {
        let _ = self.write(address, bytes);
    }

    pub(super) fn get(&self, address: u64, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        let _ = self.read(address, &mut bytes);
        bytes
    }

    pub(super) fn get_u32(&self, address: u64) -> u32 {
        let bytes = self.get(address, 4);
        u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }
}

impl IoctlContext for Memory {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let memory = self.0.lock();
        let start = address as usize;
        let source = start
            .checked_add(destination.len())
            .and_then(|end| memory.get(start..end))
            .ok_or(FsError::BadAddress)?;
        destination.copy_from_slice(source);
        Ok(())
    }

    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let mut memory = self.0.lock();
        let start = address as usize;
        let destination = start
            .checked_add(source.len())
            .and_then(|end| memory.get_mut(start..end))
            .ok_or(FsError::BadAddress)?;
        destination.copy_from_slice(source);
        Ok(())
    }

    fn nonblocking(&self) -> bool {
        true
    }
}

/// Issue `cmd` on a buffer of the caller's and copy the answer back.
pub(crate) fn ioctl_into(file: &dyn FileOps, cmd: u32, buf: &mut [u8]) -> Result<u64, FsError> {
    let memory = Memory::new();
    memory.put(ARG, buf);
    let result = wait_sync(file.ioctl_user_scoped(cmd, ARG, &memory));
    buf.copy_from_slice(&memory.get(ARG, buf.len()));
    result
}

/// A registered device, gone again when the test is over.
pub(super) struct Device {
    pub(super) id: DeviceId,
    pub(super) node: Arc<DeviceNode>,
}

impl Device {
    pub(super) fn new(caps: DeviceCaps) -> Self {
        let (id, node) = ROUTER.register_device(caps);
        Self { id, node }
    }

    fn open(&self) -> Result<Client, &'static str> {
        InputEventFile::open(self.id, DeviceKind::Hardware)
            .map(|file| Client {
                file,
                memory: Memory::new(),
            })
            .ok_or("a registered device must open")
    }

    pub(super) fn emit(&self, type_: EventType, code: u16, value: i32) {
        self.node.dispatch(EvdevEvent {
            time: narf_time::monotonic_ns(),
            type_,
            code,
            value,
        });
    }

    pub(super) fn sync(&self) {
        self.node
            .dispatch(EvdevEvent::syn_report(narf_time::monotonic_ns()));
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        ROUTER.unregister_device(self.id);
    }
}

/// One open file and the memory its ioctls point into.
struct Client {
    file: InputEventFile,
    memory: Memory,
}

/// `(type, code, value)` of one record.
pub(super) type Record = (u16, u16, i32);

/// The `struct input_event`s in `buf`, without their times.
pub(super) fn records(buf: &[u8]) -> Vec<Record> {
    buf.chunks_exact(LINUX_INPUT_EVENT_SIZE)
        .map(|r| {
            (
                u16::from_ne_bytes([r[16], r[17]]),
                u16::from_ne_bytes([r[18], r[19]]),
                i32::from_ne_bytes([r[20], r[21], r[22], r[23]]),
            )
        })
        .collect()
}

/// `events` as `struct input_event`s for a write, their times zero.
pub(super) fn packed(events: &[Record]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(events.len() * LINUX_INPUT_EVENT_SIZE);
    for (type_, code, value) in events {
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(&type_.to_ne_bytes());
        bytes.extend_from_slice(&code.to_ne_bytes());
        bytes.extend_from_slice(&value.to_ne_bytes());
    }
    bytes
}

const SYN: Record = (0, 0, 0);
const SYN_DROPPED: Record = (0, 3, 0);

impl Client {
    fn ioctl(&self, cmd: u32, arg: u64) -> Result<u64, FsError> {
        wait_sync(self.file.ioctl_user_scoped(cmd, arg, &self.memory))
    }

    fn poll(&self) -> u32 {
        self.file.poll_readiness()
    }

    fn read(&self) -> Result<Vec<Record>, FsError> {
        let mut buf = [0u8; LINUX_INPUT_EVENT_SIZE * 16];
        let n = wait_sync(self.file.read(0, &mut buf))?;
        Ok(records(&buf[..n]))
    }

    /// `EVIOCSMASK` with `codes` as the bytes of the mask.
    fn set_mask(&self, type_: u32, codes: &[u8]) -> Result<u64, FsError> {
        self.memory.put(256, codes);
        self.mask_ioctl(uapi::EVIOCSMASK, type_, codes.len() as u32)
    }

    fn mask_ioctl(&self, cmd: u32, type_: u32, codes_size: u32) -> Result<u64, FsError> {
        self.memory.put(ARG, &type_.to_ne_bytes());
        self.memory.put(ARG + 4, &codes_size.to_ne_bytes());
        self.memory.put(ARG + 8, &256u64.to_ne_bytes());
        self.ioctl(cmd, ARG)
    }

    /// `EVIOCGKEYCODE_V2` / `EVIOCSKEYCODE_V2` on `{ flags, len, index,
    /// keycode, scancode }`.
    fn keymap_ioctl(
        &self,
        cmd: u32,
        flags: u8,
        len: u8,
        index: u16,
        keycode: u32,
        scancode: u32,
    ) -> Result<u64, FsError> {
        self.memory.put(ARG, &[0; 40]);
        self.memory.put(ARG, &[flags, len]);
        self.memory.put(ARG + 2, &index.to_ne_bytes());
        self.memory.put(ARG + 4, &keycode.to_ne_bytes());
        self.memory.put(ARG + 8, &scancode.to_ne_bytes());
        self.ioctl(cmd, ARG)
    }
}

/// Run a test body that reports its first broken expectation.
pub(super) fn run(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    match body() {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}

pub(super) fn check(holds: bool, what: &'static str) -> Result<(), &'static str> {
    holds.then_some(()).ok_or(what)
}

/// A keyboard whose `a`, `b` and one unmapped key are HID usages.
fn keyboard() -> DeviceCaps {
    let mut keymap = Keymap::new();
    keymap.push(0x7_0004, key::KEY_A);
    keymap.push(0x7_0005, key::KEY_B);
    keymap.push(0x7_0068, key::KEY_RESERVED);
    let mut caps = DeviceCaps::new();
    caps.set_keymap(keymap);
    caps.add_msc(msc::MSC_SCAN);
    caps
}

fn smoke_evdev_uapi_numbers() -> TestResult {
    // As a C program compiled against <linux/input.h> has them.
    run(|| {
        check(uapi::EVIOCGVERSION == 0x8004_4501, "EVIOCGVERSION")?;
        check(uapi::EVIOCGID == 0x8008_4502, "EVIOCGID")?;
        check(uapi::EVIOCGREP == 0x8008_4503, "EVIOCGREP")?;
        check(uapi::EVIOCSREP == 0x4008_4503, "EVIOCSREP")?;
        check(uapi::EVIOCGKEYCODE == 0x8008_4504, "EVIOCGKEYCODE")?;
        check(uapi::EVIOCSKEYCODE == 0x4008_4504, "EVIOCSKEYCODE")?;
        check(uapi::EVIOCGKEYCODE_V2 == 0x8028_4504, "EVIOCGKEYCODE_V2")?;
        check(uapi::EVIOCSKEYCODE_V2 == 0x4028_4504, "EVIOCSKEYCODE_V2")?;
        check(uapi::eviocsff(48) == 0x4030_4580, "EVIOCSFF")?;
        check(uapi::EVIOCRMFF == 0x4004_4581, "EVIOCRMFF")?;
        check(uapi::EVIOCGEFFECTS == 0x8004_4584, "EVIOCGEFFECTS")?;
        check(uapi::EVIOCGRAB == 0x4004_4590, "EVIOCGRAB")?;
        check(uapi::EVIOCREVOKE == 0x4004_4591, "EVIOCREVOKE")?;
        check(uapi::EVIOCGMASK == 0x8010_4592, "EVIOCGMASK")?;
        check(uapi::EVIOCSMASK == 0x4010_4593, "EVIOCSMASK")?;
        check(uapi::EVIOCSCLOCKID == 0x4004_45a0, "EVIOCSCLOCKID")?;
        check(uapi::eviocgname(256) == 0x8100_4506, "EVIOCGNAME(256)")?;
        check(uapi::eviocgbit(1, 96) == 0x8060_4521, "EVIOCGBIT(1, 96)")
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_evdev_uapi_numbers);

fn smoke_evdev_identity_ioctls() -> TestResult {
    run(|| {
        let mut caps = keyboard();
        caps.name = "Test Keyboard".into();
        caps.id = narf_input::evdev::InputId::new(3, 0x1050, 0x0407, 0x0110);
        let device = Device::new(caps);
        let client = device.open()?;
        let mem = &client.memory;

        check(client.ioctl(uapi::EVIOCGVERSION, ARG) == Ok(0), "version")?;
        check(mem.get_u32(ARG) == 0x01_0001, "EV_VERSION is 1.0.1")?;
        check(client.ioctl(uapi::EVIOCGID, ARG) == Ok(0), "id")?;
        check(
            mem.get(ARG, 8) == [3, 0, 0x50, 0x10, 0x07, 0x04, 0x10, 0x01],
            "struct input_id",
        )?;

        // The strings return their length with the NUL, cut to the buffer.
        check(client.ioctl(uapi::eviocgname(64), ARG) == Ok(14), "name")?;
        check(mem.get(ARG, 14) == b"Test Keyboard\0", "name text")?;
        check(
            client.ioctl(uapi::eviocgname(4), ARG) == Ok(4),
            "short name",
        )?;
        check(mem.get(ARG, 4) == b"Test", "short name text")?;

        // Bitmaps are whole longs, cut to the buffer.
        check(client.ioctl(uapi::eviocgbit(0, 64), ARG) == Ok(8), "types")?;
        check(
            mem.get_u32(ARG) == 1 << 0 | 1 << 1 | 1 << 4,
            "EV_SYN, EV_KEY and EV_MSC",
        )?;
        check(client.ioctl(uapi::eviocgbit(1, 256), ARG) == Ok(96), "keys")?;
        check(
            client.ioctl(uapi::eviocgbit(0x14, 8), ARG) == Err(FsError::InvalidData),
            "EV_REP has no bitmap",
        )?;
        check(client.ioctl(uapi::eviocgprop(64), ARG) == Ok(8), "props")?;
        check(
            client.ioctl(uapi::eviocguniq(64), ARG) == Err(FsError::NotFound),
            "no unique string",
        )?;

        // No autorepeat is ENOSYS, no axes and an unknown request EINVAL.
        check(
            client.ioctl(uapi::EVIOCGREP, ARG) == Err(FsError::NotImplemented),
            "EVIOCGREP without EV_REP",
        )?;
        check(
            client.ioctl(eviocgabs(0), ARG) == Err(FsError::InvalidData),
            "EVIOCGABS without axes",
        )?;
        check(
            client.ioctl(0x8004_45ff, ARG) == Err(FsError::InvalidData),
            "an unknown request",
        )?;
        check(
            client.ioctl(uapi::EVIOCGID, 0xffff_0000) == Err(FsError::BadAddress),
            "a bad pointer",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_evdev_identity_ioctls);

fn smoke_evdev_keycode_ioctls() -> TestResult {
    run(|| {
        let device = Device::new(keyboard());
        let client = device.open()?;
        let mem = &client.memory;

        // Legacy: { scancode, keycode }.
        mem.put(ARG, &0x7_0005u32.to_ne_bytes());
        check(client.ioctl(uapi::EVIOCGKEYCODE, ARG) == Ok(0), "get")?;
        check(mem.get_u32(ARG + 4) == u32::from(key::KEY_B), "KEY_B")?;
        mem.put(ARG, &0x7_00ffu32.to_ne_bytes());
        check(
            client.ioctl(uapi::EVIOCGKEYCODE, ARG) == Err(FsError::InvalidData),
            "no such scancode",
        )?;

        // V2 by index fills in the row; walking it ends in EINVAL.
        let by_index = |index| client.keymap_ioctl(uapi::EVIOCGKEYCODE_V2, 1, 0, index, 0, 0);
        check(by_index(1) == Ok(0), "row 1")?;
        check(mem.get(ARG, 4) == [1, 4, 1, 0], "flags, len, index")?;
        check(mem.get_u32(ARG + 4) == u32::from(key::KEY_B), "row 1 key")?;
        check(mem.get_u32(ARG + 8) == 0x7_0005, "row 1 scancode")?;
        check(by_index(2) == Ok(0), "row 2")?;
        check(mem.get_u32(ARG + 4) == 0, "row 2 is unmapped")?;
        check(by_index(3) == Err(FsError::InvalidData), "past the end")?;

        // A scancode is 1, 2 or 4 bytes; a keycode at most KEY_MAX.
        let set = |len, keycode| {
            client.keymap_ioctl(uapi::EVIOCSKEYCODE_V2, 0, len, 0, keycode, 0x7_0068)
        };
        check(set(3, 1) == Err(FsError::InvalidData), "3-byte scancode")?;
        check(set(4, 0x300) == Err(FsError::InvalidData), "KEY_MAX + 1")?;
        check(set(4, 0x1_001e) == Err(FsError::InvalidData), "no wrap")?;
        check(set(4, 183) == Ok(0), "set KEY_F13")?;
        check(
            client.keymap_ioctl(uapi::EVIOCSKEYCODE_V2, 1, 33, 0, 1, 0)
                == Err(FsError::InvalidData),
            "len past the array",
        )?;

        // The capability bitmap follows, for this and every other client.
        let other = device.open()?;
        check(
            other.ioctl(uapi::eviocgbit(1, 96), ARG) == Ok(96),
            "key bitmap",
        )?;
        let keys = other.memory.get(ARG, 96);
        check(keys[183 / 8] & 1 << (183 % 8) != 0, "KEY_F13 is declared")?;

        // And so do the events.
        dispatch_key_with_scan_to_node(&device.node, 0, true, 0x7_0068);
        check(
            client.read() == Ok(vec![(4, 4, 0x7_0068), (1, 183, 1), SYN]),
            "the key reports KEY_F13",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_evdev_keycode_ioctls);

fn smoke_evdev_remap_releases_held_key() -> TestResult {
    run(|| {
        let device = Device::new(keyboard());
        let client = device.open()?;
        dispatch_key_with_scan_to_node(&device.node, key::KEY_A, true, 0x7_0004);
        let _ = client.read();

        // Unmapping `a` while it is down: its release would come under no
        // keycode at all, so the core sends it now.
        client.memory.put(ARG, &0x7_0004u32.to_ne_bytes());
        client.memory.put(ARG + 4, &0u32.to_ne_bytes());
        check(client.ioctl(uapi::EVIOCSKEYCODE, ARG) == Ok(0), "unmap")?;
        check(
            client.read() == Ok(vec![(1, key::KEY_A, 0), (0, 0, 1)]),
            "the held key is released",
        )?;
        check(
            client.ioctl(uapi::eviocgbit(1, 96), ARG) == Ok(96),
            "key bitmap",
        )?;
        let keys = client.memory.get(ARG, 96);
        check(keys[30 / 8] & 1 << (30 % 8) == 0, "KEY_A is withdrawn")?;

        // An unmapped key still tells which scancode it sends.
        dispatch_key_with_scan_to_node(&device.node, key::KEY_A, false, 0x7_0004);
        check(
            client.read() == Ok(vec![(4, 4, 0x7_0004), SYN]),
            "only MSC_SCAN for an unmapped key",
        )?;

        // Moved to another keycode while down, a key is released as the old
        // one only: nobody saw the new one go down.
        let press = |pressed| {
            dispatch_key_with_scan_to_node(&device.node, key::KEY_B, pressed, 0x7_0005);
        };
        press(true);
        let _ = client.read();
        client.memory.put(ARG, &0x7_0005u32.to_ne_bytes());
        client.memory.put(ARG + 4, &59u32.to_ne_bytes());
        check(client.ioctl(uapi::EVIOCSKEYCODE, ARG) == Ok(0), "remap")?;
        press(false);
        check(
            client.read() == Ok(vec![(1, key::KEY_B, 0), (0, 0, 1), (4, 4, 0x7_0005), SYN]),
            "one release, of the key that was pressed",
        )
    })
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_evdev_remap_releases_held_key
);

/// The in-kernel console hears of the release too, or its Shift would stay
/// down.
fn smoke_evdev_remap_releases_held_modifier() -> TestResult {
    const SHIFT_USAGE: u32 = 0x7_00e1;
    const KEY_LEFTSHIFT: u16 = narf_input::KeyCode::LeftShift as u16;
    let result = run(|| {
        let mut keymap = Keymap::new();
        keymap.push(SHIFT_USAGE, KEY_LEFTSHIFT);
        let mut caps = DeviceCaps::new();
        caps.set_keymap(keymap);
        let device = Device::new(caps);
        let client = device.open()?;
        narf_input::__reset_modifiers_for_test();
        let _ = narf_input::push_key(narf_input::KeyCode::LeftShift, true);
        dispatch_key_with_scan_to_node(&device.node, KEY_LEFTSHIFT, true, SHIFT_USAGE);
        client.memory.put(ARG, &SHIFT_USAGE.to_ne_bytes());
        client.memory.put(ARG + 4, &59u32.to_ne_bytes());
        check(client.ioctl(uapi::EVIOCSKEYCODE, ARG) == Ok(0), "remap")?;
        check(
            narf_input::current_modifiers().bits() == 0,
            "the console still has Shift down",
        )
    });
    narf_input::__reset_modifiers_for_test();
    result
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_evdev_remap_releases_held_modifier
);

fn smoke_evdev_event_masks() -> TestResult {
    run(|| {
        let device = Device::new(keyboard());
        let masked = device.open()?;
        let plain = device.open()?;

        // Until one is set, a mask reads as all ones; bytes past what the
        // kernel has are zeroed.
        check(
            masked.mask_ioctl(uapi::EVIOCGMASK, 4, 16) == Ok(0),
            "default mask",
        )?;
        let mut expected = [0xffu8; 16];
        expected[8..].fill(0);
        check(masked.memory.get(256, 16) == expected, "default bits")?;
        check(
            masked.mask_ioctl(uapi::EVIOCGMASK, 0x1f, 8) == Ok(0)
                && masked.memory.get(256, 8) == [0; 8],
            "a type without a mask reads as zeroes",
        )?;
        check(
            masked.set_mask(0x1f, &[0; 3]) == Ok(0),
            "a type without a mask accepts anything",
        )?;
        check(
            masked.set_mask(1, &[0; 3]) == Err(FsError::InvalidData),
            "whole longs only",
        )?;

        // Only KEY_A of the keys, and no EV_MSC.
        let mut keys = [0u8; 96];
        keys[3] = 1 << 6;
        check(masked.set_mask(1, &keys) == Ok(0), "key mask")?;
        check(masked.set_mask(4, &[0; 8]) == Ok(0), "MSC mask")?;
        check(
            masked.mask_ioctl(uapi::EVIOCGMASK, 1, 96) == Ok(0)
                && masked.memory.get(256, 96) == keys,
            "the mask reads back",
        )?;
        for (scan, code) in [(0x7_0005, key::KEY_B), (0x7_0004, key::KEY_A)] {
            dispatch_key_with_scan_to_node(&device.node, code, true, scan);
        }
        // The frame for `b` has nothing left in it, so its SYN_REPORT goes
        // too, and it must not wake the client.
        check(
            masked.read() == Ok(vec![(1, key::KEY_A, 1), SYN]),
            "the masked client sees only KEY_A",
        )?;
        check(
            plain.read()
                == Ok(vec![
                    (4, 4, 0x7_0005),
                    (1, key::KEY_B, 1),
                    SYN,
                    (4, 4, 0x7_0004),
                    (1, key::KEY_A, 1),
                    SYN,
                ]),
            "a mask is one client's own",
        )?;

        // The mask of types, 0, hides EV_KEY whole.
        check(
            masked.set_mask(0, &[!(1 << 1), 0xff, 0xff, 0xff, 0, 0, 0, 0]) == Ok(0),
            "type mask",
        )?;
        dispatch_key_with_scan_to_node(&device.node, key::KEY_A, false, 0x7_0004);
        check(
            masked.read() == Err(FsError::WouldBlock) && masked.poll() & POLL_IN == 0,
            "a masked type wakes nobody",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_evdev_event_masks);

fn smoke_evdev_absinfo_ioctls() -> TestResult {
    run(|| {
        let mut caps = DeviceCaps::new();
        let info = AxisInfo {
            min: -10,
            max: 1000,
            fuzz: 2,
            flat: 3,
            res: 40,
        };
        caps.add_abs_info(abs::ABS_X, info);
        caps.add_abs_info(abs::ABS_MT_SLOT, AxisInfo { max: 4, ..info });
        let device = Device::new(caps);
        let client = device.open()?;
        device.emit(EventType::Abs, abs::ABS_X, 500);

        let get = |axis| {
            let result = client.ioctl(eviocgabs(axis), ARG);
            let bytes = client.memory.get(ARG, 24);
            let fields: Vec<i32> = bytes
                .chunks_exact(4)
                .map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
                .collect();
            (result, fields)
        };
        check(
            get(abs::ABS_X) == (Ok(0), vec![500, -10, 1000, 2, 3, 40]),
            "EVIOCGABS",
        )?;

        let put = |fields: [i32; 6]| {
            for (i, field) in fields.iter().enumerate() {
                client.memory.put(ARG + 4 * i as u64, &field.to_ne_bytes());
            }
        };
        put([7, 0, 255, 1, 5, 12]);
        check(client.ioctl(eviocsabs(abs::ABS_X), ARG) == Ok(0), "set")?;
        check(
            get(abs::ABS_X) == (Ok(0), vec![7, 0, 255, 1, 5, 12]),
            "EVIOCSABS sticks",
        )?;
        check(
            ROUTER
                .caps(device.id)
                .and_then(|caps| caps.abs_info(abs::ABS_X))
                .is_some_and(|info| info.max == 255),
            "every other view has the new range",
        )?;

        // The struct from before `resolution` is 20 bytes and clears it.
        put([8, 0, 127, 0, 0, 99]);
        let short = eviocsabs(abs::ABS_X) - (4 << 16);
        check(client.ioctl(short, ARG) == Ok(0), "20-byte set")?;
        check(
            get(abs::ABS_X) == (Ok(0), vec![8, 0, 127, 0, 0, 0]),
            "a 20-byte set has no resolution",
        )?;

        check(
            client.ioctl(eviocsabs(abs::ABS_MT_SLOT), ARG) == Err(FsError::InvalidData),
            "the slot count is fixed",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_evdev_absinfo_ioctls);

fn smoke_evdev_grab_and_revoke() -> TestResult {
    run(|| {
        let device = Device::new(keyboard());
        let holder = device.open()?;
        let other = device.open()?;

        check(
            holder.ioctl(uapi::EVIOCGRAB, 0) == Err(FsError::InvalidData),
            "nothing to release",
        )?;
        check(holder.ioctl(uapi::EVIOCGRAB, 1) == Ok(0), "grab")?;
        check(
            holder.ioctl(uapi::EVIOCGRAB, 1) == Err(FsError::Busy)
                && other.ioctl(uapi::EVIOCGRAB, 1) == Err(FsError::Busy),
            "one grab at a time, the holder's included",
        )?;
        check(
            other.ioctl(uapi::EVIOCGRAB, 0) == Err(FsError::InvalidData),
            "only the holder releases it",
        )?;
        device.emit(EventType::Key, key::KEY_A, 1);
        device.sync();
        check(
            other.read() == Err(FsError::WouldBlock) && other.poll() & POLL_IN == 0,
            "a grabbed device is quiet for the others",
        )?;
        check(
            holder.read() == Ok(vec![(1, key::KEY_A, 1), SYN]),
            "the holder gets the events",
        )?;

        // Closing the holder's file ends the grab.
        drop(holder);
        check(other.ioctl(uapi::EVIOCGRAB, 1) == Ok(0), "grab is free")?;

        // `ioctl(fd, EVIOCREVOKE, NULL)` is what logind sends.
        check(
            other.ioctl(uapi::EVIOCREVOKE, 1) == Err(FsError::InvalidData),
            "EVIOCREVOKE takes no argument",
        )?;
        check(other.ioctl(uapi::EVIOCREVOKE, 0) == Ok(0), "revoke")?;
        let third = device.open()?;
        check(third.ioctl(uapi::EVIOCGRAB, 1) == Ok(0), "revoke ungrabs")?;
        device.emit(EventType::Key, key::KEY_A, 0);
        check(
            other.read() == Err(FsError::NoDevice)
                && other.ioctl(uapi::EVIOCGVERSION, ARG) == Err(FsError::NoDevice)
                && wait_sync(other.file.write(0, &[])) == Err(FsError::NoDevice),
            "a revoked file is ENODEV",
        )?;
        check(
            other.poll() == POLL_HUP | POLL_ERR,
            "a revoked file polls as hung up",
        )
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_evdev_grab_and_revoke);

fn smoke_evdev_clock_selection() -> TestResult {
    run(|| {
        let device = Device::new(keyboard());
        let client = device.open()?;
        let set = |clockid: u32| {
            client.memory.put(ARG, &clockid.to_ne_bytes());
            client.ioctl(uapi::EVIOCSCLOCKID, ARG)
        };
        let seconds = || {
            let mut buf = [0u8; LINUX_INPUT_EVENT_SIZE * 4];
            wait_sync(client.file.read(0, &mut buf)).map(|_| {
                u64::from_ne_bytes([
                    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                ])
            })
        };
        check(set(2) == Err(FsError::InvalidData), "CPU-time clock")?;

        // CLOCK_REALTIME until asked otherwise.
        let stamp = 5_000_000_000;
        let wall = narf_time::wall::wall_offset_ns();
        let event = EvdevEvent {
            time: stamp,
            type_: EventType::Key,
            code: key::KEY_A,
            value: 1,
        };
        let press = || {
            device.node.dispatch(event);
            device.sync();
        };
        press();
        check(
            seconds() == Ok(stamp.saturating_add_signed(wall) / 1_000_000_000),
            "the first clock is the wall clock",
        )?;

        // Changing the clock throws queued events away and says so; the
        // same clock again, or an empty queue, changes nothing.
        press();
        check(set(0) == Ok(0), "same clock")?;
        check(client.poll() & POLL_IN != 0, "keeps the queue")?;
        check(set(1) == Ok(0), "CLOCK_MONOTONIC")?;
        check(
            client.read() == Err(FsError::WouldBlock),
            "SYN_DROPPED waits for a frame",
        )?;
        press();
        check(
            client.read() == Ok(vec![SYN_DROPPED, (1, key::KEY_A, 1), SYN]),
            "SYN_DROPPED",
        )?;
        check(set(7) == Ok(0) && set(1) == Ok(0), "CLOCK_BOOTTIME")?;
        check(client.read() == Err(FsError::WouldBlock), "nothing lost")?;
        press();
        check(seconds() == Ok(5), "monotonic time")
    })
}
kernel_test_in!("filesystem/devfs_input", smoke_evdev_clock_selection);

fn smoke_evdev_state_ioctl_drops_queued_events() -> TestResult {
    run(|| {
        let mut caps = keyboard();
        caps.add_rel(rel::REL_X);
        let device = Device::new(caps);
        let client = device.open()?;
        device.emit(EventType::Key, key::KEY_A, 1);
        device.sync();
        device.emit(EventType::Key, key::KEY_B, 1);
        device.emit(EventType::Rel, rel::REL_X, 4);
        device.sync();

        // The bitmap has both keys down already, so reporting their presses
        // afterwards would count them twice. The motion stays, and so does
        // the one SYN_REPORT that still closes something.
        check(client.ioctl(uapi::eviocgkey(96), ARG) == Ok(96), "state")?;
        let keys = client.memory.get(ARG, 96);
        check(
            keys[3] == 1 << 6 && keys[6] == 1 << 0,
            "KEY_A and KEY_B are down",
        )?;
        check(
            client.read() == Ok(vec![SYN, (2, rel::REL_X, 4), SYN]),
            "only the other events are left",
        )?;

        // If the answer cannot be delivered, the client has to resync.
        device.emit(EventType::Key, key::KEY_A, 0);
        device.sync();
        check(
            client.ioctl(uapi::eviocgkey(96), 0xffff_0000) == Err(FsError::BadAddress),
            "bad pointer",
        )?;
        device.emit(EventType::Rel, rel::REL_X, 5);
        device.sync();
        check(
            client.read() == Ok(vec![SYN, SYN_DROPPED, (2, rel::REL_X, 5), SYN]),
            "SYN_DROPPED after a lost answer",
        )
    })
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_evdev_state_ioctl_drops_queued_events
);

fn smoke_evdev_open_and_read_semantics() -> TestResult {
    run(|| {
        let device = Device::new(keyboard());
        device.emit(EventType::Key, key::KEY_A, 1);
        device.sync();
        let name = alloc::format!("event{}", device.id.0 - 1);
        let node = DevInputDir.lookup(&name).ok_or("the node must exist")?;

        // Looking at the node is not opening the device.
        check(device.node.reader_count() == 0, "a lookup is no reader")?;
        check(node.poll_readiness() == 0, "the node itself never polls")?;
        let open = |node: &TcbArc<dyn FileOps>| match node.open_instance_checked(false) {
            Ok(Some(file)) => Ok(file),
            _ => Err("open must give a client"),
        };
        let first = open(&node)?;
        let second = open(&node)?;
        check(device.node.reader_count() == 2, "two readers")?;

        // Each client polls for its own queue.
        check(
            first.poll_readiness() & POLL_IN != 0 && second.poll_readiness() & POLL_IN == 0,
            "the first open takes the waiting event",
        )?;
        let mut buf = [0u8; LINUX_INPUT_EVENT_SIZE * 4];
        check(
            wait_sync(first.read(0, &mut buf[..10])) == Err(FsError::InvalidData),
            "less than one record",
        )?;
        check(wait_sync(first.read(0, &mut [])) == Ok(0), "empty buffer")?;
        check(
            wait_sync(first.read(0, &mut buf)) == Ok(2 * LINUX_INPUT_EVENT_SIZE),
            "one frame",
        )?;

        // A blocking read waits on the readiness cell, so the event it
        // waited for is read once and not left behind for the next read.
        check(
            wait_sync(first.read(0, &mut buf)) == Err(FsError::WouldBlock),
            "an empty queue is would-block",
        )?;
        // An event is not readable before its frame is closed.
        device.emit(EventType::Key, key::KEY_A, 0);
        check(
            first.poll_readiness() & POLL_IN == 0
                && wait_sync(first.read(0, &mut buf)) == Err(FsError::WouldBlock),
            "half a frame",
        )?;
        device.sync();
        check(first.poll_readiness() & POLL_IN != 0, "readable again")?;
        check(
            wait_sync(first.read(0, &mut buf)) == Ok(2 * LINUX_INPUT_EVENT_SIZE)
                && wait_sync(first.read(0, &mut buf)) == Err(FsError::WouldBlock),
            "delivered once",
        )?;
        check(
            first.poll_readiness() & (POLL_IN | POLL_OUT) == POLL_OUT,
            "drained and writable",
        )?;

        // Unplugged: ENODEV, whatever was queued, and no new opens.
        drop(device);
        check(
            wait_sync(second.read(0, &mut buf)) == Err(FsError::NoDevice)
                && second.poll_readiness() & (POLL_HUP | POLL_ERR | POLL_OUT)
                    == POLL_HUP | POLL_ERR,
            "an unplugged device is gone",
        )?;
        check(
            matches!(node.open_instance_checked(false), Err(FsError::NoDevice)),
            "open after unplug",
        )
    })
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_evdev_open_and_read_semantics
);
