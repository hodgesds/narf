// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Power attribute/error fixtures follow Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! fs/sysfs/file.c::sysfs_kf_seq_show/sysfs_kf_read and
//! drivers/power/supply/power_supply_sysfs.c::power_supply_show_property.
//! Fixtures use NARF synthetic kobjects, with no Linux C or hardware accesses.
//!
//! Smoke tests for `sysfs` (kobject hierarchy) and `uevent` (hotplug).
//!
//! Covers:
//!   1. Kobject create with parent
//!   2. Kobject attr show: `name → "foo\n"`
//!   3. Kobject path: `class/net/eth0` → `/sys/class/net/eth0`
//!   4. SysFs VFS lookup: `/sys/class/net/eth0/mtu` resolves + reads
//!   5. SysFs enumerate: `class/net` lists all registered interfaces
//!   6. Uevent ring: 3 emits + 3 reads, FIFO order
//!   7. Uevent format: ADD action produces message with required keys
//!   8. Block-device class auto-population: register a block device → see it
//!      under `/sys/class/block/`
//!   9. `kobject_emit_uevent` helper

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::sysfs::{
    class_device_register, class_register, kobject_add_attr, kobject_emit_uevent, Kobject, SysFs,
};
use crate::uevent::{self, UeventAction, UeventReader};
use crate::{FileType, FsInstance};

fn sysfs_text_read_propagates_driver_error() -> TestResult {
    use crate::{DirOps, FsError};
    use core::sync::atomic::{AtomicBool, Ordering};
    let node = Kobject::new_root("sensor-read");
    let failed = Arc::new(AtomicBool::new(true));
    let state = failed.clone();
    crate::sysfs::kobject_add_fallible_attr(&node, "sensor", move || {
        if state.load(Ordering::Relaxed) {
            Err(FsError::TransferTimedOut)
        } else {
            Ok("42500\n".into())
        }
    });
    let file = crate::sysfs::SysKobjDir { kobj: node }
        .lookup("sensor")
        .unwrap();
    let mut buf = [0xa5; 8];
    assert_eq!(narf_scheduler::block_on_spin(file.read(0, &mut [])), Ok(0));
    assert_eq!(
        narf_scheduler::block_on_spin(file.read(0, &mut buf)),
        Err(FsError::TransferTimedOut)
    );
    assert_eq!(buf, [0xa5; 8]);
    failed.store(false, Ordering::Relaxed);
    assert_eq!(narf_scheduler::block_on_spin(file.read(1, &mut buf)), Ok(5));
    assert_eq!(&buf[..5], b"2500\n");
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/notify",
    sysfs_text_read_propagates_driver_error
);

fn smoke_sysfs_notify_wakes_and_preserves_per_open_events() -> TestResult {
    use crate::{DirOps, POLL_ERR, POLL_PRI};
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::Poll;
    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let node = Kobject::new_root("notify-test");
    kobject_add_attr(&node, "value", || "value\n".into());
    kobject_add_attr(&node, "other", || "other\n".into());
    let dir = crate::sysfs::SysKobjDir { kobj: node.clone() };
    let inode = dir.lookup("value").unwrap();
    let first = inode.open_instance().unwrap();
    let second = inode.open_instance().unwrap();
    let other = dir.lookup("other").unwrap();
    let mut buf = [0; 16];
    for file in [&first, &second, &other] {
        if narf_scheduler::block_on_spin(file.read(0, &mut buf)).is_err() {
            return TestResult::Fail("initial attribute read");
        }
    }
    let count = Arc::new(Counter(AtomicUsize::new(0)));
    let waker = core::task::Waker::from(count.clone());
    // events=0 still includes ERR in poll/epoll. Arm both the parked poll
    // path and the persistent epoll path, then notify after registration.
    if first.arm_readiness(1, POLL_ERR, &waker) != Some(Poll::Pending)
        || second.arm_readiness_persistent(2, POLL_ERR, &waker) != Some(0)
    {
        return TestResult::Fail("sysfs waiter registration");
    }
    crate::sysfs::kobject_notify(&node, "value");
    if count.0.load(Ordering::SeqCst) != 2 {
        return TestResult::Fail("notify must wake both poll and epoll observers");
    }
    let changed = POLL_PRI | POLL_ERR;
    if first.poll_readiness() & changed != changed || other.poll_readiness() & changed != 0 {
        return TestResult::Fail("attribute notifications are not isolated");
    }
    // EOF/zero-byte probes must not consume the event without rereading.
    let _ = narf_scheduler::block_on_spin(first.read(99, &mut buf));
    let _ = narf_scheduler::block_on_spin(first.read(0, &mut []));
    if first.poll_readiness() & changed != changed {
        return TestResult::Fail("empty read consumed pending notification");
    }
    let _ = narf_scheduler::block_on_spin(first.read(0, &mut buf));
    if first.poll_readiness() & changed != 0 || second.poll_readiness() & changed != changed {
        return TestResult::Fail("separate opens shared a notification cursor");
    }
    first.disarm_readiness(1);
    let _ = narf_scheduler::block_on_spin(second.read(0, &mut buf));
    // A change preceding arm must also be returned, without requiring a
    // future notification. Repeated notifications must wake persistent users.
    crate::sysfs::kobject_notify(&node, "value");
    if count.0.load(Ordering::SeqCst) != 3
        || first.arm_readiness(3, POLL_ERR, &waker) != Some(Poll::Ready(POLL_ERR))
    {
        return TestResult::Fail("notification lost across rearm");
    }
    second.disarm_readiness(2);
    crate::sysfs::kobject_notify(&node, "value");
    if count.0.load(Ordering::SeqCst) != 3 {
        return TestResult::Fail("disarmed sysfs observer was woken");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/notify",
    smoke_sysfs_notify_wakes_and_preserves_per_open_events
);

fn smoke_sysfs_notify_during_show_remains_pending() -> TestResult {
    use crate::{DirOps, POLL_ERR};
    let node = Kobject::new_root("notify-during-show");
    let weak = TcbArc::downgrade(&node);
    kobject_add_attr(&node, "value", move || {
        if let Some(node) = weak.upgrade() {
            crate::sysfs::kobject_notify(&node, "value");
        }
        "changed\n".into()
    });
    let file = crate::sysfs::SysKobjDir { kobj: node }
        .lookup("value")
        .unwrap();
    let mut buf = [0; 16];
    if narf_scheduler::block_on_spin(file.read(0, &mut buf)) != Ok(8)
        || file.poll_readiness() & POLL_ERR == 0
    {
        return TestResult::Fail("read lost a concurrent attribute notification");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/notify",
    smoke_sysfs_notify_during_show_remains_pending
);

fn smoke_input_hotplug_publication() -> TestResult {
    use narf_input::evdev::{DeviceCaps, ROUTER};

    crate::sysfs::populate_input_class();
    let mut reader = UeventReader::new();
    let mut caps = DeviceCaps {
        name: String::from("late USB keyboard regression"),
        ..DeviceCaps::default()
    };
    caps.add_key(30);
    let (id, node) = ROUTER.register_device(caps);
    let n = id.0 - 1;
    let result = (|| {
        let root = crate::sysfs::get_root();
        let parent = root
            .get_child("devices")?
            .get_child("platform")?
            .get_child("narf-input")?;
        let input = parent.get_child(&alloc::format!("input{}", n))?;
        let event = input.get_child(&alloc::format!("event{}", n))?;
        let class = root.get_child("class")?.get_child("input")?;
        let chars = root.get_child("dev")?.get_child("char")?;
        if event.attr_show("dev")? != alloc::format!("13:{}\n", 64 + n)
            || class.get_symlink(&alloc::format!("event{}", n)).is_none()
            || chars
                .get_symlink(&alloc::format!("13:{}", 64 + n))
                .is_none()
        {
            return None;
        }
        let added = reader.drain(16);
        if added.len() != 2
            || added[0].action != UeventAction::Add
            || added[1].action != UeventAction::Add
            || added[0].devpath != input.path().trim_start_matches("/sys")
            || added[1].devpath != event.path().trim_start_matches("/sys")
            || added.iter().any(|env| env.subsystem != "input")
        {
            return None;
        }
        crate::sysfs::populate_input_class();
        if !TcbArc::ptr_eq(&input, &parent.get_child(&alloc::format!("input{}", n))?)
            || !reader.drain(16).is_empty()
        {
            return None;
        }
        ROUTER.unregister_device(id);
        let removed = reader.drain(16);
        if removed.len() != 2
            || removed[0].action != UeventAction::Remove
            || removed[1].action != UeventAction::Remove
            || removed[0].devpath != added[1].devpath
            || removed[1].devpath != added[0].devpath
            || parent.get_child(&alloc::format!("input{}", n)).is_some()
            || class.get_symlink(&alloc::format!("event{}", n)).is_some()
            || class.get_symlink(&alloc::format!("input{}", n)).is_some()
            || chars
                .get_symlink(&alloc::format!("13:{}", 64 + n))
                .is_some()
            || node.is_alive()
        {
            return None;
        }
        Some(())
    })();
    ROUTER.unregister_device(id);
    if result.is_some() {
        TestResult::Pass
    } else {
        TestResult::Fail("late input device discovery, notification or removal is inconsistent")
    }
}
kernel_test_in!("filesystem/input-hotplug", smoke_input_hotplug_publication);

fn smoke_input_sysfs_id_subdir() -> TestResult {
    use narf_input::evdev::{bus, DeviceCaps, InputId, ROUTER};

    crate::sysfs::populate_input_class();
    let mut caps = DeviceCaps {
        name: String::from("id subdir fixture"),
        id: InputId::new(bus::USB, 0x046d, 0xc31c, 0x0111),
        ..DeviceCaps::default()
    };
    caps.add_key(30);
    let (id, _node) = ROUTER.register_device(caps);
    let n = id.0 - 1;
    let result = (|| {
        use crate::DirOps;
        let root = crate::sysfs::get_root();
        let input = root
            .get_child("devices")?
            .get_child("platform")?
            .get_child("narf-input")?
            .get_child(&alloc::format!("input{}", n))?;
        // `id/` is a real child directory, not a slash-named attr: the
        // attr map of inputN holds no "id/…" entry, while get_child
        // resolves the directory itself.
        if input.attr_show("id/bustype").is_some() {
            return None;
        }
        let id_dir = input.get_child("id")?;
        // Linux "%04x\n" form (drivers/input/input.c INPUT_DEV_ID_ATTR),
        // not the "%x" form of the uevent PRODUCT= line.
        if id_dir.attr_show("bustype")? != "0003\n"
            || id_dir.attr_show("vendor")? != "046d\n"
            || id_dir.attr_show("product")? != "c31c\n"
            || id_dir.attr_show("version")? != "0111\n"
        {
            return None;
        }
        // The uevent PRODUCT= line stays byte-identical ("%x" form).
        let uevent = input.attr_show("uevent")?;
        if !uevent.starts_with("PRODUCT=3/46d/c31c/111\n") {
            return None;
        }
        // Walkable through the VFS: lookup_dir resolves `id/` and the
        // directory enumerates all four files.
        let dir = crate::sysfs::SysKobjDir { kobj: input };
        let id_vfs = dir.lookup_dir("id")?;
        let names: Vec<String> = id_vfs
            .enumerate(0, 16)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        for want in ["bustype", "vendor", "product", "version"] {
            if !names.iter().any(|name| name == want) {
                return None;
            }
        }
        // Each id file also resolves as a VFS file.
        id_vfs.lookup("vendor")?;
        Some(())
    })();
    ROUTER.unregister_device(id);
    if result.is_some() {
        TestResult::Pass
    } else {
        TestResult::Fail("inputN id/ subdirectory missing, misformatted, or not walkable")
    }
}
kernel_test_in!("filesystem/input-id-subdir", smoke_input_sysfs_id_subdir);

// ── Minimal fake block device for tests ───────────────────────────────

use alloc::vec;

struct FakeBlock {
    #[allow(dead_code)]
    data: narf_lib::sync::IrqSafeSpinLock<Vec<u8>>,
    lba_size: u32,
    capacity: u64,
}

impl core::fmt::Debug for FakeBlock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeBlock").finish()
    }
}

impl FakeBlock {
    // Returns TcbArc<dyn BlockDeviceSync> rather than Self so callers get the trait object directly.
    #[allow(clippy::new_ret_no_self)]
    fn new(lba_size: u32, cap: u64) -> TcbArc<dyn narf_block::BlockDeviceSync> {
        TcbArc::new(Self {
            data: narf_lib::sync::IrqSafeSpinLock::new(vec![
                0u8;
                (lba_size as usize) * (cap as usize)
            ]),
            lba_size,
            capacity: cap,
        })
    }
}

impl narf_block::BlockDeviceSync for FakeBlock {
    fn lba_size(&self) -> u32 {
        self.lba_size
    }
    fn capacity(&self) -> u64 {
        self.capacity
    }
    fn read(&self, _lba: u64, n: u16, out: &mut [u8]) -> Result<(), narf_block::BlockIoError> {
        let n_bytes = n as usize * self.lba_size as usize;
        if out.len() < n_bytes {
            return Err(narf_block::BlockIoError::BufferTooSmall);
        }
        out[..n_bytes].fill(0);
        Ok(())
    }
    fn write(&self, _lba: u64, _n: u16, _data: &[u8]) -> Result<(), narf_block::BlockIoError> {
        Ok(())
    }
}

// ── Poll helper ────────────────────────────────────────────────────────

fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn raw_waker() -> RawWaker {
        unsafe fn no_clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: raw_waker() returns a vtable whose no-op/no-clone fns are sound for a
    // single-threaded test poll; the RawWaker is not used after this scope.
    // SAFETY: Valid memory or trusted environment
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local mut binding that outlives this block; we do not move it.
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

// ── Test 1: Kobject create with parent ────────────────────────────────

fn smoke_sysfs_kobject_create_with_parent() -> TestResult {
    crate::sysfs::__reset_for_test();
    let parent = Kobject::new_root("testroot");
    let child = Kobject::new_child(parent.clone(), "child");
    if child.name() != "child" {
        return TestResult::Fail("child name mismatch");
    }
    if parent.get_child("child").is_none() {
        return TestResult::Fail("parent does not list child");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_sysfs_kobject_create_with_parent);

/// An absolute pointer (ABS axes + mouse buttons, no relative axes) must be
/// tagged `ID_INPUT_MOUSE`, NOT `ID_INPUT_TOUCHSCREEN` — that tag is what makes
/// libinput deliver it as a wl_pointer with `POINTER_MOTION_ABSOLUTE`. Tagging
/// it as a touchscreen routes it through touch handling and starves apps of
/// pointer/click events.
fn smoke_sysfs_abs_pointer_tagged_id_input_mouse() -> TestResult {
    use narf_input::evdev::{key, DeviceCaps};
    use narf_input::{abs, AxisInfo};

    let range = AxisInfo {
        min: 0,
        max: 0x7FFF,
        fuzz: 0,
        flat: 0,
        res: 0,
    };
    let mut caps = DeviceCaps::new();
    caps.add_abs_info(abs::ABS_X, range);
    caps.add_abs_info(abs::ABS_Y, range);
    caps.add_key(key::BTN_LEFT);

    let uevent = crate::sysfs::evdev_caps_uevent(&caps);
    if !uevent.contains("ID_INPUT_MOUSE=1") {
        return TestResult::Fail("absolute pointer not tagged ID_INPUT_MOUSE");
    }
    if uevent.contains("ID_INPUT_TOUCHSCREEN") {
        return TestResult::Fail("absolute pointer wrongly tagged ID_INPUT_TOUCHSCREEN");
    }
    if !uevent.contains("ABS=") {
        return TestResult::Fail("ABS capability bitmap missing from uevent");
    }
    if uevent.contains("REL=") {
        return TestResult::Fail("absolute pointer must not advertise REL axes");
    }

    // A touchscreen (abs axes, NO mouse buttons) still classifies as a
    // touchscreen — the split must not mis-tag genuine touch devices.
    let mut touch = DeviceCaps::new();
    touch.add_abs_info(abs::ABS_X, range);
    touch.add_abs_info(abs::ABS_Y, range);
    let tue = crate::sysfs::evdev_caps_uevent(&touch);
    if !tue.contains("ID_INPUT_TOUCHSCREEN=1") {
        return TestResult::Fail("buttonless absolute device should stay a touchscreen");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_sysfs_abs_pointer_tagged_id_input_mouse);

/// A gamepad is a joystick to udev, sticks or not; a keyboard that declares
/// every key code, gamepad buttons among them, stays a keyboard.
fn smoke_sysfs_gamepad_tagged_id_input_joystick() -> TestResult {
    use narf_input::evdev::{key, DeviceCaps};
    use narf_input::{abs, btn, AxisInfo};

    let mut pad = DeviceCaps::new();
    pad.add_key(btn::BTN_SOUTH);
    pad.add_key(btn::BTN_EAST);
    let buttons_only = crate::sysfs::evdev_caps_uevent(&pad);
    pad.add_abs_info(abs::ABS_X, AxisInfo::default());
    let with_stick = crate::sysfs::evdev_caps_uevent(&pad);
    for uevent in [buttons_only, with_stick] {
        if !uevent.contains("ID_INPUT_JOYSTICK=1") || uevent.contains("ID_INPUT_KEYBOARD") {
            return TestResult::Fail("gamepad not tagged ID_INPUT_JOYSTICK");
        }
    }

    let mut every_key = DeviceCaps::new();
    for code in 1..=key::KEY_MAX {
        if !(key::BTN_LEFT..btn::BTN_TRIGGER).contains(&code) {
            every_key.add_key(code);
        }
    }
    let uevent = crate::sysfs::evdev_caps_uevent(&every_key);
    if !uevent.contains("ID_INPUT_KEYBOARD=1") || uevent.contains("ID_INPUT_JOYSTICK") {
        return TestResult::Fail("a keyboard with every key is no joystick");
    }

    // Pedals: two axes and nothing else.
    let mut pedals = DeviceCaps::new();
    pedals.add_abs_info(abs::ABS_GAS, AxisInfo::default());
    pedals.add_abs_info(abs::ABS_BRAKE, AxisInfo::default());
    if !crate::sysfs::evdev_caps_uevent(&pedals).contains("ID_INPUT_JOYSTICK=1") {
        return TestResult::Fail("pedals not tagged ID_INPUT_JOYSTICK");
    }
    // A pad's motion sensors: six axes and no key.
    let mut motion = DeviceCaps::new();
    for axis in abs::ABS_X..=abs::ABS_RZ {
        motion.add_abs_info(axis, AxisInfo::default());
    }
    let uevent = crate::sysfs::evdev_caps_uevent(&motion);
    if !uevent.contains("ID_INPUT_ACCELEROMETER=1") || uevent.contains("ID_INPUT_JOYSTICK") {
        return TestResult::Fail("motion sensors not tagged ID_INPUT_ACCELEROMETER");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_sysfs_gamepad_tagged_id_input_joystick);

/// Property-driven classification: a BUTTONPAD device (ABS_MT + ABS +
/// BTN_LEFT — the shape a PTP touchpad publishes) must be tagged
/// `ID_INPUT_TOUCHPAD`, not fall through the caps heuristic to
/// touchscreen/mouse; a DIRECT + BTN_TOOL_PEN device is a tablet.
fn smoke_sysfs_prop_classification_touchpad_and_tablet() -> TestResult {
    use narf_input::evdev::{key, prop, DeviceCaps};
    use narf_input::{abs, AxisInfo};

    let range = AxisInfo {
        min: 0,
        max: 0x7FFF,
        fuzz: 0,
        flat: 0,
        res: 0,
    };
    let mut pad = DeviceCaps::new();
    pad.add_abs_info(abs::ABS_X, range);
    pad.add_abs_info(abs::ABS_Y, range);
    pad.add_abs_info(abs::ABS_MT_POSITION_X, range);
    pad.add_abs_info(abs::ABS_MT_POSITION_Y, range);
    pad.add_key(key::BTN_LEFT);
    pad.add_key(key::BTN_TOUCH);
    pad.add_prop(prop::POINTER);
    pad.add_prop(prop::BUTTONPAD);
    let uevent = crate::sysfs::evdev_caps_uevent(&pad);
    if !uevent.contains("ID_INPUT_TOUCHPAD=1") {
        return TestResult::Fail("BUTTONPAD device not tagged ID_INPUT_TOUCHPAD");
    }
    if uevent.contains("ID_INPUT_TOUCHSCREEN") || uevent.contains("ID_INPUT_MOUSE") {
        return TestResult::Fail("BUTTONPAD device double-tagged by the heuristic");
    }
    if !uevent.contains("PROP=") {
        return TestResult::Fail("uevent must carry the PROP bitmap");
    }

    let mut pen = DeviceCaps::new();
    pen.add_abs_info(abs::ABS_X, range);
    pen.add_abs_info(abs::ABS_Y, range);
    pen.add_key(key::BTN_TOOL_PEN);
    pen.add_key(key::BTN_TOUCH);
    pen.add_prop(prop::DIRECT);
    let pue = crate::sysfs::evdev_caps_uevent(&pen);
    if !pue.contains("ID_INPUT_TABLET=1") {
        return TestResult::Fail("DIRECT pen device not tagged ID_INPUT_TABLET");
    }
    // Neither needs a property for udev.
    for (tool, tag) in [
        (narf_input::evdev::key::BTN_STYLUS, "ID_INPUT_TABLET=1"),
        (
            narf_input::evdev::key::BTN_TOOL_FINGER,
            "ID_INPUT_TOUCHPAD=1",
        ),
    ] {
        let mut caps = narf_input::evdev::DeviceCaps::new();
        caps.add_key(tool);
        caps.add_key(narf_input::evdev::key::BTN_TOUCH);
        caps.add_abs(narf_input::abs::ABS_X);
        caps.add_abs(narf_input::abs::ABS_Y);
        if !crate::sysfs::evdev_caps_uevent(&caps).contains(tag) {
            return TestResult::Fail("tablet or touchpad without a property is not tagged");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_sysfs_prop_classification_touchpad_and_tablet
);

// ── Test 2: Kobject attr show ──────────────────────────────────────────

fn smoke_sysfs_kobject_attr_show() -> TestResult {
    crate::sysfs::__reset_for_test();
    let kobj = Kobject::new_root("foo");
    kobject_add_attr(&kobj, "name", || "foo\n".to_string());
    match kobj.attr_show("name") {
        Some(ref s) if s == "foo\n" => TestResult::Pass,
        Some(_) => TestResult::Fail("attr_show returned wrong value"),
        None => TestResult::Fail("attr_show returned None"),
    }
}
kernel_test_in!("filesystem", smoke_sysfs_kobject_attr_show);

// ── Test 3: Kobject path ──────────────────────────────────────────────

fn smoke_sysfs_kobject_path() -> TestResult {
    crate::sysfs::__reset_for_test();
    let root = Kobject::new_root("class");
    let net = Kobject::new_child(root.clone(), "net");
    let eth0 = Kobject::new_child(net.clone(), "eth0");
    let path = eth0.path();
    if path != "/sys/class/net/eth0" {
        return TestResult::Fail("kobject path mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_sysfs_kobject_path);

// ── Test 4: SysFs VFS lookup ──────────────────────────────────────────

fn smoke_sysfs_vfs_lookup() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();

    // Build tree: /sys/class/net/eth0 with attr "mtu"
    let class = class_register("net");
    let eth0 = class_device_register(class, "eth0");
    kobject_add_attr(&eth0, "mtu", || "1500\n".to_string());

    // Mount sysfs on a test path.
    let auth = crate::bootstrap_mount_authority();
    let mnt = crate::registry().mount(&auth, "/smoke-sysfs-lookup", SysFs::new());
    let mount_handle = match mnt {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("SysFs mount failed"),
    };

    // Resolve mtu attr file.
    let result = crate::registry()
        .resolve_absolute("/smoke-sysfs-lookup/class/net/eth0/mtu", |fs, rel| {
            crate::resolve(fs.root(), rel).ok()
        })
        .flatten();

    let ops = match result {
        Some(o) => o,
        None => {
            let _ = crate::registry().unmount(&mount_handle, "/smoke-sysfs-lookup");
            return TestResult::Fail("resolve mtu failed");
        }
    };

    let mut buf = [0u8; 16];
    let n = poll_once(ops.read(0, &mut buf));
    let _ = crate::registry().unmount(&mount_handle, "/smoke-sysfs-lookup");

    match n {
        Some(Ok(n)) if n > 0 => {
            let got = core::str::from_utf8(&buf[..n]).unwrap_or("");
            if got == "1500\n" {
                TestResult::Pass
            } else {
                TestResult::Fail("mtu attr wrong value")
            }
        }
        _ => TestResult::Fail("read attr returned 0 or error"),
    }
}
kernel_test_in!("filesystem", smoke_sysfs_vfs_lookup);

// ── /sys/dev/char/<maj>:<min> symlink traversal ──────────────────────
//
// eudev/libudev resolve a device by devnum via /sys/dev/char/<maj>:<min>,
// realpath()ing it to the class node. elogind's seat enumeration
// (sd_device_new_from_device_id) depends on it; without the link a DRM card
// never attaches to seat0 and CanGraphical stays false. Verify the symlink
// registered by register_char_dev_link resolves through to the target's attrs.
fn smoke_sysfs_dev_char_link_traverses() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();

    // /sys/class/drm/card0 with a `uevent` attr, plus the /sys/dev/char link.
    let class = class_register("drm");
    let card0 = class_device_register(class, "card0");
    kobject_add_attr(&card0, "uevent", || "MAJOR=226\nMINOR=0\n".to_string());
    crate::sysfs::register_char_dev_link(226, 0, "drm", "card0");

    // Navigate the sysfs tree to /dev/char and read back the 226:0 symlink.
    // (resolve_async follows the link mid-path — covered by the resolver's own
    // symlink tests and verified live; here we assert the link exists with the
    // correct target, which is what register_char_dev_link is responsible for.)
    let fs = SysFs::new();
    let dev = match fs.root().lookup_dir("dev") {
        Some(d) => d,
        None => return TestResult::Fail("/sys/dev missing"),
    };
    let char_dir = match dev.lookup_dir("char") {
        Some(d) => d,
        None => return TestResult::Fail("/sys/dev/char missing"),
    };
    // /sys/dev/block must also exist so a udev scandir of it doesn't fail.
    if dev.lookup_dir("block").is_none() {
        return TestResult::Fail("/sys/dev/block missing");
    }
    // The symlink resolves via lookup() to a readlink-able file.
    let link = match char_dir.lookup("226:0") {
        Some(l) => l,
        None => return TestResult::Fail("/sys/dev/char/226:0 not registered"),
    };
    if link.stat().mode.file_type != FileType::Symlink {
        return TestResult::Fail("226:0 is not a symlink");
    }
    let mut buf = [0u8; 64];
    match poll_once(link.read(0, &mut buf)) {
        Some(Ok(n)) if n > 0 => {
            if core::str::from_utf8(&buf[..n]).unwrap_or("") == "../../class/drm/card0" {
                TestResult::Pass
            } else {
                TestResult::Fail("226:0 symlink target wrong")
            }
        }
        _ => TestResult::Fail("readlink 226:0 returned 0 or error"),
    }
}
kernel_test_in!("filesystem", smoke_sysfs_dev_char_link_traverses);

// ── Test 5: SysFs enumerate class/net ─────────────────────────────────

fn smoke_sysfs_enumerate_class_net() -> TestResult {
    crate::sysfs::__reset_for_test();

    let class = class_register("net");
    let _lo = class_device_register(class.clone(), "lo");
    let _eth1 = class_device_register(class.clone(), "eth1");

    // Access through the SysFs FsInstance.
    let fs = SysFs::new();
    let root = fs.root();
    let class_dir = match root.lookup_dir("class") {
        Some(d) => d,
        None => return TestResult::Fail("class dir missing"),
    };
    let net_dir = match class_dir.lookup_dir("net") {
        Some(d) => d,
        None => return TestResult::Fail("net dir missing"),
    };

    let entries = net_dir.enumerate(0, 64);
    let names: Vec<String> = entries.iter().map(|(n, _)| n.clone()).collect();

    if !names.iter().any(|n| n == "lo") {
        return TestResult::Fail("lo not listed in class/net");
    }
    if !names.iter().any(|n| n == "eth1") {
        return TestResult::Fail("eth1 not listed in class/net");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_sysfs_enumerate_class_net);

// ── Test 5b: /sys/class/net/<dev> attributes are Linux's ──────────────

/// `populate_net_class` publishes Linux's `net/core/net-sysfs.c` attributes
/// under the ifindex rtnetlink reports: udev keys its database on `ifindex`
/// (`n<ifindex>`) and reads INTERFACE/IFINDEX from `uevent`; NetworkManager
/// and udev's net_id builtin classify the link by `type`. `flags` is
/// `dev->flags` — never the volatile IFF_RUNNING — exactly as on Linux
/// (`0x1303` here for an up Ethernet NIC with packet-socket promisc and
/// all-multicast references, `0x9` for `lo`).
fn smoke_sysfs_class_net_attrs_are_linuxs() -> TestResult {
    use crate::sysfs::{NetDuplex, NetIfaceInfo, NetIfaceStats};
    crate::sysfs::__reset_for_test();
    fn two_devices() -> Vec<NetIfaceInfo> {
        alloc::vec![
            NetIfaceInfo {
                key: "lo".to_string(),
                name: "lo".to_string(),
                mac: [0; 6],
                mtu: 65536,
                link_up: true,
                carrier: true,
                ifindex: 1,
                arphrd: 772,
                addr_len: 6,
                flags: 0x9,
                name_assign_type: 2,
                tx_queue_len: 1000,
                ..NetIfaceInfo::default()
            },
            NetIfaceInfo {
                key: "eth0".to_string(),
                name: "eth0".to_string(),
                mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
                mtu: 1500,
                link_up: true,
                carrier: true,
                ifindex: 7,
                arphrd: 1,
                addr_len: 6,
                broadcast: [0xff; 6],
                flags: 0x1303,
                name_assign_type: 1,
                carrier_changes: 3,
                carrier_up_count: 2,
                carrier_down_count: 1,
                tx_queue_len: 1000,
                stats: NetIfaceStats {
                    rx_packets: 1,
                    tx_packets: 2,
                    rx_bytes: 3,
                    tx_bytes: 4,
                    rx_errors: 5,
                    tx_errors: 6,
                    rx_dropped: 7,
                    tx_dropped: 8,
                    multicast: 9,
                    collisions: 10,
                    rx_length_errors: 11,
                    rx_over_errors: 12,
                    rx_crc_errors: 13,
                    rx_frame_errors: 14,
                    rx_fifo_errors: 15,
                    rx_missed_errors: 16,
                    tx_aborted_errors: 17,
                    tx_carrier_errors: 18,
                    tx_fifo_errors: 19,
                    tx_heartbeat_errors: 20,
                    tx_window_errors: 21,
                    rx_compressed: 22,
                    tx_compressed: 23,
                    rx_nohandler: 24,
                },
                ..NetIfaceInfo::default()
            },
        ]
    }
    let settings = crate::sysfs::net_attrs::swap_link_settings(Some(|key| {
        (key == "eth0").then_some((Some(2500), Some(NetDuplex::Full)))
    }));
    crate::sysfs::install_net_snapshot_hook(two_devices);
    crate::sysfs::populate_net_class();
    let root = crate::sysfs::get_root();
    let class_net = root
        .get_child("class")
        .and_then(|class| class.get_child("net"));
    let attr = |dev: &str, name: &str| -> Option<String> {
        crate::sysfs::get_root()
            .get_child("devices")?
            .get_child("virtual")?
            .get_child("net")?
            .get_child(dev)?
            .attr_show(name)
    };
    let expect: [(&str, &str, &str); 35] = [
        ("eth0", "ifindex", "7\n"),
        ("eth0", "iflink", "7\n"),
        ("eth0", "type", "1\n"),
        ("eth0", "name_assign_type", "1\n"),
        ("eth0", "addr_assign_type", "0\n"),
        ("eth0", "addr_len", "6\n"),
        ("eth0", "dev_id", "0x0\n"),
        ("eth0", "dev_port", "0\n"),
        ("eth0", "link_mode", "0\n"),
        ("eth0", "netdev_group", "0\n"),
        ("eth0", "address", "52:54:00:12:34:56\n"),
        ("eth0", "broadcast", "ff:ff:ff:ff:ff:ff\n"),
        ("eth0", "operstate", "up\n"),
        ("eth0", "carrier", "1\n"),
        ("eth0", "speed", "2500\n"),
        ("eth0", "duplex", "full\n"),
        ("eth0", "dormant", "0\n"),
        ("eth0", "testing", "0\n"),
        ("eth0", "carrier_changes", "3\n"),
        ("eth0", "carrier_up_count", "2\n"),
        ("eth0", "carrier_down_count", "1\n"),
        ("eth0", "ifalias", ""),
        ("eth0", "tx_queue_len", "1000\n"),
        ("eth0", "gro_flush_timeout", "0\n"),
        ("eth0", "napi_defer_hard_irqs", "0\n"),
        ("eth0", "proto_down", "0\n"),
        ("eth0", "threaded", "0\n"),
        ("eth0", "flags", "0x1303\n"),
        ("eth0", "mtu", "1500\n"),
        ("eth0", "uevent", "INTERFACE=eth0\nIFINDEX=7\n"),
        ("lo", "ifindex", "1\n"),
        ("lo", "type", "772\n"),
        ("lo", "name_assign_type", "2\n"),
        ("lo", "operstate", "unknown\n"),
        ("lo", "flags", "0x9\n"),
    ];
    let mut verdict = TestResult::Pass;
    for (dev, name, want) in expect {
        if attr(dev, name).as_deref() != Some(want) {
            verdict = TestResult::Fail("a /sys/class/net attribute differs from Linux's");
            break;
        }
    }
    if class_net
        .as_ref()
        .and_then(|net| net.get_child("eth0"))
        .is_some()
        || class_net
            .as_ref()
            .and_then(|net| net.get_symlink("eth0"))
            .as_deref()
            != Some("../../devices/virtual/net/eth0")
    {
        verdict = TestResult::Fail("/sys/class/net/eth0 is not a canonical device symlink");
    }
    let stats = crate::sysfs::get_root()
        .get_child("devices")
        .and_then(|devices| devices.get_child("virtual"))
        .and_then(|virtual_devices| virtual_devices.get_child("net"))
        .and_then(|net| net.get_child("eth0"))
        .and_then(|eth0| eth0.get_child("statistics"));
    let required_stats = [
        ("rx_packets", "1\n"),
        ("tx_packets", "2\n"),
        ("rx_bytes", "3\n"),
        ("tx_bytes", "4\n"),
        ("rx_errors", "5\n"),
        ("tx_errors", "6\n"),
        ("rx_dropped", "7\n"),
        ("tx_dropped", "8\n"),
        ("multicast", "9\n"),
        ("collisions", "10\n"),
        ("rx_length_errors", "11\n"),
        ("rx_over_errors", "12\n"),
        ("rx_crc_errors", "13\n"),
        ("rx_frame_errors", "14\n"),
        ("rx_fifo_errors", "15\n"),
        ("rx_missed_errors", "16\n"),
        ("tx_aborted_errors", "17\n"),
        ("tx_carrier_errors", "18\n"),
        ("tx_fifo_errors", "19\n"),
        ("tx_heartbeat_errors", "20\n"),
        ("tx_window_errors", "21\n"),
        ("rx_compressed", "22\n"),
        ("tx_compressed", "23\n"),
        ("rx_nohandler", "24\n"),
    ];
    if stats.as_ref().is_none_or(|stats| {
        required_stats
            .iter()
            .any(|(name, value)| stats.attr_show(name).as_deref() != Some(value))
    }) {
        verdict = TestResult::Fail("/sys/class/net/eth0/statistics is incomplete");
    }
    crate::sysfs::net_attrs::swap_link_settings(settings);
    crate::sysfs::install_net_snapshot_hook(Vec::new);
    crate::sysfs::__reset_for_test();
    verdict
}
kernel_test_in!("filesystem", smoke_sysfs_class_net_attrs_are_linuxs);

/// `iflink_show`: the number that the network stack has now for the device that an
/// interface is stacked on, and the interface's own for one that is on none.
fn smoke_sysfs_iflink_is_the_lower_device() -> TestResult {
    use crate::sysfs::NetIfaceInfo;
    use core::sync::atomic::{AtomicU32, Ordering};
    static LOWER: AtomicU32 = AtomicU32::new(0);
    fn devices() -> Vec<NetIfaceInfo> {
        let dev = |name: &str, ifindex| NetIfaceInfo {
            key: name.to_string(),
            name: name.to_string(),
            ifindex,
            ..NetIfaceInfo::default()
        };
        alloc::vec![dev("eth0", 2), dev("eth0.97", 5)]
    }
    let iflink = |name: &str| -> Option<String> {
        crate::sysfs::get_root()
            .get_child("devices")?
            .get_child("virtual")?
            .get_child("net")?
            .get_child(name)?
            .attr_show("iflink")
    };
    crate::sysfs::__reset_for_test();
    crate::sysfs::install_net_snapshot_hook(devices);
    crate::sysfs::install_net_iflink_hook(|key| {
        (key == "eth0.97").then(|| LOWER.load(Ordering::Relaxed))
    });
    crate::sysfs::populate_net_class();
    let mut verdict = TestResult::Pass;
    for lower in [2, 77] {
        LOWER.store(lower, Ordering::Relaxed);
        if iflink("eth0.97") != Some(alloc::format!("{lower}\n"))
            || iflink("eth0").as_deref() != Some("2\n")
        {
            verdict = TestResult::Fail("iflink is not the number of the lower device");
        }
    }
    crate::sysfs::install_net_snapshot_hook(Vec::new);
    crate::sysfs::__reset_for_test();
    verdict
}
kernel_test_in!("filesystem", smoke_sysfs_iflink_is_the_lower_device);

/// Network devices must be real kobjects below `/sys/devices`, with the
/// `/sys/class/net` entries acting only as discovery symlinks. systemd-udevd
/// rejects a class-only `DEVPATH`; NetworkManager then reports reason 71
/// ("link is not initialized by udev") and never starts DHCP.
fn smoke_sysfs_net_boot_add_uses_canonical_device_paths() -> TestResult {
    use crate::sysfs::{NetIfaceInfo, NetPciParent};

    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    /// All of them are up, as only then `carrier` can be read (`carrier_show`).
    fn three_devices() -> Vec<NetIfaceInfo> {
        let mut devices = alloc::vec![
            NetIfaceInfo {
                key: "lo".to_string(),
                name: "lo".to_string(),
                mac: [0; 6],
                mtu: 65536,
                link_up: true,
                carrier: true,
                ifindex: 1,
                arphrd: 772,
                addr_len: 6,
                flags: 0x9,
                name_assign_type: 2,
                tx_queue_len: 1000,
                ..NetIfaceInfo::default()
            },
            NetIfaceInfo {
                key: "eth0".to_string(),
                name: "eth0".to_string(),
                mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
                mtu: 1500,
                link_up: true,
                carrier: true,
                ifindex: 2,
                arphrd: 1,
                addr_len: 6,
                broadcast: [0xff; 6],
                flags: 0x1003,
                name_assign_type: 1,
                tx_queue_len: 1000,
                pci_parent: Some(NetPciParent {
                    segment: 0,
                    bus: 0,
                    device: 3,
                    function: 0,
                    vendor_id: 0x8086,
                    device_id: 0x100e,
                    subsystem_vendor_id: 0x1af4,
                    subsystem_device_id: 0x1100,
                    class: 0x020000,
                    driver: "e1000".to_string(),
                }),
                ..NetIfaceInfo::default()
            },
        ];
        let mut second = devices[1].clone();
        second.key = "eth1".to_string();
        second.name = "eth1".to_string();
        second.ifindex = 3;
        second.mac[5] = 0x57;
        second.carrier = false;
        second.pci_parent.as_mut().unwrap().device = 4;
        devices.push(second);
        devices
    }

    crate::sysfs::install_net_snapshot_hook(three_devices);
    crate::sysfs::populate_net_class();
    crate::uevent::begin_boot_udevd_replay();
    let emitted = crate::sysfs::emit_net_device_add_events();
    let events = crate::uevent::boot_udevd_replay_reader().drain(16);

    let result = (|| {
        let root = crate::sysfs::get_root();
        let class_net = root
            .get_child("class")
            .and_then(|class| class.get_child("net"))
            .ok_or("/sys/class/net missing")?;
        if class_net.get_child("eth0").is_some()
            || class_net.get_symlink("eth0").as_deref()
                != Some("../../devices/pci0000:00/0000:00:03.0/net/eth0")
        {
            return Err("/sys/class/net/eth0 is not the canonical device symlink");
        }
        let pci_device = root
            .get_child("devices")
            .and_then(|devices| devices.get_child("pci0000:00"))
            .and_then(|host| host.get_child("0000:00:03.0"))
            .ok_or("canonical PCI parent missing")?;
        if pci_device.attr_show("vendor").as_deref() != Some("0x8086\n")
            || pci_device.attr_show("device").as_deref() != Some("0x100e\n")
            || pci_device.attr_show("class").as_deref() != Some("0x020000\n")
            || pci_device.get_symlink("subsystem").as_deref() != Some("../../../bus/pci")
            || pci_device.get_symlink("driver").as_deref() != Some("../../../bus/pci/drivers/e1000")
        {
            return Err("PCI parent identity or links are incomplete");
        }
        let canonical = pci_device
            .get_child("net")
            .and_then(|net| net.get_child("eth0"))
            .ok_or("canonical PCI-backed eth0 device missing")?;
        if canonical.attr_show("uevent").as_deref() != Some("INTERFACE=eth0\nIFINDEX=2\n") {
            return Err("canonical net uevent attributes are incomplete");
        }
        if canonical.get_symlink("device").as_deref() != Some("../..")
            || canonical.get_symlink("subsystem").as_deref() != Some("../../../../../class/net")
        {
            return Err("PCI-backed net device parent/subsystem links are incomplete");
        }
        let pci_bus_device = root
            .get_child("bus")
            .and_then(|bus| bus.get_child("pci"))
            .and_then(|pci| pci.get_child("devices"))
            .and_then(|devices| devices.get_symlink("0000:00:03.0"));
        if pci_bus_device.as_deref() != Some("../../../devices/pci0000:00/0000:00:03.0") {
            return Err("/sys/bus/pci/devices is missing the network parent");
        }
        let net_adds: Vec<_> = events
            .iter()
            .filter(|event| event.action == UeventAction::Add && event.subsystem == "net")
            .collect();
        if emitted != 3 || net_adds.len() != 3 {
            return Err("boot replay did not emit one ADD per network device");
        }
        if class_net.get_symlink("eth1").as_deref()
            != Some("../../devices/pci0000:00/0000:00:04.0/net/eth1")
        {
            return Err("identical second NIC lost its own sysfs parent");
        }
        let second = root
            .get_child("devices")
            .and_then(|d| d.get_child("pci0000:00"))
            .and_then(|h| h.get_child("0000:00:04.0"))
            .and_then(|p| p.get_child("net"))
            .and_then(|n| n.get_child("eth1"))
            .ok_or("second identical NIC missing from sysfs")?;
        if second.attr_show("ifindex").as_deref() != Some("3\n")
            || second.attr_show("carrier").as_deref() != Some("0\n")
            || canonical.attr_show("carrier").as_deref() != Some("1\n")
            || !net_adds
                .iter()
                .any(|e| e.devpath == "/devices/pci0000:00/0000:00:04.0/net/eth1")
        {
            return Err("identical NIC attributes or ADD events crossed instances");
        }
        let eth0 = net_adds
            .into_iter()
            .find(|event| event.devpath == "/devices/pci0000:00/0000:00:03.0/net/eth0")
            .ok_or("eth0 ADD did not use its canonical device path")?;
        if !eth0
            .extras
            .iter()
            .any(|(key, value)| key == "INTERFACE" && value == "eth0")
            || !eth0
                .extras
                .iter()
                .any(|(key, value)| key == "IFINDEX" && value == "2")
        {
            return Err("eth0 ADD omitted INTERFACE or IFINDEX");
        }
        Ok(())
    })();

    crate::sysfs::install_net_snapshot_hook(Vec::new);
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "filesystem",
    smoke_sysfs_net_boot_add_uses_canonical_device_paths
);

fn smoke_sysfs_net_wireless_phy80211_symlink_and_devtype() -> TestResult {
    use crate::sysfs::{NetIfaceInfo, NetPciParent};

    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    fn wireless_device() -> Vec<NetIfaceInfo> {
        alloc::vec![NetIfaceInfo {
            key: "wlan0".to_string(),
            name: "wlan0".to_string(),
            mac: [0x14, 0x5a, 0xfc, 0x12, 0x34, 0x56],
            mtu: 1500,
            link_up: false,
            carrier: false,
            ifindex: 3,
            arphrd: 1,
            addr_len: 6,
            broadcast: [0xff; 6],
            flags: 0x1002,
            name_assign_type: 1,
            tx_queue_len: 1000,
            is_wireless: true,
            pci_parent: Some(NetPciParent {
                segment: 0,
                bus: 0x0e,
                device: 0,
                function: 0,
                vendor_id: 0x14c3,
                device_id: 0x0616,
                subsystem_vendor_id: 0x14c3,
                subsystem_device_id: 0x0616,
                class: 0x028000,
                driver: "mt7921e".to_string(),
            }),
            ..NetIfaceInfo::default()
        },]
    }

    crate::sysfs::install_net_snapshot_hook(wireless_device);
    crate::sysfs::populate_net_class();

    let result = (|| {
        let root = crate::sysfs::get_root();
        let class_net = root
            .get_child("class")
            .and_then(|class| class.get_child("net"))
            .ok_or("/sys/class/net missing")?;
        if class_net.get_symlink("wlan0").as_deref()
            != Some("../../devices/pci0000:0e/0000:0e:00.0/net/wlan0")
        {
            return Err("/sys/class/net/wlan0 is not canonical symlink");
        }
        let pci_device = root
            .get_child("devices")
            .and_then(|devices| devices.get_child("pci0000:0e"))
            .and_then(|host| host.get_child("0000:0e:00.0"))
            .ok_or("canonical PCI parent missing")?;
        let canonical = pci_device
            .get_child("net")
            .and_then(|net| net.get_child("wlan0"))
            .ok_or("canonical PCI-backed wlan0 missing")?;
        if canonical.attr_show("uevent").as_deref()
            != Some("INTERFACE=wlan0\nIFINDEX=3\nDEVTYPE=wlan\n")
        {
            return Err("wlan0 uevent missing DEVTYPE=wlan");
        }
        if canonical.get_symlink("phy80211").as_deref()
            != Some("../../../../../class/ieee80211/phy0")
        {
            return Err("wlan0 missing phy80211 symlink to /sys/class/ieee80211/phy0");
        }
        let phy0 = root
            .get_child("class")
            .and_then(|class| class.get_child("ieee80211"))
            .and_then(|ieee| ieee.get_child("phy0"))
            .ok_or("/sys/class/ieee80211/phy0 missing")?;
        if phy0.attr_show("index").as_deref() != Some("0\n") {
            return Err("phy0 index != 0");
        }
        if phy0.attr_show("name").as_deref() != Some("phy0\n") {
            return Err("phy0 name != phy0");
        }
        if phy0.attr_show("macaddress").as_deref() != Some("14:5a:fc:12:34:56\n") {
            return Err("phy0 macaddress mismatch");
        }
        if phy0.get_symlink("subsystem").as_deref() != Some("../../../class/ieee80211") {
            return Err("phy0 subsystem symlink mismatch");
        }
        if phy0.get_symlink("device").as_deref() != Some("../../../devices/pci0000:0e/0000:0e:00.0")
        {
            return Err("phy0 device symlink mismatch");
        }
        Ok(())
    })();

    crate::sysfs::install_net_snapshot_hook(Vec::new);
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "filesystem",
    smoke_sysfs_net_wireless_phy80211_symlink_and_devtype
);

/// `device_rename`: a device that gets another name has a `move` event with the
/// old path. `net_class.namespace`: every network namespace has its own devices in
/// `/sys/class/net`, and hears of those alone.
fn smoke_sysfs_net_devices_by_name_and_namespace() -> TestResult {
    use crate::sysfs::NetIfaceInfo;
    use crate::uevent::UeventScope;

    fn dev(key: &str, net_ns: u64, name: &str, ifindex: u32) -> NetIfaceInfo {
        NetIfaceInfo {
            key: key.to_string(),
            net_ns,
            name: name.to_string(),
            ifindex,
            ..NetIfaceInfo::default()
        }
    }
    fn first() -> Vec<NetIfaceInfo> {
        alloc::vec![dev("eth0", 0, "eth0", 2), dev("eth0:1", 7, "eth0", 3)]
    }
    fn renamed() -> Vec<NetIfaceInfo> {
        alloc::vec![dev("eth0", 0, "lan0", 2), dev("eth0:1", 7, "eth0", 3)]
    }
    fn moved() -> Vec<NetIfaceInfo> {
        alloc::vec![dev("eth0", 7, "lan0", 2), dev("eth0:1", 7, "eth0", 3)]
    }
    fn read(net_ns: u64, name: &str) -> Option<String> {
        let mut dir = SysFs::of_net_ns(net_ns).root();
        for component in ["devices", "virtual", "net", name] {
            dir = dir.lookup_dir(component)?;
        }
        let file = dir.lookup("ifindex")?;
        let mut buf = [0u8; 16];
        let n = narf_scheduler::block_on_spin(file.read(0, &mut buf)).ok()?;
        core::str::from_utf8(&buf[..n]).ok().map(String::from)
    }
    fn class(net_ns: u64) -> Vec<String> {
        let root = SysFs::of_net_ns(net_ns).root();
        let class = root
            .lookup_dir("class")
            .and_then(|dir| dir.lookup_dir("net"));
        let mut names: Vec<String> = class.map_or_else(Vec::new, |dir| {
            let entries = dir.enumerate(0, usize::MAX).into_iter();
            entries.map(|(name, _)| name).collect()
        });
        names.sort();
        names
    }

    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    crate::sysfs::install_net_snapshot_hook(first);
    crate::sysfs::populate_net_class();
    let mut readers = [UeventScope::Initial, UeventScope::Namespace(7)].map(|scope| {
        let mut reader = crate::uevent::UeventReader::new();
        reader.set_scope(scope);
        reader
    });
    let mut heard = |who: usize| -> Vec<(UeventAction, String, Option<String>)> {
        let events = readers[who].drain(16).into_iter();
        let old = |event: &crate::uevent::UeventEnv| {
            let old = event.extras.iter().find(|(key, _)| key == "DEVPATH_OLD");
            old.map(|(_, path)| path.clone())
        };
        events
            .map(|event| {
                (
                    event.action,
                    String::from(event.devpath.as_str()),
                    old(&event).map(|path| String::from(path.as_str())),
                )
            })
            .collect()
    };
    let path = |name: &str| alloc::format!("/devices/virtual/net/{name}");
    let result = (|| {
        if read(0, "eth0").as_deref() != Some("2\n") || read(7, "eth0").as_deref() != Some("3\n") {
            return Err("two devices of one name are not told apart");
        }
        if class(0) != ["eth0"] || class(7) != ["eth0"] || !class(8).is_empty() {
            return Err("/sys/class/net has devices of another namespace");
        }
        crate::sysfs::install_net_snapshot_hook(renamed);
        crate::sysfs::sync_net_iface("eth0", true);
        if heard(0) != [(UeventAction::Move, path("lan0"), Some(path("eth0")))]
            || !heard(1).is_empty()
        {
            return Err("a renamed device has no move event of its namespace");
        }
        if class(0) != ["lan0"] || read(0, "eth0").is_some() || class(7) != ["eth0"] {
            return Err("a renamed device did not move in sysfs");
        }
        crate::sysfs::install_net_snapshot_hook(moved);
        crate::sysfs::sync_net_iface("eth0", true);
        if heard(0) != [(UeventAction::Remove, path("lan0"), None)]
            || heard(1) != [(UeventAction::Add, path("lan0"), None)]
        {
            return Err("a device that went to a namespace is not removed here and new there");
        }
        if !class(0).is_empty() || class(7) != ["eth0", "lan0"] {
            return Err("a device is not in the sysfs of its namespace alone");
        }
        // One that is not in sysfs takes nothing of its name along.
        crate::sysfs::unpublish_net_iface("lan0");
        if class(7) != ["eth0", "lan0"] {
            return Err("a device was removed by the name of another one");
        }
        Ok(())
    })();
    crate::sysfs::install_net_snapshot_hook(Vec::new);
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!("filesystem", smoke_sysfs_net_devices_by_name_and_namespace);

/// `netdev_class_create_file_ns`: the file of a sysfs is about the network
/// namespace of that sysfs, whoever reads or writes it.
fn smoke_sysfs_attribute_of_each_network_namespace() -> TestResult {
    use narf_scheduler::block_on_spin;

    let kobj = Kobject::new_root("net-attr-smoke");
    crate::sysfs::kobject_add_net_attr(
        &kobj,
        "masters",
        |net_ns| alloc::format!("{net_ns}\n"),
        |net_ns, _| match net_ns {
            7 => Ok(()),
            _ => Err(crate::FsError::InvalidData),
        },
    );
    for (net_ns, text) in [(0, "0\n"), (7, "7\n")] {
        let Some(file) = crate::sysfs::__net_dir_for_test(&kobj, net_ns).lookup("masters") else {
            return TestResult::Fail("no attribute");
        };
        // As open(2) does.
        let file = file.open_instance().unwrap_or(file);
        let mut buf = [0u8; 16];
        let n = block_on_spin(file.read(0, &mut buf)).unwrap_or(0);
        if &buf[..n] != text.as_bytes() || file.stat().size != text.len() as u64 {
            return TestResult::Fail("the file is about another namespace");
        }
        if block_on_spin(file.write(0, b"x")).is_ok() != (net_ns == 7) {
            return TestResult::Fail("a write went to another namespace");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_sysfs_attribute_of_each_network_namespace
);

fn smoke_sysfs_net_sync_and_unpublish_late_wireless() -> TestResult {
    use crate::sysfs::{NetIfaceInfo, NetPciParent};

    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    crate::sysfs::install_net_snapshot_hook(Vec::new);
    crate::sysfs::populate_net_class();

    let mut reader = crate::uevent::UeventReader::new();

    fn virtual_wlan() -> Vec<NetIfaceInfo> {
        alloc::vec![NetIfaceInfo {
            key: "wlan0".to_string(),
            name: "wlan0".to_string(),
            mac: [0xf0, 0xa6, 0x54, 0x13, 0x95, 0x7b],
            mtu: 1500,
            ifindex: 4,
            name_assign_type: 1,
            tx_queue_len: 1000,
            is_wireless: true,
            ..NetIfaceInfo::default()
        }]
    }

    fn pci_wlan() -> Vec<NetIfaceInfo> {
        let mut list = virtual_wlan();
        list[0].pci_parent = Some(NetPciParent {
            segment: 0,
            bus: 0x02,
            device: 0,
            function: 0,
            vendor_id: 0x14c3,
            device_id: 0x0616,
            subsystem_vendor_id: 0x17aa,
            subsystem_device_id: 0xe0cd,
            class: 0x028000,
            driver: "mt7921e".to_string(),
        });
        list
    }

    let result = (|| {
        crate::sysfs::install_net_snapshot_hook(virtual_wlan);
        crate::sysfs::sync_net_iface("wlan0", true);
        let initial_events = reader.drain(16);
        if !initial_events
            .iter()
            .any(|e| e.action == UeventAction::Add && e.devpath == "/class/ieee80211/phy0")
            || !initial_events.iter().any(|e| {
                e.action == UeventAction::Add
                    && e.devpath == "/devices/virtual/net/wlan0"
                    && e.extras.iter().any(|(k, v)| k == "DEVTYPE" && v == "wlan")
            })
        {
            return Err("late virtual wlan0 did not emit phy0 and wlan0 ADD uevents");
        }

        // Updating with a PCI parent retires the virtual kobject and emits
        // a canonical PCI ADD uevent + wires /class/ieee80211/phy0/device.
        crate::sysfs::install_net_snapshot_hook(pci_wlan);
        crate::sysfs::sync_net_iface("wlan0", true);
        let reparent_events = reader.drain(16);
        if !reparent_events
            .iter()
            .any(|e| e.action == UeventAction::Remove && e.devpath == "/devices/virtual/net/wlan0")
            || !reparent_events.iter().any(|e| {
                e.action == UeventAction::Add
                    && e.devpath == "/devices/pci0000:02/0000:02:00.0/net/wlan0"
                    && e.extras.iter().any(|(k, v)| k == "DEVTYPE" && v == "wlan")
            })
        {
            return Err("reparenting wlan0 did not emit virtual REMOVE and PCI ADD");
        }

        let root = crate::sysfs::get_root();
        let virtual_net = root
            .get_child("devices")
            .and_then(|d| d.get_child("virtual"))
            .and_then(|v| v.get_child("net"))
            .ok_or("/sys/devices/virtual/net missing")?;
        if virtual_net.get_child("wlan0").is_some() {
            return Err("stale /sys/devices/virtual/net/wlan0 still exists after reparent");
        }
        let class_net = root
            .get_child("class")
            .and_then(|c| c.get_child("net"))
            .ok_or("/sys/class/net missing")?;
        if class_net.get_symlink("wlan0").as_deref()
            != Some("../../devices/pci0000:02/0000:02:00.0/net/wlan0")
        {
            return Err("/sys/class/net/wlan0 symlink did not update to PCI path");
        }
        let phy0 = root
            .get_child("class")
            .and_then(|c| c.get_child("ieee80211"))
            .and_then(|i| i.get_child("phy0"))
            .ok_or("/sys/class/ieee80211/phy0 missing after reparent")?;
        if phy0.get_symlink("device").as_deref() != Some("../../../devices/pci0000:02/0000:02:00.0")
        {
            return Err("phy0 device symlink did not update to PCI path");
        }

        crate::sysfs::unpublish_net_iface("wlan0");
        let remove_events = reader.drain(16);
        if !remove_events.iter().any(|e| {
            e.action == UeventAction::Remove
                && e.devpath == "/devices/pci0000:02/0000:02:00.0/net/wlan0"
        }) || !remove_events
            .iter()
            .any(|e| e.action == UeventAction::Remove && e.devpath == "/class/ieee80211/phy0")
        {
            return Err("unpublish_net_iface did not emit REMOVE for wlan0 and phy0");
        }
        if class_net.get_symlink("wlan0").is_some() {
            return Err("/sys/class/net/wlan0 still exists after unpublish");
        }
        Ok(())
    })();

    crate::sysfs::install_net_snapshot_hook(Vec::new);
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "filesystem",
    smoke_sysfs_net_sync_and_unpublish_late_wireless
);

// ── Test 6: Uevent ring FIFO order ────────────────────────────────────

fn smoke_uevent_ring_fifo() -> TestResult {
    uevent::__reset_for_test();

    uevent::emit(
        UeventAction::Add,
        "/devices/pci/0000:00:1f.0".to_string(),
        "pci".to_string(),
    );
    uevent::emit(
        UeventAction::Change,
        "/devices/net/eth0".to_string(),
        "net".to_string(),
    );
    uevent::emit(
        UeventAction::Remove,
        "/devices/usb/1-1".to_string(),
        "usb".to_string(),
    );

    if uevent::ring_len() != 3 {
        return TestResult::Fail("ring_len != 3 after 3 emits");
    }

    let mut reader = UeventReader::from_start();
    let evs = reader.drain(10);
    if evs.len() != 3 {
        return TestResult::Fail("drain did not return 3 events");
    }
    if evs[0].action != UeventAction::Add {
        return TestResult::Fail("first event should be Add");
    }
    if evs[1].action != UeventAction::Change {
        return TestResult::Fail("second event should be Change");
    }
    if evs[2].action != UeventAction::Remove {
        return TestResult::Fail("third event should be Remove");
    }
    // Second drain should be empty (cursor advanced past all 3).
    let evs2 = reader.drain(10);
    if !evs2.is_empty() {
        return TestResult::Fail("second drain should be empty");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_uevent_ring_fifo);

// ── Test 7: Uevent format — required keys ─────────────────────────────

fn smoke_uevent_format_required_keys() -> TestResult {
    uevent::__reset_for_test();

    uevent::emit(
        UeventAction::Add,
        "/devices/net/eth0".to_string(),
        "net".to_string(),
    );

    let mut reader = UeventReader::from_start();
    let evs = reader.drain(1);
    if evs.is_empty() {
        return TestResult::Fail("no event in ring");
    }
    let ev = &evs[0];
    let text = ev.to_text();

    if !text.contains("ACTION=add") {
        return TestResult::Fail("missing ACTION=add");
    }
    if !text.contains("DEVPATH=/devices/net/eth0") {
        return TestResult::Fail("missing DEVPATH");
    }
    if !text.contains("SUBSYSTEM=net") {
        return TestResult::Fail("missing SUBSYSTEM=net");
    }
    if !text.ends_with("\n\n") {
        return TestResult::Fail("missing double-newline terminator");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_uevent_format_required_keys);

// ── Test 8: Block-device class auto-population ────────────────────────

fn smoke_sysfs_block_class_auto_populate() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();

    // Save block registry so we can restore after.
    let snap = narf_block::registry::__snapshot_for_test();

    // Register a fake block device.
    let dev = FakeBlock::new(512, 8);
    narf_block::registry::register_block_device("smoke-sysblk0", dev);

    crate::sysfs::populate_block_class();

    let result = (|| -> TestResult {
        let root = SysFs::new().root();
        let class_dir = match root.lookup_dir("class") {
            Some(d) => d,
            None => return TestResult::Fail("class dir missing"),
        };
        let block_dir = match class_dir.lookup_dir("block") {
            Some(d) => d,
            None => return TestResult::Fail("block class dir missing"),
        };

        let entries = block_dir.enumerate(0, 64);
        let names: Vec<String> = entries.iter().map(|(n, _)| n.clone()).collect();
        if !names.iter().any(|n| n == "smoke-sysblk0") {
            return TestResult::Fail("smoke-sysblk0 not in /sys/class/block/");
        }

        let link = crate::sysfs::sysfs_root()
            .get_child("class")
            .and_then(|class| class.get_child("block"))
            .and_then(|block| block.get_symlink("smoke-sysblk0"));
        if link.as_deref() != Some("../../devices/virtual/block/smoke-sysblk0") {
            return TestResult::Fail("class link does not lead to the canonical disk");
        }
        TestResult::Pass
    })();

    narf_block::registry::__restore_for_test(snap);
    result
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_block_class_auto_populate);

// ── Test 8a: `size` is in 512-byte sectors; `holders/` and `slaves/` exist ──
//
// Linux `part_size_show` prints `bdev_nr_sectors()` — 512-byte units even on
// a 4096-byte-LBA disk — and `add_disk` creates the (normally empty)
// `holders` and `slaves` directories. NARF printed bytes, which every
// consumer (lsblk, udisks, blkid) multiplies by 512 again, and had neither
// directory, which multipath's `sysfs_is_multipathed` reports as "error
// scanning /sys/block/nvme0n1/holders" on every disk.

fn smoke_sysfs_block_size_sectors_and_stacking_dirs() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    let snap = narf_block::registry::__snapshot_for_test();
    narf_block::registry::__reset_for_test();
    // 8 blocks of 4096 bytes = 32768 bytes = 64 sectors.
    narf_block::registry::register_block_device_with_identity(
        "smoke-secblk0",
        FakeBlock::new(4096, 8),
        narf_block::DiskIdentity {
            model: String::from("NVMe fixture"),
            ..Default::default()
        },
    );
    narf_block::registry::register_partition_device(
        "smoke-secblk0p1",
        "smoke-secblk0",
        FakeBlock::new(4096, 2),
        None,
    );
    crate::sysfs::populate_block_class();

    let result = (|| -> TestResult {
        let root = crate::sysfs::sysfs_root();
        let Some(top) = root.get_child("block") else {
            return TestResult::Fail("missing /sys/block");
        };
        if top.get_symlink("smoke-secblk0").as_deref()
            != Some("../devices/virtual/block/smoke-secblk0")
            || top.get_symlink("smoke-secblk0p1").is_some()
            || top.get_child("smoke-secblk0p1").is_some()
        {
            return TestResult::Fail("/sys/block must link to the whole disk");
        }
        let Some(disk) = root
            .get_child("devices")
            .and_then(|d| d.get_child("virtual"))
            .and_then(|v| v.get_child("block"))
            .and_then(|b| b.get_child("smoke-secblk0"))
        else {
            return TestResult::Fail("canonical disk missing");
        };
        if disk
            .get_child("device")
            .and_then(|d| d.attr_show("model"))
            .as_deref()
            != Some("NVMe fixture\n")
        {
            return TestResult::Fail("NVMe model must be inside the device directory");
        }
        let Some(part) = disk.get_child("smoke-secblk0p1") else {
            return TestResult::Fail("partition missing under disk");
        };
        if disk.attr_show("size").as_deref() != Some("64\n")
            || part.attr_show("size").as_deref() != Some("16\n")
            || part.attr_show("partition").as_deref() != Some("1\n")
        {
            return TestResult::Fail("wrong sector count or partition number");
        }
        if disk.get_child("holders").is_none()
            || disk.get_child("slaves").is_none()
            || part.get_child("holders").is_none()
            || part.get_child("slaves").is_some()
        {
            return TestResult::Fail("wrong block stacking directories");
        }
        let dev_block = root
            .get_child("dev")
            .and_then(|d| d.get_child("block"))
            .unwrap();
        let class = root
            .get_child("class")
            .and_then(|c| c.get_child("block"))
            .unwrap();
        for (node, target) in [
            (&disk, "../../devices/virtual/block/smoke-secblk0"),
            (
                &part,
                "../../devices/virtual/block/smoke-secblk0/smoke-secblk0p1",
            ),
        ] {
            let devno = node.attr_show("dev").unwrap_or_default();
            if dev_block.get_symlink(devno.trim()).as_deref() != Some(target)
                || class.get_symlink(node.name()).as_deref() != Some(target)
            {
                return TestResult::Fail("by-name and by-number views disagree");
            }
            // Only the gendisk has `queue/` (`blk_register_queue`); a
            // partition's directory holds `part_attrs` alone.
            let scheduler = node
                .get_child("queue")
                .and_then(|q| q.attr_show("scheduler"));
            let want = (node.name() == "smoke-secblk0").then(|| String::from("none\n"));
            if node.attr_names().iter().any(|name| name.contains('/')) || scheduler != want {
                return TestResult::Fail("queue attributes must have valid directory entries");
            }
        }
        let mut reader = UeventReader::new();
        crate::sysfs::emit_block_device_add_events();
        if !reader.drain(256).iter().any(|event| {
            event.subsystem == "block"
                && event.devpath == "/devices/virtual/block/smoke-secblk0/smoke-secblk0p1"
        }) {
            return TestResult::Fail("coldplug missed the nested partition");
        }
        TestResult::Pass
    })();

    narf_block::registry::__restore_for_test(snap);
    result
}
kernel_test_in!(
    "filesystem/sysfs",
    smoke_sysfs_block_size_sectors_and_stacking_dirs
);

fn smoke_sysfs_block_refresh_removes_stale_links() -> TestResult {
    crate::sysfs::__reset_for_test();
    let snap = narf_block::registry::__snapshot_for_test();
    narf_block::registry::__reset_for_test();
    narf_block::registry::register_block_device("smoke-refresh0", FakeBlock::new(512, 8));
    narf_block::registry::register_block_device("smoke-refresh1", FakeBlock::new(4096, 8));
    crate::sysfs::refresh_block_devices();
    let result = (|| {
        let root = crate::sysfs::sysfs_root();
        let canonical = root
            .get_child("devices")
            .and_then(|d| d.get_child("virtual"))
            .and_then(|d| d.get_child("block"))
            .unwrap();
        let first = canonical.get_child("smoke-refresh0").unwrap();
        let survivor = canonical.get_child("smoke-refresh1").unwrap();
        let devnums = root.get_child("dev").unwrap().get_child("block").unwrap();
        let class = root.get_child("class").unwrap().get_child("block").unwrap();
        let top = root.get_child("block").unwrap();
        // Attribute callbacks must not keep the block handle open: DM_REMOVE
        // relies on the guarded block's strong reference count.
        if narf_block::block_devices()
            .iter()
            .any(|dev| TcbArc::strong_count(&dev.dev) != 2)
        {
            return TestResult::Fail("sysfs retains an open block handle");
        }
        narf_block::registry::unregister_block_device("smoke-refresh0");
        crate::sysfs::refresh_block_devices();
        if canonical.get_child("smoke-refresh0").is_some()
            || class.get_symlink("smoke-refresh0").is_some()
            || top.get_symlink("smoke-refresh0").is_some()
            || devnums.get_symlink("259:0").is_some()
        {
            return TestResult::Fail("removed block leaves stale discovery links");
        }
        if !TcbArc::ptr_eq(&survivor, &canonical.get_child("smoke-refresh1").unwrap())
            || survivor.attr_show("dev").as_deref() != Some("259:1\n")
            || devnums.get_symlink("259:1").as_deref()
                != Some("../../devices/virtual/block/smoke-refresh1")
        {
            return TestResult::Fail("refresh lost surviving inode or its number");
        }
        narf_block::registry::register_block_device("smoke-refresh0", FakeBlock::new(512, 16));
        crate::sysfs::refresh_block_devices();
        let replacement = canonical.get_child("smoke-refresh0").unwrap();
        if TcbArc::ptr_eq(&first, &replacement)
            || first.attr_show_result("size") != Err(crate::FsError::NoDevice)
            || replacement.attr_show("size").as_deref() != Some("16\n")
            || replacement
                .get_child("queue")
                .and_then(|q| q.attr_show("logical_block_size"))
                .as_deref()
                != Some("512\n")
        {
            return TestResult::Fail("replacement reused removed inode or stale geometry");
        }
        TestResult::Pass
    })();
    narf_block::registry::__restore_for_test(snap);
    crate::sysfs::__reset_for_test();
    result
}
kernel_test_in!(
    "filesystem/sysfs",
    smoke_sysfs_block_refresh_removes_stale_links
);

fn smoke_sysfs_device_mapper_control() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::sysfs::refresh_block_devices();
    let root = crate::sysfs::sysfs_root();
    let Some(control) = root
        .get_child("devices")
        .and_then(|d| d.get_child("virtual"))
        .and_then(|d| d.get_child("misc"))
        .and_then(|d| d.get_child("device-mapper"))
    else {
        return TestResult::Fail("device-mapper misc device missing");
    };
    if control.attr_show("dev").as_deref() != Some("10:236\n")
        || control.attr_show("uevent").as_deref()
            != Some("MAJOR=10\nMINOR=236\nDEVNAME=mapper/control\n")
    {
        return TestResult::Fail("wrong device-mapper control identity");
    }
    let class_link = root
        .get_child("class")
        .and_then(|d| d.get_child("misc"))
        .and_then(|d| d.get_symlink("device-mapper"));
    let dev_link = root
        .get_child("dev")
        .and_then(|d| d.get_child("char"))
        .and_then(|d| d.get_symlink("10:236"));
    if class_link.as_deref() != Some("../../devices/virtual/misc/device-mapper")
        || dev_link != class_link
        || control.get_symlink("subsystem").as_deref() != Some("../../../../class/misc")
    {
        return TestResult::Fail("device-mapper control discovery paths disagree");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_device_mapper_control);

fn smoke_sysfs_device_mapper_lifecycle() -> TestResult {
    const NAME: &str = "smoke-sysfs-crypt";
    const RENAMED: &str = "smoke-sysfs-renamed";
    fn request(name: &str) -> [u8; 1024] {
        let mut buffer = [0; 1024];
        buffer[12..16].copy_from_slice(&1024u32.to_le_bytes());
        buffer[16..20].copy_from_slice(&312u32.to_le_bytes());
        buffer[48..48 + name.len()].copy_from_slice(name.as_bytes());
        buffer
    }
    crate::sysfs::__reset_for_test();
    let snap = narf_block::registry::__snapshot_for_test();
    narf_block::registry::__reset_for_test();
    narf_block::registry::register_block_device("smoke-dm-disk", FakeBlock::new(512, 128));
    narf_block::registry::register_partition_device(
        "smoke-dm-diskp1",
        "smoke-dm-disk",
        FakeBlock::new(512, 64),
        None,
    );
    let result = (|| {
        let mut create = request(NAME);
        create[28..32].copy_from_slice(&8u32.to_le_bytes());
        create[40..48].copy_from_slice(&crate::devfs::linux_makedev(253, 250).to_le_bytes());
        create[176..189].copy_from_slice(b"CRYPT-fixture");
        if crate::device_mapper::__dispatch_for_test(3, &mut create).is_err() {
            return TestResult::Fail("create DM sysfs fixture");
        }
        let root = crate::sysfs::sysfs_root();
        let canonical = root
            .get_child("devices")
            .and_then(|d| d.get_child("virtual"))
            .and_then(|d| d.get_child("block"))
            .unwrap();
        let Some(mapped) = canonical.get_child("dm-250") else {
            return TestResult::Fail("DM_CREATE must publish empty mapping");
        };
        let dm = mapped.get_child("dm").unwrap();
        let devnums = root.get_child("dev").unwrap().get_child("block").unwrap();
        if mapped.attr_show("dev").as_deref() != Some("253:250\n")
            || mapped.attr_show("size").as_deref() != Some("0\n")
            || dm.attr_show("name").as_deref() != Some("smoke-sysfs-crypt\n")
            || dm.attr_show("uuid").as_deref() != Some("CRYPT-fixture\n")
            || dm.attr_show("suspended").as_deref() != Some("0\n")
            || devnums.get_symlink("253:250").as_deref()
                != Some("../../devices/virtual/block/dm-250")
            || root
                .get_child("block")
                .unwrap()
                .get_symlink("dm-250")
                .as_deref()
                != Some("../devices/virtual/block/dm-250")
        {
            return TestResult::Fail("wrong empty device-mapper projection");
        }
        let mut load = request(NAME);
        load[20..24].copy_from_slice(&1u32.to_le_bytes());
        load[28..32].copy_from_slice(&1u32.to_le_bytes()); // read-only fixture
        load[320..328].copy_from_slice(&32u64.to_le_bytes());
        load[336..341].copy_from_slice(b"crypt");
        let params = "aes-xts-plain64 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 0 /dev/smoke-dm-diskp1 0";
        load[352..352 + params.len()].copy_from_slice(params.as_bytes());
        if crate::device_mapper::__dispatch_for_test(9, &mut load).is_err()
            || crate::device_mapper::__dispatch_for_test(6, &mut request(NAME)).is_err()
        {
            return TestResult::Fail("activate DM sysfs fixture");
        }
        let backing = canonical
            .get_child("smoke-dm-disk")
            .unwrap()
            .get_child("smoke-dm-diskp1")
            .unwrap();
        if mapped.attr_show("size").as_deref() != Some("32\n")
            || mapped.attr_show("ro").as_deref() != Some("1\n")
            || dm.attr_show("suspended").as_deref() != Some("0\n")
            || mapped
                .get_child("slaves")
                .unwrap()
                .get_symlink("smoke-dm-diskp1")
                .as_deref()
                != Some("../../smoke-dm-disk/smoke-dm-diskp1")
            || backing
                .get_child("holders")
                .unwrap()
                .get_symlink("dm-250")
                .as_deref()
                != Some("../../../dm-250")
        {
            return TestResult::Fail("active DM geometry or reciprocal links are wrong");
        }
        let partitions = crate::procfs::ProcFs.root().lookup("partitions").unwrap();
        let mut contents = [0; 1024];
        let Ok(count) = narf_scheduler::block_on_spin(partitions.read(0, &mut contents)) else {
            return TestResult::Fail("read proc partitions");
        };
        let text = core::str::from_utf8(&contents[..count]).unwrap();
        if !text.lines().any(|line| {
            line.split_ascii_whitespace()
                .eq(["253", "250", "16", "dm-250"])
        }) {
            return TestResult::Fail("proc partitions disagrees with DM sysfs identity");
        }
        let mut rename = request(NAME);
        rename[312..312 + RENAMED.len()].copy_from_slice(RENAMED.as_bytes());
        if crate::device_mapper::__dispatch_for_test(5, &mut rename).is_err()
            || dm.attr_show("name").as_deref() != Some("smoke-sysfs-renamed\n")
        {
            return TestResult::Fail("DM rename does not update held sysfs inode");
        }
        // Removing/replacing a backing registration must not point this
        // mapping's dependency at a different device with the same name.
        narf_block::registry::unregister_block_device("smoke-dm-diskp1");
        narf_block::registry::register_partition_device(
            "smoke-dm-diskp1",
            "smoke-dm-disk",
            FakeBlock::new(512, 64),
            None,
        );
        crate::sysfs::refresh_block_devices();
        if mapped
            .get_child("slaves")
            .unwrap()
            .get_symlink("smoke-dm-diskp1")
            .is_some()
            || backing
                .get_child("holders")
                .unwrap()
                .get_symlink("dm-250")
                .is_some()
        {
            return TestResult::Fail("DM dependency followed replacement backing registration");
        }
        if crate::device_mapper::__dispatch_for_test(4, &mut request(RENAMED)).is_err()
            || canonical.get_child("dm-250").is_some()
            || devnums.get_symlink("253:250").is_some()
            || dm.attr_show_result("name") != Err(crate::FsError::NoDevice)
        {
            return TestResult::Fail("DM_REMOVE left a live sysfs projection");
        }
        TestResult::Pass
    })();
    // Also clean up failures that occur between CREATE and REMOVE.
    let _ = crate::device_mapper::__dispatch_for_test(4, &mut request(NAME));
    let _ = crate::device_mapper::__dispatch_for_test(4, &mut request(RENAMED));
    narf_block::registry::__restore_for_test(snap);
    crate::sysfs::__reset_for_test();
    result
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_device_mapper_lifecycle);

// ── Test 8b: a block device's canonical sysfs `uevent` is readable + carries ──
// SUBSYSTEM/MAJOR/MINOR, which is what `udevadm info` reads to create the
// /dev node. The uevent MUST originate in `/sys/devices/...`; systemd-udevd
// rejects a `/sys/class/...` DEVPATH as a non-device object. The synthesised
// netlink message must fold in the MAJOR/MINOR.

fn smoke_sysfs_block_uevent_file_readable() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();

    let snap = narf_block::registry::__snapshot_for_test();
    let dev = FakeBlock::new(512, 8);
    narf_block::registry::register_block_device("smoke-uevblk0", dev);
    crate::sysfs::populate_block_class();

    let result = (|| -> TestResult {
        let root = crate::sysfs::sysfs_root();
        let kobj = root
            .get_child("devices")
            .and_then(|d| d.get_child("virtual"))
            .and_then(|v| v.get_child("block"))
            .and_then(|b| b.get_child("smoke-uevblk0"));
        let kobj = match kobj {
            Some(k) => k,
            None => return TestResult::Fail("canonical block device kobject missing"),
        };
        // The `uevent` file must be readable (show closure present).
        let text = match kobj.attr_show("uevent") {
            Some(t) => t,
            None => return TestResult::Fail("block device has no readable uevent file"),
        };
        if !text.contains("MAJOR=") || !text.contains("MINOR=") {
            return TestResult::Fail("block uevent file missing MAJOR/MINOR");
        }
        if !text.contains("DEVNAME=smoke-uevblk0") {
            return TestResult::Fail("block uevent file missing DEVNAME");
        }
        // subsystem symlink resolves to /sys/class/block → SUBSYSTEM=block.
        match kobj.get_symlink("subsystem") {
            Some(t) if t.contains("class/block") => {}
            _ => return TestResult::Fail("block device subsystem symlink != class/block"),
        }
        // Emitting derives SUBSYSTEM=block and folds MAJOR/MINOR into extras.
        let mut reader = UeventReader::new();
        kobject_emit_uevent(&kobj, UeventAction::Add);
        let evs = reader.drain(4);
        let ev = match evs.iter().find(|e| e.devpath.contains("smoke-uevblk0")) {
            Some(e) => e,
            None => return TestResult::Fail("no ADD for block device"),
        };
        if ev.subsystem != "block" {
            return TestResult::Fail("block ADD SUBSYSTEM != block");
        }
        if ev.devpath != "/devices/virtual/block/smoke-uevblk0" {
            return TestResult::Fail("block ADD did not use the canonical /sys/devices path");
        }
        let nl = String::from_utf8_lossy(&ev.to_netlink_bytes()).to_string();
        if !nl.contains("MAJOR=") || !nl.contains("MINOR=") {
            return TestResult::Fail("block ADD netlink bytes missing MAJOR/MINOR");
        }
        TestResult::Pass
    })();

    narf_block::registry::__restore_for_test(snap);
    result
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_block_uevent_file_readable);

/// EFI boot queues block ADDs before PID 1 so the daemon can replay the ESP
/// event even if the early udev trigger service is unavailable.  The queued
/// event must use the canonical device path libudev accepts.
fn smoke_sysfs_block_add_events_are_canonical() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    let snap = narf_block::registry::__snapshot_for_test();
    narf_block::registry::__reset_for_test();
    narf_block::registry::register_block_device("smoke-esp-block", FakeBlock::new(512, 16));
    crate::sysfs::populate_block_class();
    let mut reader = UeventReader::new();
    let emitted = crate::sysfs::emit_block_device_add_events();
    let event = reader
        .drain(16)
        .into_iter()
        .find(|event| event.devpath.ends_with("/smoke-esp-block"));
    narf_block::registry::__reset_for_test();
    narf_block::registry::__restore_for_test(snap);
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();

    match event {
        Some(event)
            if emitted >= 1
                && event.action == UeventAction::Add
                && event.subsystem == "block"
                && event.devpath == "/devices/virtual/block/smoke-esp-block" =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("EFI block ADD was not emitted from canonical /sys/devices path"),
    }
}
kernel_test_in!(
    "filesystem/sysfs",
    smoke_sysfs_block_add_events_are_canonical
);

// A registered partition must not masquerade as a whole disk. udev only runs
// its filesystem-identification rules (and thus creates UUID device links)
// for the partition DEVTYPE on real GPT installs.
fn smoke_sysfs_block_partition_uevent_marks_partition() -> TestResult {
    use narf_block::registry::{
        __reset_for_test, __restore_for_test, __snapshot_for_test, register_block_device_with_meta,
        PartitionMetadata,
    };

    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    let snap = __snapshot_for_test();
    __reset_for_test();
    register_block_device_with_meta(
        "smoke-uevpart1",
        FakeBlock::new(512, 8),
        Some(PartitionMetadata {
            gpt_type_guid: String::new(),
            partlabel: String::new(),
            partuuid: String::new(),
            fs_uuid: String::from("7FC5-5A22"),
        }),
    );
    crate::sysfs::populate_block_class();
    let kobj = crate::sysfs::sysfs_root()
        .get_child("devices")
        .and_then(|devices| devices.get_child("virtual"))
        .and_then(|virtual_devices| virtual_devices.get_child("block"))
        .and_then(|block| block.get_child("smoke-uevpart1"));
    let text = kobj.as_ref().and_then(|kobj| kobj.attr_show("uevent"));
    let mut reader = UeventReader::new();
    if let Some(kobj) = &kobj {
        kobject_emit_uevent(kobj, UeventAction::Add);
    }
    let netlink = reader
        .drain(1)
        .into_iter()
        .next()
        .map(|event| String::from_utf8_lossy(&event.to_netlink_bytes()).to_string());
    __restore_for_test(snap);

    match text {
        Some(text)
            if text.contains("DEVTYPE=partition")
                && text.contains("ID_FS_UUID=7FC5-5A22")
                && text.contains("ID_FS_UUID_ENC=7FC5-5A22")
                && text.contains("DEVLINKS=/dev/disk/by-uuid/7FC5-5A22")
                && text.contains("SYSTEMD_ALIAS=/dev/disk/by-uuid/7FC5-5A22")
                && netlink.as_deref().is_some_and(|event| {
                    event.contains("ID_FS_USAGE=filesystem")
                        && event.contains("SYSTEMD_ALIAS=/dev/disk/by-uuid/7FC5-5A22")
                }) =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("partition block uevent omitted filesystem identity"),
    }
}
kernel_test_in!(
    "filesystem/sysfs",
    smoke_sysfs_block_partition_uevent_marks_partition
);

// ── Test 9: kobject_emit_uevent helper ────────────────────────────────

fn smoke_sysfs_kobject_emit_uevent() -> TestResult {
    crate::sysfs::__reset_for_test();
    uevent::__reset_for_test();

    let class = class_register("block");
    let sda = class_device_register(class, "sda");
    kobject_emit_uevent(&sda, UeventAction::Add);

    let mut reader = UeventReader::from_start();
    let evs = reader.drain(1);
    if evs.is_empty() {
        return TestResult::Fail("no uevent emitted");
    }
    let ev = &evs[0];
    if ev.action != UeventAction::Add {
        return TestResult::Fail("wrong action");
    }
    if !ev.devpath.contains("sda") {
        return TestResult::Fail("devpath missing sda");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_sysfs_kobject_emit_uevent);

// ── Tests 10-13: /sys/devices/system/cpu/ ─────────────────────────────
//
// Covers:
//   10. online/possible/present render valid range strings
//   11. cpu0 and cpuN dirs exist per count; cpu0 has no `online` attr
//   12. topology attrs render correct values
//   13. hex masks are Linux %*pb over nr_cpu_ids bits

/// Test 10: online/possible/present render valid range strings.
///
/// With the default CPU count of 1, all three should render "0\n".
/// With a bumped count of 4, they should render "0-3\n".
fn smoke_sysfs_cpu_range_attrs() -> TestResult {
    crate::sysfs::__reset_for_test();
    // Scoped: restores the REAL cpu count + online bitmap on every exit
    // path. The unscoped reset left a falsified BSP-only topology behind
    // for the rest of the shared kernel-test boot, defeating the
    // scheduler remote-kick smoke's "SMP=1 only" guard (its flake).
    let _topo = narf_lib::smp::__reset_for_test_scoped();

    // Default: 1 CPU → "0\n"
    crate::sysfs::populate_test_cpu_devices();
    let root = crate::sysfs::sysfs_root();
    let cpu_dir = match root
        .get_child("devices")
        .and_then(|d| d.get_child("system"))
        .and_then(|s| s.get_child("cpu"))
    {
        Some(k) => k,
        None => return TestResult::Fail("/sys/devices/system/cpu dir missing"),
    };

    for attr in &["online", "possible", "present"] {
        match cpu_dir.attr_show(attr) {
            Some(ref s) if s == "0\n" => {}
            Some(ref s) => {
                let _ = s;
                return TestResult::Fail("single-cpu range attr not '0'");
            }
            None => return TestResult::Fail("cpu range attr missing"),
        }
    }

    // The compiled CPU limit is independent of the number detected.
    let kernel_max = alloc::format!("{}\n", narf_lib::percpu::MAX_CPUS - 1);
    match cpu_dir.attr_show("kernel_max") {
        Some(ref s) if s == &kernel_max => {}
        _ => return TestResult::Fail("kernel_max wrong for 1 cpu"),
    }

    // Bump to 4 CPUs and re-populate.
    crate::sysfs::__reset_for_test();
    narf_lib::smp::set_cpu_count(4);
    crate::sysfs::populate_test_cpu_devices();

    let root = crate::sysfs::sysfs_root();
    let cpu_dir = match root
        .get_child("devices")
        .and_then(|d| d.get_child("system"))
        .and_then(|s| s.get_child("cpu"))
    {
        Some(k) => k,
        None => return TestResult::Fail("/sys/devices/system/cpu dir missing (4-cpu)"),
    };

    for attr in &["online", "possible", "present"] {
        match cpu_dir.attr_show(attr) {
            Some(ref s) if s == "0-3\n" => {}
            Some(ref s) => {
                let _ = s;
                return TestResult::Fail("4-cpu range attr not '0-3'");
            }
            None => return TestResult::Fail("cpu range attr missing (4-cpu)"),
        }
    }

    match cpu_dir.attr_show("kernel_max") {
        Some(ref s) if s == &kernel_max => {}
        _ => return TestResult::Fail("kernel_max wrong for 4 cpus"),
    }
    if cpu_dir.attr_show("enabled").as_deref() != Some("0-3\n") {
        return TestResult::Fail("firmware-admitted CPUs missing from enabled list");
    }
    for name in ["offline", "isolated", "housekeeping"] {
        if cpu_dir.attr_show(name).as_deref() != Some("\n") {
            return TestResult::Fail("empty CPU lists must contain a single newline");
        }
    }
    // print_cpu_modalias (format covered by filesystem/procfs/lscpu).
    #[cfg(target_arch = "x86_64")]
    if !cpu_dir
        .attr_show("modalias")
        .is_some_and(|m| m.starts_with("cpu:type:x86,ven") && m.contains(":feature:"))
    {
        return TestResult::Fail("x86 cpu modalias missing");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs/cpu", smoke_sysfs_cpu_range_attrs);

/// Test 11: cpu0 dir exists; cpu0 has no `online` attr (Linux convention);
/// cpuN dirs exist for all CPUs in the possible set.
fn smoke_sysfs_cpu_dirs_and_online_attr() -> TestResult {
    crate::sysfs::__reset_for_test();
    // Scoped — see smoke_sysfs_cpu_range_attrs.
    let _topo = narf_lib::smp::__reset_for_test_scoped();
    narf_lib::smp::set_cpu_count(3);
    crate::sysfs::populate_test_cpu_devices();

    let root = crate::sysfs::sysfs_root();
    let cpu_dir = match root
        .get_child("devices")
        .and_then(|d| d.get_child("system"))
        .and_then(|s| s.get_child("cpu"))
    {
        Some(k) => k,
        None => return TestResult::Fail("/sys/devices/system/cpu missing"),
    };

    // cpu0, cpu1, cpu2 must all exist.
    for i in 0..3u32 {
        let name = alloc::format!("cpu{}", i);
        if cpu_dir.get_child(&name).is_none() {
            return TestResult::Fail("cpuN dir missing");
        }
    }
    // cpu3 must not exist (only 3 CPUs).
    if cpu_dir.get_child("cpu3").is_some() {
        return TestResult::Fail("cpu3 dir unexpectedly present");
    }

    // cpu0 must not have an `online` attribute (Linux omits it for cpu0).
    let cpu0 = cpu_dir.get_child("cpu0").unwrap();
    if cpu0.attr_show("online").is_some() {
        return TestResult::Fail("cpu0 has online attr (should be absent)");
    }

    // cpu1 must have `online` = "1\n".
    let cpu1 = cpu_dir.get_child("cpu1").unwrap();
    match cpu1.attr_show("online") {
        Some(ref s) if s == "1\n" => {}
        _ => return TestResult::Fail("cpu1/online not '1'"),
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs/cpu", smoke_sysfs_cpu_dirs_and_online_attr);

/// Test 12: topology attrs render correct values for cpu2 with 4 CPUs.
///
/// - `core_id` == "2"
/// - `physical_package_id` == "0"
/// - `core_cpus_list` == "2"
/// - `thread_siblings_list` == "2"
/// - `package_cpus_list` == "0-3"
fn smoke_sysfs_cpu_topology_attrs() -> TestResult {
    crate::sysfs::__reset_for_test();
    // Scoped — see smoke_sysfs_cpu_range_attrs.
    let _topo = narf_lib::smp::__reset_for_test_scoped();
    narf_lib::smp::set_cpu_count(4);
    crate::sysfs::populate_test_cpu_devices();

    let root = crate::sysfs::sysfs_root();
    let cpu2_topo = match root
        .get_child("devices")
        .and_then(|d| d.get_child("system"))
        .and_then(|s| s.get_child("cpu"))
        .and_then(|c| c.get_child("cpu2"))
        .and_then(|c| c.get_child("topology"))
    {
        Some(k) => k,
        None => return TestResult::Fail("cpu2/topology dir missing"),
    };

    let checks: &[(&str, &str)] = &[
        ("core_id", "2\n"),
        ("physical_package_id", "0\n"),
        ("core_cpus_list", "2\n"),
        ("thread_siblings_list", "2\n"),
        ("package_cpus_list", "0-3\n"),
    ];
    for (attr, expected) in checks {
        match cpu2_topo.attr_show(attr) {
            Some(ref got) if got == expected => {}
            Some(ref got) => {
                let _ = got;
                return TestResult::Fail("topology attr value mismatch");
            }
            None => return TestResult::Fail("topology attr missing"),
        }
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs/cpu", smoke_sysfs_cpu_topology_attrs);

/// Test 13: hex masks are Linux `%*pb` over `nr_cpu_ids` bits — 32-bit
/// chunks high first, the leading chunk only as wide as its bits need.
///
/// For cpu2 of 4 (bit 2 set): `core_cpus` == "4\n".
/// For 4 CPUs total:          `package_cpus` == "f\n".
/// For 40 CPUs total:         `package_cpus` == "ff,ffffffff\n".
/// libnuma sizes its CPU bitmap from `Cpus_allowed` and rejects a wider
/// `cpumap` ("Cannot parse cpumap"), so the widths must agree.
/// Linux ref: `bitmap_string` (lib/vsprintf.c), `show_cpumap`
/// (drivers/base/topology.c), `node_read_cpumap` (drivers/base/node.c).
fn smoke_sysfs_cpu_hex_mask_format() -> TestResult {
    crate::sysfs::__reset_for_test();
    // Scoped — see smoke_sysfs_cpu_range_attrs.
    let _topo = narf_lib::smp::__reset_for_test_scoped();
    narf_lib::smp::set_cpu_count(4);
    crate::sysfs::populate_test_cpu_devices();

    let root = crate::sysfs::sysfs_root();
    let cpu2_topo = match root
        .get_child("devices")
        .and_then(|d| d.get_child("system"))
        .and_then(|s| s.get_child("cpu"))
        .and_then(|c| c.get_child("cpu2"))
        .and_then(|c| c.get_child("topology"))
    {
        Some(k) => k,
        None => return TestResult::Fail("cpu2/topology missing for hex mask test"),
    };

    // cpu2 → bit 2 set → word 0 = 0x4.
    let expected_core = "4\n";
    for attr in &["core_cpus", "thread_siblings"] {
        match cpu2_topo.attr_show(attr) {
            Some(ref s) if s == expected_core => {}
            Some(ref s) => {
                let _ = s;
                return TestResult::Fail("core_cpus/thread_siblings hex mask wrong");
            }
            None => return TestResult::Fail("core_cpus/thread_siblings missing"),
        }
    }

    // 4 CPUs → bits 0-3 set → word 0 = 0xf.
    let expected_pkg = "f\n";
    match cpu2_topo.attr_show("package_cpus") {
        Some(ref s) if s == expected_pkg => {}
        Some(ref s) => {
            let _ = s;
            return TestResult::Fail("package_cpus hex mask wrong");
        }
        None => return TestResult::Fail("package_cpus missing"),
    }

    // 40 CPUs: an 8-bit leading chunk, then a full 32-bit one.
    crate::sysfs::__reset_for_test();
    narf_lib::smp::set_cpu_count(40);
    crate::sysfs::populate_test_cpu_devices();
    let pkg40 = crate::sysfs::sysfs_root()
        .get_child("devices")
        .and_then(|d| d.get_child("system"))
        .and_then(|s| s.get_child("cpu"))
        .and_then(|c| c.get_child("cpu0"))
        .and_then(|c| c.get_child("topology"))
        .and_then(|t| t.attr_show("package_cpus"));
    if pkg40.as_deref() != Some("ff,ffffffff\n") {
        return TestResult::Fail("package_cpus for 40 CPUs is not \"ff,ffffffff\"");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs/cpu", smoke_sysfs_cpu_hex_mask_format);

/// The shared `%*pb` formatter behind every cpumask file (topology masks,
/// node `cpumap`, `Cpus_allowed`), case by case against Linux
/// `bitmap_string`.
fn smoke_sysfs_cpumask_pb_format() -> TestResult {
    let cases: [(u128, u32, &str); 8] = [
        (0, 0, ""),
        (0xf, 4, "f"),
        (0x4, 4, "4"),
        (0xffff, 16, "ffff"),
        (0xffff_ffff, 32, "ffffffff"),
        (1, 33, "0,00000001"),
        (1u128 << 33, 40, "02,00000000"),
        (u128::MAX, 128, "ffffffff,ffffffff,ffffffff,ffffffff"),
    ];
    use narf_lib::cpumask::CpuMask;
    use narf_lib::percpu::MAX_CPUS;
    for (mask, nbits, want) in cases {
        if nbits as usize > MAX_CPUS {
            continue;
        }
        let mask: CpuMask = (0..128).filter(|&cpu| mask >> cpu & 1 != 0).collect();
        if crate::sysfs::cpumask_pb(&mask, nbits) != want {
            return TestResult::Fail("cpumask_pb does not match Linux bitmap_string");
        }
    }
    // Every CPU of the widest mask: one full group per 32 CPUs.
    let full = alloc::vec!["ffffffff"; MAX_CPUS / 32].join(",");
    if crate::sysfs::cpumask_pb(&CpuMask::FULL, MAX_CPUS as u32) != full {
        return TestResult::Fail("cpumask_pb truncated a MAX_CPUS-wide mask");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs/cpu", smoke_sysfs_cpumask_pb_format);

/// The files of an Arm PMUv3: `cpus`, the six format fields, the events its
/// PMCEID registers name, and the four numbers of `caps`.
#[cfg(target_arch = "aarch64")]
fn check_arm_pmu_dir(
    dir: &crate::sysfs::Kobject,
    pmu: &narf_arch::aarch64::pmu::ArmPmu,
) -> Result<(), &'static str> {
    use narf_arch::aarch64::pmu_events::{EVENT_ATTRS, FORMAT_ATTRS};
    let child = |name: &str| dir.get_child(name).ok_or("an Arm PMU lacks a directory");
    if dir.attr_show("cpus") != Some(alloc::format!("{}\n", pmu.cpus.list())) {
        return Err("cpus does not list the CPUs of the PMU");
    }
    let format = child("format")?;
    for (name, field) in &FORMAT_ATTRS {
        if format.attr_show(name).as_deref() != Some(*field) {
            return Err("a format field of the Arm PMU is wrong");
        }
    }
    let events = child("events")?;
    for (name, id) in &EVENT_ATTRS {
        let expected = pmu
            .caps
            .event_visible(*id)
            .then(|| alloc::format!("event=0x{id:04x}\n"));
        if events.attr_show(name) != expected {
            return Err("an event alias does not match PMCEID");
        }
    }
    let caps = child("caps")?;
    if caps.attr_show("slots") != Some(alloc::format!("0x{:08x}\n", pmu.caps.slots()))
        || caps.attr_show("bus_slots").is_none()
        || caps.attr_show("bus_width").is_none()
        || caps.attr_show("threshold_max").is_none()
        || caps.attr_show("branches").is_some()
    {
        return Err("caps of the Arm PMU is wrong");
    }
    Ok(())
}

/// Linux perf discovers PMU type numbers and raw-event bitfields through
/// `/sys/bus/event_source/devices`. No core PMU has a `cpumask`: perf's
/// `pmu_is_uncore` would take it for an uncore PMU and force system-wide
/// counting.
fn smoke_sysfs_perf_event_sources() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::sysfs::populate_perf_event_sources();
    let root = crate::sysfs::sysfs_root();
    let devices = match root
        .get_child("bus")
        .and_then(|b| b.get_child("event_source"))
        .and_then(|e| e.get_child("devices"))
    {
        Some(devices) => devices,
        None => return TestResult::Fail("perf event-source devices directory missing"),
    };
    #[cfg(target_arch = "x86_64")]
    let core_pmus: Vec<_> = ["cpu", "cpu_core", "cpu_atom"]
        .into_iter()
        .filter_map(|name| devices.get_child(name))
        .collect();
    // One for each PMU that firmware describes, under its own name.
    #[cfg(target_arch = "aarch64")]
    let core_pmus: Vec<_> = narf_arch::aarch64::pmu::pmus()
        .filter_map(|pmu| devices.get_child(&pmu.name))
        .collect();
    if core_pmus.iter().any(|pmu| pmu.has_attr("cpumask")) {
        return TestResult::Fail("a core PMU publishes cpumask, which perf reads as uncore");
    }
    // intel_pmu_init registers nothing without architectural perfmon.
    #[cfg(target_arch = "x86_64")]
    let expect_core_pmu = {
        use narf_arch::x86_64::{cpuid::cpuid, ident};
        // SAFETY: CPUID at CPL 0; leaf 0 is always defined.
        let max = unsafe { cpuid(0, 0) }.0;
        let eax = if max >= 0xa {
            // SAFETY: CPUID at CPL 0; leaf 0xA is enumerated.
            unsafe { cpuid(0xa, 0) }.0
        } else {
            0
        };
        ident::read().vendor != ident::Vendor::Intel
            || (eax & 0xff != 0 && (eax >> 8) & 0xff > 1 && eax >> 24 >= 7)
    };
    #[cfg(target_arch = "aarch64")]
    let expect_core_pmu = narf_arch::aarch64::pmu::pmus().next().is_some();
    if core_pmus.is_empty() == expect_core_pmu {
        return TestResult::Fail("core PMU presence does not follow the detected PMU");
    }
    if let Some(cpu) = core_pmus.first() {
        let format = match cpu.get_child("format") {
            Some(format) => format,
            None => return TestResult::Fail("core PMU format directory missing"),
        };
        #[cfg(target_arch = "x86_64")]
        let format_valid = matches!(
            format.attr_show("event").as_deref(),
            // Intel's, and AMD's.
            Some("config:0-7\n" | "config:0-7,32-35\n")
        ) && format.attr_show("umask").is_some();
        #[cfg(target_arch = "aarch64")]
        let format_valid = format.attr_show("event").as_deref() == Some("config:0-15\n")
            && format.attr_show("umask").is_none();
        // PERF_TYPE_RAW, or a type of `pmu_idr`.
        #[cfg(target_arch = "x86_64")]
        let type_valid = cpu.attr_show("type").as_deref() == Some("4\n");
        #[cfg(target_arch = "aarch64")]
        let type_valid = cpu
            .attr_show("type")
            .and_then(|text| text.trim_end().parse::<u32>().ok())
            .is_some_and(|type_| narf_arch::aarch64::pmu::pmu_by_type(type_).is_some());
        if !type_valid || !format_valid {
            return TestResult::Fail("core PMU discovery attributes invalid");
        }
    }
    if devices
        .get_child("software")
        .and_then(|s| s.attr_show("type"))
        .as_deref()
        != Some("1\n")
    {
        return TestResult::Fail("software PMU type missing");
    }
    #[cfg(target_arch = "aarch64")]
    for pmu in narf_arch::aarch64::pmu::pmus() {
        let verdict = devices
            .get_child(&pmu.name)
            .ok_or("an Arm PMU has no directory")
            .and_then(|dir| check_arm_pmu_dir(&dir, pmu));
        if let Err(what) = verdict {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_sysfs_perf_event_sources);

/// Every x86 core PMU has `rdpmc`, mode 0600 (`S_IRUSR | S_IWUSR`): it reads
/// the perf core's value and passes a write parsed as `kstrtoul(buf, 0)`
/// does to it, `EINVAL` for text that is not a number and `ERANGE` for one
/// that does not fit.
#[cfg(target_arch = "x86_64")]
fn smoke_sysfs_perf_rdpmc_attr() -> TestResult {
    use core::sync::atomic::{AtomicU64, Ordering};
    static STORED: AtomicU64 = AtomicU64::new(u64::MAX);
    fn show() -> u64 {
        7
    }
    fn store(value: u64) -> Result<(), crate::FsError> {
        STORED.store(value, Ordering::SeqCst);
        Ok(())
    }
    use crate::sysfs::perf_x86::{populate_core_pmus, X86PmuIdent};
    let devices = crate::sysfs::Kobject::new_root("devices");
    populate_core_pmus(
        &devices,
        &X86PmuIdent::sample(),
        narf_arch::x86_64::pmu_hybrid::topology,
    );
    let pmus: Vec<_> = ["cpu", "cpu_core", "cpu_atom"]
        .into_iter()
        .filter_map(|name| devices.get_child(name))
        .collect();
    if pmus
        .iter()
        .any(|pmu| pmu.attr_mode("rdpmc") != Some(0o600) || !pmu.attr_is_writable("rdpmc"))
    {
        return TestResult::Fail("a core PMU lacks a 0600 rdpmc attribute");
    }
    let Some(cpu) = pmus.first() else {
        return TestResult::Skip("no core PMU");
    };
    let installed =
        crate::sysfs::perf_x86::swap_perf_rdpmc_hooks(Some(crate::sysfs::PerfRdpmcHooks {
            show,
            store,
        }));
    let shown = cpu.attr_show("rdpmc");
    let parsed = [
        (&b"2\n"[..], Some(Ok(2))),
        (b"+0x1", Some(Ok(1))),
        (b"010", Some(Ok(8))),
        (b"1 ", Some(Err(crate::FsError::InvalidData))),
        (b"", Some(Err(crate::FsError::InvalidData))),
        (
            b"99999999999999999999",
            Some(Err(crate::FsError::OutOfRange)),
        ),
    ]
    .into_iter()
    .all(|(text, want)| {
        STORED.store(u64::MAX, Ordering::SeqCst);
        let got = cpu
            .attr_store("rdpmc", text)
            .map(|r| r.map(|()| STORED.load(Ordering::SeqCst)));
        got == want
    });
    crate::sysfs::perf_x86::swap_perf_rdpmc_hooks(installed);
    if shown.as_deref() != Some("7\n") || !parsed {
        return TestResult::Fail("rdpmc did not read or parse as Linux's attribute does");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("filesystem", smoke_sysfs_perf_rdpmc_attr);

/// The x86 core-PMU layout generated for parts the test machine is not:
/// hybrid Alder Lake, non-hybrid Intel models, no PMU, non-Intel.
#[cfg(target_arch = "x86_64")]
mod perf_x86_layout {
    use super::*;
    use crate::sysfs::perf_x86::{populate_core_pmus, PerfmonExt, X86PmuIdent};
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_arch::x86_64::pmu_hybrid::{topology_from, Topology, PERF_TYPE_CPU_ATOM};
    use narf_lib::percpu::CpuType;

    /// Core i3-1220P (Alder Lake, family 6 model 0x9A) as its CPUID reads:
    /// arch perfmon v5, 6 GP counters of 48 bits, 3 fixed, every
    /// architectural event present, AnyThread deprecated, no RTM, maximum
    /// basic leaf 0x20 (no leaf 0x23).
    fn i3_1220p() -> X86PmuIdent {
        X86PmuIdent {
            intel: true,
            family: 6,
            model: 0x9a,
            leaf_0a: [0x0730_0605, 0, 0x8603],
            rtm: false,
            perf_capabilities: 0,
            perfmon_ext: None,
            cpu: 0,
            branches: 0,
        }
    }

    /// The first `cpus` CPUs of an i3-1220P: 0-3 Golden Cove, 4-11 Gracemont.
    fn i3_1220p_topology(cpus: usize) -> Topology {
        let mut types = [CpuType::Atom; 12];
        types[..4].fill(CpuType::Core);
        topology_from(&types[..cpus], true)
    }

    fn layout(ident: X86PmuIdent, topo: Topology) -> TcbArc<Kobject> {
        let devices = Kobject::new_root("devices");
        populate_core_pmus(&devices, &ident, move || topo);
        devices
    }

    fn node(dir: &TcbArc<Kobject>, path: &[&str]) -> Option<TcbArc<Kobject>> {
        path.iter()
            .try_fold(dir.clone(), |node, part| node.get_child(part))
    }

    fn read(dir: &TcbArc<Kobject>, path: &[&str], name: &str) -> Option<String> {
        node(dir, path)?.attr_show(name)
    }

    fn names(dir: &TcbArc<Kobject>, path: &[&str]) -> Vec<&'static str> {
        let mut names = node(dir, path).map_or_else(Vec::new, |n| n.attr_names());
        names.sort_unstable();
        names
    }

    fn children(dir: &TcbArc<Kobject>) -> Vec<String> {
        let mut names = dir.child_names();
        names.sort_unstable();
        names
    }

    /// Every `(name, value)` reads back exactly.
    fn all_match<V: AsRef<str>>(dir: &TcbArc<Kobject>, path: &[&str], want: &[(&str, V)]) -> bool {
        want.iter()
            .all(|(name, value)| read(dir, path, name).as_deref() == Some(value.as_ref()))
    }

    /// A non-last `events_hybrid_sysfs_show` encoding: the text, then NULs
    /// up to the length of the remaining `;`-separated string.
    fn padded(text: &str, total: usize) -> String {
        let mut out = String::from(text);
        out.extend(core::iter::repeat_n('\0', total - text.len()));
        out
    }

    const GENERIC_ADL: [(&str, &str); 8] = [
        ("cpu-cycles", "event=0x3c\n"),
        ("instructions", "event=0xc0\n"),
        ("cache-references", "event=0x2e,umask=0x4f\n"),
        ("cache-misses", "event=0x2e,umask=0x41\n"),
        ("branch-instructions", "event=0xc4\n"),
        ("branch-misses", "event=0xc5\n"),
        ("bus-cycles", "event=0x3c,umask=0x01\n"),
        ("ref-cycles", "event=0x3c,umask=0x01\n"),
    ];

    /// Alder Lake: `cpu_core` (type 4, CPUs 0-3) and `cpu_atom` (CPUs
    /// 4-11) with `cpus`, x86_pmu_attr_group's `rdpmc` and no `cpumask`;
    /// intel_arch_formats_attr plus
    /// adl_hybrid_extra_attr; the generic events and each PMU's share of
    /// adl_hybrid_events_attrs / adl_hybrid_mem_attrs; caps/pmu_name.
    fn perf_x86_hybrid_alder_lake_layout() -> TestResult {
        let devices = layout(i3_1220p(), i3_1220p_topology(12));
        if children(&devices) != ["cpu_atom", "cpu_core"] {
            return TestResult::Fail("hybrid part must register exactly cpu_core and cpu_atom");
        }
        let atom_type = alloc::format!("{PERF_TYPE_CPU_ATOM}\n");
        if read(&devices, &["cpu_core"], "type").as_deref() != Some("4\n")
            || read(&devices, &["cpu_atom"], "type").as_deref() != Some(atom_type.as_str())
            || read(&devices, &["cpu_core"], "cpus").as_deref() != Some("0-3\n")
            || read(&devices, &["cpu_atom"], "cpus").as_deref() != Some("4-11\n")
            || names(&devices, &["cpu_core"]) != ["cpus", "rdpmc", "type"]
            || names(&devices, &["cpu_atom"]) != ["cpus", "rdpmc", "type"]
        {
            return TestResult::Fail("hybrid PMU type/cpus wrong, or a cpumask is present");
        }
        let formats = [
            ("event", "config:0-7\n"),
            ("umask", "config:8-15\n"),
            ("edge", "config:18\n"),
            ("pc", "config:19\n"),
            ("inv", "config:23\n"),
            ("cmask", "config:24-31\n"),
            ("offcore_rsp", "config1:0-63\n"),
            ("ldlat", "config1:0-15\n"),
        ];
        if !all_match(&devices, &["cpu_core", "format"], &formats)
            || !all_match(&devices, &["cpu_atom", "format"], &formats)
            || read(&devices, &["cpu_core", "format"], "frontend").as_deref()
                != Some("config1:0-23\n")
            || names(&devices, &["cpu_core", "format"]).len() != formats.len() + 1
            || names(&devices, &["cpu_atom", "format"]).len() != formats.len()
        {
            return TestResult::Fail("hybrid format/ is not intel_arch_formats_attr + adl extras");
        }
        let core = [
            ("slots", "event=0x00,umask=0x4"),
            ("topdown-retiring", "event=0x00,umask=0x80"),
            ("topdown-bad-spec", "event=0x00,umask=0x81"),
            ("topdown-fe-bound", "event=0x00,umask=0x82"),
            ("topdown-be-bound", "event=0x00,umask=0x83"),
            ("topdown-heavy-ops", "event=0x00,umask=0x84"),
            ("topdown-br-mispredict", "event=0x00,umask=0x85"),
            ("topdown-fetch-lat", "event=0x00,umask=0x86"),
            ("topdown-mem-bound", "event=0x00,umask=0x87"),
            ("mem-loads", "event=0xcd,umask=0x1,ldlat=3"),
            ("mem-stores", "event=0xcd,umask=0x2"),
            ("mem-loads-aux", "event=0x03,umask=0x82"),
        ];
        if !all_match(&devices, &["cpu_core", "events"], &GENERIC_ADL)
            || !all_match(&devices, &["cpu_core", "events"], &core)
            || names(&devices, &["cpu_core", "events"]).len() != GENERIC_ADL.len() + core.len()
        {
            return TestResult::Fail("cpu_core events/ does not match Linux");
        }
        let atom = [
            ("topdown-retiring", padded("event=0xc2,umask=0x0", 42)),
            ("topdown-bad-spec", padded("event=0x73,umask=0x0", 42)),
            ("topdown-fe-bound", padded("event=0x71,umask=0x0", 42)),
            ("topdown-be-bound", padded("event=0x74,umask=0x0", 42)),
            ("mem-loads", padded("event=0xd0,umask=0x5,ldlat=3", 57)),
            ("mem-stores", padded("event=0xd0,umask=0x6", 41)),
        ];
        if !all_match(&devices, &["cpu_atom", "events"], &GENERIC_ADL)
            || !all_match(&devices, &["cpu_atom", "events"], &atom)
            || names(&devices, &["cpu_atom", "events"]).len() != GENERIC_ADL.len() + atom.len()
        {
            return TestResult::Fail("cpu_atom events/ does not match events_hybrid_sysfs_show");
        }
        for pmu in ["cpu_core", "cpu_atom"] {
            if read(&devices, &[pmu, "caps"], "pmu_name").as_deref() != Some("alderlake_hybrid\n")
                || read(&devices, &[pmu, "caps"], "max_precise").as_deref() != Some("0\n")
                || names(&devices, &[pmu, "caps"]) != ["max_precise", "pmu_name"]
            {
                return TestResult::Fail("hybrid caps/ wrong");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/sysfs/perf", perf_x86_hybrid_alder_lake_layout);

    /// With RTM, adl_hybrid_extra_attr_rtm's in_tx/in_tx_cp and
    /// adl_hybrid_tsx_attrs reach the big core only; `cpus` follows the
    /// topology at read time.
    fn perf_x86_hybrid_rtm_and_live_cpus() -> TestResult {
        let ident = X86PmuIdent {
            rtm: true,
            ..i3_1220p()
        };
        let devices = Kobject::new_root("devices");
        let online = Arc::new(AtomicUsize::new(6));
        let live = online.clone();
        populate_core_pmus(&devices, &ident, move || {
            i3_1220p_topology(live.load(Ordering::Relaxed))
        });
        if read(&devices, &["cpu_core", "format"], "in_tx").as_deref() != Some("config:32\n")
            || read(&devices, &["cpu_core", "format"], "in_tx_cp").as_deref() != Some("config:33\n")
            || read(&devices, &["cpu_atom", "format"], "in_tx").is_some()
            || read(&devices, &["cpu_core", "events"], "cycles-ct").as_deref()
                != Some("event=0x3c,in_tx=1,in_tx_cp=1")
            || read(&devices, &["cpu_core", "events"], "tx-capacity-read").as_deref()
                != Some("event=0x54,umask=0x80")
            || read(&devices, &["cpu_atom", "events"], "tx-start").is_some()
        {
            return TestResult::Fail("RTM formats/events must appear on cpu_core only");
        }
        if read(&devices, &["cpu_atom"], "cpus").as_deref() != Some("4-5\n") {
            return TestResult::Fail("cpu_atom cpus wrong for six CPUs");
        }
        online.store(12, Ordering::Relaxed);
        if read(&devices, &["cpu_atom"], "cpus").as_deref() != Some("4-11\n") {
            return TestResult::Fail("cpus is not computed at read time");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/sysfs/perf", perf_x86_hybrid_rtm_and_live_cpus);

    /// Non-hybrid: one `cpu` with `rdpmc` (x86_pmu_attr_group) and neither
    /// `cpus` nor `cpumask`, the generic
    /// events, format by AnyThread deprecation, pmu_name from the
    /// intel_pmu_init model switch or its version fallback.
    fn perf_x86_non_hybrid_layout() -> TestResult {
        let plain = topology_from(&[CpuType::Unknown; 4], true);
        // Skylake (0x5E), perfmon v4: intel_arch3_formats_attr.
        let skylake = X86PmuIdent {
            model: 0x5e,
            leaf_0a: [0x0730_0804, 0, 0x0603],
            ..i3_1220p()
        };
        let devices = layout(skylake, plain);
        if children(&devices) != ["cpu"]
            || names(&devices, &["cpu"]) != ["rdpmc", "type"]
            || read(&devices, &["cpu"], "type").as_deref() != Some("4\n")
            || read(&devices, &["cpu", "format"], "any").as_deref() != Some("config:21\n")
            || read(&devices, &["cpu", "format"], "pc").as_deref() != Some("config:19\n")
            || names(&devices, &["cpu", "format"]).len() != 7
            || read(&devices, &["cpu", "events"], "ref-cycles").as_deref()
                != Some("event=0x00,umask=0x03\n")
            || read(&devices, &["cpu", "events"], "stalled-cycles-frontend").is_some()
            || names(&devices, &["cpu", "events"]).len() != 8
            || read(&devices, &["cpu", "caps"], "pmu_name").as_deref() != Some("skylake\n")
        {
            return TestResult::Fail("Skylake cpu PMU does not match Linux");
        }
        // Tiger Lake (0x8C), v5 with AnyThread deprecated: no `any`.
        let tigerlake = X86PmuIdent {
            model: 0x8c,
            leaf_0a: [0x0730_0805, 0, 0x8603],
            ..i3_1220p()
        };
        let devices = layout(tigerlake, plain);
        if read(&devices, &["cpu", "format"], "any").is_some()
            || read(&devices, &["cpu", "caps"], "pmu_name").as_deref() != Some("icelake\n")
        {
            return TestResult::Fail("AnyThread-deprecated PMU must use intel_arch_formats_attr");
        }
        // Its topdown events are there with PERF_METRICS only.
        let metrics = X86PmuIdent {
            perf_capabilities: 1 << 15,
            ..tigerlake
        };
        let with = layout(metrics, plain);
        if read(&devices, &["cpu", "events"], "slots").is_some()
            || read(&with, &["cpu", "events"], "slots").as_deref() != Some("event=0x00,umask=0x4\n")
            || read(&with, &["cpu", "events"], "topdown-be-bound").as_deref()
                != Some("event=0x00,umask=0x83\n")
            || read(&with, &["cpu", "events"], "topdown-heavy-ops").is_some()
        {
            return TestResult::Fail("Ice Lake's topdown events");
        }
        // Unknown v5 model with bus cycles marked unavailable (EBX bit 2):
        // generic_arch_v5+, and intel_arch_events_quirk hides bus-cycles.
        let unknown = X86PmuIdent {
            model: 0xfe,
            leaf_0a: [0x0730_0805, 1 << 2, 0x8603],
            ..i3_1220p()
        };
        let devices = layout(unknown, plain);
        if read(&devices, &["cpu", "events"], "bus-cycles").is_some()
            || read(&devices, &["cpu", "events"], "cpu-cycles").is_none()
            || read(&devices, &["cpu", "caps"], "pmu_name").as_deref() != Some("generic_arch_v5+\n")
        {
            return TestResult::Fail("generic fallback or arch-events quirk wrong");
        }
        // Sandy Bridge: the model's stalled-cycles encodings.
        let sandybridge = X86PmuIdent {
            model: 0x2a,
            leaf_0a: [0x0730_0803, 0, 0x0603],
            ..i3_1220p()
        };
        let devices = layout(sandybridge, plain);
        if read(&devices, &["cpu", "events"], "stalled-cycles-frontend").as_deref()
            != Some("event=0x0e,umask=0x01,inv,cmask=0x01\n")
            || read(&devices, &["cpu", "events"], "stalled-cycles-backend").as_deref()
                != Some("event=0xb1,umask=0x01,inv,cmask=0x01\n")
        {
            return TestResult::Fail("Sandy Bridge stalled-cycles aliases wrong");
        }
        // CPUID 0x23 umask2 + eq + ACR: umask2_show, `eq`, `acr_mask`.
        let ext = X86PmuIdent {
            perfmon_ext: Some(PerfmonExt {
                ebx: 0b11,
                acr: true,
            }),
            ..tigerlake
        };
        let devices = layout(ext, plain);
        if read(&devices, &["cpu", "format"], "umask").as_deref() != Some("config:8-15,40-47\n")
            || read(&devices, &["cpu", "format"], "eq").as_deref() != Some("config:36\n")
            || read(&devices, &["cpu", "format"], "acr_mask").as_deref() != Some("config2:0-63\n")
        {
            return TestResult::Fail("evtsel_ext / acr formats wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/sysfs/perf", perf_x86_non_hybrid_layout);

    /// No architectural perfmon (a VM hiding leaf 0xA): Linux registers no
    /// core PMU. An AMD CPU has AMD's `cpu`, without `cpumask`. A second
    /// populate reconciles the device set.
    fn perf_x86_no_pmu_non_intel_and_repopulate() -> TestResult {
        let plain = topology_from(&[CpuType::Unknown; 4], false);
        let no_pmu = X86PmuIdent {
            leaf_0a: [0, 0, 0],
            ..i3_1220p()
        };
        if !layout(no_pmu, plain).child_names().is_empty() {
            return TestResult::Fail("Intel without arch perfmon must have no core PMU");
        }
        let amd = X86PmuIdent {
            intel: false,
            family: 0x19,
            model: 0x50,
            leaf_0a: [0, 0, 0],
            ..i3_1220p()
        };
        let devices = layout(amd, plain);
        if children(&devices) != ["cpu"]
            || names(&devices, &["cpu"]) != ["rdpmc", "type"]
            || names(&devices, &["cpu", "format"]) != ["cmask", "edge", "event", "inv", "umask"]
            || read(&devices, &["cpu", "format"], "event").as_deref() != Some("config:0-7,32-35\n")
            || names(&devices, &["cpu", "caps"]) != ["max_precise"]
        {
            return TestResult::Fail("AMD cpu PMU layout");
        }
        // amd_zen2_perfmon_event_map: PMCx076, and no reference cycles.
        if read(&devices, &["cpu", "events"], "cpu-cycles").as_deref() != Some("event=0x76\n")
            || read(&devices, &["cpu", "events"], "cache-references").as_deref()
                != Some("event=0x60,umask=0xff\n")
            || read(&devices, &["cpu", "events"], "ref-cycles").is_some()
        {
            return TestResult::Fail("AMD cpu PMU events");
        }
        let zen4 = X86PmuIdent {
            model: 0x75,
            branches: 16,
            ..amd
        };
        let devices = layout(zen4, plain);
        if read(&devices, &["cpu", "caps"], "branches").as_deref() != Some("16\n")
            || read(&devices, &["cpu", "events"], "ref-cycles").as_deref()
                != Some("event=0x120,umask=0x01\n")
        {
            return TestResult::Fail("the AMD Zen 4 cpu PMU");
        }
        let devices = layout(i3_1220p(), i3_1220p_topology(12));
        let plain_intel = topology_from(&[CpuType::Unknown; 4], true);
        populate_core_pmus(&devices, &i3_1220p(), move || plain_intel);
        if children(&devices) != ["cpu"] {
            return TestResult::Fail("re-populate must replace cpu_core/cpu_atom with cpu");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/sysfs/perf",
        perf_x86_no_pmu_non_intel_and_repopulate
    );
}

// ── Test 14: THP `enabled` attr renders with [never] active ──────────

/// `/sys/kernel/mm/transparent_hugepage/enabled` must contain
/// `[never]` as the active (bracketed) value. redis and jemalloc
/// probe this file at startup. NARF has no THP; `[never]` is the
/// only valid active token here.
/// Linux ref: `mm/huge_memory.c` `enabled_show` (6.9).
fn smoke_sysfs_thp_enabled_contains_never() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::sysfs::populate_kernel_dir();
    let root = crate::sysfs::sysfs_root();
    let thp = root
        .get_child("kernel")
        .and_then(|k| k.get_child("mm"))
        .and_then(|m| m.get_child("transparent_hugepage"));
    let kobj = match thp {
        Some(k) => k,
        None => return TestResult::Fail("kernel/mm/transparent_hugepage dir missing"),
    };
    match kobj.attr_show("enabled") {
        Some(ref s) if s.contains("[never]") => TestResult::Pass,
        Some(_) => TestResult::Fail("enabled attr missing [never] token"),
        None => TestResult::Fail("enabled attr not registered"),
    }
}
kernel_test_in!("filesystem", smoke_sysfs_thp_enabled_contains_never);

/// `/sys/kernel/mm/transparent_hugepage/defrag` renders with [never] active.
fn smoke_sysfs_thp_defrag_contains_never() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::sysfs::populate_kernel_dir();
    let root = crate::sysfs::sysfs_root();
    let kobj = match root
        .get_child("kernel")
        .and_then(|k| k.get_child("mm"))
        .and_then(|m| m.get_child("transparent_hugepage"))
    {
        Some(k) => k,
        None => return TestResult::Fail("transparent_hugepage dir missing"),
    };
    match kobj.attr_show("defrag") {
        Some(ref s) if s.contains("[never]") => TestResult::Pass,
        Some(_) => TestResult::Fail("defrag attr missing [never] token"),
        None => TestResult::Fail("defrag attr not registered"),
    }
}
kernel_test_in!("filesystem", smoke_sysfs_thp_defrag_contains_never);

// ── Tests: desktop/laptop device classes ─────────────────────────────
//
// LED / power_supply / thermal / hwmon: udev, upower, lm-sensors and the
// desktop compositors enumerate these classes and read specific attrs.
// Each test populates the class, resolves an attr via the kobject tree, and
// checks the value + that the class enumerates its device(s).

/// Read+trim a kobject attr, or None if absent.
fn attr_trimmed(kobj: &TcbArc<crate::sysfs::Kobject>, name: &str) -> Option<String> {
    kobj.attr_show(name).map(|s| s.trim().to_string())
}

/// Resolve `/sys/class/<class>` and return its enumerated child device names.
fn class_device_names(class: &str) -> Vec<String> {
    let root = crate::sysfs::sysfs_root();
    match root.get_child("class").and_then(|c| c.get_child(class)) {
        Some(k) => k.child_names(),
        None => Vec::new(),
    }
}

/// LED class — both devices enumerate; a brightness write is accepted+clamped.
fn smoke_sysfs_leds_class() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::sysfs::populate_leds();

    let names = class_device_names("leds");
    if !names.iter().any(|n| n == "input0::capslock") {
        return TestResult::Fail("input0::capslock not in /sys/class/leds");
    }
    if !names.iter().any(|n| n == "platform::kbd_backlight") {
        return TestResult::Fail("platform::kbd_backlight not in /sys/class/leds");
    }

    let root = crate::sysfs::sysfs_root();
    let kbd = match root
        .get_child("class")
        .and_then(|c| c.get_child("leds"))
        .and_then(|l| l.get_child("platform::kbd_backlight"))
    {
        Some(k) => k,
        None => return TestResult::Fail("kbd_backlight kobject missing"),
    };
    if attr_trimmed(&kbd, "max_brightness").as_deref() != Some("255") {
        return TestResult::Fail("kbd_backlight max_brightness != 255");
    }
    if attr_trimmed(&kbd, "brightness").as_deref() != Some("0") {
        return TestResult::Fail("kbd_backlight brightness != 0 initially");
    }
    // Write is accepted and clamped to max (255).
    match kbd.attr_store("brightness", b"128") {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("brightness store(128) failed"),
    }
    if attr_trimmed(&kbd, "brightness").as_deref() != Some("128") {
        return TestResult::Fail("brightness not 128 after write");
    }
    // trigger is writable and defaults to "none".
    if attr_trimmed(&kbd, "trigger").as_deref() != Some("none") {
        return TestResult::Fail("trigger != none initially");
    }
    if kbd.attr_store("trigger", b"timer").is_none() {
        return TestResult::Fail("trigger not writable");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_sysfs_leds_class);

/// The generic provider neither invents supplies nor replaces driver data.
fn smoke_sysfs_power_supply_class() -> TestResult {
    use crate::sysfs::{
        class_device_register, class_register, kobject_add_attr, kobject_add_uevent_attr,
    };
    crate::sysfs::__reset_for_test();
    crate::sysfs::populate_power_supply();
    if !class_device_names("power_supply").is_empty() {
        return TestResult::Fail("power_supply provider invented a battery or AC adapter");
    }
    let battery = class_device_register(class_register("power_supply"), "BAT0");
    kobject_add_attr(&battery, "capacity", || "73\n".into());
    kobject_add_uevent_attr(&battery, "POWER_SUPPLY_CAPACITY=73\n".into());
    crate::sysfs::populate_power_supply();
    if attr_trimmed(&battery, "capacity").as_deref() != Some("73")
        || attr_trimmed(&battery, "uevent").as_deref() != Some("POWER_SUPPLY_CAPACITY=73")
        || !battery.attr_is_writable("uevent")
    {
        return TestResult::Fail(
            "power_supply refresh replaced real driver data or writable uevent",
        );
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_sysfs_power_supply_class);

/// Empty classes must not invent a sensor or overwrite driver attributes
/// when a provider refresh runs after the real thermal/hwmon bridge.
fn smoke_sysfs_temperature_classes_require_hardware() -> TestResult {
    use crate::sysfs::{class_device_register, class_register, kobject_add_attr};
    crate::sysfs::__reset_for_test();
    for (class_name, device_name, attribute, populate) in [
        (
            "thermal",
            "thermal_zone0",
            "temp",
            crate::sysfs::populate_thermal as fn(),
        ),
        (
            "hwmon",
            "hwmon0",
            "temp1_input",
            crate::sysfs::populate_hwmon as fn(),
        ),
    ] {
        populate();
        if !class_device_names(class_name).is_empty() {
            return TestResult::Fail("temperature provider invented hardware");
        }
        let device = class_device_register(class_register(class_name), device_name);
        kobject_add_attr(&device, attribute, || "51250\n".into());
        kobject_add_attr(&device, "name", || "real-sensor\n".into());
        populate();
        if attr_trimmed(&device, attribute).as_deref() != Some("51250")
            || attr_trimmed(&device, "name").as_deref() != Some("real-sensor")
        {
            return TestResult::Fail("temperature provider overwrote a live sensor");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs_temperature",
    smoke_sysfs_temperature_classes_require_hardware
);

/// An unavailable battery value remains ENODEV through the actual sysfs VFS
/// path instead of becoming zero or a fabricated healthy percentage.
fn smoke_sysfs_power_supply_vfs_read() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    crate::sysfs::populate_power_supply();
    let battery =
        crate::sysfs::class_device_register(crate::sysfs::class_register("power_supply"), "BAT0");
    crate::sysfs::kobject_add_fallible_attr(&battery, "capacity", || Err(crate::FsError::NoDevice));

    let auth = crate::bootstrap_mount_authority();
    let mnt = crate::registry().mount(&auth, "/smoke-sysfs-psu", SysFs::new());
    let handle = match mnt {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("SysFs mount failed"),
    };

    let result = crate::registry()
        .resolve_absolute(
            "/smoke-sysfs-psu/class/power_supply/BAT0/capacity",
            |fs, rel| crate::resolve(fs.root(), rel).ok(),
        )
        .flatten();

    let ops = match result {
        Some(o) => o,
        None => {
            let _ = crate::registry().unmount(&handle, "/smoke-sysfs-psu");
            return TestResult::Fail("resolve BAT0/capacity failed");
        }
    };

    let mut buf = [0u8; 16];
    let n = poll_once(ops.read(0, &mut buf));
    let _ = crate::registry().unmount(&handle, "/smoke-sysfs-psu");

    match n {
        Some(Err(crate::FsError::NoDevice)) => TestResult::Pass,
        _ => TestResult::Fail("unavailable battery value did not propagate ENODEV"),
    }
}
kernel_test_in!("filesystem", smoke_sysfs_power_supply_vfs_read);

/// Every PCIe function the bus layer discovers must have one canonical sysfs
/// parent and a visible `config` endpoint.  Driver classes are deliberately
/// absent from this fixture: storage, display, and unbound functions need the
/// same base projection as a network device.
fn smoke_sysfs_pci_registry_projection_is_complete() -> TestResult {
    use narf_bus::addr::{BusAddr, PcieAddr};
    use narf_bus::device::{BusDevice, BusKind, DeviceId};
    use narf_bus::registry as bus_registry;
    use narf_memory::PhysAddr;

    let saved_registry = narf_bus::snapshot();
    let fixture = alloc::vec![
        BusDevice {
            addr: BusAddr::Pcie(PcieAddr::new(0, 0x02, 0x03, 1)),
            id: DeviceId {
                vendor: 0x1af4,
                device: 0x1050,
                class: 0x038000,
                subsystem_vendor: 0x1af4,
                subsystem_id: 0x1050,
            },
            kind: BusKind::Pcie {
                addr: PcieAddr::new(0, 0x02, 0x03, 1),
                // The fixture intentionally has no mapped ECAM. The test
                // checks that sysfs creates an endpoint, not a fake header.
                cfg_phys: PhysAddr::new(0),
            },
        },
        BusDevice {
            addr: BusAddr::Pcie(PcieAddr::new(0x1234, 0x04, 0x05, 0)),
            id: DeviceId {
                vendor: 0x8086,
                device: 0x2922,
                class: 0x010601,
                subsystem_vendor: 0x1028,
                subsystem_id: 0x1f2d,
            },
            kind: BusKind::Pcie {
                addr: PcieAddr::new(0x1234, 0x04, 0x05, 0),
                cfg_phys: PhysAddr::new(0),
            },
        },
    ];
    bus_registry::install(fixture);
    crate::sysfs::__reset_for_test();
    crate::sysfs::populate_pci_devices();

    let result = (|| {
        let root = crate::sysfs::get_root();
        // The fixture's config windows are unmapped (`cfg_phys = 0`),
        // so every BAR reads as unprogrammed: thirteen all-zero lines,
        // never a BAR fabricated from an unmapped read.
        let zero_resource = "0x0000000000000000 0x0000000000000000 0x0000000000000000\n".repeat(13);
        for (host, slot, vendor, device, class, modalias) in [
            (
                "pci0000:02",
                "0000:02:03.1",
                "0x1af4\n",
                "0x1050\n",
                "0x038000\n",
                "pci:v00001AF4d00001050sv00001AF4sd00001050bc03sc80i00\n",
            ),
            (
                "pci1234:04",
                "1234:04:05.0",
                "0x8086\n",
                "0x2922\n",
                "0x010601\n",
                "pci:v00008086d00002922sv00001028sd00001F2Dbc01sc06i01\n",
            ),
        ] {
            let node = root
                .get_child("devices")
                .and_then(|devices| devices.get_child(host))
                .and_then(|pci_host| pci_host.get_child(slot))
                .ok_or("registry PCI function has no canonical sysfs node")?;
            if node.attr_show("vendor").as_deref() != Some(vendor)
                || node.attr_show("device").as_deref() != Some(device)
                || node.attr_show("class").as_deref() != Some(class)
                || !node.has_attr("config")
                || node.attr_show("modalias").as_deref() != Some(modalias)
                || node.attr_show("irq").as_deref() != Some("0\n")
                || node.attr_show("resource").as_deref() != Some(zero_resource.as_str())
            {
                return Err("registry PCI node has incomplete identity or config endpoint");
            }
            // No binding was registered for the fixture, so no driver
            // link may appear: the link exists only for bound devices.
            if node.get_symlink("driver").is_some() {
                return Err("unbound registry PCI node published a driver link");
            }
            if node.get_symlink("subsystem").as_deref() != Some("../../../bus/pci") {
                return Err("registry PCI node has no /sys/bus/pci subsystem link");
            }
            let discover = root
                .get_child("bus")
                .and_then(|bus| bus.get_child("pci"))
                .and_then(|pci| pci.get_child("devices"))
                .and_then(|devices| devices.get_symlink(slot));
            let expected = alloc::format!("../../../devices/{host}/{slot}");
            if discover.as_deref() != Some(expected.as_str()) {
                return Err("registry PCI function has no /sys/bus/pci/devices link");
            }
        }
        Ok(())
    })();

    bus_registry::install(saved_registry);
    crate::sysfs::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "filesystem",
    smoke_sysfs_pci_registry_projection_is_complete
);

/// Probe that always succeeds, for the driver-binding smoke: the
/// binding itself (not any driver behavior) is what the test proves.
fn test_pci_driver_probe_ok(
    _device: narf_bus::BusDevice,
    _cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
) -> Result<(), narf_bus::driver_match::ProbeError> {
    Ok(())
}

/// A successful `probe_all` binding must publish the generic driver
/// projection: `/sys/bus/pci/drivers/<driver>/` with one symlink per
/// bound device, plus the device's `driver` symlink — the link
/// `lspci -k` reads as "Kernel driver in use". The net bridge is the
/// only other writer of these links, so a non-net driver binding is
/// the case that proves the generic path. The test mirrors the boot
/// order: populate first (bindings not yet visible), probe, then
/// publish from the Late-initcall path.
fn smoke_sysfs_pci_driver_binding_publishes_driver_link() -> TestResult {
    use narf_bus::addr::{BusAddr, PcieAddr};
    use narf_bus::device::{BusDevice, BusKind, DeviceId};
    use narf_bus::driver_match;
    use narf_bus::registry as bus_registry;
    use narf_memory::PhysAddr;

    let saved_registry = narf_bus::snapshot();
    let saved_drivers = driver_match::registered();
    driver_match::__reset_for_test();
    let fixture = alloc::vec![BusDevice {
        addr: BusAddr::Pcie(PcieAddr::new(0, 0x02, 0x03, 1)),
        id: DeviceId {
            vendor: 0x1af4,
            device: 0x1050,
            class: 0x038000,
            subsystem_vendor: 0x1af4,
            subsystem_id: 0x1050,
        },
        kind: BusKind::Pcie {
            addr: PcieAddr::new(0, 0x02, 0x03, 1),
            cfg_phys: PhysAddr::new(0),
        },
    }];
    bus_registry::install(fixture);
    driver_match::register(driver_match::PciMatch {
        name: "test-pci-driver",
        kind: driver_match::MatchKind::VendorDevice {
            vendor: 0x1af4,
            device: 0x1050,
        },
        probe: test_pci_driver_probe_ok,
    });
    crate::sysfs::__reset_for_test();
    crate::sysfs::populate_pci_devices();
    let authority = narf_bus::bootstrap_registry_authority();
    let bound = driver_match::probe_all(&authority);
    // Populate's own tail call already ran pre-probe and saw an empty
    // snapshot; publish again like the Late initcall does.
    crate::sysfs::publish_pci_driver_bindings();

    let result = (|| {
        match bound {
            Ok(1) => {}
            _ => return Err("probe_all did not bind exactly the fixture device"),
        }
        let root = crate::sysfs::get_root();
        let node = root
            .get_child("devices")
            .and_then(|devices| devices.get_child("pci0000:02"))
            .and_then(|host| host.get_child("0000:02:03.1"))
            .ok_or("bound PCI function has no canonical sysfs node")?;
        if node.get_symlink("driver").as_deref() != Some("../../../bus/pci/drivers/test-pci-driver")
        {
            return Err("bound PCI function has no driver symlink");
        }
        let link = root
            .get_child("bus")
            .and_then(|bus| bus.get_child("pci"))
            .and_then(|pci| pci.get_child("drivers"))
            .and_then(|drivers| drivers.get_child("test-pci-driver"))
            .and_then(|driver| driver.get_symlink("0000:02:03.1"));
        if link.as_deref() != Some("../../../../devices/pci0000:02/0000:02:03.1") {
            return Err("/sys/bus/pci/drivers/test-pci-driver has no device link");
        }
        Ok(())
    })();

    // Restore the match table + registry exactly: other tests register
    // their own matches and must not see this fixture's driver.
    driver_match::__reset_for_test();
    for m in saved_drivers {
        driver_match::register(m);
    }
    bus_registry::install(saved_registry);
    crate::sysfs::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "filesystem",
    smoke_sysfs_pci_driver_binding_publishes_driver_link
);

// A registered BINARY attribute must be reachable from the VFS — both
// openable by name and present in readdir.
//
// `kobject_add_bin_attr` inserted into a map that neither `lookup` nor
// `enumerate` consulted, so every bin attr was invisible: userspace got
// ENOENT, indistinguishable from never registering it. `has_attr` reported
// true the whole time, so the kobject layer looked correct in isolation.
//
// Found via the DRM card's PCI `config` blob, which libdrm reads to identify
// the device (drmParsePciDeviceInfo). Adding the attr changed nothing and
// Mesa kept failing with "failed to retrieve device information"; the file
// simply did not exist. `/sys/kernel/notes` was unreachable for the same
// reason. This is the "verify the fix is observable before blaming the
// consumer" case — the symptom is identical whether the producer omits the
// data or the plumbing drops it.
fn smoke_sysfs_bin_attr_reachable_from_vfs() -> TestResult {
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();

    let class = class_register("binattr");
    let node = class_device_register(class, "dev0");
    crate::sysfs::kobject_add_bin_attr(
        &node,
        "config",
        alloc::sync::Arc::new(|offset: usize, buf: &mut [u8]| -> usize {
            let blob: [u8; 4] = [0x34, 0x12, 0x11, 0x11];
            if offset >= blob.len() {
                return 0;
            }
            let n = (blob.len() - offset).min(buf.len());
            buf[..n].copy_from_slice(&blob[offset..offset + n]);
            n
        }),
    );

    // Bring DirOps into scope explicitly: enumerate/lookup are trait methods,
    // and without the import the compiler resolves `enumerate` to Iterator.
    use crate::DirOps as _;
    let dir = crate::sysfs::SysKobjDir { kobj: node };

    // 1. Present in readdir — `ls` must not deny it exists.
    let listed = dir.enumerate(0, 64);
    if !listed
        .iter()
        .any(|(n, t)| n == "config" && *t == FileType::File)
    {
        return TestResult::Fail("bin attr missing from readdir");
    }

    // 2. Openable by name and readable.
    let file = match dir.lookup("config") {
        Some(f) => f,
        None => return TestResult::Fail("bin attr not found by lookup"),
    };
    let mut buf = [0u8; 8];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(4)) if buf[..4] == [0x34, 0x12, 0x11, 0x11] => {}
        Some(Ok(0)) => return TestResult::Fail("bin attr read returned 0 bytes"),
        _ => return TestResult::Fail("bin attr read returned wrong data"),
    }

    // 3. Offset reads work — libdrm reads the PCI header at offsets, not
    //    only from 0, so a reader that ignores `offset` would still pass a
    //    naive read-from-zero check while returning nonsense in practice.
    let mut tail = [0u8; 8];
    match poll_once(file.read(2, &mut tail)) {
        Some(Ok(2)) if tail[..2] == [0x11, 0x11] => TestResult::Pass,
        _ => TestResult::Fail("bin attr ignored the read offset"),
    }
}
kernel_test_in!("filesystem", smoke_sysfs_bin_attr_reachable_from_vfs);

/// The platform PARENT of the input devices must carry a `subsystem` link,
/// and `/sys/bus/platform/devices` must link back to it.
///
/// udev's `path_id` builtin composes ID_PATH by walking a device's parents and
/// classifying each by subsystem (systemd `udev-builtin-path_id.c`):
///
/// ```c
/// } else if (streq(subsys, "platform")) {
///         path_prepend(&path, "platform-%s", sysname);
///         supported_transport = true;
///         supported_parent = true;
/// ```
///
/// `/sys/devices/platform/narf-input` had no `subsystem` link and there was no
/// `/sys/bus/platform` to point at, so `sd_device_get_subsystem()` on the
/// parent returned -ENOENT and the builtin failed outright. Measured in-guest:
///
/// ```text
/// Builtin command 'path_id' fails: No such file or directory
/// 71-seat.rules:75 IMPORT{builtin}="path_id": Failed to run builtin
/// ```
///
/// 71-seat.rules is the file that assigns the `seat` TAG libinput enumerates
/// by, so a parent that cannot be classified costs the whole seat.
///
/// The link TARGETS are asserted, not merely their presence: a `subsystem`
/// pointing at the wrong depth resolves to nothing and fails exactly the same
/// way while looking correct in a listing.
fn smoke_sysfs_platform_parent_has_subsystem_and_bus_backlink() -> TestResult {
    crate::sysfs::populate_input_class();
    let root = crate::sysfs::get_root();

    let Some(devices) = root.get_child("devices") else {
        return TestResult::Fail("/sys/devices missing");
    };
    let Some(platform) = devices.get_child("platform") else {
        return TestResult::Fail("/sys/devices/platform missing");
    };
    let Some(narf_input) = platform.get_child("narf-input") else {
        // No input devices registered in this build/run — nothing to assert.
        return TestResult::Pass;
    };

    // Linux: every platform device gets subsystem -> ../../../bus/platform.
    match narf_input.get_symlink("subsystem").as_deref() {
        Some("../../../bus/platform") => {}
        Some(_) => return TestResult::Fail(
            "platform parent's subsystem link points somewhere other than ../../../bus/platform",
        ),
        None => {
            return TestResult::Fail(
                "platform parent has no subsystem link — path_id cannot classify it (ENOENT)",
            )
        }
    }

    let Some(bus) = root.get_child("bus") else {
        return TestResult::Fail("/sys/bus missing");
    };
    let Some(bus_platform) = bus.get_child("platform") else {
        return TestResult::Fail("/sys/bus/platform missing — subsystem link dangles");
    };
    let Some(bus_devices) = bus_platform.get_child("devices") else {
        return TestResult::Fail("/sys/bus/platform/devices missing");
    };
    match bus_devices.get_symlink("narf-input").as_deref() {
        Some("../../../../devices/platform/narf-input") => TestResult::Pass,
        Some(_) => TestResult::Fail("bus back-link points at the wrong depth"),
        None => TestResult::Fail("/sys/bus/platform/devices has no back-link to narf-input"),
    }
}
kernel_test_in!(
    "filesystem",
    smoke_sysfs_platform_parent_has_subsystem_and_bus_backlink
);

/// kernfs inode identity: every kobject directory, attribute and symlink
/// has its own nonzero inode, the same on every lookup, and the directory's
/// stat-able marker agrees with the `DirOps` an open fd wraps.
fn smoke_sysfs_inode_identity_is_stable_and_distinct() -> TestResult {
    use crate::sysfs::SysKobjDir;
    use crate::DirOps;
    let root = Kobject::new_root("iid-root");
    let a = Kobject::new_child(root.clone(), "a");
    let b = Kobject::new_child(root.clone(), "b");
    kobject_add_attr(&a, "x", || "1\n".to_string());
    kobject_add_attr(&a, "y", || "2\n".to_string());
    a.add_symlink("link", "../b");
    let dir = SysKobjDir { kobj: a.clone() };
    let a_ino = dir.ino();
    let b_ino = SysKobjDir { kobj: b }.ino();
    let root_ino = SysKobjDir { kobj: root.clone() }.ino();
    // kernfs: the root is the first node of its hierarchy, id 1.
    if root_ino != 1 || a_ino == 0 || a_ino == b_ino || a_ino == root_ino {
        return TestResult::Fail("kobject directory inodes are not distinct kernfs ids");
    }
    let (Some(x1), Some(x2), Some(y), Some(link)) = (
        dir.lookup("x"),
        dir.lookup("x"),
        dir.lookup("y"),
        dir.lookup("link"),
    ) else {
        return TestResult::Fail("sysfs attribute/symlink lookup failed");
    };
    if x1.ino() == 0 || x1.ino() != x2.ino() {
        return TestResult::Fail("two lookups of one sysfs attribute differ (or are 0)");
    }
    if x1.ino() == y.ino() || x1.ino() == link.ino() || x1.ino() == a_ino {
        return TestResult::Fail("two sysfs nodes share an inode");
    }
    let parent = SysKobjDir { kobj: root };
    let (Some(marker), Some(child)) = (parent.lookup("a"), parent.lookup_dir("a")) else {
        return TestResult::Fail("sysfs child directory lookup failed");
    };
    if marker.ino() != a_ino || child.ino() != a_ino {
        return TestResult::Fail("sysfs dir marker and DirOps report different inodes");
    }
    if x1.inode_attrs().dev == 0 || x1.inode_attrs().dev != child.inode_attrs().dev {
        return TestResult::Fail("sysfs nodes are not on one nonzero st_dev");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_sysfs_inode_identity_is_stable_and_distinct
);

fn smoke_sysfs_provider_shared_views_without_mount_reinit() -> TestResult {
    use crate::sysfs::{register_provider, SysfsProvider};
    use crate::{FsInstance, SysFs};
    use core::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn populate() {
        CALLS.fetch_add(1, Ordering::Relaxed);
        let class = crate::sysfs::class_register("provider-fixture");
        crate::sysfs::class_device_register(class, "device0");
        // A provider may register another callback while it runs.
        register_provider(SysfsProvider {
            name: "nested-fixture",
            populate: || {},
        });
    }
    crate::sysfs::__reset_for_test();
    CALLS.store(0, Ordering::Relaxed);
    let old_view = SysFs::new().root();
    register_provider(SysfsProvider {
        name: "fixture",
        populate,
    });
    register_provider(SysfsProvider {
        name: "fixture",
        populate,
    });
    crate::sysfs::populate_all();
    let new_view = SysFs::new().root();
    let visible = [old_view, new_view].iter().all(|root| {
        root.lookup_dir("class")
            .and_then(|class| class.lookup_dir("provider-fixture"))
            .and_then(|class| class.lookup_dir("device0"))
            .is_some()
    });
    let once = CALLS.load(Ordering::Relaxed) == 1;
    crate::sysfs::__reset_for_test();
    if visible && once {
        TestResult::Pass
    } else {
        TestResult::Fail("sysfs provider duplicated or views do not share registration")
    }
}
kernel_test_in!(
    "filesystem",
    smoke_sysfs_provider_shared_views_without_mount_reinit
);

/// `queues/rx-<n>/` stores report the errno the net stack's store did:
/// `store_rps_map`'s `bitmap_parse` answers `-EOVERFLOW` for a chunk wider
/// than 32 bits or a mask past `nr_cpumask_bits`, and
/// `store_rps_dev_flow_table_cnt`'s `kstrtoul` `-ERANGE` for an overflowing
/// count; neither may collapse into `-EINVAL`.
fn smoke_sysfs_net_rx_queue_store_errno() -> TestResult {
    use crate::FsError;
    let map = crate::sysfs::net_rx_queue_errno;
    if map(75) != FsError::Overflow
        || map(34) != FsError::OutOfRange
        || map(22) != FsError::InvalidData
        || map(1) != FsError::OperationNotPermitted
        || map(19) != FsError::NoDevice
    {
        return TestResult::Fail("a queues/rx-* store errno was not passed through");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_sysfs_net_rx_queue_store_errno);

/// The platform device that `alarmtimer_rtc_add_device` makes: below its RTC,
/// on the platform bus, bound to its driver, with the files of a device that
/// may wake the system.
fn smoke_sysfs_alarmtimer_device() -> TestResult {
    const NAME: &str = "alarmtimer.99.auto";
    let device = narf_bus::wakeup::WakeupDevice::Platform(NAME);
    let saved = narf_bus::wakeup::__test_swap_class_hook(None);
    let made = narf_bus::wakeup::platform_device_init_wakeup(NAME).is_ok();
    crate::sysfs::add_alarmtimer_device(NAME);
    let at = |path: &str| {
        path.split('/')
            .try_fold(crate::sysfs::get_root(), |dir, name| dir.get_child(name))
    };
    let rtc0 = at("class/rtc/rtc0");
    let devices = at("bus/platform/devices");
    let driver = at("bus/platform/drivers/alarmtimer");
    let node = rtc0.as_ref().and_then(|rtc0| rtc0.get_child(NAME));
    let r = (|| {
        let node = node.as_ref().ok_or("no device below rtc0")?;
        if node.attr_show("uevent").as_deref()
            != Some("DRIVER=alarmtimer\nMODALIAS=platform:alarmtimer\n")
            || node.attr_show("modalias").as_deref() != Some("platform:alarmtimer\n")
        {
            return Err("uevent or modalias");
        }
        let link = |dir: &Option<TcbArc<crate::sysfs::Kobject>>| {
            dir.as_ref().and_then(|dir| dir.get_symlink(NAME))
        };
        if link(&devices).as_deref() != Some("../../../class/rtc/rtc0/alarmtimer.99.auto")
            || link(&driver).as_deref() != Some("../../../../class/rtc/rtc0/alarmtimer.99.auto")
        {
            return Err("the bus and the driver do not link to the device");
        }
        if node.get_symlink("subsystem").as_deref() != Some("../../../../bus/platform")
            || node.get_symlink("driver").as_deref()
                != Some("../../../../bus/platform/drivers/alarmtimer")
        {
            return Err("the device does not link to the bus and the driver");
        }
        let power = node.get_child("power").ok_or("no power directory")?;
        if !made || power.attr_show("wakeup").as_deref() != Some("enabled\n") {
            return Err("power/wakeup does not show a device that may wake the system");
        }
        if power.attr_store("wakeup", b"disabled\n") != Some(Ok(()))
            || power.attr_show("wakeup").as_deref() != Some("disabled\n")
        {
            return Err("power/wakeup does not turn it off");
        }
        Ok(())
    })();
    if let Some(rtc0) = rtc0 {
        rtc0.remove_child(NAME);
    }
    for dir in [devices, driver].into_iter().flatten() {
        dir.remove_symlink(NAME);
    }
    let _ = narf_bus::wakeup::wakeup_store(device, b"disabled");
    narf_bus::wakeup::__test_swap_class_hook(saved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_alarmtimer_device);

/// The device behind rtc0: on the platform bus, bound to its driver, and behind
/// `rtc0/device`, where rtcwake looks whether it may wake the system.
fn smoke_sysfs_rtc_device() -> TestResult {
    const NAME: &str = "rtc_narf_test";
    let saved = narf_bus::wakeup::__test_swap_class_hook(None);
    let at = |path: &str| {
        path.split('/')
            .try_fold(crate::sysfs::get_root(), |dir, name| dir.get_child(name))
    };
    let bound = at("class/rtc/rtc0").and_then(|rtc0| rtc0.get_symlink("device"));
    let made = narf_bus::wakeup::platform_device_init_wakeup(NAME).is_ok();
    crate::sysfs::add_rtc_device(NAME);
    let r = (|| {
        let rtc0 = at("class/rtc/rtc0").ok_or("no rtc0")?;
        if rtc0.get_symlink("device").as_deref() != Some("../../../devices/platform/rtc_narf_test")
        {
            return Err("rtc0/device");
        }
        let node = at("devices/platform/rtc_narf_test").ok_or("no platform device")?;
        if node.attr_show("uevent").as_deref()
            != Some("DRIVER=rtc_narf_test\nMODALIAS=platform:rtc_narf_test\n")
            || node.get_symlink("subsystem").as_deref() != Some("../../../bus/platform")
            || node.get_symlink("driver").as_deref()
                != Some("../../../bus/platform/drivers/rtc_narf_test")
        {
            return Err("the device is not bound to its driver");
        }
        let power = node.get_child("power").ok_or("no power directory")?;
        if !made || power.attr_show("wakeup").as_deref() != Some("enabled\n") {
            return Err("power/wakeup does not show a device that may wake the system");
        }
        Ok(())
    })();
    if let Some(rtc0) = at("class/rtc/rtc0") {
        rtc0.remove_symlink("device");
        if let Some(device) = bound {
            rtc0.add_symlink("device", device);
        }
    }
    for (dir, name) in [("devices/platform", NAME), ("bus/platform/drivers", NAME)] {
        if let Some(dir) = at(dir) {
            dir.remove_child(name);
        }
    }
    if let Some(devices) = at("bus/platform/devices") {
        devices.remove_symlink(NAME);
    }
    let device = narf_bus::wakeup::WakeupDevice::Platform(NAME);
    let _ = narf_bus::wakeup::wakeup_store(device, b"disabled");
    narf_bus::wakeup::__test_swap_class_hook(saved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_rtc_device);

/// `bonding_slave/` comes when a device becomes a bond's slave and goes when
/// it leaves, and `flags` has IFF_SLAVE meanwhile.
fn smoke_sysfs_bonding_slave_dir() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};

    use crate::sysfs::{BondingAttrHooks, NetIfaceInfo};

    static FLAGS: AtomicU32 = AtomicU32::new(0);

    fn device() -> Vec<NetIfaceInfo> {
        alloc::vec![NetIfaceInfo {
            key: "slave0".to_string(),
            name: "slave0".to_string(),
            mtu: 1500,
            ifindex: 5,
            flags: 0x1002,
            ..NetIfaceInfo::default()
        }]
    }

    let installed = crate::sysfs::bonding_attr_hooks();
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    crate::sysfs::install_net_snapshot_hook(device);
    crate::sysfs::install_bonding_attrs(BondingAttrHooks {
        is_bond: |_| false,
        attrs: &[],
        show: |_, _| None,
        store: |_, _, _| Ok(()),
        flags: |_| FLAGS.load(Ordering::Relaxed),
        slave_attrs: &["state"],
        slave_show: |slave, attr| Some(alloc::format!("{slave} {attr}\n")),
    });
    FLAGS.store(0, Ordering::Relaxed);
    crate::sysfs::sync_net_iface("slave0", false);

    let result = (|| {
        let dev = crate::sysfs::get_root()
            .get_child("devices")
            .and_then(|d| d.get_child("virtual"))
            .and_then(|v| v.get_child("net"))
            .and_then(|n| n.get_child("slave0"))
            .ok_or("the device has no directory")?;
        if dev.get_child("bonding_slave").is_some() {
            return Err("bonding_slave under a device that is no slave");
        }
        FLAGS.store(0x800, Ordering::Relaxed);
        crate::sysfs::sync_bonding_slave("slave0");
        let dir = dev.get_child("bonding_slave").ok_or("no bonding_slave")?;
        if dir.attr_show("state").as_deref() != Some("slave0 state\n") {
            return Err("bonding_slave/state does not read");
        }
        if dev.attr_show("flags").as_deref() != Some("0x1802\n") {
            return Err("flags without IFF_SLAVE");
        }
        // Published again, it is still there.
        crate::sysfs::sync_net_iface("slave0", false);
        if dev.get_child("bonding_slave").is_none() {
            return Err("bonding_slave lost when the device was published again");
        }
        FLAGS.store(0, Ordering::Relaxed);
        crate::sysfs::sync_bonding_slave("slave0");
        if dev.get_child("bonding_slave").is_some() {
            return Err("bonding_slave stays after the release");
        }
        Ok(())
    })();
    if let Some(hooks) = installed {
        crate::sysfs::install_bonding_attrs(hooks);
    }
    crate::sysfs::install_net_snapshot_hook(Vec::new);
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_bonding_slave_dir);

/// `netdev_adjacent_sysfs_add`: the links between a device under a PCI
/// function and its master, relative as Linux has them, and gone with it.
fn smoke_sysfs_net_adjacency_links() -> TestResult {
    use core::sync::atomic::{AtomicBool, Ordering};

    use crate::sysfs::{NetIfaceInfo, NetPciParent};

    static LINKED: AtomicBool = AtomicBool::new(false);

    fn devices() -> Vec<NetIfaceInfo> {
        alloc::vec![
            NetIfaceInfo {
                key: "adj0".to_string(),
                name: "adj0".to_string(),
                ifindex: 6,
                pci_parent: Some(NetPciParent {
                    segment: 0,
                    bus: 0x02,
                    device: 0,
                    function: 0,
                    vendor_id: 0x8086,
                    device_id: 0x100e,
                    subsystem_vendor_id: 0,
                    subsystem_device_id: 0,
                    class: 0x020000,
                    driver: "e1000".to_string(),
                }),
                ..NetIfaceInfo::default()
            },
            NetIfaceInfo {
                key: "adjbond".to_string(),
                name: "adjbond".to_string(),
                ifindex: 7,
                ..NetIfaceInfo::default()
            },
        ]
    }

    fn links(name: &str) -> narf_lib::tcb_map::TcbChunks<(String, String)> {
        let link = |link: &str, to: &str| (link.to_string(), to.to_string());
        let links = match name {
            _ if !LINKED.load(Ordering::Relaxed) => Vec::new(),
            "adj0" => alloc::vec![link("master", "adjbond"), link("upper_adjbond", "adjbond")],
            _ => alloc::vec![link("lower_adj0", "adj0")],
        };
        links.into_iter().collect()
    }

    LINKED.store(false, Ordering::Relaxed);
    let installed = crate::sysfs::install_net_links_hook(Some(links));
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    crate::sysfs::install_net_snapshot_hook(devices);
    crate::sysfs::populate_net_class();

    let result = (|| {
        let devices = crate::sysfs::get_root()
            .get_child("devices")
            .ok_or("no /sys/devices")?;
        let find = |path: &[&str]| {
            path.iter()
                .try_fold(devices.clone(), |dir, name| dir.get_child(name))
        };
        let slave = find(&["pci0000:02", "0000:02:00.0", "net", "adj0"]).ok_or("no adj0")?;
        let bond = find(&["virtual", "net", "adjbond"]).ok_or("no adjbond")?;
        LINKED.store(true, Ordering::Relaxed);
        crate::sysfs::sync_net_links("adj0");
        crate::sysfs::sync_net_links("adjbond");
        let to_bond = Some("../../../../virtual/net/adjbond");
        if slave.get_symlink("master").as_deref() != to_bond
            || slave.get_symlink("upper_adjbond").as_deref() != to_bond
        {
            return Err("the slave's master or upper_ link is wrong");
        }
        if bond.get_symlink("lower_adj0").as_deref()
            != Some("../../../pci0000:02/0000:02:00.0/net/adj0")
        {
            return Err("the bond's lower_ link is wrong");
        }
        LINKED.store(false, Ordering::Relaxed);
        crate::sysfs::sync_net_links("adj0");
        crate::sysfs::sync_net_links("adjbond");
        if slave.get_symlink("master").is_some()
            || slave.get_symlink("upper_adjbond").is_some()
            || bond.get_symlink("lower_adj0").is_some()
        {
            return Err("a link stays after the devices were unlinked");
        }
        if slave.get_symlink("subsystem").is_none() {
            return Err("another symlink of the device was removed");
        }
        Ok(())
    })();
    let _ = crate::sysfs::install_net_links_hook(installed);
    crate::sysfs::install_net_snapshot_hook(Vec::new);
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_net_adjacency_links);

/// `brport/` comes when a device becomes a bridge's port, with links to and
/// from the bridge, and goes when it leaves.
fn smoke_sysfs_bridge_port_dir() -> TestResult {
    use core::sync::atomic::{AtomicBool, Ordering};

    use crate::sysfs::{BridgePortHooks, NetIfaceInfo};

    static PORT: AtomicBool = AtomicBool::new(false);

    fn devices() -> Vec<NetIfaceInfo> {
        named("br0", "port0")
    }
    fn renamed() -> Vec<NetIfaceInfo> {
        named("lan", "wan")
    }
    fn named(bridge: &str, port: &str) -> Vec<NetIfaceInfo> {
        [("br0", bridge), ("port0", port)]
            .into_iter()
            .map(|(key, name)| NetIfaceInfo {
                key: key.to_string(),
                name: name.to_string(),
                mtu: 1500,
                ..NetIfaceInfo::default()
            })
            .collect()
    }

    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    crate::sysfs::install_net_snapshot_hook(devices);
    let installed = crate::sysfs::install_bridge_port_attrs(Some(BridgePortHooks {
        is_bridge: |name| name == "br0",
        bridge_of: |name| {
            (name == "port0" && PORT.load(Ordering::Relaxed)).then(|| "br0".to_string())
        },
        attrs: &[("state", 0o444), ("flush", 0o200), ("priority", 0o644)],
        show: |port, attr| (attr != "flush").then(|| alloc::format!("{port} {attr}\n")),
        store: |_, attr, _| match attr {
            "flush" => Ok(()),
            _ => Err(crate::FsError::OutOfRange),
        },
        bridge_attrs: &[("multicast_querier", 0o644), ("root_id", 0o444)],
        bridge_show: |name, attr| Some(alloc::format!("{name} {attr}\n")),
        bridge_store: |name, attr, buf| match (name, attr, buf) {
            ("br0", "multicast_querier", b"1") => Ok(()),
            _ => Err(crate::FsError::OutOfRange),
        },
        bridge_forward: |name, offset, buf| match (name, offset) {
            ("br0", 16) => {
                buf[..16].fill(7);
                Ok(16)
            }
            _ => Err(crate::FsError::InvalidData),
        },
    }));
    PORT.store(false, Ordering::Relaxed);
    crate::sysfs::sync_net_iface("br0", false);
    crate::sysfs::sync_net_iface("port0", false);

    let result = (|| {
        let net = crate::sysfs::get_root()
            .get_child("devices")
            .and_then(|d| d.get_child("virtual"))
            .and_then(|v| v.get_child("net"))
            .ok_or("no net devices")?;
        let port = net.get_child("port0").ok_or("the port has no directory")?;
        let bridge = net.get_child("br0").ok_or("the bridge has no directory")?;
        let brif = bridge.get_child("brif").ok_or("a bridge without brif")?;
        if port.get_child("brport").is_some() || port.get_child("bridge").is_some() {
            return Err("brport or bridge under a device that is neither");
        }
        let own = bridge
            .get_child("bridge")
            .ok_or("a bridge without bridge")?;
        if own.attr_show("root_id").as_deref() != Some("br0 root_id\n")
            || !matches!(own.attr_store("multicast_querier", b"1"), Some(Ok(())))
            || own.attr_store("root_id", b"1").is_some()
        {
            return Err("the files of a bridge do not read and store as they should");
        }
        let mut entry = [0; 32];
        let mut forward =
            |offset| crate::sysfs::bin_ops::read(&bridge, "brforward", offset, &mut entry);
        if !matches!(forward(16), Some(Ok(16))) || !matches!(forward(8), Some(Err(_))) {
            return Err("brforward does not give the forwarding table");
        }
        if port.has_attr("brforward") || bridge.bin_attr_names() != ["brforward"] {
            return Err("brforward is not beside the directory of a bridge");
        }
        PORT.store(true, Ordering::Relaxed);
        crate::sysfs::sync_bridge_port("port0");
        let dir = port.get_child("brport").ok_or("no brport")?;
        if dir.attr_show("state").as_deref() != Some("port0 state\n")
            || dir.attr_show("flush").is_some()
        {
            return Err("the files of brport do not read as they should");
        }
        if !matches!(dir.attr_store("flush", b"1"), Some(Ok(())))
            || !matches!(
                dir.attr_store("priority", b"64"),
                Some(Err(crate::FsError::OutOfRange))
            )
            || dir.attr_store("state", b"1").is_some()
        {
            return Err("the files of brport do not store as they should");
        }
        if dir.get_symlink("bridge").as_deref() != Some("../../br0")
            || brif.get_symlink("port0").as_deref() != Some("../../port0/brport")
        {
            return Err("the port and the bridge do not lead to each other");
        }
        // `br_sysfs_renameif`: the links follow the names.
        crate::sysfs::install_net_snapshot_hook(renamed);
        crate::sysfs::sync_net_iface("port0", false);
        crate::sysfs::sync_net_iface("br0", false);
        crate::sysfs::sync_bridge_port("port0");
        let port = net.get_child("wan").ok_or("the port is not renamed")?;
        let bridge = net.get_child("lan").ok_or("the bridge is not renamed")?;
        let brif = bridge
            .get_child("brif")
            .ok_or("a renamed bridge without brif")?;
        let dir = port
            .get_child("brport")
            .ok_or("a renamed port without brport")?;
        if dir.get_symlink("bridge").as_deref() != Some("../../lan")
            || brif.symlink_names() != ["wan"]
            || brif.get_symlink("wan").as_deref() != Some("../../wan/brport")
        {
            return Err("the links do not follow the names");
        }
        PORT.store(false, Ordering::Relaxed);
        crate::sysfs::sync_bridge_port("port0");
        if port.get_child("brport").is_some() || brif.get_symlink("wan").is_some() {
            return Err("brport stays when the port leaves");
        }
        Ok(())
    })();
    let _ = crate::sysfs::install_bridge_port_attrs(installed);
    crate::sysfs::install_net_snapshot_hook(Vec::new);
    crate::sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_bridge_port_dir);
