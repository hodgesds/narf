// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Process-controlled VT handoff and wait regressions. Reference:
//! Linux drivers/tty/vt/vt_ioctl.c: change_console, vt_reldisp,
//! complete_change_console, VT_SETMODE and VT_WAITACTIVE.
use super::*;
use alloc::sync::Arc;
use alloc::task::Wake;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

static CALLER: AtomicU64 = AtomicU64::new(100);
static DEAD: AtomicU64 = AtomicU64::new(0);
static SIGNALS: IrqSafeSpinLock<Vec<(u64, u32)>> = IrqSafeSpinLock::new(Vec::new());

fn caller() -> u64 {
    CALLER.load(Ordering::Relaxed)
}
fn signal(task: u64, signum: u32) -> bool {
    if task == DEAD.load(Ordering::Relaxed) {
        return false;
    }
    SIGNALS.lock().push((task, signum));
    true
}
fn signals() -> Vec<(u64, u32)> {
    SIGNALS.lock().clone()
}

struct Hooks {
    current: usize,
    signal: usize,
}
impl Hooks {
    fn install() -> Self {
        let saved = Self {
            current: CURRENT_CONTROLLER.load(Ordering::Acquire),
            signal: SIGNAL_CONTROLLER.load(Ordering::Acquire),
        };
        __reset_for_test();
        SIGNALS.lock().clear();
        CALLER.store(100, Ordering::Relaxed);
        DEAD.store(0, Ordering::Relaxed);
        install_process_hooks(caller, signal);
        saved
    }
}
impl Drop for Hooks {
    fn drop(&mut self) {
        __reset_for_test();
        CURRENT_CONTROLLER.store(self.current, Ordering::Release);
        SIGNAL_CONTROLLER.store(self.signal, Ordering::Release);
    }
}
fn process_mode(relsig: i16, acqsig: i16) -> VtMode {
    VtMode {
        mode: VT_PROCESS,
        relsig,
        acqsig,
        ..VtMode::default()
    }
}
struct Counter(AtomicU64);
impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn smoke_vt_process_handoff_waits_for_release() -> TestResult {
    use crate::{DirOps, POLL_ERR};
    let _hooks = Hooks::install();
    if set_mode(1, process_mode(10, 11)).is_err() {
        return TestResult::Fail("old mode");
    }
    CALLER.store(200, Ordering::Relaxed);
    if set_mode(2, process_mode(12, 13)).is_err() {
        return TestResult::Fail("new mode");
    }
    // A different caller requesting activation must not become controller.
    CALLER.store(300, Ordering::Relaxed);
    crate::sysfs::populate_tty_class();
    let tty0 = crate::sysfs::get_root()
        .get_child("class")
        .unwrap()
        .get_child("tty")
        .unwrap()
        .get_child("tty0")
        .unwrap();
    let attr = crate::sysfs::SysKobjDir { kobj: tty0 }
        .lookup("active")
        .unwrap();
    let _ = narf_scheduler::block_on_spin(attr.read(0, &mut [0; 16]));
    let count = Arc::new(Counter(AtomicU64::new(0)));
    let waker = core::task::Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    let mut wait = wait_active(2);
    if wait.as_mut().poll(&mut cx) != Poll::Pending {
        return TestResult::Fail("wait returned early");
    }
    if activate(2).is_err()
        || active_vt() != 1
        || signals() != [(100, 10)]
        || attr.poll_readiness() & POLL_ERR != 0
        || count.0.load(Ordering::Relaxed) != 0
    {
        return TestResult::Fail("VT_PROCESS must request release before publishing switch");
    }
    if release_display(1, 0).is_err() || active_vt() != 1 {
        return TestResult::Fail("release rejection");
    }
    if activate(2).is_err()
        || release_display(1, 1).is_err()
        || active_vt() != 2
        || signals() != [(100, 10), (100, 10), (200, 13)]
    {
        return TestResult::Fail("release/acquire signal order or controller identity");
    }
    if attr.poll_readiness() & POLL_ERR == 0
        || count.0.load(Ordering::Relaxed) != 1
        || wait.as_mut().poll(&mut cx) != Poll::Ready(Ok(()))
    {
        return TestResult::Fail("completed handoff did not notify and wake waiters");
    }
    if release_display(2, 2).is_err() || release_display(2, 1).is_ok() {
        return TestResult::Fail("acquisition acknowledgement validation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_process_handoff_waits_for_release
);

/// `/dev/vcs*` and `VT_DISALLOCATE` over a text console of two rows and three
/// columns.
fn smoke_vt_text_devices_and_disallocate() -> TestResult {
    use crate::console_tty::{vt_port, OpenTty};
    use crate::devfs_vt::{DevVcs, VcsKind};
    use crate::{FileOps, FsError};
    use narf_console::{VtText, VtTextOps};
    static TEXT: IrqSafeSpinLock<([u16; 6], (u32, u32))> = IrqSafeSpinLock::new(([0; 6], (0, 0)));
    static FREED: IrqSafeSpinLock<Vec<u32>> = IrqSafeSpinLock::new(Vec::new());
    static OPS: VtTextOps = VtTextOps {
        size: |_| Some((3, 2)),
        read: |_| {
            let (cells, cursor) = *TEXT.lock();
            Some(VtText {
                cols: 3,
                rows: 2,
                cursor,
                cells: cells.to_vec(),
                chars: cells.iter().map(|&cell| u32::from(cell & 0xff)).collect(),
            })
        },
        write: |_, first, cells, mask| {
            for (old, new) in TEXT.lock().0[first..].iter_mut().zip(cells) {
                *old = (*old & !mask) | (new & mask);
            }
        },
        set_cursor: |_, col, row| TEXT.lock().1 = (col, row),
        free: |vt| FREED.lock().push(vt),
        ..VtTextOps::NONE
    };
    let _hooks = Hooks::install();
    *TEXT.lock() = (b"ab cd ".map(|c| 0x0700 | u16::from(c)), (2, 1));
    FREED.lock().clear();
    let saved = narf_console::__test_swap_vt_text_ops(Some(&OPS));
    allocate(7);
    let file = |kind| DevVcs::new(kind, 7);
    let read = |kind, offset: u64, len: usize| {
        let mut buf = alloc::vec![0u8; len];
        let n = narf_scheduler::block_on_spin(file(kind).read(offset, &mut buf))?;
        buf.truncate(n);
        Ok::<_, FsError>(buf)
    };
    let write = |kind, offset: u64, bytes: &[u8]| {
        narf_scheduler::block_on_spin(file(kind).write(offset, bytes))
    };
    let text = read(VcsKind::Text, 1, 64);
    let attr = read(VcsKind::Attr, 0, 8);
    let unicode = [read(VcsKind::Unicode, 20, 64), read(VcsKind::Unicode, 1, 4)];
    let end = [
        file(VcsKind::Attr).llseek_pos(0, 2, 0),
        file(VcsKind::Text).llseek_pos(7, 0, 0),
    ];
    let written = [
        write(VcsKind::Text, 5, b"xyz"),
        write(VcsKind::Text, 7, b"x"),
        // Column 0, row 0; then "E" with an attribute, and "F" with none. Then an
        // attribute without a character.
        write(VcsKind::Attr, 2, &[0, 0, b'E', 0x70, b'F']),
        write(VcsKind::Attr, 9, &[0x17]),
        write(VcsKind::Unicode, 0, &[0; 4]),
    ];
    let after = *TEXT.lock();

    // The first poll reports a change, one after a read does not.
    let watched = file(VcsKind::Text);
    let mut byte = [0u8; 1];
    let changed = |file: &DevVcs| file.poll_readiness() & crate::POLL_PRI != 0;
    let first = changed(&watched);
    let _ = narf_scheduler::block_on_spin(watched.read(0, &mut byte));
    let read_since = changed(&watched);
    let _ = write(VcsKind::Text, 0, b"z");
    let polled = [first, read_since, changed(&watched)];

    let open = OpenTty::new(vt_port(7));
    let busy = disallocate(7);
    drop(open);
    let freed = (disallocate(7), is_allocated(7), disallocate(64));
    let gone = [
        narf_scheduler::block_on_spin(watched.read(0, &mut byte)),
        narf_scheduler::block_on_spin(watched.write(0, b"z")),
    ];
    let hung_up = watched.poll_readiness() & crate::POLL_HUP != 0
        && watched.llseek_pos(0, 0, 0) == Some(Err(6));
    let _ = narf_console::__test_swap_vt_text_ops(saved);

    if text.as_deref() != Ok(b"b cd ".as_slice())
        || attr.as_deref() != Ok([2, 3, 2, 1, b'a', 7, b'b', 7].as_slice())
        || unicode[0].as_deref() != Ok(u32::from(b' ').to_ne_bytes().as_slice())
        || unicode[1].is_ok()
    {
        return TestResult::Fail("a /dev/vcs* file does not show the text of its VT");
    }
    if end != [Some(Ok(16)), Some(Err(22))] {
        return TestResult::Fail("lseek on /dev/vcs* does not know the size of the screen");
    }
    if written
        != [
            Ok(1),
            Err(FsError::InvalidData),
            Ok(5),
            Ok(1),
            Err(FsError::OperationNotSupported),
        ]
        || after != ([0x7045, 0x0746, 0x1720, 0x0763, 0x0764, 0x0778], (0, 0))
    {
        return TestResult::Fail("a write to /dev/vcs* did not change the text as it should");
    }
    if busy != Err(FsError::Busy)
        || freed != (Ok(()), false, Err(FsError::NoDeviceAddress))
        || FREED.lock().as_slice() != [7]
    {
        return TestResult::Fail("VT_DISALLOCATE must free a VT that nobody has open, only");
    }
    if polled != [true, false, true] {
        return TestResult::Fail("poll on /dev/vcs* must report what changed since the read");
    }
    if gone != [Err(FsError::NoDeviceAddress); 2] || !hung_up {
        return TestResult::Fail("the file of a VT that was forgotten still worked");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_text_devices_and_disallocate
);

/// `change_console`: a VT in graphics mode that nobody controls is not left.
/// The request is accepted, and has no effect until the VT is in text mode.
fn smoke_vt_in_graphics_mode_is_not_left() -> TestResult {
    let _hooks = Hooks::install();
    let _ = set_kd_mode(1, KD_GRAPHICS);
    if activate(2).is_err() || active_vt() != 1 {
        return TestResult::Fail("a switch left a VT_AUTO VT in graphics mode");
    }
    let _ = set_kd_mode(1, KD_TEXT);
    if activate(2).is_err() || active_vt() != 2 {
        return TestResult::Fail("a VT back in text mode could not be left");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_in_graphics_mode_is_not_left
);

fn smoke_vt_dead_controllers_revert_to_auto() -> TestResult {
    let _hooks = Hooks::install();
    let _ = set_mode(1, process_mode(10, 11));
    let _ = set_kd_mode(1, KD_GRAPHICS);
    let _ = set_kbd_mode(1, K_OFF);
    DEAD.store(100, Ordering::Relaxed);
    if activate(2).is_err() || active_vt() != 2 || get_mode(1).mode != VT_AUTO {
        return TestResult::Fail("dead release controller blocked switch");
    }
    if kd_mode(1) != KD_TEXT || kbd_mode(1) != K_UNICODE {
        return TestResult::Fail("a dead controller left its VT in graphics mode or deaf");
    }
    let _ = set_mode(3, process_mode(12, 13));
    if activate(3).is_err() || active_vt() != 3 || get_mode(3).mode != VT_AUTO {
        return TestResult::Fail("dead acquire controller retained VT_PROCESS");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_dead_controllers_revert_to_auto
);

fn smoke_vt_mode_replacement_cancels_pending_release() -> TestResult {
    let _hooks = Hooks::install();
    let _ = set_mode(1, process_mode(10, 11));
    let _ = activate(2);
    if set_mode(
        1,
        VtMode {
            mode: 9,
            ..VtMode::default()
        },
    )
    .is_ok()
        || set_mode(0, VtMode::default()).is_ok()
        || release_display(3, 1).is_ok()
    {
        return TestResult::Fail("invalid mode or unrelated release accepted");
    }
    let mut mode = process_mode(14, 15);
    mode.frsig = 99;
    let _ = set_mode(1, mode);
    if get_mode(1).frsig != 0 || release_display(1, 1).is_ok() || active_vt() != 1 {
        return TestResult::Fail("SETMODE did not clear ignored signal/pending switch");
    }
    if activate(3).is_err() || release_display(1, 1).is_err() || active_vt() != 3 {
        return TestResult::Fail("replacement controller could not complete fresh switch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_mode_replacement_cancels_pending_release
);

/// The VT-switch repaint hook (narf_console) records completed switches.
static REPAINT_TARGETS: IrqSafeSpinLock<Vec<u32>> = IrqSafeSpinLock::new(Vec::new());

fn record_switch(vt: u32) {
    REPAINT_TARGETS.lock().push(vt);
}

struct SwitchHook {
    prior: usize,
}
impl SwitchHook {
    fn install() -> Self {
        let prior = narf_console::take_vt_switch_hook();
        __reset_for_test();
        REPAINT_TARGETS.lock().clear();
        narf_console::set_vt_switch_hook(record_switch);
        Self { prior }
    }
}
impl Drop for SwitchHook {
    fn drop(&mut self) {
        __reset_for_test();
        narf_console::restore_vt_switch_hook(self.prior);
    }
}

fn smoke_vt_switch_notifies_repaint_hook() -> TestResult {
    let _hook = SwitchHook::install();
    if activate(2).is_err() || active_vt() != 2 {
        return TestResult::Fail("switch to VT 2 failed");
    }
    // Re-activating the already-active VT is a no-op: no switch, no repaint.
    if activate(2).is_err() {
        return TestResult::Fail("re-activating the active VT failed");
    }
    if activate(1).is_err() || active_vt() != 1 {
        return TestResult::Fail("switch back to VT 1 failed");
    }
    let targets = REPAINT_TARGETS.lock().clone();
    if targets != [2, 1] {
        return TestResult::Fail(
            "completed switches did not notify the repaint hook with the new active VT",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_switch_notifies_repaint_hook
);

/// A switch sets all lamps again ("ledstate = ~leds"), also one that a program turned
/// on by itself.
fn smoke_vt_switch_sets_every_lamp() -> TestResult {
    use narf_input::evdev::{led, DeviceCaps, EvdevEvent, EventType, ROUTER};
    let _hook = SwitchHook::install();
    let mut caps = DeviceCaps::new();
    caps.add_led(led::LED_CAPSL);
    let (id, node) = ROUTER.register_device(caps);
    node.dispatch(EvdevEvent {
        time: 0,
        type_: EventType::Led,
        code: led::LED_CAPSL,
        value: 1,
    });
    let before = node.led_state();
    let switched = activate(2);
    let after = node.led_state();
    let _ = activate(1);
    ROUTER.unregister_device(id);
    if switched.is_err() || before == 0 || after != 0 {
        return TestResult::Fail("a lamp that is not the VT's stays on after a switch");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt/process", smoke_vt_switch_sets_every_lamp);

/// What a VT tty writes goes to the screen kept for that VT, and is drawn while the
/// VT's text is on the screen: not while another is in the foreground or it is in
/// graphics mode. Leaving graphics mode paints the VT again. A program that has
/// the framebuffer loses it to a text VT that comes to the foreground.
fn smoke_vt_output_is_drawn_only_in_the_foreground() -> TestResult {
    static KEPT: IrqSafeSpinLock<Vec<(u32, Vec<u8>, bool)>> = IrqSafeSpinLock::new(Vec::new());

    if narf_console::fb_user_owned() {
        return TestResult::Skip("a program has the framebuffer");
    }
    let _switch = SwitchHook::install();
    crate::console_tty::__test_reset_cooked();
    let screens = narf_console::__test_swap_vt_screen_hooks((0, 0));
    KEPT.lock().clear();
    narf_console::set_vt_screen_hooks(
        |_| {},
        |vt, bytes| {
            let drawn = narf_console::shown_vt().0 == vt && narf_console::vt::drawing();
            KEPT.lock().push((vt, bytes.to_vec(), drawn));
            (bytes.len(), None)
        },
    );
    let write = |vt: u32, text: &[u8]| {
        crate::console_tty::vt_port(vt).write_user(text);
    };
    write(1, b"1a");
    write(2, b"2a");
    let mut ok = activate(2).is_ok();
    write(1, b"1b");
    write(2, b"2b");
    ok &= set_kd_mode(2, KD_GRAPHICS).is_ok();
    write(2, b"2c");
    let before = REPAINT_TARGETS.lock().clone();
    ok &= set_kd_mode(2, KD_TEXT).is_ok();
    write(2, b"2d");
    let after = REPAINT_TARGETS.lock().clone();
    narf_console::fb_take_for_user();
    write(2, b"2e");
    ok &= activate(3).is_ok();
    write(3, b"3a");
    let owned = narf_console::fb_release_from_user();
    let _ = narf_console::__test_swap_vt_screen_hooks(screens);

    if owned {
        return TestResult::Fail("a text VT came up while a program kept the framebuffer");
    }
    let kept = [
        (1, b"1a".to_vec(), true),
        (2, b"2a".to_vec(), false),
        (1, b"1b".to_vec(), false),
        (2, b"2b".to_vec(), true),
        (2, b"2c".to_vec(), false),
        (2, b"2d".to_vec(), true),
        (2, b"2e".to_vec(), false),
        (3, b"3a".to_vec(), true),
    ];
    if !ok || KEPT.lock().as_slice() != kept {
        return TestResult::Fail("not just the foreground VT's text is for drawing");
    }
    if before != [2] || after != [2, 2] {
        return TestResult::Fail("leaving graphics mode did not paint the VT once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_output_is_drawn_only_in_the_foreground
);

fn smoke_vt_wait_cancellation_and_ioctl() -> TestResult {
    use crate::{FsError, IoctlContext};
    struct ContextStub;
    impl IoctlContext for ContextStub {
        fn read(&self, _: u64, _: &mut [u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            Err(FsError::BadAddress)
        }
        fn write(&self, _: u64, _: &[u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            Err(FsError::BadAddress)
        }
        fn nonblocking(&self) -> bool {
            false
        }
    }
    let _hooks = Hooks::install();
    let count = Arc::new(Counter(AtomicU64::new(0)));
    let waker = core::task::Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    let baseline = ACTIVE_CHANGED.waiter_count();
    let mut wait = wait_active(2);
    if wait.as_mut().poll(&mut cx) != Poll::Pending || ACTIVE_CHANGED.waiter_count() != baseline + 1
    {
        return TestResult::Fail("VT wait did not arm");
    }
    drop(wait);
    if ACTIVE_CHANGED.waiter_count() != baseline {
        return TestResult::Fail("cancelled VT wait leaked registration");
    }
    let tty = crate::devfs::console_tty_node(crate::TTY_ID_CONSOLE).unwrap();
    if tty.ioctl(crate::devfs_pty::VT_WAITACTIVE, 2) != Err(FsError::WouldBlock) {
        return TestResult::Fail("sync ioctl falsely reported inactive VT active");
    }
    let mut ioctl = tty.ioctl_user(crate::devfs_pty::VT_WAITACTIVE, 2, &ContextStub);
    if ioctl.as_mut().poll(&mut cx) != Poll::Pending {
        return TestResult::Fail("async ioctl returned early");
    }
    let _ = activate(2);
    if count.0.load(Ordering::Relaxed) != 1 || ioctl.as_mut().poll(&mut cx) != Poll::Ready(Ok(0)) {
        return TestResult::Fail("async ioctl did not wake after activation");
    }
    if narf_scheduler::block_on_spin(wait_active(0)) != Err(FsError::NoDeviceAddress) {
        return TestResult::Fail("invalid wait target accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_wait_cancellation_and_ioctl
);

/// `VT_WAITEVENT` ends with the event it is for, and `VT_RESIZE` is one if it
/// changes the size, which has to fit the screen.
fn smoke_vt_events_and_resize() -> TestResult {
    use crate::FsError;
    use narf_console::VtTextOps;
    /// Of VT 2, the last that is resized.
    static GRID: IrqSafeSpinLock<(u32, u32)> = IrqSafeSpinLock::new((3, 2));
    static OPS: VtTextOps = VtTextOps {
        size: |_| Some(*GRID.lock()),
        resize: |vt, cols, rows| {
            let mut other = (3, 2);
            let mut shown = GRID.lock();
            let grid = if vt == 2 { &mut *shown } else { &mut other };
            if cols > 3 || rows > 2 {
                return None;
            }
            if cols != 0 {
                grid.0 = cols;
            }
            if rows != 0 {
                grid.1 = rows;
            }
            Some(*grid)
        },
        ..VtTextOps::NONE
    };
    let _hooks = Hooks::install();
    *GRID.lock() = (3, 2);
    let saved = narf_console::__test_swap_vt_text_ops(Some(&OPS));
    narf_console::vt::set_size_hook(crate::console_tty::vt_size_changed);
    crate::console_tty::grid_changed(3, 2);
    let count = Arc::new(Counter(AtomicU64::new(0)));
    let waker = core::task::Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);

    let mut switched = alloc::boxed::Box::pin(wait_event(VT_EVENT_SWITCH));
    let mut resized = alloc::boxed::Box::pin(wait_event(VT_EVENT_RESIZE));
    let idle =
        switched.as_mut().poll(&mut cx).is_pending() && resized.as_mut().poll(&mut cx).is_pending();
    let moved = activate(2).is_ok();
    let switch = switched.as_mut().poll(&mut cx);
    let too_wide = resize_all(4, 0);
    let same = resize_all(3, 2);
    let early = resized.as_mut().poll(&mut cx).is_ready();
    let narrower = resize_all(2, 0);
    let resize = resized.as_mut().poll(&mut cx);
    let none = narf_scheduler::block_on_spin(wait_event(VT_MAX_EVENT + 1));
    let size = *GRID.lock();
    drop((switched, resized));
    let left = EVENT_WAITS.lock().len();

    let _ = narf_console::__test_swap_vt_text_ops(saved);
    crate::console_tty::__test_reset_cooked();

    if !idle || !moved || switch != Poll::Ready(Ok([VT_EVENT_SWITCH, 1, 2])) {
        return TestResult::Fail("a switch is not the event that a wait for one gets");
    }
    if too_wide != Err(FsError::InvalidData) || same != Ok(()) || early {
        return TestResult::Fail("a size that does not fit was taken, or the same one is news");
    }
    // The last of the two VTs that there are.
    if narrower != Ok(()) || size != (2, 2) || resize != Poll::Ready(Ok([VT_EVENT_RESIZE, 2, 2])) {
        return TestResult::Fail("VT_RESIZE did not resize, or not say so");
    }
    if none != Err(FsError::InvalidData) || left != 0 {
        return TestResult::Fail("a bit that is no event was taken, or a wait is left over");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt/process", smoke_vt_events_and_resize);

/// What the output of a VT asks for: an answer is input of its tty, whole or not at all,
/// and a switch goes to a VT that there is.
fn smoke_vt_output_asks_for_input_lamps_and_a_switch() -> TestResult {
    use crate::console_tty::{keyboard_work, vt_event, vt_port};
    use narf_console::vt::{VtAnswer, VtEvent};
    let _hooks = Hooks::install();
    crate::console_tty::__test_reset_raw();
    allocate(2);
    for _ in 0..2000 {
        vt_event(2, VtEvent::Answer(VtAnswer::new(b"\x1b[0n")));
    }
    let mut buf = [0u8; 8];
    let mut read = 0;
    let mut whole = true;
    while let Some(n) = vt_port(2).read(&mut buf[..4]).filter(|&n| n != 0) {
        read += n;
        whole &= buf[..n] == *b"\x1b[0n";
    }
    vt_event(1, VtEvent::Lamps(5));
    let lamps = kbd_lamps();
    vt_event(1, VtEvent::ResetKeyboard);
    let reset = kbd_lamps();
    let shown = [Some(2), Some(9), None].map(|to| {
        vt_event(1, VtEvent::Switch(to));
        keyboard_work();
        active_vt()
    });
    crate::console_tty::__test_reset_cooked();
    if !whole || read == 0 || read % 4 != 0 {
        return TestResult::Fail("an answer is not input of the VT that asked");
    }
    if (lamps, reset) != (5, 0) {
        return TestResult::Fail("DECLL or a reset did not set the lamps");
    }
    if shown != [2, 2, 1] {
        return TestResult::Fail("a control function did not switch VTs as it should");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_output_asks_for_input_lamps_and_a_switch
);
