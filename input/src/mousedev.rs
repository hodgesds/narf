// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/input/mouseN` and `/dev/input/mice`, a PS/2 mouse for programs
//! that know no other.
//!
//! A mouse, touchpad, tablet or touchscreen gets a [`Mousedev`] beside its
//! evdev node. Whatever it reports becomes movement and five buttons, which
//! each open file reads as PS/2 packets of three bytes, or of four once it
//! has written the knocks that switch a wheel mouse on. `mice` is every one
//! of these devices in one, and is there without any.
//!
//! Follows Linux `drivers/input/mousedev.c`, as built with its default
//! 1024x768 screen and 200 ms for a tap.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::readiness::Readiness;
use narf_lib::sync::{shared_arc, IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_map::TcbChunks;

use crate::abs::{ABS_PRESSURE, ABS_TOOL_WIDTH, ABS_X, ABS_Y};
use crate::btn;
use crate::evdev::{
    rel, syn, DeviceCaps, DeviceNode, EvdevEvent, EventType, HandlerView, HUNG_UP, READABLE,
    WRITABLE,
};
use crate::minor::{Minor, MinorPool};

/// `MOUSEDEV_MINOR_BASE`: `mouseN` has this and N for a minor.
pub const MOUSE_MINOR_BASE: u32 = 32;
/// `MOUSEDEV_MIX`, the minor of `mice`.
pub const MICE_MINOR: u32 = 63;

/// `MOUSEDEV_MINORS`.
static MINORS: MinorPool = MinorPool::new(31);

/// `xres` and `yres`, the screen absolute positions are brought to.
const WIDTH: i32 = 1024;
const HEIGHT: i32 = 768;
/// `tap_time`.
const TAP_NS: u64 = 200_000_000;
/// `PACKET_QUEUE_LEN`.
const QUEUE_LEN: usize = 16;
/// `FRACTION_DENOM`.
const FRACTION: i64 = 128;

/// `mousedev_imps_seq`: "set the sample rate" three times, which makes an
/// IntelliMouse show its wheel.
const IMPS_KNOCK: [u8; 6] = [0xf3, 200, 0xf3, 100, 0xf3, 80];
/// `mousedev_imex_seq`: the same for the five buttons of an Explorer mouse.
const IMEX_KNOCK: [u8; 6] = [0xf3, 200, 0xf3, 200, 0xf3, 80];

/// `enum mousedev_emul`.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Emulation {
    Ps2,
    ImPs2,
    ExPs2,
}

/// `struct mousedev_hw_data` without the buttons: what one frame of a
/// device amounts to.
#[derive(Copy, Clone, Default)]
struct Motion {
    dx: i32,
    dy: i32,
    dz: i32,
    /// A position on the screen, for a device that has them.
    x: i32,
    y: i32,
    is_absolute: bool,
}

/// `struct mousedev_motion`: what a client has yet to be told, up to a
/// change of buttons.
#[derive(Copy, Clone, Default)]
struct Pending {
    dx: i32,
    dy: i32,
    dz: i32,
    buttons: u8,
}

/// `struct mousedev_client`.
struct Client {
    id: u64,
    readiness: Arc<Readiness>,
    packets: [Pending; QUEUE_LEN],
    head: usize,
    tail: usize,
    /// Where on the screen the client's pointer would be.
    x: i32,
    y: i32,
    /// The packet or answer being read: `unread` is what is left of its
    /// first `reply_len` bytes.
    reply: [u8; 6],
    reply_len: usize,
    unread: usize,
    /// `packets` has something to say.
    ready: bool,
    emulation: Emulation,
    /// How far into each knock the last bytes written were.
    imps_knock: usize,
    imex_knock: usize,
    last_buttons: u8,
}

/// `mousedev_limit_delta`: as much of `delta` as fits, taken off it.
fn take_delta(delta: &mut i32, limit: i32) -> u8 {
    let part = (*delta).clamp(-limit, limit);
    *delta -= part;
    part as i8 as u8
}

impl Client {
    fn new(readiness: Arc<Readiness>) -> Self {
        /// Source of [`Client::id`].
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            readiness,
            packets: [Pending::default(); QUEUE_LEN],
            head: 0,
            tail: 0,
            x: WIDTH / 2,
            y: HEIGHT / 2,
            reply: [0; 6],
            reply_len: 0,
            unread: 0,
            ready: false,
            emulation: Emulation::Ps2,
            imps_knock: 0,
            imex_knock: 0,
            last_buttons: 0,
        }
    }

    /// `mousedev_notify_readers`, for one of them.
    fn notify(&mut self, motion: &Motion, buttons: u8) {
        if self.ready && self.packets[self.head].buttons != buttons {
            // Movement before and after a click stay apart, if there is
            // room.
            let next = (self.head + 1) % QUEUE_LEN;
            if next != self.tail {
                self.head = next;
                self.packets[next] = Pending::default();
            }
        }
        let pending = &mut self.packets[self.head];
        if motion.is_absolute {
            pending.dx = pending.dx.wrapping_add(motion.x - self.x);
            pending.dy = pending.dy.wrapping_add(motion.y - self.y);
            self.x = motion.x;
            self.y = motion.y;
        }
        self.x = self.x.saturating_add(motion.dx).clamp(0, WIDTH);
        self.y = self.y.saturating_add(motion.dy).clamp(0, HEIGHT);
        pending.dx = pending.dx.wrapping_add(motion.dx);
        pending.dy = pending.dy.wrapping_add(motion.dy);
        pending.dz = pending.dz.wrapping_add(motion.dz);
        pending.buttons = buttons;
        let moved = pending.dx != 0 || pending.dy != 0 || pending.dz != 0;
        if moved || buttons != self.last_buttons {
            self.ready = true;
        }
        if self.ready {
            self.readiness.set_event(READABLE, 0, READABLE);
        }
    }

    /// `mousedev_packet`: put the oldest packet at `at` in the reply.
    fn packet(&mut self, at: usize) {
        let pending = &mut self.packets[self.tail];
        let buttons = pending.buttons;
        let mut packet = [0u8; 4];
        packet[0] = 0x08 | (buttons & 0x07);
        packet[0] |= (u8::from(pending.dx < 0) << 4) | (u8::from(pending.dy < 0) << 5);
        packet[1] = take_delta(&mut pending.dx, 127);
        packet[2] = take_delta(&mut pending.dy, 127);
        // Without a place of their own, the side buttons press the right
        // and the middle one.
        let side_buttons = ((buttons & 0x10) >> 3) | ((buttons & 0x08) >> 1);
        let len = match self.emulation {
            Emulation::ExPs2 => {
                let wheel = take_delta(&mut pending.dz, 7);
                packet[3] = (wheel & 0x0f) | ((buttons & 0x18) << 1);
                4
            }
            Emulation::ImPs2 => {
                packet[0] |= side_buttons;
                packet[3] = take_delta(&mut pending.dz, 127);
                4
            }
            Emulation::Ps2 => {
                packet[0] |= side_buttons;
                pending.dz = 0;
                3
            }
        };
        if pending.dx == 0 && pending.dy == 0 && pending.dz == 0 {
            if self.tail == self.head {
                self.ready = false;
                self.last_buttons = buttons;
            } else {
                self.tail = (self.tail + 1) % QUEUE_LEN;
            }
        }
        self.reply[at..at + len].copy_from_slice(&packet[..len]);
        self.reply_len = at + len;
    }

    /// `mousedev_generate_response`: what a PS/2 mouse says to `command`,
    /// in place of anything it was still saying.
    fn respond(&mut self, command: u8) {
        const ACK: u8 = 0xfa;
        self.reply[0] = ACK;
        self.reply_len = 1;
        match command {
            // Poll.
            0xeb => self.packet(1),
            // Get the id.
            0xf2 => {
                self.reply[1] = match self.emulation {
                    Emulation::Ps2 => 0,
                    Emulation::ImPs2 => 3,
                    Emulation::ExPs2 => 4,
                };
                self.reply_len = 2;
            }
            // Get the status.
            0xe9 => {
                self.reply[1..4].copy_from_slice(&[0x60, 3, 200]);
                self.reply_len = 4;
            }
            // Reset.
            0xff => {
                self.imps_knock = 0;
                self.imex_knock = 0;
                self.emulation = Emulation::Ps2;
                self.reply[1..3].copy_from_slice(&[0xaa, 0x00]);
                self.reply_len = 3;
            }
            _ => {}
        }
        self.unread = self.reply_len;
    }

    /// `mousedev_write`, for one byte.
    fn command(&mut self, byte: u8) {
        let knock = |progress: &mut usize, sequence: &[u8; 6]| {
            *progress = if byte == sequence[*progress] {
                *progress + 1
            } else {
                0
            };
            let done = *progress == sequence.len();
            if done {
                *progress = 0;
            }
            done
        };
        if knock(&mut self.imex_knock, &IMEX_KNOCK) {
            self.emulation = Emulation::ExPs2;
        }
        if knock(&mut self.imps_knock, &IMPS_KNOCK) {
            self.emulation = Emulation::ImPs2;
        }
        self.respond(byte);
        self.readiness.set_event(READABLE, 0, READABLE);
    }

    /// `mousedev_read`, short of the wait: at most one packet or answer, 0
    /// when there is none.
    fn read(&mut self, buf: &mut [u8]) -> usize {
        if self.unread == 0 && self.ready {
            self.packet(0);
            self.unread = self.reply_len;
        }
        let len = buf.len().min(self.unread);
        let at = self.reply_len - self.unread;
        buf[..len].copy_from_slice(&self.reply[at..at + len]);
        self.unread -= len;
        if self.unread == 0 && !self.ready {
            self.readiness.set(0, READABLE);
        }
        len
    }
}

/// Is one of Linux's `mousedev_ids` true of `caps`?
fn is_match(caps: &DeviceCaps) -> bool {
    let has_type = |type_: EventType| caps.evbit & (1 << (type_ as u16)) != 0;
    let axes = |axes: &[u16]| axes.iter().all(|axis| caps.absbit.get(*axis));
    if !has_type(EventType::Key) {
        return false;
    }
    let left_button = caps.keybit.get(btn::BTN_LEFT);
    let relative = has_type(EventType::Rel)
        && ((left_button && caps.relbit.get(rel::REL_X) && caps.relbit.get(rel::REL_Y))
            // "A separate scrollwheel".
            || caps.relbit.get(rel::REL_WHEEL));
    let absolute = has_type(EventType::Abs)
        && axes(&[ABS_X, ABS_Y])
        && (caps.keybit.get(btn::BTN_TOUCH)
            || left_button
            || (caps.keybit.get(btn::BTN_TOOL_FINGER) && axes(&[ABS_PRESSURE, ABS_TOOL_WIDTH])));
    relative || absolute
}

/// The button `mousedev_key_event` makes of a key.
fn button(code: u16) -> Option<u8> {
    use crate::evdev::key::BTN_4;
    let index = match code {
        btn::BTN_TOUCH | btn::BTN_0 | btn::BTN_LEFT => 0,
        btn::BTN_STYLUS | btn::BTN_1 | btn::BTN_RIGHT => 1,
        btn::BTN_2 | btn::BTN_FORWARD | btn::BTN_STYLUS2 | btn::BTN_MIDDLE => 2,
        btn::BTN_3 | btn::BTN_BACK | btn::BTN_SIDE => 3,
        BTN_4 | btn::BTN_EXTRA => 4,
        _ => return None,
    };
    Some(1 << index)
}

struct Inner {
    /// `mousedev->open`: the files open on it, and `mice` as one more.
    /// Nothing is followed while there are none.
    opens: u32,
    clients: TcbChunks<Client>,
    motion: Motion,
    buttons: u8,
    /// When the finger on a touchpad came down.
    touch: Option<u64>,
    /// Frames since then.
    frames: usize,
    /// The positions of the last four frames, by frame number.
    old_x: [i32; 4],
    old_y: [i32; 4],
    /// Movement too small to have been told, in 128ths.
    rest_dx: i64,
    rest_dy: i64,
}

impl Inner {
    fn new() -> Self {
        Self {
            opens: 0,
            clients: TcbChunks::new(),
            motion: Motion::default(),
            buttons: 0,
            touch: None,
            frames: 0,
            old_x: [0; 4],
            old_y: [0; 4],
            rest_dx: 0,
            rest_dy: 0,
        }
    }

    /// `mousedev_touchpad_event`: how far the finger moved in two frames,
    /// with the pad 256 steps wide.
    fn touchpad_moved(&mut self, view: &HandlerView<'_>, axis: u16, value: i32) {
        let vertical = match axis {
            ABS_X => false,
            ABS_Y => true,
            _ => return,
        };
        let (old, rest) = if vertical {
            (&mut self.old_y, &mut self.rest_dy)
        } else {
            (&mut self.old_x, &mut self.rest_dx)
        };
        old[self.frames % 4] = value;
        if self.touch.is_none() || self.frames < 2 {
            return;
        }
        // "use X size for ABS_Y to keep the same scale"
        let range = view.axis_range(ABS_X);
        let size = match i64::from(range.max) - i64::from(range.min) {
            0 => 256 * 2,
            size => size,
        };
        let moved = i64::from(value) - i64::from(old[(self.frames - 2) % 4]);
        // Up is ahead for a mouse, and down for a pad.
        let moved = if vertical { -moved } else { moved };
        let total = moved * 256 * FRACTION / size + *rest;
        let whole = total / FRACTION;
        *rest = total - whole * FRACTION;
        if vertical {
            self.motion.dy = whole as i32;
        } else {
            self.motion.dx = whole as i32;
        }
    }

    /// `mousedev_abs_event`: a position, brought to the screen's size.
    fn positioned(&mut self, view: &HandlerView<'_>, axis: u16, value: i32) {
        let screen = match axis {
            ABS_X => WIDTH,
            ABS_Y => HEIGHT,
            _ => return,
        };
        let range = view.axis_range(axis);
        let (min, max) = (i64::from(range.min), i64::from(range.max));
        let size = match max - min {
            0 => i64::from(screen),
            size => size,
        };
        // Not `clamp`, which panics on a range the wrong way round.
        let value = i64::from(value).min(max).max(min);
        let on_screen = ((value - min) * i64::from(screen) / size) as i32;
        if axis == ABS_X {
            self.motion.x = on_screen;
        } else {
            self.motion.y = screen - on_screen;
        }
        self.motion.is_absolute = true;
    }

    /// Set or clear `bit` here and on `mice`.
    fn press(&mut self, bit: u8, down: bool) {
        let mut mix = MIX.lock();
        for buttons in [&mut self.buttons, &mut mix.buttons] {
            if down {
                *buttons |= bit;
            } else {
                *buttons &= !bit;
            }
        }
    }

    /// `mousedev_notify_readers` for the device and for `mice`.
    fn notify(&mut self, motion: &Motion) {
        for client in &mut self.clients {
            client.notify(motion, self.buttons);
        }
        MIX.lock().notify(motion);
    }

    /// `mousedev_touchpad_touch`: a finger down and up again soon is a
    /// click.
    fn touched(&mut self, time: u64, down: bool) {
        if down {
            self.touch = self.touch.or(Some(time));
            return;
        }
        let tapped = self
            .touch
            .is_some_and(|since| time.saturating_sub(since) < TAP_NS);
        if tapped {
            self.press(1, true);
            self.notify(&Motion::default());
            self.press(1, false);
        }
        self.touch = None;
        self.frames = 0;
        self.rest_dx = 0;
        self.rest_dy = 0;
    }

    fn frame_done(&mut self) {
        if self.touch.is_some() {
            let last = self.frames % 4;
            self.frames = self.frames.wrapping_add(1);
            // An axis that stays as it is reports nothing, but counts.
            let now = self.frames % 4;
            self.old_x[now] = self.old_x[last];
            self.old_y[now] = self.old_y[last];
        }
        let motion = core::mem::take(&mut self.motion);
        self.notify(&motion);
        // The position stays, though it is news no more.
        self.motion.x = motion.x;
        self.motion.y = motion.y;
    }
}

/// The mouse side of a device (`struct mousedev`).
pub struct Mousedev {
    minor: Minor,
    /// Taken after the device's own lock and before that of `mice`.
    inner: SharedRegistryLock<Inner>,
}

impl core::fmt::Debug for Mousedev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mousedev")
            .field("number", &self.number())
            .finish_non_exhaustive()
    }
}

impl Mousedev {
    /// `mousedev_connect`, for a device that points at something.
    pub(crate) fn connect(caps: &DeviceCaps) -> Option<Arc<Self>> {
        if !is_match(caps) {
            return None;
        }
        Some(shared_arc(Self {
            minor: MINORS.take()?,
            inner: SharedRegistryLock::new(Inner::new()),
        }))
    }

    /// The N of `/dev/input/mouseN`.
    pub fn number(&self) -> u32 {
        self.minor.number()
    }

    pub(crate) fn release_number(&self) {
        self.minor.release();
    }

    /// `mousedev_event`.
    pub(crate) fn event(&self, view: &HandlerView<'_>, ev: EvdevEvent) {
        let mut inner = self.inner.lock();
        // "if (handle->open)"
        if inner.opens == 0 {
            return;
        }
        let is_touchpad = || view.has_key(btn::BTN_TOOL_FINGER);
        match ev.type_ {
            // "Ignore joysticks"
            EventType::Abs if view.has_key(btn::BTN_TRIGGER) => {}
            EventType::Abs if is_touchpad() => inner.touchpad_moved(view, ev.code, ev.value),
            EventType::Abs => inner.positioned(view, ev.code, ev.value),
            EventType::Rel => {
                let motion = &mut inner.motion;
                match ev.code {
                    rel::REL_X => motion.dx = motion.dx.wrapping_add(ev.value),
                    rel::REL_Y => motion.dy = motion.dy.wrapping_sub(ev.value),
                    rel::REL_WHEEL => motion.dz = motion.dz.wrapping_sub(ev.value),
                    _ => {}
                }
            }
            EventType::Key if ev.value == 2 => {}
            EventType::Key if ev.code == btn::BTN_TOUCH && is_touchpad() => {
                inner.touched(ev.time, ev.value != 0);
            }
            EventType::Key => {
                if let Some(bit) = button(ev.code) {
                    inner.press(bit, ev.value != 0);
                }
            }
            EventType::Syn if ev.code == syn::SYN_REPORT => inner.frame_done(),
            _ => {}
        }
    }

    /// `mousedev_hangup`.
    pub(crate) fn hang_up(&self) {
        for client in &self.inner.lock().clients {
            client.readiness.set(HUNG_UP, WRITABLE);
        }
    }

    /// `mice` opened the device, or closed it.
    fn opened_by_mice(&self, node: &DeviceNode, open: bool) {
        {
            let mut inner = self.inner.lock();
            if open {
                inner.opens += 1;
            } else {
                inner.opens -= 1;
            }
        }
        if open {
            node.handler_opened();
        } else {
            node.handler_closed();
        }
    }
}

// ── /dev/input/mice ───────────────────────────────────────────────────

/// A device `mice` takes from.
struct Member {
    node: Weak<DeviceNode>,
    /// `opened_by_mixdev`.
    open: bool,
}

/// `mousedev_mix` and `mousedev_mix_list`.
struct Mix {
    clients: TcbChunks<Client>,
    /// Those held on any device, as long as none lets go of the same one.
    buttons: u8,
    members: Vec<Member>,
}

/// `mousedev_mix->mutex`: held from the choice to open or close a device for
/// `mice` until that is done, and taken before every other lock here.
static MIX_OPENS: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// The innermost lock here.
static MIX: SharedRegistryLock<Mix> = SharedRegistryLock::new(Mix {
    clients: TcbChunks::new(),
    buttons: 0,
    members: Vec::new(),
});

impl Mix {
    fn notify(&mut self, motion: &Motion) {
        for client in &mut self.clients {
            client.notify(motion, self.buttons);
        }
    }

    /// Open or close every device, and return those this changed, still to
    /// be told.
    fn set_open(&mut self, open: bool) -> Vec<Arc<DeviceNode>> {
        self.members
            .iter_mut()
            .filter(|member| member.open != open)
            .filter_map(|member| {
                member.open = open;
                member.node.upgrade()
            })
            .collect()
    }
}

/// `mixdev_add_device`: `node` was registered.
pub(crate) fn joined(node: &Arc<DeviceNode>) {
    let Some(mouse) = node.mouse() else {
        return;
    };
    let _opens = MIX_OPENS.lock();
    // It may be removed already, and then [`left`] has been or waits.
    if !node.is_alive() {
        return;
    }
    let open = {
        let mut mix = MIX.lock();
        let open = !mix.clients.is_empty();
        // Those of a router that was dropped with its devices.
        mix.members.retain(|m| m.node.strong_count() != 0);
        mix.members.push(Member {
            node: Arc::downgrade(node),
            open,
        });
        open
    };
    if open {
        mouse.opened_by_mice(node, true);
    }
}

/// `mixdev_remove_device`: `node` was removed.
pub(crate) fn left(node: &Arc<DeviceNode>) {
    let Some(mouse) = node.mouse() else {
        return;
    };
    let _opens = MIX_OPENS.lock();
    // Linux lets go of a removed device's buttons.
    let held = core::mem::take(&mut mouse.inner.lock().buttons);
    let was_open = {
        let mut mix = MIX.lock();
        if held != 0 {
            mix.buttons &= !held;
            mix.notify(&Motion::default());
        }
        let slot = mix
            .members
            .iter()
            .position(|m| core::ptr::eq(m.node.as_ptr(), Arc::as_ptr(node)));
        slot.is_some_and(|slot| mix.members.swap_remove(slot).open)
    };
    if was_open {
        mouse.opened_by_mice(node, false);
    }
}

// ── Reader ────────────────────────────────────────────────────────────

/// One open of `/dev/input/mouseN` or `/dev/input/mice`.
pub struct MouseReader {
    /// `None` for `mice`.
    device: Option<(Arc<DeviceNode>, Arc<Mousedev>)>,
    id: u64,
    readiness: Arc<Readiness>,
}

impl core::fmt::Debug for MouseReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MouseReader")
            .field("device", &self.device.as_ref().map(|(_, mouse)| mouse))
            .finish_non_exhaustive()
    }
}

impl MouseReader {
    /// `mousedev_open`. `None` if the device is gone, or does not point.
    pub fn open(node: Arc<DeviceNode>) -> Option<Self> {
        let mouse = Arc::clone(node.mouse()?);
        let readiness = shared_arc(Readiness::new(WRITABLE));
        let client = Client::new(Arc::clone(&readiness));
        let id = client.id;
        {
            let mut inner = mouse.inner.lock();
            // Looked at with the lock [`Mousedev::hang_up`] takes, so that
            // one of the two tells the client.
            if !node.is_alive() {
                return None;
            }
            inner.clients.push(client);
            inner.opens += 1;
        }
        node.handler_opened();
        Some(Self {
            device: Some((node, mouse)),
            id,
            readiness,
        })
    }

    /// The same for `mice`, which opens every device there is.
    pub fn open_mice() -> Self {
        let readiness = shared_arc(Readiness::new(WRITABLE));
        let client = Client::new(Arc::clone(&readiness));
        let id = client.id;
        let _opens = MIX_OPENS.lock();
        let opened = {
            let mut mix = MIX.lock();
            mix.clients.push(client);
            mix.set_open(true)
        };
        for node in opened {
            if let Some(mouse) = node.mouse() {
                mouse.opened_by_mice(&node, true);
            }
        }
        Self {
            device: None,
            id,
            readiness,
        }
    }

    /// `false` once the device is gone, which `mice` never is.
    pub fn is_valid(&self) -> bool {
        self.device.as_ref().is_none_or(|(node, _)| node.is_alive())
    }

    /// `mousedev_poll`: readable while there is a packet or an answer,
    /// writable while the device exists, hung up afterwards.
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// The client's place in whichever list it is in.
    fn with<R>(&self, f: impl FnOnce(&mut TcbChunks<Client>, Option<usize>) -> R) -> R {
        let find = |clients: &TcbChunks<Client>| clients.iter().position(|c| c.id == self.id);
        match &self.device {
            Some((_, mouse)) => {
                let mut inner = mouse.inner.lock();
                let slot = find(&inner.clients);
                f(&mut inner.clients, slot)
            }
            None => {
                let mut mix = MIX.lock();
                let slot = find(&mix.clients);
                f(&mut mix.clients, slot)
            }
        }
    }

    /// Read at most one packet, or the answer to a command, or what is left
    /// of either. 0 when there is none.
    pub fn read(&self, buf: &mut [u8]) -> usize {
        self.with(|clients, slot| slot.map_or(0, |slot| clients[slot].read(buf)))
    }

    /// Send the mouse commands, each byte of which it answers. Only the
    /// answer to the last is kept.
    pub fn write(&self, commands: &[u8]) {
        for byte in commands {
            self.with(|clients, slot| {
                if let Some(slot) = slot {
                    clients[slot].command(*byte);
                }
            });
        }
    }
}

impl Drop for MouseReader {
    fn drop(&mut self) {
        let client = self.with(|clients, slot| slot.map(|slot| clients.swap_remove(slot)));
        drop(client);
        match &self.device {
            Some((node, mouse)) => {
                {
                    let mut inner = mouse.inner.lock();
                    inner.opens -= 1;
                }
                node.handler_closed();
            }
            None => {
                let _opens = MIX_OPENS.lock();
                let closed = {
                    let mut mix = MIX.lock();
                    if mix.clients.is_empty() {
                        mix.set_open(false)
                    } else {
                        Vec::new()
                    }
                };
                for node in closed {
                    if let Some(mouse) = node.mouse() {
                        mouse.opened_by_mice(&node, false);
                    }
                }
            }
        }
    }
}

mod tests;
