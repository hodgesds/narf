// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/input/jsN`, the joystick interface older games and tools read.
//!
//! A device that looks like a joystick gets a [`Joydev`] beside its evdev
//! node. It numbers the device's axes and buttons from 0, scales every axis
//! to -32767..=32767, and queues 8-byte `struct js_event`s for each open
//! file. A file starts with one event per button and axis that says how they
//! stand (`JS_EVENT_INIT`), and does so again after losing events.
//!
//! The requests a file takes are in `narf-filesystem`; what they read and
//! change is here. Follows Linux `drivers/input/joydev.c` and
//! `include/uapi/linux/joystick.h`.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::readiness::Readiness;
use narf_lib::sync::{shared_arc, with_shared_alloc, SharedRegistryLock};
use narf_lib::tcb_map::TcbChunks;

use crate::abs::{ABS_THROTTLE, ABS_WHEEL, ABS_X, ABS_Y, ABS_Z};
use crate::btn::{
    BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, BTN_SOUTH, BTN_TOOL_PEN, BTN_TOUCH, BTN_TRIGGER,
};
use crate::evdev::{
    prop, CapBitmap, DeviceCaps, DeviceNode, EvdevEvent, EventType, HandlerView, InputId, HUNG_UP,
    READABLE,
};
use crate::minor::{Minor, MinorPool};
use crate::AxisInfo;

/// `BTN_MISC`, the first code that can be a joystick's button.
pub const BTN_MISC: u16 = 0x100;
const KEY_MAX: u16 = 0x2ff;
const BTN_TRIGGER_HAPPY: u16 = 0x2c0;
/// `ABS_CNT`.
pub const AXIS_CODES: usize = 0x40;
/// `KEY_MAX - BTN_MISC + 1`.
pub const BUTTON_CODES: usize = (KEY_MAX - BTN_MISC + 1) as usize;

/// `sizeof(struct js_event)`.
pub const JS_EVENT_SIZE: usize = 8;
/// `sizeof(struct JS_DATA_TYPE)`, what version 0.x drivers were read by.
pub const JS_STATE_SIZE: usize = 12;
/// `sizeof(struct js_corr)`.
pub const JS_CORR_SIZE: usize = 36;
/// `sizeof(struct JS_DATA_SAVE_TYPE_64)`.
pub const JS_GLUE_SIZE: usize = 48;
/// Where `JS_CORR` is in it.
pub const JS_GLUE_CORR: usize = 36;

const JS_EVENT_BUTTON: u8 = 0x01;
const JS_EVENT_AXIS: u8 = 0x02;
const JS_EVENT_INIT: u8 = 0x80;

/// `JOYDEV_BUFFER_SIZE`.
const QUEUE_LEN: usize = 64;

/// `JOYDEV_MINORS`.
static MINORS: MinorPool = MinorPool::new(16);

/// `struct js_event`.
#[derive(Copy, Clone)]
struct JsEvent {
    time: u32,
    value: i16,
    type_: u8,
    number: u8,
}

impl JsEvent {
    fn now(type_: u8, number: usize, value: i16) -> Self {
        Self {
            time: (narf_time::monotonic_ns() / 1_000_000) as u32,
            value,
            type_,
            number: number as u8,
        }
    }

    fn to_bytes(self) -> [u8; JS_EVENT_SIZE] {
        let mut bytes = [0; JS_EVENT_SIZE];
        bytes[0..4].copy_from_slice(&self.time.to_ne_bytes());
        bytes[4..6].copy_from_slice(&self.value.to_ne_bytes());
        bytes[6] = self.type_;
        bytes[7] = self.number;
        bytes
    }
}

/// `struct js_corr`: how an axis is scaled.
#[derive(Copy, Clone, Default)]
struct Correction {
    coef: [i32; 8],
    prec: i16,
    type_: u16,
}

impl Correction {
    const NONE: u16 = 0;
    const BROKEN: u16 = 1;

    /// What `joydev_connect` starts an axis with: its middle at 0, less the
    /// flat part, and its ends at the ends of the scale.
    fn for_axis(info: AxisInfo) -> Self {
        if info.max == info.min {
            return Self::default();
        }
        let mut coef = [0; 8];
        let middle = info.max.wrapping_add(info.min) / 2;
        coef[0] = middle.wrapping_sub(info.flat);
        coef[1] = middle.wrapping_add(info.flat);
        let span = (info.max.wrapping_sub(info.min) / 2).wrapping_sub(info.flat.wrapping_mul(2));
        if span != 0 {
            coef[2] = (1 << 29) / span;
            coef[3] = (1 << 29) / span;
        }
        Self {
            coef,
            prec: info.fuzz as i16,
            type_: Self::BROKEN,
        }
    }

    /// `joydev_correct`. The coefficients may be anything a program set, so
    /// the arithmetic wraps, as it does in Linux.
    fn apply(&self, value: i32) -> i16 {
        let scaled = |coef: i32, from: i32| coef.wrapping_mul(value.wrapping_sub(from)) >> 14;
        let corrected = match self.type_ {
            Self::NONE => value,
            Self::BROKEN if value <= self.coef[0] => scaled(self.coef[2], self.coef[0]),
            Self::BROKEN if value < self.coef[1] => 0,
            Self::BROKEN => scaled(self.coef[3], self.coef[1]),
            _ => 0,
        };
        corrected.clamp(-32767, 32767) as i16
    }

    fn to_bytes(self) -> [u8; JS_CORR_SIZE] {
        let mut bytes = [0; JS_CORR_SIZE];
        for (field, coef) in bytes.chunks_exact_mut(4).zip(self.coef) {
            field.copy_from_slice(&coef.to_ne_bytes());
        }
        bytes[32..34].copy_from_slice(&self.prec.to_ne_bytes());
        bytes[34..36].copy_from_slice(&self.type_.to_ne_bytes());
        bytes
    }

    /// From [`JS_CORR_SIZE`] bytes.
    fn from_bytes(bytes: &[u8]) -> Self {
        let mut coef = [0; 8];
        for (coef, field) in coef.iter_mut().zip(bytes.chunks_exact(4)) {
            *coef = i32::from_ne_bytes([field[0], field[1], field[2], field[3]]);
        }
        Self {
            coef,
            prec: i16::from_ne_bytes([bytes[32], bytes[33]]),
            type_: u16::from_ne_bytes([bytes[34], bytes[35]]),
        }
    }
}

/// Is one of Linux's `joydev_ids` true of `caps`, and `joydev_match`?
fn is_match(caps: &DeviceCaps) -> bool {
    let has_type = |type_: EventType| caps.evbit & (1 << (type_ as u16)) != 0;
    let axes = [ABS_X, ABS_Z, ABS_WHEEL, ABS_THROTTLE];
    // BTN_JOYSTICK, BTN_GAMEPAD and BTN_TRIGGER_HAPPY.
    let buttons = [BTN_TRIGGER, BTN_SOUTH, BTN_TRIGGER_HAPPY];
    let known = (has_type(EventType::Abs) && axes.iter().any(|a| caps.absbit.get(*a)))
        || (has_type(EventType::Key) && buttons.iter().any(|b| caps.keybit.get(*b)));
    // Touchpads and touchscreens, tablets and digitisers.
    let touched = has_type(EventType::Key)
        && [BTN_TOUCH, BTN_TOOL_PEN]
            .iter()
            .any(|tool| caps.keybit.get(*tool));
    known && !touched && !is_controller_sensor(caps) && !is_absolute_mouse(caps)
}

/// "Disable accelerometers on composite devices": the motion sensors of a
/// game controller, whose sticks are another device.
fn is_controller_sensor(caps: &DeviceCaps) -> bool {
    let InputId {
        vendor, product, ..
    } = caps.id;
    let controller = match vendor {
        // Sony.
        0x054c => matches!(product, 0x0268 | 0x05c4 | 0x09cc | 0x0ba0),
        // THQ uDraw.
        0x20d6 => product == 0xcb17,
        // Nintendo.
        0x057e => matches!(product, 0x2006 | 0x2007 | 0x2009 | 0x200e),
        _ => false,
    };
    controller && caps.has_prop(prop::ACCELEROMETER)
}

/// `joydev_dev_is_absolute_mouse`: the pointer of a virtual machine or a
/// remote console, with X, Y, three mouse buttons and nothing else.
fn is_absolute_mouse(caps: &DeviceCaps) -> bool {
    let types = |types: &[EventType]| types.iter().fold(0, |bits, t| bits | (1 << (*t as u16)));
    let plain = types(&[EventType::Syn, EventType::Key, EventType::Abs]);
    let with_scan = plain | types(&[EventType::Msc]);
    let with_wheel = with_scan | types(&[EventType::Rel]);
    let only = |bits: &CapBitmap, codes: &[u16]| {
        let mut wanted = CapBitmap::new();
        codes.iter().for_each(|code| wanted.set(*code));
        bits.words == wanted.words
    };
    [plain, with_scan, with_wheel].contains(&(caps.evbit | types(&[EventType::Syn])))
        && only(&caps.absbit, &[ABS_X, ABS_Y])
        && only(&caps.keybit, &[BTN_LEFT, BTN_RIGHT, BTN_MIDDLE])
}

/// `struct joydev_client`.
struct Client {
    id: u64,
    readiness: Arc<Readiness>,
    queue: VecDeque<JsEvent>,
    /// How many of the opening events have been read. What happens before
    /// they all have is not queued: they tell of it.
    startup: usize,
}

struct Inner {
    /// Axes and buttons the device has.
    axes: usize,
    buttons: usize,
    /// By axis number, as are `abs` and `axis_codes`.
    corrections: Vec<Correction>,
    abs: Vec<i16>,
    /// `abspam[]` and its inverse `absmap[]`.
    axis_codes: Vec<u8>,
    axis_numbers: Vec<u8>,
    /// `keypam[]` and its inverse `keymap[]`, by code less `BTN_MISC`.
    button_codes: Vec<u16>,
    button_numbers: Vec<u16>,
    /// `struct JS_DATA_SAVE_TYPE`, of which only `JS_CORR` does anything.
    glue: [u8; JS_GLUE_SIZE],
    clients: TcbChunks<Client>,
}

impl Inner {
    fn new(caps: &DeviceCaps) -> Self {
        let mut axis_codes = alloc::vec![0u8; AXIS_CODES];
        let mut axis_numbers = alloc::vec![0u8; AXIS_CODES];
        let mut corrections = alloc::vec![Correction::default(); AXIS_CODES];
        let mut axes = 0;
        for code in (0..AXIS_CODES as u16).filter(|code| caps.absbit.get(*code)) {
            axis_numbers[usize::from(code)] = axes as u8;
            axis_codes[axes] = code as u8;
            corrections[axes] = Correction::for_axis(caps.abs_info(code).unwrap_or_default());
            axes += 1;
        }
        let mut button_codes = alloc::vec![0u16; BUTTON_CODES];
        let mut button_numbers = alloc::vec![0u16; BUTTON_CODES];
        let mut buttons = 0;
        // BTN_JOYSTICK and up come first, whatever is below them after.
        let codes = (BTN_TRIGGER..=KEY_MAX).chain(BTN_MISC..BTN_TRIGGER);
        for code in codes.filter(|code| caps.keybit.get(*code)) {
            button_numbers[usize::from(code - BTN_MISC)] = buttons as u16;
            button_codes[buttons] = code;
            buttons += 1;
        }
        Self {
            axes,
            buttons,
            corrections,
            abs: alloc::vec![0; AXIS_CODES],
            axis_codes,
            axis_numbers,
            button_codes,
            button_numbers,
            glue: [0; JS_GLUE_SIZE],
            clients: TcbChunks::new(),
        }
    }

    /// `joydev_refresh_state`: the axes as the device has them.
    fn refresh(&mut self, view: &HandlerView<'_>) {
        for axis in 0..self.axes {
            let value = view.axis_value(self.axis_codes[axis].into());
            self.abs[axis] = self.corrections[axis].apply(value);
        }
    }

    /// One of the events a file starts with.
    fn opening_event(&self, view: &HandlerView<'_>, index: usize) -> JsEvent {
        match index.checked_sub(self.buttons) {
            None => {
                let down = view.is_down(self.button_codes[index]);
                JsEvent::now(JS_EVENT_BUTTON | JS_EVENT_INIT, index, down.into())
            }
            Some(axis) => JsEvent::now(JS_EVENT_AXIS | JS_EVENT_INIT, axis, self.abs[axis]),
        }
    }
}

/// The joystick side of a device (`struct joydev`).
pub struct Joydev {
    minor: Minor,
    /// Taken with the device's own lock held, if both are.
    inner: SharedRegistryLock<Inner>,
}

impl core::fmt::Debug for Joydev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Joydev")
            .field("number", &self.number())
            .finish_non_exhaustive()
    }
}

impl Joydev {
    /// `joydev_connect`, for a device that is a joystick.
    pub(crate) fn connect(caps: &DeviceCaps) -> Option<Arc<Self>> {
        if !is_match(caps) {
            return None;
        }
        Some(shared_arc(Self {
            minor: MINORS.take()?,
            inner: SharedRegistryLock::new(Inner::new(caps)),
        }))
    }

    /// The N of `/dev/input/jsN`, which is also its minor.
    pub fn number(&self) -> u32 {
        self.minor.number()
    }

    pub(crate) fn release_number(&self) {
        self.minor.release();
    }

    /// `joydev_event`.
    pub(crate) fn event(&self, ev: EvdevEvent) {
        let mut inner = self.inner.lock();
        // "if (handle->open)"
        if inner.clients.is_empty() {
            return;
        }
        let event = match ev.type_ {
            EventType::Key if ev.value != 2 => {
                let button = ev.code.checked_sub(BTN_MISC).map(usize::from);
                let Some(number) = button.and_then(|b| inner.button_numbers.get(b)) else {
                    return;
                };
                JsEvent::now(JS_EVENT_BUTTON, usize::from(*number), ev.value as i16)
            }
            EventType::Abs => {
                let Some(number) = inner.axis_numbers.get(usize::from(ev.code)) else {
                    return;
                };
                let axis = usize::from(*number);
                let value = inner.corrections[axis].apply(ev.value);
                if core::mem::replace(&mut inner.abs[axis], value) == value {
                    return;
                }
                JsEvent::now(JS_EVENT_AXIS, axis, value)
            }
            _ => return,
        };
        let opening = inner.axes + inner.buttons;
        for client in &mut inner.clients {
            if client.startup == opening {
                client.queue.push_back(event);
                if client.queue.len() == QUEUE_LEN {
                    // Too far behind: start again from how things stand.
                    client.queue.clear();
                    client.startup = 0;
                }
            }
            client.readiness.set_event(READABLE, 0, READABLE);
        }
    }

    /// `joydev_hangup`.
    pub(crate) fn hang_up(&self) {
        for client in &self.inner.lock().clients {
            client.readiness.set(HUNG_UP, 0);
        }
    }
}

/// Source of [`Client::id`].
static NEXT_CLIENT: AtomicU64 = AtomicU64::new(1);

/// A map a program sent has a code in it that no axis or button can have.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BadCode;

/// One open of `/dev/input/jsN`.
pub struct JoystickReader {
    node: Arc<DeviceNode>,
    joydev: Arc<Joydev>,
    id: u64,
    readiness: Arc<Readiness>,
}

impl core::fmt::Debug for JoystickReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JoystickReader")
            .field("joydev", &self.joydev)
            .finish_non_exhaustive()
    }
}

impl JoystickReader {
    /// `joydev_open`. `None` if the device is gone, or is no joystick.
    pub fn open(node: Arc<DeviceNode>) -> Option<Self> {
        let joydev = Arc::clone(node.joystick()?);
        let id = NEXT_CLIENT.fetch_add(1, Ordering::Relaxed);
        let readiness = shared_arc(Readiness::new(0));
        // Filled in the protection domain of whoever reports the event.
        let client = Client {
            id,
            readiness: Arc::clone(&readiness),
            queue: with_shared_alloc(|| VecDeque::with_capacity(QUEUE_LEN)),
            startup: 0,
        };
        node.with_view(|view| {
            let mut inner = joydev.inner.lock();
            // Looked at with the lock [`Joydev::hang_up`] takes, so that one
            // of the two tells the client.
            if !node.is_alive() {
                return false;
            }
            if inner.axes + inner.buttons != 0 {
                client.readiness.set(READABLE, 0);
            }
            if inner.clients.is_empty() {
                inner.refresh(view);
            }
            inner.clients.push(client);
            true
        })
        .then(|| {
            node.handler_opened();
            Self {
                node,
                joydev,
                id,
                readiness,
            }
        })
    }

    pub fn node(&self) -> &Arc<DeviceNode> {
        &self.node
    }

    /// `joydev_poll`: readable while there are events, hung up once the
    /// device is gone. Never writable.
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner, &HandlerView<'_>) -> R) -> R {
        self.node
            .with_view(|view| f(&mut self.joydev.inner.lock(), view))
    }

    /// Fill `buf` with whole events and return how many bytes that took: 0
    /// when there are none.
    pub fn read_events(&self, buf: &mut [u8]) -> usize {
        self.with(|inner, view| {
            let opening = inner.axes + inner.buttons;
            let Some(slot) = inner.clients.iter().position(|c| c.id == self.id) else {
                return 0;
            };
            let mut read = 0;
            for record in buf.chunks_exact_mut(JS_EVENT_SIZE) {
                let startup = inner.clients[slot].startup;
                let event = if startup < opening {
                    inner.clients[slot].startup += 1;
                    inner.opening_event(view, startup)
                } else {
                    let Some(event) = inner.clients[slot].queue.pop_front() else {
                        break;
                    };
                    event
                };
                record.copy_from_slice(&event.to_bytes());
                read += JS_EVENT_SIZE;
            }
            let client = &inner.clients[slot];
            if client.startup == opening && client.queue.is_empty() {
                client.readiness.set(0, READABLE);
            }
            read
        })
    }

    /// `joydev_0x_read`: the first 32 buttons and two axes as they stand.
    /// The events start over after it.
    pub fn read_state(&self) -> [u8; JS_STATE_SIZE] {
        self.with(|inner, view| {
            let buttons = inner.button_codes[..inner.buttons.min(32)]
                .iter()
                .enumerate()
                .filter(|(_, code)| view.is_down(**code))
                .fold(0u32, |bits, (number, _)| bits | (1 << number));
            let glue = |at: usize| {
                let at = JS_GLUE_CORR + at;
                let bytes = &inner.glue[at..at + 4];
                i32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            };
            let axis = |number: usize, shift: i32| {
                (i32::from(inner.abs[number]) / 256 + 128).wrapping_shr(shift as u32)
            };
            let mut state = [0; JS_STATE_SIZE];
            state[0..4].copy_from_slice(&buttons.to_ne_bytes());
            state[4..8].copy_from_slice(&axis(0, glue(4)).to_ne_bytes());
            state[8..12].copy_from_slice(&axis(1, glue(8)).to_ne_bytes());
            if let Some(client) = inner.clients.iter_mut().find(|c| c.id == self.id) {
                client.startup = 0;
                client.queue.clear();
                if inner.axes + inner.buttons != 0 {
                    client.readiness.set(READABLE, 0);
                }
            }
            state
        })
    }

    pub fn axes(&self) -> usize {
        self.joydev.inner.lock().axes
    }

    pub fn buttons(&self) -> usize {
        self.joydev.inner.lock().buttons
    }

    /// `JSIOCGCORR`: a `struct js_corr` for each axis.
    pub fn corrections(&self) -> Vec<u8> {
        let inner = self.joydev.inner.lock();
        let mut bytes = Vec::with_capacity(inner.axes * JS_CORR_SIZE);
        for correction in &inner.corrections[..inner.axes] {
            bytes.extend_from_slice(&correction.to_bytes());
        }
        bytes
    }

    /// `JSIOCSCORR`, with as many bytes as [`Self::corrections`] has. The
    /// axes move to where the new scale puts them, without an event.
    pub fn set_corrections(&self, bytes: &[u8]) {
        self.with(|inner, view| {
            let records = bytes.chunks_exact(JS_CORR_SIZE);
            for (correction, record) in inner.corrections.iter_mut().zip(records) {
                *correction = Correction::from_bytes(record);
            }
            inner.refresh(view);
        });
    }

    /// `JSIOCGAXMAP`: the `ABS_*` code of each axis, [`AXIS_CODES`] bytes.
    pub fn axis_map(&self) -> Vec<u8> {
        self.joydev.inner.lock().axis_codes.clone()
    }

    /// `JSIOCSAXMAP`.
    pub fn set_axis_map(&self, map: &[u8]) -> Result<(), BadCode> {
        let mut inner = self.joydev.inner.lock();
        let axes = inner.axes;
        if map.iter().take(axes).any(|c| usize::from(*c) >= AXIS_CODES) {
            return Err(BadCode);
        }
        let len = map.len().min(AXIS_CODES);
        inner.axis_codes[..len].copy_from_slice(&map[..len]);
        for axis in 0..axes {
            let code = usize::from(inner.axis_codes[axis]);
            inner.axis_numbers[code] = axis as u8;
        }
        Ok(())
    }

    /// `JSIOCGBTNMAP`: the `BTN_*` code of each button, [`BUTTON_CODES`] of
    /// them.
    pub fn button_map(&self) -> Vec<u16> {
        self.joydev.inner.lock().button_codes.clone()
    }

    /// `JSIOCSBTNMAP`.
    pub fn set_button_map(&self, map: &[u16]) -> Result<(), BadCode> {
        let mut inner = self.joydev.inner.lock();
        let buttons = inner.buttons;
        let possible = BTN_MISC..=KEY_MAX;
        if map
            .iter()
            .take(buttons)
            .any(|code| !possible.contains(code))
        {
            return Err(BadCode);
        }
        let len = map.len().min(BUTTON_CODES);
        inner.button_codes[..len].copy_from_slice(&map[..len]);
        for button in 0..buttons {
            let code = usize::from(inner.button_codes[button] - BTN_MISC);
            inner.button_numbers[code] = button as u16;
        }
        Ok(())
    }

    /// `struct JS_DATA_SAVE_TYPE`, the settings of version 0.x drivers.
    pub fn glue(&self) -> [u8; JS_GLUE_SIZE] {
        self.joydev.inner.lock().glue
    }

    /// Write `bytes` over a part of [`Self::glue`].
    pub fn set_glue(&self, at: usize, bytes: &[u8]) {
        let mut inner = self.joydev.inner.lock();
        if let Some(field) = inner.glue.get_mut(at..at + bytes.len()) {
            field.copy_from_slice(bytes);
        }
    }
}

impl Drop for JoystickReader {
    fn drop(&mut self) {
        let client = {
            let clients = &mut self.joydev.inner.lock().clients;
            let slot = clients.iter().position(|c| c.id == self.id);
            slot.map(|slot| clients.swap_remove(slot))
        };
        drop(client);
        self.node.handler_closed();
    }
}

mod tests;
