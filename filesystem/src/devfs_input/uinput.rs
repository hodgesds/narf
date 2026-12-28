// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/uinput`: input devices implemented by a process.
//!
//! An open file describes a device with `UI_SET_*BIT`, `UI_DEV_SETUP` and
//! `UI_ABS_SETUP` (or by writing a `struct uinput_user_dev`), registers it
//! with `UI_DEV_CREATE`, and from then on writes the device's events. What
//! clients of the device send back, LEDs, sounds and force feedback, it
//! reads. The device goes away with `UI_DEV_DESTROY` or the file.
//!
//! An effect upload or erase is a request the process has to answer: the
//! read returns `EV_UINPUT` with the request's id, `UI_BEGIN_FF_*` fetches
//! it and `UI_END_FF_*` settles it, while the client's ioctl waits.
//!
//! Follows Linux `drivers/input/misc/uinput.c` and
//! `include/uapi/linux/uinput.h`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::{Poll, Waker};

use narf_input::evdev::{
    key, mask_code_count, CapBitmap, DeviceCaps, DeviceId, DeviceNode, DeviceOutputs, EvdevEvent,
    EventType, InputId, OutputSink, EV_MAX, ROUTER,
};
use narf_input::ff::{self, FfDevice, FfDriver, FfEffect, FfError, FfFuture};
use narf_input::{abs, AxisInfo};
use narf_lib::mutex::Mutex;
use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::timer::{jiffies, msecs_to_jiffies, TimeoutHandle};

use super::{has_type, ioc, pack_record, unpack_linux_event, LINUX_INPUT_EVENT_SIZE};
use crate::{
    FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat, POLL_IN, POLL_OUT, POLL_RDNORM,
    POLL_WRNORM,
};

const UINPUT_IOCTL_BASE: u32 = b'U' as u32;
const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn uioc(dir: u32, nr: u32, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | (UINPUT_IOCTL_BASE << 8) | nr
}

pub(super) const UI_DEV_CREATE: u32 = uioc(IOC_NONE, 1, 0);
pub(super) const UI_DEV_DESTROY: u32 = uioc(IOC_NONE, 2, 0);
pub(super) const UI_DEV_SETUP: u32 = uioc(IOC_WRITE, 3, SETUP_SIZE);
pub(super) const UI_GET_VERSION: u32 = uioc(IOC_READ, 45, 4);
pub(super) const UI_SET_EVBIT: u32 = uioc(IOC_WRITE, 100, 4);
pub(super) const UI_SET_KEYBIT: u32 = uioc(IOC_WRITE, 101, 4);
pub(super) const UI_SET_RELBIT: u32 = uioc(IOC_WRITE, 102, 4);
pub(super) const UI_SET_ABSBIT: u32 = uioc(IOC_WRITE, 103, 4);
pub(super) const UI_SET_MSCBIT: u32 = uioc(IOC_WRITE, 104, 4);
pub(super) const UI_SET_LEDBIT: u32 = uioc(IOC_WRITE, 105, 4);
pub(super) const UI_SET_SNDBIT: u32 = uioc(IOC_WRITE, 106, 4);
pub(super) const UI_SET_FFBIT: u32 = uioc(IOC_WRITE, 107, 4);
pub(super) const UI_SET_PHYS: u32 = uioc(IOC_WRITE, 108, 8);
pub(super) const UI_SET_SWBIT: u32 = uioc(IOC_WRITE, 109, 4);
pub(super) const UI_SET_PROPBIT: u32 = uioc(IOC_WRITE, 110, 4);
pub(super) const UI_BEGIN_FF_UPLOAD: u32 = uioc(IOC_READ | IOC_WRITE, 200, FF_UPLOAD_SIZE);
pub(super) const UI_END_FF_UPLOAD: u32 = uioc(IOC_WRITE, 201, FF_UPLOAD_SIZE);
pub(super) const UI_BEGIN_FF_ERASE: u32 = uioc(IOC_READ | IOC_WRITE, 202, FF_ERASE_SIZE);
pub(super) const UI_END_FF_ERASE: u32 = uioc(IOC_WRITE, 203, FF_ERASE_SIZE);

/// `UI_ABS_SETUP`, which takes the struct cut short.
pub(super) const fn ui_abs_setup(len: usize) -> u32 {
    uioc(IOC_WRITE, 4, len)
}
/// `UI_GET_SYSNAME(len)`.
pub(super) const fn ui_get_sysname(len: usize) -> u32 {
    uioc(IOC_READ, 44, len)
}

/// `UINPUT_VERSION`.
const UINPUT_VERSION: u32 = 5;
/// `UINPUT_MAX_NAME_SIZE`.
const NAME_SIZE: usize = 80;
/// `struct uinput_setup`: `{ input_id id; char name[80]; __u32
/// ff_effects_max }`.
const SETUP_SIZE: usize = 92;
/// `struct uinput_abs_setup`: `{ __u16 code; input_absinfo absinfo }`.
const ABS_SETUP_SIZE: usize = 28;
/// `struct uinput_user_dev`: `{ char name[80]; input_id id; __u32
/// ff_effects_max; __s32 absmax[64], absmin[64], absfuzz[64], absflat[64] }`.
pub(super) const USER_DEV_SIZE: usize = 92 + 4 * 4 * ABS_COUNT;
/// `struct uinput_ff_upload`: `{ __u32 request_id; __s32 retval; ff_effect
/// effect, old }`.
const FF_UPLOAD_SIZE: usize = 8 + 2 * FfEffect::SIZE;
/// `struct uinput_ff_erase`: `{ __u32 request_id; __s32 retval; __u32
/// effect_id }`.
const FF_ERASE_SIZE: usize = 12;
/// `ABS_CNT`.
const ABS_COUNT: usize = 0x40;
/// Longest `UI_SET_PHYS` string, its NUL included.
const PHYS_MAX: usize = 1024;

/// `EV_UINPUT` and its two codes.
const EV_UINPUT: u16 = 0x0101;
const UI_FF_UPLOAD: u16 = 1;
const UI_FF_ERASE: u16 = 2;

/// Events for the process kept while it is not reading. A process that never
/// reads loses the oldest.
const QUEUE_LEN: usize = 64;
/// How long a client waits for the process to answer an upload or erase.
const REQUEST_TIMEOUT_MS: u64 = 30_000;
/// `UINPUT_TIMESTAMP_ALLOWABLE_OFFSET_SECS`.
const TIMESTAMP_WINDOW_NS: u64 = 10_000_000_000;

fn read<const N: usize>(ctx: &dyn IoctlContext, address: u64) -> Result<[u8; N], FsError> {
    let mut bytes = [0u8; N];
    ctx.read(address, &mut bytes)
        .map_err(|_| FsError::BadAddress)?;
    Ok(bytes)
}

fn write(ctx: &dyn IoctlContext, address: u64, bytes: &[u8]) -> Result<(), FsError> {
    ctx.write(address, bytes).map_err(|_| FsError::BadAddress)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([bytes[at], bytes[at + 1]])
}

fn i32_at(bytes: &[u8], at: usize) -> i32 {
    i32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn input_id(bytes: &[u8]) -> InputId {
    InputId::new(
        u16_at(bytes, 0),
        u16_at(bytes, 2),
        u16_at(bytes, 4),
        u16_at(bytes, 6),
    )
}

/// The device name in a setup struct, which must not be empty.
fn device_name(field: &[u8]) -> Result<String, FsError> {
    let len = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    if len == 0 {
        return Err(FsError::InvalidData);
    }
    Ok(String::from_utf8_lossy(&field[..len]).into_owned())
}

/// `uinput_validate_absinfo`.
fn check_axis(axis: u16, info: &AxisInfo) -> Result<(), FsError> {
    let ordered = (info.min == 0 && info.max == 0) || info.max >= info.min;
    let sane = info
        .max
        .checked_sub(info.min)
        .is_none_or(|range| info.flat <= range);
    // "Limit number of contacts to a reasonable value (100)."
    let slots = axis != abs::ABS_MT_SLOT || info.max <= 99;
    if ordered && sane && slots {
        Ok(())
    } else {
        Err(FsError::InvalidData)
    }
}

// ── What the device sends back ────────────────────────────────────────

/// What a request asks of the process.
#[derive(Copy, Clone)]
enum Work {
    Upload {
        effect: FfEffect,
        old: Option<FfEffect>,
    },
    Erase(u16),
}

/// `struct uinput_request`. The core changes a device's effects one at a
/// time, so there is never a second one.
struct Request {
    id: u32,
    work: Work,
    /// The process's `retval`.
    answer: Option<i32>,
    waiter: Option<Waker>,
}

struct ChannelInner {
    /// Which device of this file is the live one; `None` between devices.
    /// Tells a request from a device already destroyed from one of the next.
    device: Option<u32>,
    devices: u32,
    requests: u32,
    queue: narf_lib::tcb_arena::TcbDeque<[u8; LINUX_INPUT_EVENT_SIZE]>,
    request: Option<Request>,
}

/// The file's read side, which the device holds on to as well.
struct Channel {
    inner: IrqSafeSpinLock<ChannelInner>,
    /// `uinput_poll`: always writable, readable while events are queued.
    readiness: Readiness,
}

impl Channel {
    fn new() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(ChannelInner {
                device: None,
                devices: 0,
                requests: 0,
                queue: narf_lib::tcb_arena::TcbDeque::new(),
                request: None,
            }),
            readiness: Readiness::new(POLL_OUT | POLL_WRNORM),
        }
    }

    /// Start a device; the number names it.
    fn open(&self) -> u32 {
        let mut inner = self.inner.lock();
        inner.devices = inner.devices.wrapping_add(1);
        let device = inner.devices;
        inner.device = Some(device);
        device
    }

    /// End the device: `uinput_flush_requests`, and what was queued.
    fn close(&self) {
        let waiter = {
            let mut inner = self.inner.lock();
            inner.device = None;
            inner.queue.clear();
            self.readiness.set(0, POLL_IN | POLL_RDNORM);
            inner.request.as_mut().and_then(|request| {
                request.answer = Some(-FfError::NO_DEVICE.0);
                request.waiter.take()
            })
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }

    /// `uinput_dev_event`.
    fn push(&self, inner: &mut ChannelInner, time: u64, type_: u16, code: u16, value: i32) {
        if inner.queue.len() >= QUEUE_LEN {
            inner.queue.pop_front();
        }
        inner.queue.push_back(pack_record(time, type_, code, value));
        self.readiness
            .set_event(POLL_IN | POLL_RDNORM, 0, POLL_IN | POLL_RDNORM);
    }

    /// `uinput_read`, short of the wait.
    fn read(&self, buf: &mut [u8]) -> Result<usize, FsError> {
        if !buf.is_empty() && buf.len() < LINUX_INPUT_EVENT_SIZE {
            return Err(FsError::InvalidData);
        }
        let mut inner = self.inner.lock();
        if inner.device.is_none() {
            return Err(FsError::NoDevice);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let mut read = 0;
        for record in buf.chunks_exact_mut(LINUX_INPUT_EVENT_SIZE) {
            let Some(event) = inner.queue.pop_front() else {
                break;
            };
            record.copy_from_slice(&event);
            read += LINUX_INPUT_EVENT_SIZE;
        }
        if inner.queue.is_empty() {
            self.readiness.set(0, POLL_IN | POLL_RDNORM);
        }
        if read == 0 {
            return Err(FsError::WouldBlock);
        }
        Ok(read)
    }

    /// `uinput_request_find`, for the ioctls: the pending request of that id.
    fn requested(&self, id: u32) -> Result<Work, FsError> {
        self.inner
            .lock()
            .request
            .as_ref()
            .filter(|request| request.id == id)
            .map(|request| request.work)
            .ok_or(FsError::InvalidData)
    }

    /// Settle request `id` with the process's answer.
    fn answer(&self, id: u32, retval: i32) {
        let waiter = {
            let mut inner = self.inner.lock();
            inner
                .request
                .as_mut()
                .filter(|request| request.id == id)
                .and_then(|request| {
                    request.answer = Some(retval);
                    request.waiter.take()
                })
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

/// The device's end of a [`Channel`].
struct DeviceLink {
    channel: Arc<Channel>,
    /// The number [`Channel::open`] gave the device.
    device: u32,
}

/// Takes the request back however the wait for it ends.
struct Pending<'a> {
    channel: &'a Channel,
    id: u32,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let mut inner = self.channel.inner.lock();
        if inner.request.as_ref().is_some_and(|r| r.id == self.id) {
            inner.request = None;
        }
    }
}

impl DeviceLink {
    fn send(&self, time: u64, type_: u16, code: u16, value: i32) {
        let mut inner = self.channel.inner.lock();
        if inner.device == Some(self.device) {
            self.channel.push(&mut inner, time, type_, code, value);
        }
    }

    fn send_ff(&self, code: u16, value: i32) {
        self.send(narf_time::monotonic_ns(), EventType::Ff as u16, code, value);
    }

    /// `uinput_request_submit`: hand `work` to the process and wait for its
    /// answer.
    async fn submit(&self, work: Work) -> Result<(), FfError> {
        let id = {
            let mut inner = self.channel.inner.lock();
            if inner.device != Some(self.device) {
                return Err(FfError::NO_DEVICE);
            }
            let id = inner.requests;
            // The id travels as an event's `__s32 value`.
            inner.requests = (inner.requests + 1) & 0x7fff_ffff;
            inner.request = Some(Request {
                id,
                work,
                answer: None,
                waiter: None,
            });
            let code = match work {
                Work::Upload { .. } => UI_FF_UPLOAD,
                Work::Erase(_) => UI_FF_ERASE,
            };
            let now = narf_time::monotonic_ns();
            self.channel
                .push(&mut inner, now, EV_UINPUT, code, id as i32);
            id
        };
        let _pending = Pending {
            channel: &self.channel,
            id,
        };
        let deadline = jiffies() + msecs_to_jiffies(REQUEST_TIMEOUT_MS);
        let timeout = TimeoutHandle::new(0);
        let retval = poll_fn(|cx| {
            {
                let mut inner = self.channel.inner.lock();
                let Some(request) = inner.request.as_mut().filter(|r| r.id == id) else {
                    return Poll::Ready(Err(FfError::NO_DEVICE));
                };
                if let Some(retval) = request.answer {
                    return Poll::Ready(Ok(retval));
                }
                request.waiter = Some(cx.waker().clone());
            }
            if jiffies() >= deadline {
                return Poll::Ready(Err(FfError::TIMED_OUT));
            }
            timeout.arm(deadline, cx.waker());
            Poll::Pending
        })
        .await?;
        match retval {
            0 => Ok(()),
            // An errno; anything else is not an answer the client can use.
            -4095..=-1 => Err(FfError(-retval)),
            _ => Err(FfError::INVALID),
        }
    }
}

impl OutputSink for DeviceLink {
    fn output(&self, ev: EvdevEvent) {
        self.send(ev.time, ev.type_ as u16, ev.code, ev.value);
    }
}

impl FfDriver for DeviceLink {
    fn upload<'a>(&'a self, effect: FfEffect, old: Option<FfEffect>) -> FfFuture<'a> {
        // "uinput driver does not currently support periodic effects with
        // custom waveform since it does not have a way to pass buffer of
        // samples (custom_data) to userspace."
        if effect.kind() == ff::code::FF_PERIODIC && effect.waveform() == ff::code::FF_CUSTOM {
            return Box::pin(core::future::ready(Err(FfError::INVALID)));
        }
        Box::pin(self.submit(Work::Upload { effect, old }))
    }

    fn erase<'a>(&'a self, id: u16) -> FfFuture<'a> {
        Box::pin(self.submit(Work::Erase(id)))
    }

    fn playback(&self, id: u16, value: i32) {
        self.send_ff(id, value);
    }

    fn set_gain(&self, gain: u16) {
        self.send_ff(ff::code::FF_GAIN, i32::from(gain));
    }

    fn set_autocenter(&self, magnitude: u16) {
        self.send_ff(ff::code::FF_AUTOCENTER, i32::from(magnitude));
    }
}

// ── The control file ──────────────────────────────────────────────────

/// `enum uinput_state`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
enum Stage {
    #[default]
    New,
    SetUp,
    Created,
}

/// The device as described so far.
#[derive(Default)]
struct Draft {
    stage: Stage,
    caps: DeviceCaps,
    /// `absinfo[].value`, where the axis starts.
    axis_values: Vec<(u16, i32)>,
    ff_effects_max: u32,
}

impl Draft {
    /// The checks every `UI_SET_*BIT` makes (`uinput_set_bit`).
    fn code(&self, type_: u16, arg: u64) -> Result<u16, FsError> {
        self.bit(arg, mask_code_count(u32::from(type_)))
    }

    fn bit(&self, arg: u64, count: usize) -> Result<u16, FsError> {
        self.editable()?;
        u16::try_from(arg)
            .ok()
            .filter(|&code| usize::from(code) < count)
            .ok_or(FsError::InvalidData)
    }

    fn editable(&self) -> Result<(), FsError> {
        if self.stage == Stage::Created {
            return Err(FsError::InvalidData);
        }
        Ok(())
    }

    fn set_axis(&mut self, axis: u16, value: i32, info: AxisInfo) {
        self.caps.abs_info.retain(|(code, _)| *code != axis);
        self.caps.abs_info.push((axis, info));
        self.axis_values.retain(|(code, _)| *code != axis);
        self.axis_values.push((axis, value));
    }

    /// `uinput_setup_device_legacy`: a written `struct uinput_user_dev`.
    fn set_up_legacy(&mut self, buf: &[u8]) -> Result<(), FsError> {
        if buf.len() != USER_DEV_SIZE {
            return Err(FsError::InvalidData);
        }
        self.ff_effects_max = i32_at(buf, 88) as u32;
        let name = device_name(&buf[..NAME_SIZE])?;
        self.caps.name = name;
        self.caps.id = input_id(&buf[80..88]);
        let field = |array: usize, axis: usize| i32_at(buf, 92 + 4 * (array * ABS_COUNT + axis));
        for axis in 0..ABS_COUNT {
            let info = AxisInfo {
                max: field(0, axis),
                min: field(1, axis),
                fuzz: field(2, axis),
                flat: field(3, axis),
                res: 0,
            };
            self.set_axis(axis as u16, 0, info);
        }
        if has_type(&self.caps, EventType::Abs) {
            for (axis, info) in &self.caps.abs_info {
                if self.caps.absbit.get(*axis) {
                    check_axis(*axis, info)?;
                }
            }
        }
        self.stage = Stage::SetUp;
        Ok(())
    }

    /// What `uinput_create_device` and `input_register_device` make of the
    /// description.
    fn finished_caps(&self) -> DeviceCaps {
        let mut caps = self.caps.clone();
        caps.evbit |= 1 << (EventType::Syn as u16);
        // "KEY_RESERVED is not supposed to be transmitted to userspace."
        caps.keybit.clear(key::KEY_RESERVED);
        // `input_ff_create` sets it for a device with effects.
        if self.ff_effects_max != 0 {
            caps.evbit |= 1 << (EventType::Ff as u16);
        }
        // `input_cleanse_bitmasks`: codes of a type the device does not have.
        let evbit = caps.evbit;
        for (type_, bits) in [
            (EventType::Key, &mut caps.keybit),
            (EventType::Rel, &mut caps.relbit),
            (EventType::Abs, &mut caps.absbit),
            (EventType::Msc, &mut caps.mscbit),
            (EventType::Led, &mut caps.ledbit),
            (EventType::Snd, &mut caps.sndbit),
            (EventType::Ff, &mut caps.ffbit),
            (EventType::Sw, &mut caps.swbit),
        ] {
            if evbit & (1 << (type_ as u16)) == 0 {
                *bits = CapBitmap::new();
            }
        }
        let absbit = caps.absbit.clone();
        caps.abs_info.retain(|(axis, _)| absbit.get(*axis));
        if has_type(&caps, EventType::Rep) {
            caps.add_rep();
        }
        caps
    }
}

/// `/dev/uinput`. Each open is one device to be.
pub struct UinputControlFile {
    draft: Mutex<Draft>,
    created: IrqSafeSpinLock<Option<(DeviceId, Arc<DeviceNode>)>>,
    channel: Arc<Channel>,
}

impl core::fmt::Debug for UinputControlFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let created = self.created.lock().as_ref().map(|(id, _)| *id);
        f.debug_struct("UinputControlFile")
            .field("created", &created)
            .finish_non_exhaustive()
    }
}

impl Default for UinputControlFile {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for UinputControlFile {
    /// `uinput_release`: "destroy device".
    fn drop(&mut self) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.unregister();
    }
}

impl UinputControlFile {
    /// `uinput_open`.
    pub fn new() -> Self {
        Self {
            draft: Mutex::new(Draft::default()),
            created: IrqSafeSpinLock::new(None),
            channel: Arc::new(Channel::new()),
        }
    }

    fn unregister(&self) {
        let created = self.created.lock().take();
        if let Some((id, _)) = created {
            self.channel.close();
            ROUTER.unregister_device(id);
        }
    }

    /// `uinput_create_device`.
    fn create(&self, draft: &mut Draft) -> Result<(), FsError> {
        // "write device info first"; also a second create.
        if draft.stage != Stage::SetUp {
            return Err(FsError::InvalidData);
        }
        let mut caps = draft.finished_caps();
        let effects = draft.ff_effects_max;
        // "ff_effects_max should be non-zero when FF_BIT is set"
        if (has_type(&caps, EventType::Ff) && effects == 0) || effects > u32::from(ff::MAX_EFFECTS)
        {
            return Err(FsError::InvalidData);
        }
        // The device calls it from every protection domain.
        let link = narf_lib::sync::shared_arc(DeviceLink {
            channel: self.channel.clone(),
            device: self.channel.open(),
        });
        let ff = (effects != 0).then(|| FfDevice::new(&mut caps, effects as u16, link.clone()));
        let (id, node) = ROUTER.register_device_with(
            caps,
            DeviceOutputs {
                event: Some(link),
                ff,
            },
        );
        for &(axis, value) in &draft.axis_values {
            if let Some(info) = node.caps.abs_info(axis) {
                node.set_abs(axis, value, info);
            }
        }
        *self.created.lock() = Some((id, node));
        draft.stage = Stage::Created;
        Ok(())
    }

    /// `uinput_inject_events`: whole events, from the device.
    fn inject(&self, node: &DeviceNode, buf: &[u8]) -> Result<usize, FsError> {
        if !buf.is_empty() && buf.len() < LINUX_INPUT_EVENT_SIZE {
            return Err(FsError::InvalidData);
        }
        let mut taken = 0;
        for record in buf.chunks_exact(LINUX_INPUT_EVENT_SIZE) {
            taken += LINUX_INPUT_EVENT_SIZE;
            let Some(mut ev) = unpack_linux_event(record) else {
                continue;
            };
            // `input_event`: "if (is_event_supported(type, dev->evbit, ...))"
            // and the like for the code.
            let ff = ev.type_ == EventType::Ff;
            if !has_type(&node.caps, ev.type_) || !(ff || node.caps.has(ev.type_, ev.code)) {
                continue;
            }
            // `is_valid_timestamp`: the process may say when it happened, on
            // the monotonic clock and not long ago.
            let now = narf_time::monotonic_ns();
            if ev.time == 0 || ev.time > now || now - ev.time > TIMESTAMP_WINDOW_NS {
                ev.time = now;
            }
            // `kbd_event`: it types on the VT as any keyboard does.
            let key = (ev.type_ == EventType::Key)
                .then(|| node.console_key(ev.code))
                .filter(|&key| key != narf_input::KeyCode::Unknown);
            if node.dispatch_change(ev) {
                match (key, ev.value) {
                    (None, _) => {}
                    (Some(key), 2) => narf_input::repeat_key(key),
                    (Some(key), value) => {
                        let _ = narf_input::push_key(key, value != 0);
                    }
                }
            }
        }
        Ok(taken)
    }

    /// The `UI_*` requests on the description, under its lock
    /// (`uinput_ioctl_handler`).
    fn setup_ioctl(
        &self,
        draft: &mut Draft,
        cmd: u32,
        arg: u64,
        ctx: &dyn IoctlContext,
    ) -> Result<u64, FsError> {
        match cmd {
            UI_GET_VERSION => write(ctx, arg, &UINPUT_VERSION.to_ne_bytes())?,
            UI_DEV_CREATE => self.create(draft)?,
            UI_DEV_DESTROY => {
                self.unregister();
                *draft = Draft::default();
            }
            UI_DEV_SETUP => {
                draft.editable()?;
                let setup: [u8; SETUP_SIZE] = read(ctx, arg)?;
                draft.caps.name = device_name(&setup[8..88])?;
                draft.caps.id = input_id(&setup);
                draft.ff_effects_max = i32_at(&setup, 88) as u32;
                draft.stage = Stage::SetUp;
            }
            UI_SET_EVBIT => draft.caps.evbit |= 1 << draft.bit(arg, usize::from(EV_MAX) + 1)?,
            UI_SET_KEYBIT => {
                let code = draft.code(EventType::Key as u16, arg)?;
                draft.caps.keybit.set(code);
            }
            UI_SET_RELBIT => {
                let code = draft.code(EventType::Rel as u16, arg)?;
                draft.caps.relbit.set(code);
            }
            UI_SET_ABSBIT => {
                let code = draft.code(EventType::Abs as u16, arg)?;
                draft.caps.absbit.set(code);
            }
            UI_SET_MSCBIT => {
                let code = draft.code(EventType::Msc as u16, arg)?;
                draft.caps.mscbit.set(code);
            }
            UI_SET_LEDBIT => {
                let code = draft.code(EventType::Led as u16, arg)?;
                draft.caps.ledbit.set(code);
            }
            UI_SET_SNDBIT => {
                let code = draft.code(EventType::Snd as u16, arg)?;
                draft.caps.sndbit.set(code);
            }
            UI_SET_FFBIT => {
                let code = draft.code(EventType::Ff as u16, arg)?;
                draft.caps.ffbit.set(code);
            }
            UI_SET_SWBIT => {
                let code = draft.code(EventType::Sw as u16, arg)?;
                draft.caps.swbit.set(code);
            }
            UI_SET_PROPBIT => {
                // INPUT_PROP_CNT.
                let code = draft.bit(arg, 0x20)?;
                draft.caps.propbit.set(code);
            }
            UI_SET_PHYS => {
                draft.editable()?;
                draft.caps.phys = user_string(ctx, arg)?;
            }
            _ => return self.sized_ioctl(draft, cmd, arg, ctx),
        }
        Ok(0)
    }

    /// "Now check variable-length commands".
    fn sized_ioctl(
        &self,
        draft: &mut Draft,
        cmd: u32,
        arg: u64,
        ctx: &dyn IoctlContext,
    ) -> Result<u64, FsError> {
        let size = ioc::size(cmd) as usize;
        let base = cmd & !(0x3fff << 16);
        if base == ui_get_sysname(0) {
            let id = self.created.lock().as_ref().map(|(id, _)| *id);
            let id = id.ok_or(FsError::NotFound)?;
            if size == 0 {
                return Err(FsError::InvalidData);
            }
            let mut name = format!("input{}", id.0.saturating_sub(1)).into_bytes();
            name.truncate(size - 1);
            name.push(0);
            write(ctx, arg, &name)?;
            return Ok(name.len() as u64);
        }
        if base == ui_abs_setup(0) {
            if size > ABS_SETUP_SIZE {
                return Err(FsError::ArgumentListTooLong);
            }
            draft.editable()?;
            let mut setup = [0u8; ABS_SETUP_SIZE];
            if size != 0 {
                ctx.read(arg, &mut setup[..size])
                    .map_err(|_| FsError::BadAddress)?;
            }
            let axis = u16_at(&setup, 0);
            if usize::from(axis) >= ABS_COUNT {
                return Err(FsError::OutOfRange);
            }
            let info = AxisInfo {
                min: i32_at(&setup, 8),
                max: i32_at(&setup, 12),
                fuzz: i32_at(&setup, 16),
                flat: i32_at(&setup, 20),
                res: i32_at(&setup, 24),
            };
            check_axis(axis, &info)?;
            draft.caps.absbit.set(axis);
            draft.set_axis(axis, i32_at(&setup, 4), info);
            return Ok(0);
        }
        Err(FsError::InvalidData)
    }

    /// `UI_BEGIN_FF_*` and `UI_END_FF_*`. They do not touch the
    /// description, so they do not wait for whoever is changing it.
    fn request_ioctl(&self, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, FsError> {
        let is_upload = matches!(cmd, UI_BEGIN_FF_UPLOAD | UI_END_FF_UPLOAD);
        let mut reply = [0u8; FF_UPLOAD_SIZE];
        let reply = if is_upload {
            &mut reply[..]
        } else {
            &mut reply[..FF_ERASE_SIZE]
        };
        ctx.read(arg, reply).map_err(|_| FsError::BadAddress)?;
        let id = i32_at(reply, 0) as u32;
        let work = self.channel.requested(id)?;
        if matches!(work, Work::Upload { .. }) != is_upload {
            return Err(FsError::InvalidData);
        }
        if matches!(cmd, UI_END_FF_UPLOAD | UI_END_FF_ERASE) {
            self.channel.answer(id, i32_at(reply, 4));
            return Ok(0);
        }
        reply[4..].fill(0);
        match work {
            Work::Upload { effect, old } => {
                let (first, second) = reply[8..].split_at_mut(FfEffect::SIZE);
                first.copy_from_slice(effect.as_bytes());
                if let Some(old) = old {
                    second.copy_from_slice(old.as_bytes());
                }
            }
            Work::Erase(id) => reply[8..].copy_from_slice(&u32::from(id).to_ne_bytes()),
        }
        write(ctx, arg, reply).map(|()| 0)
    }
}

/// `strndup_user(p, 1024)`.
fn user_string(ctx: &dyn IoctlContext, address: u64) -> Result<String, FsError> {
    let mut text = Vec::new();
    while text.len() < PHYS_MAX {
        let at = address
            .checked_add(text.len() as u64)
            .ok_or(FsError::BadAddress)?;
        match read::<1>(ctx, at)? {
            [0] => return Ok(String::from_utf8_lossy(&text).into_owned()),
            [byte] => text.push(byte),
        }
    }
    Err(FsError::InvalidData)
}

impl FileOps for UinputControlFile {
    /// Events of the device once there is one, its description before that.
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            Box::pin(async move {
                if buf.is_empty() {
                    return Ok(0);
                }
                // `udev->mutex`, over the whole of it: two threads that write a
                // frame each do not mix them.
                let mut draft = self.draft.lock().await;
                let node = self.created.lock().as_ref().map(|(_, node)| node.clone());
                if let Some(node) = node {
                    return self.inject(&node, buf);
                }
                draft.editable()?;
                draft.set_up_legacy(buf)?;
                Ok(buf.len())
            })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    /// What clients sent the device. Nothing yet is would-block, never a
    /// 0-byte read, which would tell the process its device had hung up.
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            let result = self.channel.read(buf);
            Box::pin(async move { result })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn nonblock_read_eagain(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }

    fn is_stream(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }

    fn poll_readiness(&self) -> u32 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.channel.readiness.mask()
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        f(&self.channel.readiness);
        true
    }

    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o660,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        // UINPUT_MINOR.
        crate::devfs::linux_makedev(10, 223)
    }

    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            match cmd {
                UI_BEGIN_FF_UPLOAD | UI_END_FF_UPLOAD | UI_BEGIN_FF_ERASE | UI_END_FF_ERASE => {
                    self.request_ioctl(cmd, arg, context)
                }
                _ => {
                    let mut draft = self.draft.lock().await;
                    self.setup_ioctl(&mut draft, cmd, arg, context)
                }
            }
        })
    }
}
