// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/uhid`: HID devices whose transport is a process.
//!
//! bluez's HID-over-GATT, `usbip`-like bridges and test suites describe a
//! device here with its report descriptor and then play the hardware: they
//! write its input reports and read what the kernel sends the device. Each
//! open file is one device at a time. It goes away with `UHID_DESTROY` or
//! the file.
//!
//! The device is a [`narf_input::hid_device`] like any other, so it gets a
//! `/dev/hidrawN` and, from the driver behind [`HidDevice::bind`], the
//! `/dev/input/eventN` nodes its descriptor asks for.
//!
//! Every read and write is one `struct uhid_event`: a `__u32` type and a
//! packed union. A write may be cut short, the rest counts as zero.
//!
//! LINUX-GAPs:
//! - a `write(2)` of no bytes returns 0 before the file sees it; Linux's
//!   `uhid_char_write` answers `-EINVAL`.
//! - `writev(2)` writes its segments as one event and `readv(2)` reads one,
//!   where Linux has one for each segment.
//! - the old `UHID_CREATE`, whose descriptor is behind a pointer, works
//!   through `write(2)` alone; `writev(2)` and the rest get `-EFAULT`.
//!
//! Follows Linux `drivers/hid/uhid.c` and `include/uapi/linux/uhid.h`.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::{Poll, Waker};

use async_trait::async_trait;
use narf_hid::descriptor::{self, FieldKind, ReportDescriptor};
use narf_hid::fixup;
use narf_hid::quirks::{self, Details, Id};
use narf_input::hid_device::{
    self, HidDevice, HidInfo, HidIoError, HidTransport, ReportType, HID_MAX_DESCRIPTOR_SIZE,
};
use narf_lib::mutex::Mutex;
use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::timer::{jiffies, msecs_to_jiffies, TimeoutHandle};

use crate::{
    FileOps, FileType, FsError, FsFuture, Mode, Stat, POLL_IN, POLL_OUT, POLL_RDNORM, POLL_WRNORM,
};

/// `enum uhid_event_type`, the numbers of `__UHID_LEGACY_*` included.
pub(crate) mod kind {
    pub(crate) const LEGACY_CREATE: u32 = 0;
    pub(crate) const DESTROY: u32 = 1;
    pub(crate) const START: u32 = 2;
    pub(crate) const STOP: u32 = 3;
    pub(crate) const OPEN: u32 = 4;
    pub(crate) const CLOSE: u32 = 5;
    pub(crate) const OUTPUT: u32 = 6;
    pub(crate) const LEGACY_INPUT: u32 = 8;
    pub(crate) const GET_REPORT: u32 = 9;
    pub(crate) const GET_REPORT_REPLY: u32 = 10;
    pub(crate) const CREATE2: u32 = 11;
    pub(crate) const INPUT2: u32 = 12;
    pub(crate) const SET_REPORT: u32 = 13;
    pub(crate) const SET_REPORT_REPLY: u32 = 14;
}

/// `UHID_DATA_MAX`.
const DATA_MAX: usize = 4096;
/// `sizeof(struct uhid_event)`, set by `struct uhid_create2_req`.
pub(crate) const EVENT_SIZE: usize = 4 + 276 + HID_MAX_DESCRIPTOR_SIZE;
/// `UHID_BUFSIZE`. One slot always stays empty.
const QUEUE_LEN: usize = 32 - 1;
/// How long a report request waits for the process.
const REQUEST_TIMEOUT_MS: u64 = 5_000;

/// `enum uhid_dev_flag`.
const DEV_NUMBERED_FEATURE_REPORTS: u64 = 1 << 0;
const DEV_NUMBERED_OUTPUT_REPORTS: u64 = 1 << 1;
const DEV_NUMBERED_INPUT_REPORTS: u64 = 1 << 2;

/// `enum uhid_report_type`, which is not HID's own numbering.
fn report_type(kind: ReportType) -> u8 {
    match kind {
        ReportType::Feature => 0,
        ReportType::Output => 1,
        ReportType::Input => 2,
    }
}

/// A `struct uhid_event` as written, zero past its end.
#[derive(Copy, Clone)]
struct Event<'a>(&'a [u8]);

impl<'a> Event<'a> {
    fn array<const N: usize>(self, at: usize) -> [u8; N] {
        let mut field = [0u8; N];
        let there = self.0.get(at..).unwrap_or_default();
        let len = there.len().min(N);
        field[..len].copy_from_slice(&there[..len]);
        field
    }

    fn u16(self, at: usize) -> u16 {
        u16::from_ne_bytes(self.array(at))
    }

    fn u32(self, at: usize) -> u32 {
        u32::from_ne_bytes(self.array(at))
    }

    fn bytes(self, at: usize, len: usize) -> Cow<'a, [u8]> {
        if let Some(field) = self.0.get(at..at + len) {
            return Cow::Borrowed(field);
        }
        let mut field = Vec::with_capacity(len);
        field.extend_from_slice(self.0.get(at..).unwrap_or_default());
        field.resize(len, 0);
        Cow::Owned(field)
    }

    /// A `strscpy`'d name field.
    fn string(self, at: usize, len: usize) -> String {
        let field = self.bytes(at, len);
        let end = field.iter().position(|&b| b == 0).unwrap_or(len);
        String::from_utf8_lossy(&field[..end.min(len - 1)]).into_owned()
    }
}

/// The device `struct uhid_create2_req` and `struct uhid_create_req`
/// describe. `ids` is where `bus`, `vendor`, `product`, `version` and
/// `country` start.
fn device_info(event: Event<'_>, ids: usize, report_descriptor: Vec<u8>) -> HidInfo {
    HidInfo {
        bus: event.u16(ids),
        vendor: event.u32(ids + 2),
        product: event.u32(ids + 6),
        version: event.u32(ids + 10),
        country: event.u32(ids + 14) as u8,
        name: event.string(4, 128),
        phys: event.string(132, 64),
        uniq: event.string(196, 64),
        report_descriptor,
        sysfs_parent: String::from("devices/virtual/misc/uhid"),
    }
}

// ── What the kernel sends the device ──────────────────────────────────

/// A `UHID_GET_REPORT` or `UHID_SET_REPORT` the process has not settled.
struct Request {
    id: u32,
    /// The type of the event that settles it.
    reply: u32,
    answer: Option<Result<Vec<u8>, HidIoError>>,
    waiter: Option<Waker>,
}

struct ChannelInner {
    /// The number of the file's device. Moves on when one is destroyed, so
    /// what still holds the old one cannot reach the next.
    device: u32,
    /// `uhid->running`.
    running: bool,
    requests: u32,
    request: Option<Request>,
    /// Events, without the zeros that end them.
    queue: narf_lib::tcb_arena::TcbDeque<narf_lib::tcb_arena::TcbVec<u8>>,
}

/// The file's read side, which the device holds on to as well.
struct Channel {
    inner: IrqSafeSpinLock<ChannelInner>,
    /// `uhid_char_poll`: always writable, readable while events are queued.
    readiness: Readiness,
    /// `uhid->report_lock`: one report request at a time.
    report: Mutex<()>,
}

/// An event of `type_` with room for `len` bytes of union.
fn event(type_: u32, len: usize) -> Vec<u8> {
    let mut event = Vec::with_capacity(4 + len);
    event.extend_from_slice(&type_.to_ne_bytes());
    event.resize(4 + len, 0);
    event
}

impl Channel {
    fn new() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(ChannelInner {
                device: 0,
                running: false,
                requests: 0,
                request: None,
                queue: narf_lib::tcb_arena::TcbDeque::new(),
            }),
            readiness: Readiness::new(POLL_OUT | POLL_WRNORM),
            report: Mutex::new(()),
        }
    }

    /// `uhid_queue`: a full queue loses the event.
    fn push(&self, inner: &mut ChannelInner, event: Vec<u8>) {
        if inner.queue.len() >= QUEUE_LEN {
            return;
        }
        inner.queue.push_back(event.into_iter().collect());
        self.readiness
            .set_event(POLL_IN | POLL_RDNORM, 0, POLL_IN | POLL_RDNORM);
    }

    /// `uhid_char_read`, short of the wait.
    fn read(&self, buf: &mut [u8]) -> Result<usize, FsError> {
        // "they need at least the "type" member of uhid_event"
        if buf.len() < 4 {
            return Err(FsError::InvalidData);
        }
        let mut inner = self.inner.lock();
        let event = inner.queue.pop_front().ok_or(FsError::WouldBlock)?;
        if inner.queue.is_empty() {
            self.readiness.set(0, POLL_IN | POLL_RDNORM);
        }
        drop(inner);
        let len = buf.len().min(EVENT_SIZE);
        let (said, rest) = buf[..len].split_at_mut(event.len().min(len));
        said.copy_from_slice(&event[..said.len()]);
        rest.fill(0);
        Ok(len)
    }

    fn start(&self) -> u32 {
        let mut inner = self.inner.lock();
        inner.running = true;
        inner.device
    }

    /// The device is going: whoever waits for the process gets `-EIO`.
    fn stop_running(&self) {
        let waiter = {
            let mut inner = self.inner.lock();
            inner.running = false;
            inner
                .request
                .as_mut()
                .filter(|request| request.answer.is_none())
                .and_then(|request| {
                    request.answer = Some(Err(HidIoError::Io));
                    request.waiter.take()
                })
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }

    /// The device is gone; `stop` is what the process is told last.
    fn finish(&self, stop: Option<Vec<u8>>) {
        let mut inner = self.inner.lock();
        if let Some(stop) = stop {
            self.push(&mut inner, stop);
        }
        inner.device = inner.device.wrapping_add(1);
    }

    /// `uhid_report_wake_up`: an answer nobody waits for is dropped.
    fn answer(&self, reply: u32, id: u32, answer: Result<Vec<u8>, HidIoError>) {
        let waiter = {
            let mut inner = self.inner.lock();
            inner
                .request
                .as_mut()
                .filter(|r| r.id == id && r.reply == reply && r.answer.is_none())
                .and_then(|request| {
                    request.answer = Some(answer);
                    request.waiter.take()
                })
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

/// The device's end of a [`Channel`] (`uhid_hid_driver`).
struct DeviceLink {
    channel: Arc<Channel>,
    /// The number [`Channel::start`] gave the device.
    device: u32,
}

impl core::fmt::Debug for DeviceLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceLink")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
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
    fn send(&self, event: Vec<u8>) {
        let mut inner = self.channel.inner.lock();
        if inner.device == self.device {
            self.channel.push(&mut inner, event);
        }
    }

    /// `__uhid_report_queue_and_wait`: send `event`, whose `id` is still to
    /// be filled in, and wait for the `reply` to it.
    async fn ask(&self, mut event: Vec<u8>, reply: u32) -> Result<Vec<u8>, HidIoError> {
        let _one_at_a_time = self.channel.report.lock().await;
        let id = {
            let mut inner = self.channel.inner.lock();
            if inner.device != self.device || !inner.running {
                return Err(HidIoError::Io);
            }
            inner.requests = inner.requests.wrapping_add(1);
            let id = inner.requests;
            event[4..8].copy_from_slice(&id.to_ne_bytes());
            inner.request = Some(Request {
                id,
                reply,
                answer: None,
                waiter: None,
            });
            self.channel.push(&mut inner, event);
            id
        };
        let _pending = Pending {
            channel: &self.channel,
            id,
        };
        let deadline = jiffies() + msecs_to_jiffies(REQUEST_TIMEOUT_MS);
        let timeout = TimeoutHandle::new(0);
        poll_fn(|cx| {
            {
                let mut inner = self.channel.inner.lock();
                let Some(request) = inner.request.as_mut().filter(|r| r.id == id) else {
                    return Poll::Ready(Err(HidIoError::Io));
                };
                if let Some(answer) = request.answer.take() {
                    return Poll::Ready(answer);
                }
                request.waiter = Some(cx.waker().clone());
            }
            if jiffies() >= deadline {
                return Poll::Ready(Err(HidIoError::Io));
            }
            timeout.arm(deadline, cx.waker());
            Poll::Pending
        })
        .await
    }
}

#[async_trait]
impl HidTransport for DeviceLink {
    /// `uhid_hid_output_report`.
    async fn output_report(&self, data: &[u8]) -> Result<usize, HidIoError> {
        if data.is_empty() || data.len() > DATA_MAX {
            return Err(HidIoError::InvalidArgs);
        }
        // struct uhid_output_req { data[UHID_DATA_MAX]; __u16 size; __u8 rtype }
        let mut event = event(kind::OUTPUT, DATA_MAX + 3);
        event[4..4 + data.len()].copy_from_slice(data);
        event[4 + DATA_MAX..6 + DATA_MAX].copy_from_slice(&(data.len() as u16).to_ne_bytes());
        event[6 + DATA_MAX] = report_type(ReportType::Output);
        self.send(event);
        Ok(data.len())
    }

    /// `uhid_hid_raw_request`.
    async fn raw_request(
        &self,
        id: u8,
        buf: &mut [u8],
        kind: ReportType,
        set: bool,
    ) -> Result<usize, HidIoError> {
        // `hid_hw_raw_request`, by the transport's `max_buffer_size`.
        if buf.is_empty() || buf.len() > DATA_MAX {
            return Err(HidIoError::InvalidArgs);
        }
        if set {
            // struct uhid_set_report_req { __u32 id; __u8 rnum; __u8 rtype;
            // __u16 size; data[] }
            let mut event = event(kind::SET_REPORT, 8 + buf.len());
            event[8] = id;
            event[9] = report_type(kind);
            event[10..12].copy_from_slice(&(buf.len() as u16).to_ne_bytes());
            event[12..].copy_from_slice(buf);
            self.ask(event, kind::SET_REPORT_REPLY).await?;
            return Ok(buf.len());
        }
        // struct uhid_get_report_req { __u32 id; __u8 rnum; __u8 rtype }
        let mut event = event(kind::GET_REPORT, 6);
        event[8] = id;
        event[9] = report_type(kind);
        let data = self.ask(event, kind::GET_REPORT_REPLY).await?;
        let len = data.len().min(buf.len());
        buf[..len].copy_from_slice(&data[..len]);
        Ok(len)
    }

    /// `uhid_hid_open`.
    fn open(&self) {
        self.send(event(kind::OPEN, 0));
    }

    /// `uhid_hid_close`.
    fn close(&self) {
        self.send(event(kind::CLOSE, 0));
    }
}

// ── The control file ──────────────────────────────────────────────────

/// The device of an open file.
struct Device {
    /// `None` when the descriptor does not parse: the process has a device
    /// (`hid_add_device` succeeds), but no driver takes it.
    hid: Option<Arc<HidDevice>>,
    /// Whether its input reports start with an id, and the ids it has.
    numbered: bool,
    input_reports: narf_lib::tcb_arena::TcbVec<u8>,
}

impl Device {
    /// `hid_input_report`: a report the descriptor does not have is dropped.
    fn input(&self, report: &[u8]) {
        let Some(hid) = &self.hid else {
            return;
        };
        let Some(&first) = report.first() else {
            return;
        };
        let id = if self.numbered { first } else { 0 };
        if self.input_reports.contains(&id) {
            hid.report_in(report);
        }
    }
}

/// `/dev/uhid`. Each open is one device to be.
pub struct UhidFile {
    /// `uhid->devlock`: one write at a time.
    writes: Mutex<()>,
    device: IrqSafeSpinLock<Option<Arc<Device>>>,
    channel: Arc<Channel>,
}

impl core::fmt::Debug for UhidFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let hid = self.device.lock().as_ref().and_then(|d| d.hid.clone());
        f.debug_struct("UhidFile")
            .field("hid", &hid)
            .finish_non_exhaustive()
    }
}

impl Default for UhidFile {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for UhidFile {
    /// `uhid_char_release`.
    fn drop(&mut self) {
        // "-EINVAL" without a device, and nobody to hear it.
        let _ = self.destroy();
    }
}

/// `uhid_hid_start`: what the process is told of the reports' form.
fn start_event(reports: &ReportDescriptor) -> Vec<u8> {
    let mut flags = 0;
    for (kind, flag) in [
        (FieldKind::Feature, DEV_NUMBERED_FEATURE_REPORTS),
        (FieldKind::Output, DEV_NUMBERED_OUTPUT_REPORTS),
        (FieldKind::Input, DEV_NUMBERED_INPUT_REPORTS),
    ] {
        if reports.is_numbered(kind) {
            flags |= flag;
        }
    }
    let mut event = event(kind::START, 8);
    event[4..].copy_from_slice(&flags.to_ne_bytes());
    event
}

impl UhidFile {
    /// `uhid_char_open`.
    pub fn new() -> Self {
        Self {
            writes: Mutex::new(()),
            device: IrqSafeSpinLock::new(None),
            channel: Arc::new(Channel::new()),
        }
    }

    fn device(&self) -> Result<Arc<Device>, FsError> {
        self.device.lock().clone().ok_or(FsError::InvalidData)
    }

    /// `uhid_dev_create2`.
    fn create(&self, mut info: HidInfo) -> Result<(), FsError> {
        if self.device.lock().is_some() {
            return Err(FsError::AlreadyStarted);
        }
        let descriptor = &mut info.report_descriptor;
        if descriptor.is_empty() || descriptor.len() > HID_MAX_DESCRIPTOR_SIZE {
            return Err(FsError::InvalidData);
        }
        // `hid_add_device`, whose refusal the caller does not see either.
        let id = Id {
            bus: info.bus,
            vendor: info.vendor as u16,
            product: info.product as u16,
        };
        let details = Details {
            version: info.version as u16,
            protocol: None,
            name: &info.name,
        };
        let refused = quirks::ignored(id, &details);
        fixup::apply(id, None, descriptor);
        let reports = descriptor::parse(descriptor)
            .ok()
            .filter(|reports| !refused && reports.within_limits(DATA_MAX as u32 - 1));
        let link = Arc::new(DeviceLink {
            channel: self.channel.clone(),
            device: self.channel.start(),
        });
        let device = match reports {
            Some(reports) => {
                link.send(start_event(&reports));
                let hid = hid_device::register(info, link);
                hid.bind();
                Device {
                    hid: Some(hid),
                    numbered: reports.is_numbered(FieldKind::Input),
                    input_reports: reports
                        .fields
                        .iter()
                        .filter(|field| field.kind == FieldKind::Input)
                        .map(|field| field.report_id)
                        .collect(),
                }
            }
            None => Device {
                hid: None,
                numbered: false,
                input_reports: narf_lib::tcb_arena::TcbVec::new(),
            },
        };
        *self.device.lock() = Some(Arc::new(device));
        Ok(())
    }

    /// `uhid_dev_destroy`.
    fn destroy(&self) -> Result<(), FsError> {
        let device = self.device.lock().take().ok_or(FsError::InvalidData)?;
        self.channel.stop_running();
        let stop = device.hid.as_ref().map(|hid| {
            hid_device::unregister(hid);
            event(kind::STOP, 0)
        });
        self.channel.finish(stop);
        Ok(())
    }

    /// The descriptor of a `UHID_CREATE`, which is not in the event: where
    /// the process has it, and its size.
    fn legacy_descriptor(event: Event<'_>) -> Result<(u64, usize), FsError> {
        let size = usize::from(event.u16(4 + 264));
        if size > HID_MAX_DESCRIPTOR_SIZE {
            return Err(FsError::InvalidData);
        }
        Ok((u64::from_ne_bytes(event.array(4 + 256)), size))
    }

    /// `uhid_char_write` on one event. `legacy_descriptor` is what a
    /// `UHID_CREATE` points to.
    fn handle(&self, event: Event<'_>, legacy_descriptor: Option<&[u8]>) -> Result<(), FsError> {
        match event.u32(0) {
            // struct uhid_create_req { name[128]; phys[64]; uniq[64];
            // __u8 __user *rd_data; __u16 rd_size; __u16 bus; __u32 vendor,
            // product, version, country }
            kind::LEGACY_CREATE => {
                Self::legacy_descriptor(event)?;
                let descriptor = legacy_descriptor.ok_or(FsError::BadAddress)?;
                self.create(device_info(event, 4 + 266, descriptor.to_vec()))
            }
            // struct uhid_create2_req { name[128]; phys[64]; uniq[64];
            // __u16 rd_size; __u16 bus; __u32 vendor, product, version,
            // country; rd_data[HID_MAX_DESCRIPTOR_SIZE] }
            kind::CREATE2 => {
                let size = usize::from(event.u16(4 + 256));
                let descriptor = event.bytes(4 + 276, size).into_owned();
                self.create(device_info(event, 4 + 258, descriptor))
            }
            kind::DESTROY => self.destroy(),
            // struct uhid_input_req { data[UHID_DATA_MAX]; __u16 size }
            kind::LEGACY_INPUT => {
                let size = usize::from(event.u16(4 + DATA_MAX)).min(DATA_MAX);
                self.device()?.input(&event.bytes(4, size));
                Ok(())
            }
            // struct uhid_input2_req { __u16 size; data[UHID_DATA_MAX] }
            kind::INPUT2 => {
                let size = usize::from(event.u16(4)).min(DATA_MAX);
                self.device()?.input(&event.bytes(6, size));
                Ok(())
            }
            // struct uhid_get_report_reply_req { __u32 id; __u16 err; __u16
            // size; data[UHID_DATA_MAX] }
            kind::GET_REPORT_REPLY => {
                self.device()?;
                let answer = if event.u16(8) != 0 {
                    Err(HidIoError::Io)
                } else {
                    let size = usize::from(event.u16(10)).min(DATA_MAX);
                    Ok(event.bytes(12, size).into_owned())
                };
                self.channel
                    .answer(kind::GET_REPORT_REPLY, event.u32(4), answer);
                Ok(())
            }
            // struct uhid_set_report_reply_req { __u32 id; __u16 err }
            kind::SET_REPORT_REPLY => {
                self.device()?;
                let answer = if event.u16(8) != 0 {
                    Err(HidIoError::Io)
                } else {
                    Ok(Vec::new())
                };
                self.channel
                    .answer(kind::SET_REPORT_REPLY, event.u32(4), answer);
                Ok(())
            }
            _ => Err(FsError::OperationNotSupported),
        }
    }

    async fn write_event(
        &self,
        buf: &[u8],
        legacy_descriptor: Option<&[u8]>,
    ) -> Result<usize, FsError> {
        // "we need at least the "type" member of uhid_event"
        if buf.len() < 4 {
            return Err(FsError::InvalidData);
        }
        let event = Event(&buf[..buf.len().min(EVENT_SIZE)]);
        let _one_at_a_time = self.writes.lock().await;
        self.handle(event, legacy_descriptor)?;
        Ok(buf.len())
    }
}

impl FileOps for UhidFile {
    /// One event from the process. All of it is taken, also what no event
    /// has room for.
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(self.write_event(buf, None))
    }

    fn write_refers_to(&self, buf: &[u8]) -> Option<(u64, usize)> {
        let event = Event(buf);
        if buf.len() < 4 || event.u32(0) != kind::LEGACY_CREATE {
            return None;
        }
        Self::legacy_descriptor(event).ok()
    }

    fn write_referring<'a>(&'a self, buf: &'a [u8], referred: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(self.write_event(buf, Some(referred)))
    }

    /// The next event for the process, zero-filled to `struct uhid_event`.
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let result = self.channel.read(buf);
        Box::pin(async move { result })
    }

    fn nonblock_read_eagain(&self) -> bool {
        true
    }

    fn is_stream(&self) -> bool {
        true
    }

    fn poll_readiness(&self) -> u32 {
        self.channel.readiness.mask()
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        f(&self.channel.readiness);
        true
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        // UHID_MINOR.
        crate::devfs::linux_makedev(10, 239)
    }

    fn ino(&self) -> u64 {
        crate::devfs::char_device_inode(self.rdev())
    }
}
