// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/uhid` from both ends: the process that plays the device and the
//! kernel side that uses it. Event numbers and offsets are written out from
//! `include/uapi/linux/uhid.h`. The input events a device makes are tested
//! with the driver, in `drivers/input/src/hid_generic/tests.rs`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use narf_input::hid_device::{self, HidDevice, HidIoError, ReportType};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

use crate::devfs_uhid::{UhidFile, EVENT_SIZE};
use crate::{wait_sync, FileOps, FsError, POLL_IN, POLL_OUT};

const DESTROY: u32 = 1;
const START: u32 = 2;
const STOP: u32 = 3;
const OPEN: u32 = 4;
const CLOSE: u32 = 5;
const OUTPUT: u32 = 6;
const INPUT: u32 = 8;
const GET_REPORT: u32 = 9;
const GET_REPORT_REPLY: u32 = 10;
const CREATE2: u32 = 11;
const INPUT2: u32 = 12;
const SET_REPORT: u32 = 13;
const SET_REPORT_REPLY: u32 = 14;

/// A vendor device: 4 bytes in as report 1, 4 bytes out as report 2, and
/// feature report 3.
const VENDOR: &[u8] = &[
    0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x04,
    0x85, 0x01, 0x09, 0x01, 0x81, 0x02, 0x85, 0x02, 0x09, 0x02, 0x91, 0x02, 0x85, 0x03, 0x09, 0x03,
    0xb1, 0x02, 0xc0,
];
/// The same without ids, and in only.
const PLAIN: &[u8] = &[
    0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x04,
    0x09, 0x01, 0x81, 0x02, 0xc0,
];

type Check = Result<(), &'static str>;

fn run(body: impl FnOnce() -> Check) -> TestResult {
    match body() {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}

fn check(holds: bool, what: &'static str) -> Check {
    holds.then_some(()).ok_or(what)
}

fn event(type_: u32, body: &[u8]) -> Vec<u8> {
    let mut event = type_.to_ne_bytes().to_vec();
    event.extend_from_slice(body);
    event
}

/// `struct uhid_create2_req`, whatever `size` says of the descriptor.
fn create2(size: u16, descriptor: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 276];
    body[..6].copy_from_slice(b"Sensor");
    body[128..133].copy_from_slice(b"aa:bb");
    body[192..197].copy_from_slice(b"cc:dd");
    body[256..258].copy_from_slice(&size.to_ne_bytes());
    body[258..260].copy_from_slice(&5u16.to_ne_bytes());
    body[260..264].copy_from_slice(&0x1234u32.to_ne_bytes());
    body[264..268].copy_from_slice(&0x5678u32.to_ne_bytes());
    body[268..272].copy_from_slice(&0x9u32.to_ne_bytes());
    body[272..276].copy_from_slice(&33u32.to_ne_bytes());
    body.extend_from_slice(descriptor);
    event(CREATE2, &body)
}

/// The process behind a device.
struct Daemon(UhidFile);

impl Daemon {
    fn new() -> Self {
        Self(UhidFile::new())
    }

    fn write(&self, event: &[u8]) -> Result<usize, FsError> {
        wait_sync(self.0.write(0, event))
    }

    /// Create a device; the kernel's side of it.
    fn create(&self, descriptor: &[u8]) -> Result<Arc<HidDevice>, &'static str> {
        let event = create2(descriptor.len() as u16, descriptor);
        check(self.write(&event) == Ok(event.len()), "UHID_CREATE2")?;
        hid_device::devices().pop().ok_or("no HID device")
    }

    /// The next event, whole.
    fn next(&self) -> Result<(u32, Vec<u8>), FsError> {
        let mut buf = vec![0xaau8; EVENT_SIZE + 8];
        let len = wait_sync(self.0.read(0, &mut buf))?;
        buf.truncate(len);
        let type_ = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
        Ok((type_, buf.split_off(4)))
    }

    fn next_type(&self) -> Result<u32, FsError> {
        self.next().map(|(type_, _)| type_)
    }
}

/// Run a call until it finishes or waits.
fn step<T>(call: &mut Pin<Box<dyn Future<Output = T> + Send + '_>>) -> Option<T> {
    match call.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    }
}

fn smoke_uhid_refusals() -> TestResult {
    run(|| {
        let daemon = Daemon::new();
        check(EVENT_SIZE == 4376, "sizeof(struct uhid_event)")?;
        check(
            daemon.write(&[11, 0, 0]) == Err(FsError::InvalidData),
            "a write without a whole type",
        )?;
        for type_ in [START, 7, 99] {
            check(
                daemon.write(&event(type_, &[])) == Err(FsError::OperationNotSupported),
                "an event that is not the process's to send",
            )?;
        }
        for type_ in [DESTROY, INPUT, INPUT2, GET_REPORT_REPLY, SET_REPORT_REPLY] {
            check(
                daemon.write(&event(type_, &[0; 16])) == Err(FsError::InvalidData),
                "an event for a device there is none of",
            )?;
        }
        for size in [0, 4097] {
            check(
                daemon.write(&create2(size, VENDOR)) == Err(FsError::InvalidData),
                "a descriptor of no size or too much",
            )?;
        }
        check(
            wait_sync(daemon.0.read(0, &mut [0u8; 3])) == Err(FsError::InvalidData),
            "a read without room for the type",
        )?;
        check(
            daemon.next_type() == Err(FsError::WouldBlock),
            "nothing to read yet",
        )?;
        daemon.create(VENDOR)?;
        check(
            daemon.write(&create2(0, &[])) == Err(FsError::AlreadyStarted),
            "a second device, before anything about it is checked",
        )
    })
}
kernel_test_in!("filesystem/uhid", smoke_uhid_refusals);

fn smoke_uhid_device_life() -> TestResult {
    run(|| {
        let daemon = Daemon::new();
        let before = hid_device::devices().len();
        check(daemon.0.poll_readiness() & POLL_OUT != 0, "always writable")?;
        check(daemon.0.poll_readiness() & POLL_IN == 0, "nothing to read")?;
        let hid = daemon.create(VENDOR)?;
        let info = hid.info();
        check(
            (info.name.as_str(), info.phys.as_str(), info.uniq.as_str())
                == ("Sensor", "aa:bb", "cc:dd")
                && (info.bus, info.vendor, info.product) == (5, 0x1234, 0x5678)
                && (info.version, info.country) == (9, 33)
                && info.report_descriptor == VENDOR,
            "the device is what the process described",
        )?;
        check(daemon.0.poll_readiness() & POLL_IN != 0, "UHID_START waits")?;
        let (type_, body) = daemon.next().map_err(|_| "no first event")?;
        // UHID_DEV_NUMBERED_{FEATURE,OUTPUT,INPUT}_REPORTS.
        check(
            type_ == START && body.len() == EVENT_SIZE - 4 && body[0] == 7,
            "UHID_START",
        )?;
        check(body[1..].iter().all(|&b| b == 0), "zeros after the event")?;
        check(daemon.0.poll_readiness() & POLL_IN == 0, "and that was all")?;

        hid.hw_open();
        hid.hw_open();
        hid.hw_close();
        check(
            daemon.next_type() == Ok(OPEN) && daemon.next_type() == Err(FsError::WouldBlock),
            "the first user opens the device",
        )?;
        check(daemon.write(&event(DESTROY, &[])) == Ok(4), "UHID_DESTROY")?;
        check(
            !hid.is_alive() && hid_device::devices().len() == before,
            "the device is gone",
        )?;
        check(
            daemon.next_type() == Ok(CLOSE) && daemon.next_type() == Ok(STOP),
            "closed, then stopped",
        )?;

        // Another one on the same file, without ids this time.
        let hid = daemon.create(PLAIN)?;
        let (type_, body) = daemon.next().map_err(|_| "no UHID_START")?;
        check(type_ == START && body[0] == 0, "no report has an id")?;
        drop(daemon);
        check(!hid.is_alive(), "closing the file ends the device")
    })
}
kernel_test_in!("filesystem/uhid", smoke_uhid_device_life);

/// `hid_add_device` takes any descriptor. That no driver can read it is not
/// the process's to know.
fn smoke_uhid_unreadable_descriptor() -> TestResult {
    run(|| {
        let daemon = Daemon::new();
        let before = hid_device::devices().len();
        // An item of two bytes that has one.
        check(
            daemon.write(&create2(2, &[0x26, 0xff])).is_ok(),
            "UHID_CREATE2",
        )?;
        check(hid_device::devices().len() == before, "no driver takes it")?;
        check(
            daemon.write(&event(INPUT2, &[1, 0, 1])).is_ok(),
            "its reports go nowhere",
        )?;
        check(daemon.write(&event(DESTROY, &[])).is_ok(), "UHID_DESTROY")?;
        check(
            daemon.next_type() == Err(FsError::WouldBlock),
            "never started, so never stopped",
        )
    })
}
kernel_test_in!("filesystem/uhid", smoke_uhid_unreadable_descriptor);

/// `UHID_CREATE`, whose descriptor is behind a pointer.
fn smoke_uhid_legacy_create() -> TestResult {
    run(|| {
        let daemon = Daemon::new();
        let legacy = |size: u16| {
            let mut body = create2(0, &[])[4..260].to_vec();
            body.extend_from_slice(&0x7000u64.to_ne_bytes());
            body.extend_from_slice(&size.to_ne_bytes());
            body.extend_from_slice(&5u16.to_ne_bytes());
            for id in [0x1234u32, 0x5678, 9, 33] {
                body.extend_from_slice(&id.to_ne_bytes());
            }
            event(0, &body)
        };
        let request = legacy(PLAIN.len() as u16);
        check(request.len() == 4 + 284, "sizeof(struct uhid_create_req)")?;
        check(
            daemon.0.write_refers_to(&request) == Some((0x7000, PLAIN.len())),
            "the write names the descriptor",
        )?;
        check(
            daemon.0.write_refers_to(&create2(0, &[])).is_none(),
            "no other write refers to anything",
        )?;
        check(
            daemon.write(&legacy(4097)) == Err(FsError::InvalidData),
            "a descriptor too long to fetch",
        )?;
        check(
            daemon.write(&request) == Err(FsError::BadAddress),
            "a descriptor nobody fetched",
        )?;
        check(
            wait_sync(daemon.0.write_referring(&request, PLAIN)) == Ok(request.len()),
            "UHID_CREATE",
        )?;
        let hid = hid_device::devices().pop().ok_or("no HID device")?;
        let info = hid.info();
        check(
            info.name == "Sensor"
                && info.report_descriptor == PLAIN
                && (info.bus, info.vendor, info.product) == (5, 0x1234, 0x5678)
                && (info.version, info.country) == (9, 33),
            "the device is what the process described",
        )
    })
}
kernel_test_in!("filesystem/uhid", smoke_uhid_legacy_create);

fn smoke_uhid_input_reports() -> TestResult {
    run(|| {
        let daemon = Daemon::new();
        let hid = daemon.create(VENDOR)?;
        let seen = Arc::new(SharedRegistryLock::new(Vec::<Vec<u8>>::new()));
        let sink = seen.clone();
        hid.subscribe(Arc::new(move |report: &[u8]| {
            sink.lock().push(report.to_vec());
        }));
        let input2 = |size: u16, data: &[u8]| {
            let mut body = size.to_ne_bytes().to_vec();
            body.extend_from_slice(data);
            daemon.write(&event(INPUT2, &body))
        };
        check(input2(5, &[1, 2, 3, 4, 5]).is_ok(), "report 1")?;
        // The process may say less than it writes, or write less than it
        // says.
        check(input2(2, &[1, 2, 3, 4, 5]).is_ok(), "part of a report")?;
        check(input2(4, &[1, 2]).is_ok(), "a report cut short")?;
        // Reports 2 and 3 are not input, 9 is nothing, and so is nothing.
        check(
            input2(2, &[2, 1]).is_ok() && input2(2, &[9, 1]).is_ok() && input2(0, &[]).is_ok(),
            "reports that go nowhere are no error",
        )?;
        let mut legacy = vec![0u8; 4096];
        legacy[..3].copy_from_slice(&[1, 7, 8]);
        legacy.extend_from_slice(&3u16.to_ne_bytes());
        check(daemon.write(&event(INPUT, &legacy)).is_ok(), "UHID_INPUT")?;
        let seen = core::mem::take(&mut *seen.lock());
        check(
            seen == [
                vec![1, 2, 3, 4, 5],
                vec![1, 2],
                vec![1, 2, 0, 0],
                vec![1, 7, 8],
            ],
            "the reports of the descriptor, as sent",
        )
    })
}
kernel_test_in!("filesystem/uhid", smoke_uhid_input_reports);

fn smoke_uhid_output_reports() -> TestResult {
    run(|| {
        let daemon = Daemon::new();
        let hid = daemon.create(VENDOR)?;
        let transport = hid.transport();
        check(
            wait_sync(transport.output_report(&[2, 9, 8])) == Ok(3),
            "the report is queued, not waited for",
        )?;
        for size in [0, 4097] {
            check(
                wait_sync(transport.output_report(&vec![0; size])) == Err(HidIoError::InvalidArgs),
                "a report of no size or too much",
            )?;
        }
        check(daemon.next_type() == Ok(START), "UHID_START")?;
        let (type_, body) = daemon.next().map_err(|_| "no UHID_OUTPUT")?;
        // { data[4096]; __u16 size; __u8 rtype }, UHID_OUTPUT_REPORT.
        check(
            type_ == OUTPUT
                && body[..4] == [2, 9, 8, 0]
                && body[4096..4099] == [3, 0, 1]
                && body[4099..].iter().all(|&b| b == 0),
            "UHID_OUTPUT",
        )?;
        // UHID_BUFSIZE is 32 and one slot stays empty.
        for _ in 0..40 {
            let _ = wait_sync(transport.output_report(&[2]));
        }
        let kept = core::iter::from_fn(|| daemon.next_type().ok()).count();
        check(kept == 31, "a full queue loses the newest")
    })
}
kernel_test_in!("filesystem/uhid", smoke_uhid_output_reports);

fn smoke_uhid_report_requests() -> TestResult {
    run(|| {
        let daemon = Daemon::new();
        let hid = daemon.create(VENDOR)?;
        let transport = hid.transport().clone();
        check(daemon.next_type() == Ok(START), "UHID_START")?;

        // GET_REPORT of feature report 3.
        let mut buf = [0u8; 5];
        let mut get = transport.raw_request(3, &mut buf, ReportType::Feature, false);
        check(step(&mut get).is_none(), "the caller waits")?;
        let (type_, body) = daemon.next().map_err(|_| "no UHID_GET_REPORT")?;
        check(
            type_ == GET_REPORT && body[..6] == [1, 0, 0, 0, 3, 0],
            "UHID_GET_REPORT",
        )?;
        // { __u32 id; __u16 err; __u16 size; data[] }
        let reply = |type_: u32, id: u8, err: u8, data: &[u8]| {
            let mut body = vec![id, 0, 0, 0, err, 0, data.len() as u8, 0];
            body.extend_from_slice(data);
            daemon.write(&event(type_, &body))
        };
        check(
            reply(GET_REPORT_REPLY, 9, 0, &[3, 1]).is_ok()
                && reply(SET_REPORT_REPLY, 1, 0, &[]).is_ok()
                && step(&mut get).is_none(),
            "an answer to something else",
        )?;
        check(
            reply(GET_REPORT_REPLY, 1, 0, &[3, 6, 7]).is_ok(),
            "the answer",
        )?;
        check(step(&mut get) == Some(Ok(3)), "the caller has it")?;
        drop(get);
        check(buf == [3, 6, 7, 0, 0], "and its data")?;

        // SET_REPORT of an output report, refused.
        let mut buf = [2u8, 4, 5];
        let mut set = transport.raw_request(2, &mut buf, ReportType::Output, true);
        check(step(&mut set).is_none(), "the caller waits")?;
        let (type_, body) = daemon.next().map_err(|_| "no UHID_SET_REPORT")?;
        // { __u32 id; __u8 rnum; __u8 rtype; __u16 size; data[] }
        check(
            type_ == SET_REPORT && body[..11] == [2, 0, 0, 0, 2, 1, 3, 0, 2, 4, 5],
            "UHID_SET_REPORT",
        )?;
        check(reply(SET_REPORT_REPLY, 2, 5, &[]).is_ok(), "a refusal")?;
        check(
            step(&mut set) == Some(Err(HidIoError::Io)),
            "any errno of the process is EIO",
        )?;

        for len in [0, 4097] {
            let mut buf = vec![0u8; len];
            let mut get = transport.raw_request(3, &mut buf, ReportType::Feature, false);
            check(
                step(&mut get) == Some(Err(HidIoError::InvalidArgs)),
                "a request of no size or too much",
            )?;
        }

        // One at a time, and the device goes away under both.
        let mut first = [1u8, 0];
        let mut second = [1u8, 0];
        let mut one = transport.raw_request(1, &mut first, ReportType::Input, false);
        let mut two = transport.raw_request(1, &mut second, ReportType::Input, false);
        check(
            step(&mut one).is_none() && step(&mut two).is_none(),
            "both callers wait",
        )?;
        check(
            daemon.next_type() == Ok(GET_REPORT) && daemon.next_type() == Err(FsError::WouldBlock),
            "the process sees one request at a time",
        )?;
        check(daemon.write(&event(DESTROY, &[])).is_ok(), "UHID_DESTROY")?;
        check(
            step(&mut one) == Some(Err(HidIoError::Io)),
            "the device went away",
        )?;
        check(
            step(&mut two) == Some(Err(HidIoError::Io)),
            "and is not there for the next",
        )
    })
}
kernel_test_in!("filesystem/uhid", smoke_uhid_report_requests);
