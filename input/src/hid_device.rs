// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Transport-neutral HID devices — the part of Linux's HID core
//! (`struct hid_device`, `struct hid_ll_driver`) that raw HID users
//! need.
//!
//! Every HID transport (USB HID, I2C-HID) registers each device it binds
//! here, with its identity and its raw report descriptor. It hands every
//! input report it receives to [`HidDevice::report_in`] before any
//! parsing, and implements [`HidTransport`] so raw users can send output
//! reports and get or set reports. Consumers subscribe:
//!
//! - `/dev/hidrawN` (the filesystem crate) through [`set_change_hook`]
//!   and [`HidDevice::subscribe`];
//! - in-kernel raw clients through [`HidDevice::subscribe`].
//!
//! I2C-HID and the USB touch pads and tablets turn their devices' reports
//! into input events themselves. The transports that do not, usbhid and
//! `/dev/uhid`, call [`HidDevice::bind`], and the probe installed with
//! [`set_probe`] (in the input driver crate) gives the device its driver,
//! hid-generic or that of a PlayStation controller.
//!
//! Identity follows `struct hid_device`. Vendor, product and version are
//! 32-bit, as sysfs prints them in `HID_ID=%04X:%08X:%08X`, and devices
//! are numbered in registration order (`hid->id`, the `.%04X` of the
//! sysfs name `BBBB:VVVV:PPPP.NNNN`).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::Poll;

use async_trait::async_trait;
use narf_lib::id::DomainId;
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::waker_list::WakerSlot;
use narf_scheduler::domain_scope::{finish_release, NestedDomainScope};

/// `HID_MAX_DESCRIPTOR_SIZE`: the largest report descriptor accepted.
pub const HID_MAX_DESCRIPTOR_SIZE: usize = 4096;
/// `HID_MAX_BUFFER_SIZE`: the largest report a raw user may send.
pub const HID_MAX_BUFFER_SIZE: usize = 16384;

/// A HID report type (`enum hid_report_type`). On the wire, USB's
/// `wValue` high byte and I2C-HID's report-type field are `self as u8
/// + 1` (Input 1, Output 2, Feature 3).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReportType {
    Input = 0,
    Output = 1,
    Feature = 2,
}

impl ReportType {
    /// The 1-based transport encoding (`HID_*_REPORT + 1`).
    pub const fn wire(self) -> u8 {
        self as u8 + 1
    }
}

/// A failed transport request. Each variant is the errno Linux's
/// transports return through `hid_hw_*`, so raw users can hand it back
/// to userspace unchanged.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HidIoError {
    /// The device is gone (`-ENODEV`).
    NoDevice,
    /// The device stalled the request (`-EPIPE`).
    Stall,
    /// The request timed out (`-ETIMEDOUT`).
    Timeout,
    /// The transport has no such path, e.g. no interrupt OUT endpoint
    /// (`-ENOSYS`, what `hid_hw_output_report` returns without one).
    Unsupported,
    /// The request is malformed for this transport (`-EINVAL`).
    InvalidArgs,
    /// Any other transfer failure (`-EIO`).
    Io,
}

/// What a raw user can ask of the transport (`struct hid_ll_driver`).
#[async_trait]
pub trait HidTransport: Send + Sync + core::fmt::Debug {
    /// `hid_hw_output_report`: send `data` as an output report on the
    /// transport's interrupt-OUT path. `data[0]` is the report ID (0
    /// when the device uses none). `Err(Unsupported)` when there is no
    /// such path. hidraw then falls back to `raw_request(Output, set)`,
    /// as `hidraw_send_report` does.
    async fn output_report(&self, data: &[u8]) -> Result<usize, HidIoError>;

    /// `hid_hw_raw_request`: GET_REPORT (`set == false`, filling `buf`)
    /// or SET_REPORT (`set == true`, sending `buf`) of `kind` for
    /// report `id`. `buf[0]` holds the report ID, as in Linux. Returns
    /// the number of bytes transferred.
    async fn raw_request(
        &self,
        id: u8,
        buf: &mut [u8],
        kind: ReportType,
        set: bool,
    ) -> Result<usize, HidIoError>;

    /// `hid_ll_driver::request` of an output report that an input driver made:
    /// `data` starts with the id only if the report has one
    /// (`hid_output_report`). A transport without a request of its own has
    /// [`Self::output_report`] and then [`Self::raw_request`] asked, as
    /// `hidinput_led_worker` does.
    async fn request_output(&self, id: u8, data: &mut [u8]) -> Result<usize, HidIoError> {
        match self.output_report(data).await {
            Err(HidIoError::Unsupported) => {
                self.raw_request(id, data, ReportType::Output, true).await
            }
            sent => sent,
        }
    }

    /// The quirks of the device as the transport knows them, in
    /// `HID_QUIRK_*` bits (`hdev->quirks`).
    fn quirks(&self) -> u32 {
        0
    }

    /// `hid_ll_driver::open`: someone wants the device's reports now. Called
    /// with a lock held, so it must return at once.
    fn open(&self) {}

    /// `hid_ll_driver::close`: nobody does any more. As [`Self::open`].
    fn close(&self) {}
}

/// What takes a device's reports apart (`struct hid_driver`, bound).
/// Dropping it is `hid_driver::remove`; no report runs then.
pub trait HidDriver: Send + Sync {
    /// One input report, as received.
    fn report(&self, data: &[u8]);

    /// `hid_driver::reset_resume`: the device was reset over a system sleep and
    /// has forgotten what the driver set. Must not wait: a request to the
    /// device goes into a task.
    fn reset_resume(&self) {}
}

/// `hid_driver::probe`: `None` for a device the driver does not want.
pub type HidProbe = fn(&Arc<HidDevice>) -> Option<Arc<dyn HidDriver>>;

/// A device's identity, as the transport discovered it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HidInfo {
    /// `BUS_*` ([`crate::evdev::bus`]).
    pub bus: u16,
    pub vendor: u32,
    pub product: u32,
    pub version: u32,
    /// HID descriptor `bCountryCode`.
    pub country: u8,
    pub name: String,
    pub phys: String,
    pub uniq: String,
    /// The raw report descriptor, at most [`HID_MAX_DESCRIPTOR_SIZE`].
    pub report_descriptor: Vec<u8>,
    /// sysfs path (below `/sys`) of the transport device this HID
    /// device sits under, e.g.
    /// `devices/pci0000:00/0000:00:08.3/0000:c6:00.4/usb7/7-1/7-1:1.1`.
    /// Empty means the publisher picks the platform parent.
    pub sysfs_parent: String,
}

/// A raw-input-report subscriber. Called from the transport's receive
/// path, so keep it short: copy and wake.
pub type ReportSink = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// One registered HID device.
pub struct HidDevice {
    id: u32,
    info: HidInfo,
    transport: Arc<dyn HidTransport>,
    alive: AtomicBool,
    sinks: SharedRegistryLock<Vec<(u64, ReportSink)>>,
    next_sink: AtomicU32,
    driver: IrqSafeSpinLock<Option<Arc<dyn HidDriver>>>,
    /// `hdev->ll_open_count`.
    opens: IrqSafeSpinLock<u32>,
    input: InputTurn,
    /// [`unregister`] has begun.
    removed: AtomicBool,
}

/// `hdev->driver_input_lock`: one report at a time, and none while the driver
/// is removed.
struct InputTurn {
    taken: AtomicBool,
    /// The removal that waits for the report that runs.
    free: WakerSlot,
}

impl InputTurn {
    const fn new() -> Self {
        Self {
            taken: AtomicBool::new(false),
            free: WakerSlot::new(),
        }
    }

    /// `down_trylock`.
    fn take(&self) -> bool {
        !self.taken.swap(true, Ordering::AcqRel)
    }

    /// `up`.
    fn give_back(&self) {
        self.taken.store(false, Ordering::Release);
        self.free.wake();
    }

    /// `down`, for the one removal of the device.
    async fn wait(&self) {
        core::future::poll_fn(|cx| {
            self.free.set(cx.waker());
            if self.take() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

impl core::fmt::Debug for HidDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HidDevice")
            .field("id", &self.id)
            .field("info", &self.info)
            .field("alive", &self.alive.load(Ordering::Relaxed))
            .finish()
    }
}

impl HidDevice {
    /// Registration-order number (`hid->id`).
    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn info(&self) -> &HidInfo {
        &self.info
    }

    pub fn transport(&self) -> &Arc<dyn HidTransport> {
        &self.transport
    }

    /// False once [`unregister`] has run.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Linux's sysfs name for the device: `BBBB:VVVV:PPPP.NNNN`
    /// (`hid_add_device`).
    pub fn sysfs_name(&self) -> String {
        alloc::format!(
            "{:04X}:{:04X}:{:04X}.{:04X}",
            self.info.bus,
            self.info.vendor & 0xffff,
            self.info.product & 0xffff,
            self.id
        )
    }

    /// Hand one input report, exactly as received (report ID first
    /// when the device uses IDs), to every subscriber
    /// (`hid_input_report` → `hidraw_report_event`). A report that comes
    /// while another one runs is lost (`-EBUSY`), as in Linux.
    pub fn report_in(&self, data: &[u8]) {
        if !self.input.take() {
            return;
        }
        // Asked with the turn taken: `unregister` says that the device is gone
        // and then waits for the turn.
        if self.is_alive() {
            self.deliver(data);
        }
        self.input.give_back();
    }

    /// [`Self::report_in`] with the turn taken.
    fn deliver(&self, data: &[u8]) {
        // Snapshot so a sink runs without the lock (it may wake a
        // poller, which may subscribe or unsubscribe).
        let sinks: Vec<ReportSink> = self.sinks.lock().iter().map(|(_, s)| s.clone()).collect();
        for sink in &sinks {
            sink(data);
        }
        let driver = self.driver.lock().clone();
        if let Some(driver) = driver {
            in_driver(move || {
                driver.report(data);
                drop(driver);
            });
        }
    }

    /// Have the installed driver take the device. Returns whether it did.
    pub fn bind(self: &Arc<Self>) -> bool {
        let probe = *PROBE.lock();
        let Some(driver) = probe.and_then(|probe| in_driver(|| probe(self))) else {
            return false;
        };
        narf_memory::debug_assert_shared(&*driver);
        // `unregister` says that the device is gone before it takes the
        // driver, so one that comes later is dropped here.
        let late = {
            let mut slot = self.driver.lock();
            if self.is_alive() {
                *slot = Some(driver);
                None
            } else {
                Some(driver)
            }
        };
        let bound = late.is_none();
        in_driver(|| drop(late));
        bound
    }

    /// `hid_driver_reset_resume`: tell the driver that the device was reset.
    pub fn reset_resume(&self) {
        let driver = self.driver.lock().clone();
        if let Some(driver) = driver {
            driver.reset_resume();
        }
    }

    /// `hid_hw_open`: someone reads the device; the first one opens it.
    pub fn hw_open(&self) {
        let mut opens = self.opens.lock();
        if !self.is_alive() {
            return;
        }
        *opens += 1;
        if *opens == 1 {
            self.transport.open();
        }
    }

    /// `hid_hw_close`, once for each [`Self::hw_open`].
    pub fn hw_close(&self) {
        let mut opens = self.opens.lock();
        if !self.is_alive() || *opens == 0 {
            return;
        }
        *opens -= 1;
        if *opens == 0 {
            self.transport.close();
        }
    }

    /// Subscribe to raw input reports. Returns the handle for
    /// [`HidDevice::unsubscribe`].
    pub fn subscribe(&self, sink: ReportSink) -> u64 {
        narf_memory::debug_assert_shared(&*sink);
        let id = u64::from(self.next_sink.fetch_add(1, Ordering::Relaxed));
        self.sinks.lock().push((id, sink));
        id
    }

    pub fn unsubscribe(&self, handle: u64) {
        self.sinks.lock().retain(|(id, _)| *id != handle);
    }
}

/// What a change hook is told.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Removed,
}

type ChangeHook = fn(&Arc<HidDevice>, Change);

/// Call into the driver of a device. The transports are in several protection
/// domains and the HID drivers are in one, the input domain, with their tasks.
/// What a driver allocates in the call is shared memory: the event nodes, the
/// attributes and the state that it makes are read from every domain.
fn in_driver<R>(f: impl FnOnce() -> R) -> R {
    let _scope = NestedDomainScope::enter(DomainId::DRIVER_3);
    with_shared_alloc(f)
}

static DEVICES: SharedRegistryLock<Vec<Arc<HidDevice>>> = SharedRegistryLock::new(Vec::new());
static NEXT_ID: AtomicU32 = AtomicU32::new(1);
static HOOK: IrqSafeSpinLock<Option<ChangeHook>> = IrqSafeSpinLock::new(None);
static PROBE: IrqSafeSpinLock<Option<HidProbe>> = IrqSafeSpinLock::new(None);

/// Install the driver [`HidDevice::bind`] offers devices to.
pub fn set_probe(probe: HidProbe) {
    *PROBE.lock() = Some(probe);
}

/// Install the publisher's change hook (one per boot: the filesystem's
/// hidraw bridge). Devices already registered are replayed as
/// `Added`.
pub fn set_change_hook(hook: ChangeHook) {
    *HOOK.lock() = Some(hook);
    for dev in devices() {
        hook(&dev, Change::Added);
    }
}

fn notify(dev: &Arc<HidDevice>, change: Change) {
    let hook = *HOOK.lock();
    if let Some(hook) = hook {
        hook(dev, change);
    }
}

/// Register a device the transport has bound (`hid_add_device`). The
/// report descriptor is truncated to [`HID_MAX_DESCRIPTOR_SIZE`].
///
/// The transport may be in any protection domain; the device, its names and
/// what the publisher makes of it are shared memory. `transport` is called
/// from every domain, so it is built shared.
pub fn register(mut info: HidInfo, transport: Arc<dyn HidTransport>) -> Arc<HidDevice> {
    narf_memory::debug_assert_shared(&*transport);
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    info.report_descriptor.truncate(HID_MAX_DESCRIPTOR_SIZE);
    let info = info.clone();
    let dev = Arc::new(HidDevice {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        info,
        transport,
        alive: AtomicBool::new(true),
        sinks: SharedRegistryLock::new(Vec::new()),
        next_sink: AtomicU32::new(1),
        driver: IrqSafeSpinLock::new(None),
        opens: IrqSafeSpinLock::new(0),
        input: InputTurn::new(),
        removed: AtomicBool::new(false),
    });
    DEVICES.lock().push(dev.clone());
    notify(&dev, Change::Added);
    dev
}

/// Remove a device (`hid_destroy_device`): it stops delivering reports, is
/// closed, its subscribers and its driver are dropped, and the publisher is
/// told. Opens that still hold the `Arc` see [`HidDevice::is_alive`] go false.
///
/// The driver goes when no report runs in it, as `hid_device_remove` takes
/// `driver_input_lock`. A caller that may sleep waits for that. For another one,
/// if a report is under way, a task drops the driver and tells the publisher
/// after it ([`finish_release`]).
///
/// A second call does nothing. Not to be called from a report of this device.
pub fn unregister(dev: &Arc<HidDevice>) {
    if dev.removed.swap(true, Ordering::AcqRel) {
        return;
    }
    {
        // With the lock, so that no open or close is under way or follows.
        let mut opens = dev.opens.lock();
        dev.alive.store(false, Ordering::Release);
        if core::mem::take(&mut *opens) != 0 {
            dev.transport.close();
        }
    }
    DEVICES.lock().retain(|d| !Arc::ptr_eq(d, dev));
    dev.sinks.lock().clear();
    if dev.input.take() {
        remove_driver(dev);
        return;
    }
    let dev = dev.clone();
    let _ = finish_release(
        async move {
            dev.input.wait().await;
            remove_driver(&dev);
        },
        DomainId::DRIVER_3,
    );
}

/// `hid_device_remove` with the turn taken. It is not given back: the device
/// takes no more reports.
fn remove_driver(dev: &Arc<HidDevice>) {
    let driver = dev.driver.lock().take();
    in_driver(|| drop(driver));
    notify(dev, Change::Removed);
}

/// Every live device, in registration order.
pub fn devices() -> Vec<Arc<HidDevice>> {
    DEVICES.lock().clone()
}

#[doc(hidden)]
pub fn __reset_for_test() {
    let all: Vec<Arc<HidDevice>> = core::mem::take(&mut *DEVICES.lock());
    for dev in &all {
        dev.alive.store(false, Ordering::Release);
    }
    *HOOK.lock() = None;
    NEXT_ID.store(1, Ordering::Relaxed);
}

mod tests {
    use super::*;
    use core::sync::atomic::AtomicU8;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::assert::current_domain;
    use narf_scheduler::domain_scope::BuiltinDomainScope;

    #[derive(Debug)]
    struct Nowhere;
    #[async_trait]
    impl HidTransport for Nowhere {
        async fn output_report(&self, _data: &[u8]) -> Result<usize, HidIoError> {
            Err(HidIoError::Unsupported)
        }
        async fn raw_request(
            &self,
            _id: u8,
            _buf: &mut [u8],
            _kind: ReportType,
            _set: bool,
        ) -> Result<usize, HidIoError> {
            Err(HidIoError::Unsupported)
        }
    }

    static REPORTED_IN: AtomicU8 = AtomicU8::new(0);
    static DROPPED_IN: AtomicU8 = AtomicU8::new(0);
    /// The domain that a driver is called in. The call has a window for shared
    /// memory open, and `current_domain` names the domain of the memory then.
    fn called_in() -> u8 {
        let _own = narf_memory::OwnAllocScope::enter();
        current_domain().raw()
    }
    struct Spy;
    impl HidDriver for Spy {
        fn report(&self, _data: &[u8]) {
            REPORTED_IN.store(called_in(), Ordering::Release);
        }
    }
    impl Drop for Spy {
        fn drop(&mut self) {
            DROPPED_IN.store(called_in(), Ordering::Release);
        }
    }

    /// A transport of one domain registers the device, and one of another
    /// hands it a report and takes it away: the driver runs in its own.
    fn smoke_hid_driver_runs_in_the_input_domain() -> TestResult {
        REPORTED_IN.store(0, Ordering::Release);
        DROPPED_IN.store(0, Ordering::Release);
        let dev = {
            let _transport = BuiltinDomainScope::enter(DomainId::DRIVER_1);
            let info = HidInfo {
                bus: 3,
                name: String::from("Domain test"),
                report_descriptor: alloc::vec![0x05, 0x01],
                ..HidInfo::default()
            };
            register(info, narf_lib::sync::shared_arc(Nowhere))
        };
        *dev.driver.lock() = Some(narf_lib::sync::shared_arc(Spy));
        let shared = {
            let _caller = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
            dev.report_in(&[1, 2, 3]);
            let info = dev.info();
            let shared = narf_memory::is_shared(&*dev)
                && narf_memory::is_shared(info.name.as_bytes())
                && narf_memory::is_shared(info.report_descriptor.as_slice());
            unregister(&dev);
            shared
        };
        if !shared {
            return TestResult::Fail("a HID device is its transport's own memory");
        }
        let input = DomainId::DRIVER_3.raw();
        if REPORTED_IN.load(Ordering::Acquire) != input {
            return TestResult::Fail("a HID driver took a report outside the input domain");
        }
        if DROPPED_IN.load(Ordering::Acquire) != input {
            return TestResult::Fail("a HID driver was dropped outside the input domain");
        }
        TestResult::Pass
    }
    kernel_test_in!("input/hid", smoke_hid_driver_runs_in_the_input_domain);

    /// Reports that have begun and ended, and whether the driver went between.
    #[derive(Default)]
    struct Course {
        begun: AtomicU32,
        ended: AtomicU32,
        cut: AtomicBool,
        dropped: AtomicBool,
    }
    /// A driver whose reports take a while.
    struct Slow(Arc<Course>);
    impl HidDriver for Slow {
        fn report(&self, _data: &[u8]) {
            self.0.begun.fetch_add(1, Ordering::AcqRel);
            narf_scheduler::block_on_any(narf_time::sleep_ms(20));
            self.0.ended.fetch_add(1, Ordering::AcqRel);
        }
    }
    impl Drop for Slow {
        fn drop(&mut self) {
            let runs = self.0.begun.load(Ordering::Acquire) != self.0.ended.load(Ordering::Acquire);
            self.0.cut.store(runs, Ordering::Release);
            self.0.dropped.store(true, Ordering::Release);
        }
    }

    fn rounds_until(done: impl Fn() -> bool) -> bool {
        let end = narf_time::Deadline::after_ms(2_000);
        while !done() {
            if end.expired() {
                return false;
            }
            let _ = narf_scheduler::poll_one_round();
            core::hint::spin_loop();
        }
        true
    }

    fn on_a_stack(work: impl FnOnce() + Send + 'static) {
        narf_scheduler::spawn_stackful_with_spec(
            async move { work() },
            narf_scheduler::TaskSpec::kernel_any(),
            narf_scheduler::StackfulOptions::default(),
        );
    }

    /// The driver of a removed device goes after the report that runs in it:
    /// `unregister` waits where it can sleep, and leaves it to a task where it
    /// cannot.
    fn smoke_hid_removal_waits_for_a_report() -> TestResult {
        for sleeps in [true, false] {
            let course = narf_lib::sync::shared_arc(Course::default());
            let info = HidInfo {
                bus: 3,
                name: String::from("Removal test"),
                ..HidInfo::default()
            };
            let dev = register(info, narf_lib::sync::shared_arc(Nowhere));
            *dev.driver.lock() = Some(narf_lib::sync::shared_arc(Slow(course.clone())));

            let reported = dev.clone();
            on_a_stack(move || reported.report_in(&[1]));
            if !rounds_until(|| course.begun.load(Ordering::Acquire) == 1) {
                return TestResult::Fail("the report did not reach the driver");
            }
            // As `down_trylock` in `hid_input_report` has it.
            dev.report_in(&[2]);
            if course.begun.load(Ordering::Acquire) != 1 {
                return TestResult::Fail("two reports ran in a driver at once");
            }

            let returned = Arc::new(AtomicU32::new(0));
            if sleeps {
                let (gone, seen, back) = (dev.clone(), course.clone(), returned.clone());
                on_a_stack(move || {
                    unregister(&gone);
                    let over = seen.dropped.load(Ordering::Acquire);
                    back.store(if over { 1 } else { 2 }, Ordering::Release);
                });
                if !rounds_until(|| returned.load(Ordering::Acquire) != 0) {
                    return TestResult::Fail("the removal did not return");
                }
                if returned.load(Ordering::Acquire) != 1 {
                    return TestResult::Fail("the removal returned before the driver was gone");
                }
            } else {
                unregister(&dev);
            }
            if !rounds_until(|| course.dropped.load(Ordering::Acquire)) {
                return TestResult::Fail("the driver was never dropped");
            }
            if course.cut.load(Ordering::Acquire) {
                return TestResult::Fail("the driver was dropped under its report");
            }
            dev.report_in(&[3]);
            if dev.is_alive() || course.begun.load(Ordering::Acquire) != 1 {
                return TestResult::Fail("a removed device took a report");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("input/hid", smoke_hid_removal_waits_for_a_report);
}
