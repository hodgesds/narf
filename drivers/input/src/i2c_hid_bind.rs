// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Auto-binding + input pump for HID-over-I2C devices.
//!
//! What this module does
//! ---------------------
//! 1. Walks every PNP0C50 child in the AML namespace.
//! 2. Decodes that child's `_CRS` for the `GpioInt` item (parent
//!    GPIO path + pin) that wires the device's attention line.
//! 3. Takes the I2C client the I2C core created for the child when
//!    its adapter registered (`narf_drivers_i2c::acpi`,
//!    `i2c_acpi_register_devices`): it carries the bus and the 7-bit
//!    address of the child's `I2cSerialBus`. Without one (adapter not
//!    registered, device not enumerable) the child is skipped with a
//!    log line.
//! 4. Tries to evaluate `<child>._DSM` with the Microsoft
//!    HID-over-I2C UUID to discover the device's HID descriptor
//!    register. Falls back to 0x0001 — the conventional default
//!    used by AMD touchpad firmware when `_DSM` is absent. This is
//!    a workable bring-up shortcut; once `_DSM` evaluation against
//!    Buffer + Package args lands in narf-aml the fallback turns
//!    into the rare case.
//! 5. Constructs an `I2cHidDriver`, registers a GPIO IRQ handler
//!    that flips the device's wake flag (when `GpioInt` was
//!    decoded and the parent GPIO controller is registered), and
//!    spawns an async pump task per device.
//!
//! Pump task
//! ---------
//! For each bound device the pump:
//! - Calls `I2cHidDriver::bring_up()` (read descriptor + RESET
//!   with bounded retry/backoff + POWER_ON).
//! - Reads the Report Descriptor and parses it via `narf_hid`.
//! - Detects a Microsoft Precision Touchpad profile via
//!   `narf_hid::ptp::detect`. When present, pump-decoded contact
//!   deltas are pushed as `narf_input::PointerEvent`s on the
//!   global ring — and the MT class driver is attached at probe
//!   (issue #2799): decoded PTP reports also flow through
//!   `MtDevice::pump_ptp`, decoded touchscreen reports through
//!   `MtDevice::pump_screen`, so the class slot table + NSMU
//!   sweep run on the live path instead of only in tests.
//! - Routes vendor sessions and the MT attach on the HID group
//!   (`narf_hid::scan_group`, Linux `hid_scan_report`, issue
//!   #2822): RMI sessions only for group RMI, hid-multitouch
//!   attach only for groups Multitouch / MultitouchWin8. The
//!   pad-vs-screen split inside the multitouch group comes from
//!   the descriptor's top-level Application usage (Digitizer
//!   TouchPad vs TouchScreen), never from the ACPI `_HID` string
//!   — a `GDIX*` touchscreen takes the touchscreen path and a
//!   Goodix PTP touchpad takes the PTP path by descriptor alone.
//! - Registers the device with the HID registry
//!   (`narf_input::hid_device`, Linux `hid_add_device`) over an
//!   [`I2cHidTransport`](crate::i2c_hid_transport::I2cHidTransport), so
//!   it appears as `/dev/hidrawN`, and tees every input report into it
//!   before decoding; the pump's exit unregisters it.
//! - Loops: park on the per-device GPIO wake queue — or, if no GPIO
//!   IRQ is wired, sleep between polls — then read one input report,
//!   decode, push. Bus errors back off, then escalate to a
//!   RESET/re-bind; a device that cannot RESET after the bounded
//!   budget is unregistered (router + sysfs) and the pump exits
//!   (issue #771).
//!
//! IRQ scheduling reference: Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! `drivers/hid/i2c-hid/i2c-hid-core.c::{i2c_hid_init_irq,i2c_hid_irq,
//! i2c_hid_core_remove}` and `kernel/irq/manage.c::{irq_wait_for_interrupt,
//! irq_finalize_oneshot}`: sleep until delivery, drain in task context, rearm
//! after service, and detach on removal. Wait registration/cleanup follows
//! `kernel/sched/wait.c::{prepare_to_wait_event,finish_wait}` through NARF's
//! existing WaitQueue. This is a semantic adaptation; no Linux C code is copied.
//! The timer-paced no-IRQ fallback is a NARF extension: Linux rejects a missing
//! client IRQ in `i2c_hid_core_probe`.
//!
//! Sources:
//! - Microsoft "HID over I2C Protocol Specification" v1.0 — _DSM
//!   UUID + descriptor register convention + SET_FEATURE shape.
//! - Microsoft "Windows Precision Touchpad Required HID Top-Level
//!   Collections" — Device Mode Feature report wire format.
//! - ACPI 6.5 §6.4.3.8 — `_CRS` `I2cSerialBus` and `GpioInt`
//!   resource template encoding.
//! - Linux `drivers/hid/hid-multitouch.c::mt_set_input_mode` —
//!   reference for SET_FEATURE(Device Mode = MULTI_TOUCH) at
//!   driver-probe time. Read post-relicense (GPL-2.0-or-later).

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::{Context, Poll};

use narf_aml::resource::ResourceItem;
use narf_drivers_gpio::{GpioIrqConfig, GpioPull};
use narf_drivers_i2c::I2cBus;
use narf_input::evdev::{DeviceId, DeviceNode};
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_arena::TcbVec;

use crate::i2c_hid::{I2cHidDriver, I2cHidError, RetryPolicy};

/// Default HID descriptor register used when `_DSM` evaluation is
/// unavailable. The Microsoft spec leaves this device-defined; AMD
/// touchpad firmware ships with 0x0001 as the de-facto convention.
const DEFAULT_HID_DESC_REGISTER: u16 = 0x0001;

/// Consecutive bus errors in the report loop before the pump
/// escalates to a RESET/re-bind attempt. Grounded in the tree's
/// standing transient-error bound: USB CCID `MAX_RETRIES = 3`.
const MAX_CONSECUTIVE_BUS_ERRORS: u32 = 3;

/// RESET/re-bind attempts per recovery epoch before the pump
/// gives up, unregisters the device and exits. Same CCID bound:
/// a device that cannot RESET three times is wedged, not glitchy.
const MAX_RESET_ATTEMPTS: u32 = 3;

/// What the pump should do after a bus error in the report loop
/// (issue #771). Pure decision — see `PumpRecovery`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Transient error: sleep this long, then re-read.
    Backoff(u64),
    /// Wedged device: RESET + re-bring-up (re-bind), then re-read.
    Reset,
    /// Recovery budget spent: unregister + exit the pump.
    GiveUp,
}

/// Report-loop recovery state machine (issue #771). Pure logic —
/// no I/O, no sleep — so fixtures can drive it through the full
/// error → backoff → RESET → give-up sequence without a bus.
///
/// Epochs: a successful report clears the consecutive-error
/// count; a successful RESET clears both counts, starting a
/// fresh epoch. The total work per epoch is bounded:
/// `MAX_CONSECUTIVE_BUS_ERRORS` backoffs + `MAX_RESET_ATTEMPTS`
/// resets, then `GiveUp` — the pump never spins forever on a
/// wedged device again.
#[derive(Copy, Clone, Debug, Default)]
pub struct PumpRecovery {
    consecutive_errors: u32,
    reset_attempts: u32,
    policy: RetryPolicy,
}

impl PumpRecovery {
    pub fn new(policy: RetryPolicy) -> Self {
        Self {
            consecutive_errors: 0,
            reset_attempts: 0,
            policy,
        }
    }

    /// One bus error arrived. Returns the next action.
    pub fn on_bus_error(&mut self) -> RecoveryAction {
        self.consecutive_errors += 1;
        if self.consecutive_errors <= MAX_CONSECUTIVE_BUS_ERRORS {
            return RecoveryAction::Backoff(self.policy.backoff_ms(self.consecutive_errors - 1));
        }
        if self.reset_attempts < MAX_RESET_ATTEMPTS {
            self.reset_attempts += 1;
            self.consecutive_errors = 0;
            return RecoveryAction::Reset;
        }
        RecoveryAction::GiveUp
    }

    /// A report read cleanly: transient errors are forgiven.
    pub fn on_report_ok(&mut self) {
        self.consecutive_errors = 0;
    }

    /// A RESET/re-bind recovered the device: fresh epoch.
    pub fn on_reset_ok(&mut self) {
        self.consecutive_errors = 0;
        self.reset_attempts = 0;
    }
}

/// The evdev nodes one bound I2C-HID device owns (issue #771).
/// The pump used to discard every `DeviceId` `register_device`
/// returned, so no production path could ever unregister the
/// device — the router + sysfs entries leaked for the life of the
/// boot. `BoundNodes` keeps the ids and unregisters all of them
/// when the pump gives up on a wedged device; the router's
/// `DeviceChange::Removed` hook then unpublishes the sysfs
/// `inputN`/`eventN` entries (see `filesystem::sysfs`).
#[derive(Debug)]
pub struct BoundNodes {
    ids: Vec<DeviceId>,
    /// An Elan touchpad's mute LED, which goes with its node.
    mute_led: Option<crate::hid_elan::MuteLed>,
}

impl BoundNodes {
    pub fn new() -> Self {
        Self {
            ids: Vec::new(),
            mute_led: None,
        }
    }

    /// Register a node and remember its id for later unregister.
    pub fn register(
        &mut self,
        caps: narf_input::evdev::DeviceCaps,
    ) -> alloc::sync::Arc<DeviceNode> {
        let (id, node) = narf_input::evdev::ROUTER.register_device(caps);
        self.ids.push(id);
        node
    }

    /// Unregister every node this device owns. Idempotent —
    /// `unregister_device` is a no-op for unknown ids.
    pub fn unregister_all(&mut self) {
        self.mute_led = None;
        for id in self.ids.drain(..) {
            narf_input::evdev::ROUTER.unregister_device(id);
        }
    }

    /// Ids currently owned (test visibility).
    pub fn ids(&self) -> &[DeviceId] {
        &self.ids
    }
}

impl Default for BoundNodes {
    fn default() -> Self {
        Self::new()
    }
}

/// Release everything one I2C-HID binding left behind when its
/// pump exits (issue #2821): unregister every evdev node in
/// `bound` — keyboard/consumer, PTP, touchscreen, pen and the
/// RMI/Elan vendor touchpad node alike — and drop the device's PM
/// snapshot (`i2c_hid_pm::forget_device`), so no stale node keeps
/// accepting input and no stale power/mode snapshot is suspended,
/// resumed or read as current by a later re-probe. Linux
/// `i2c_hid_remove` (`drivers/hid/i2c-hid/i2c-hid-core.c`) does the
/// same in one step: `hid_destroy_device` unregisters every input
/// device and the driver data is freed. Idempotent.
pub fn release_device(bound: &mut BoundNodes, bus: &Arc<dyn I2cBus>, addr: u8) {
    bound.unregister_all();
    crate::i2c_hid_pm::forget_device(bus, addr);
}

/// ACPI paths with a live pump task. `bind_all()` is re-runnable
/// (it is the re-bind entry point after a pump gives up), so a
/// second run must not spawn a duplicate pump for a device whose
/// pump is still alive — two pumps would both read the same
/// device and double-deliver every report. The pump removes its
/// path on exit.
static BOUND_PATHS: SharedRegistryLock<Vec<String>> = SharedRegistryLock::new(Vec::new());

/// With no usable GPIO IRQ, read at most once per 16 ms polling interval.
/// IRQ-wired devices have no timer wake while waiting for input.
const INPUT_POLL_INTERVAL_MS: u64 = 16;

/// One IRQ source and one consuming pump. Keep the source flag separate from
/// the waiter queue so a delivery before registration remains observable.
#[derive(Debug)]
pub(crate) struct GpioWake {
    pending: AtomicBool,
    waiters: WaitQueue,
}

impl GpioWake {
    pub(crate) const fn new() -> Self {
        Self {
            pending: AtomicBool::new(false),
            waiters: WaitQueue::new(),
        }
    }

    /// IRQ-safe and drop-free: publish first, then notify an armed waiter.
    pub(crate) fn signal(&self) {
        self.pending.store(true, Ordering::Release);
        self.waiters.wake(1);
    }

    /// Consume a pending wake without registering a waiter.
    /// Returns `true` when an IRQ arrived since the flag was last
    /// consumed. Used by the sticky-finger poll loop, which cannot
    /// park on `wait()` while a release deadline is pending.
    pub(crate) fn take_pending(&self) -> bool {
        self.pending.swap(false, Ordering::Acquire)
    }

    pub(crate) fn wait(&self) -> GpioWakeWait<'_> {
        GpioWakeWait { source: self }
    }
}

/// Exactly one waiter exists per device: its input pump. The fixed queue ID
/// belongs to that one consumer. Dropping an interrupted/cancelled wait removes
/// its waker, while an unconsumed IRQ stays in the source flag.
pub(crate) struct GpioWakeWait<'a> {
    source: &'a GpioWake,
}

impl Future for GpioWakeWait<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.source
            .waiters
            .arm(1, 1, cx.waker(), || {
                u32::from(self.source.pending.swap(false, Ordering::Acquire))
            })
            .map(|_| ())
    }
}

impl Drop for GpioWakeWait<'_> {
    fn drop(&mut self) {
        self.source.waiters.disarm(1);
    }
}

/// Owns the interrupt registration until the asynchronous HID pump exits.
#[derive(Debug)]
struct GpioIrqLine {
    controller: Arc<dyn narf_drivers_gpio::GpioController>,
    pin: u16,
}
impl Drop for GpioIrqLine {
    fn drop(&mut self) {
        self.controller.unregister_irq(self.pin);
    }
}

/// Pin → wake-flag table consulted by the GPIO ISR. Single AMD FCH
/// GPIO block per system, so the pin number alone keys the lookup;
/// extending to multi-controller systems would key on
/// `(controller_name_hash, pin)`.
static PIN_WAKES: IrqSafeSpinLock<TcbVec<(u16, &'static GpioWake)>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// GPIO ISR shim. Publishes/wakes every device whose pin matches.
fn on_gpio_irq(pin: u16) {
    let g = PIN_WAKES.lock();
    for (p, flag) in g.iter() {
        if *p == pin {
            flag.signal();
        }
    }
}

/// Pump wakes the LED sink may signal (issue #2824, G42). The
/// input core's LED hook is a bare `fn(u16)` — it carries no
/// per-device context — so one wake per live I2C-HID pump is
/// registered here and the sink signals all of them; each pump
/// then diffs its own node's LED state and only the pump whose
/// state moved touches the bus. A laptop has one or two such
/// pumps, so the spurious wake is one extra bus read per pump
/// per LED change, not a fan-out.
static LED_PUMP_WAKES: IrqSafeSpinLock<TcbVec<&'static GpioWake>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// `DeviceNode::set_led_sink` hook for I2C-HID nodes (issue
/// #2824, G42): an LED-state change — userspace `EV_LED` write,
/// the console's lock flags, or the `elan:red:mute` LED-class brightness
/// write — wakes the pumps so the new state is driven to the
/// device at once, instead of waiting for the next input report
/// of the matching class. The hook itself does no bus I/O: it
/// only signals the wakes; the pump's LED diff (which no-ops
/// when nothing moved) runs in task context on the next loop
/// pass. IRQ-safe: `GpioWake::signal` is IRQ-safe and drop-free.
fn led_sink_wake_pumps(_bitmap: u16) {
    for wake in LED_PUMP_WAKES.lock().iter() {
        wake.signal();
    }
}

/// Register one pump's wake for LED-change signalling.
/// Called by `pump_task` before the inner pump runs; the
/// matching removal runs when the pump exits.
fn register_led_pump_wake(wake: &'static GpioWake) {
    LED_PUMP_WAKES.lock().push(wake);
}

/// Remove one pump's wake from the LED-change signalling set
/// (pump exit). The flag itself is leaked by design
/// (`Box::leak` in `bind_one`); only the lookup entry is
/// removed so a rebound device does not accumulate stale
/// entries.
fn remove_led_pump_wake(wake: &'static GpioWake) {
    LED_PUMP_WAKES.lock().retain(|w| !core::ptr::eq(*w, wake));
}

/// Drop one pin → wake-flag entry (pump exit, or the
/// `register_irq` failure path in `bind_one`). The flag itself is
/// leaked by design (`Box::leak` in `bind_one`); only the lookup
/// entry is removed so a rebound device does not accumulate stale
/// entries.
fn remove_pin_wake(pin: u16, flag: &'static GpioWake) {
    let mut g = PIN_WAKES.lock();
    if let Some(idx) = g
        .iter()
        .position(|(p, f)| *p == pin && core::ptr::eq(*f, flag))
    {
        g.swap_remove(idx);
    }
}

/// Walk + bind every HID-over-I2C device in the AML namespace.
///
/// Matches what Linux's `i2c-hid-acpi.c` does:
///   - `_HID == "PNP0C50"` (legacy HID-over-I2C ID)
///   - `_HID == "ACPI0C50"` (newer ACPI-spec ID; Phoenix-era
///     firmware tends to use this)
///   - Vendor `_HID` (e.g. `ELAN09BD`, `SYNA8002`) with
///     `PNP0C50` or `ACPI0C50` in the `_CID` list — Linux's
///     ACPI bus matcher walks both _HID and _CID; we replicate
///     that here.
///
/// Returns the number of devices successfully bound. Devices
/// without an ACPI-enumerated I2C client are logged + skipped.
pub fn bind_all() -> usize {
    use alloc::collections::BTreeSet;
    use alloc::string::String;
    let mut bound = 0usize;
    let mut seen: BTreeSet<String> = BTreeSet::new();

    // Real-HW diagnostic: dump every AMDI*/AMD0* controller + its
    // direct children with _HID/_CID UNCONDITIONALLY. The dump
    // (a) logs to klog so the FB panel's klog tail shows the
    // device list, and (b) populates the AMDI-children count atom
    // so the panel can surface "are there any I2C slaves at all"
    // independent of klog visibility.
    let i2c_n = narf_aml::boot_i2c_ctrl_count();
    let pnp_n = narf_aml::boot_pnp0c50_count();
    let _ = writeln!(
        narf_console::Writer,
        "i2c-hid-bind: I2C-ctrl={} PNP0C50={} — subtree dump follows",
        i2c_n,
        pnp_n
    );
    narf_aml::dump_i2c_subtree();
    // Also enumerate every device in the namespace that has an
    // `I2cSerialBus` resource — covers touchpads / sensor hubs
    // whose parent I2C controller doesn't have a `_HID` we
    // recognise (Renoir 4700U: AMDI0005 is PEP, not I2C; the real
    // I2C controller has either no `_HID` or one not in our list).
    // The dump tells us which device is the touchpad + which
    // controller node we need to match.
    narf_aml::dump_i2c_slaves();
    // Full namespace dump — every device with its _HID/_CID.
    // Used to identify touchpads / fingerprint readers / sensor
    // hubs by vendor _HID prefix (ELAN, SYNA, GDIX, WCOM, etc.)
    // when their parent doesn't have a recognisable controller
    // HID. Verbose but it's one-shot at boot.
    narf_aml::dump_all_devices();
    // Goodix direct-I2C touchscreens (#2810 P2): route
    // GDIX/GDX9110 to the GT9xx driver, never i2c-hid.
    for &hid in crate::goodix::GOODIX_TOUCHSCREEN_ACPI_IDS {
        for child in narf_aml::find_all_devices_by_hid(hid) {
            if seen.insert(child.path.to_string()) && bind_one(&child.path) {
                bound += 1;
            }
        }
    }
    // First pass: devices whose _HID matches directly.
    for &hid in &["PNP0C50", "ACPI0C50"] {
        for child in narf_aml::find_all_devices_by_hid(hid) {
            if seen.insert(child.path.to_string()) && bind_one(&child.path) {
                bound += 1;
            }
        }
    }
    // Second pass: devices whose vendor _HID isn't PNP0C50 /
    // ACPI0C50 but whose _CID list includes one of them, OR
    // whose _HID has a known i2c-hid touchpad/touchscreen vendor
    // prefix. The Phoenix HawkPoint1 laptops in the bring-up
    // target group ship touchpads with vendor _HIDs (ELANxxxx,
    // SYNAxxxx, ETDxxxx) — some declare PNP0C50 in _CID, but
    // firmware bugs / minimal DSDTs sometimes omit the _CID.
    // Whitelisting the vendor prefixes catches both cases.
    //
    // GDIX is deliberately NOT in this list (issue #2813):
    // Goodix `GDIXxxxx` _HIDs belong to the direct-I2C Goodix
    // touchscreen driver (`crate::goodix`), not to i2c-hid —
    // Linux `goodix.c` binds GDIX1001/1002/1003 and GDX9110,
    // while a Goodix touchpad (GT7868Q) enumerates as generic
    // PNP0C50 and is caught by the first pass. A GDIX device
    // that nevertheless declares PNP0C50 in _CID is refused in
    // `bind_one` below, not probed as HID.
    //
    // Risk: a vendor _HID doesn't guarantee the device speaks
    // i2c-hid (Synaptics RMI4 has its own wire format). In
    // practice modern laptops ship i2c-hid-compatible firmware
    // even from these vendors; a mismatch surfaces as
    // `read_descriptor failed` in the pump task and the pump
    // exits cleanly without crashing the kernel.
    const VENDOR_HID_PREFIXES: &[&str] = &[
        "ELAN", // Elan touchpads / touchscreens
        "SYNA", // Synaptics (most newer parts are i2c-hid)
        "ETD",  // Elantech (alternate Elan prefix)
        "WCOM", // Wacom digitizers
        "FTLX", // FocalTech
    ];
    let all_devices = narf_aml::list_all_device_paths();
    for path in all_devices {
        if seen.contains(&path) {
            continue;
        }
        let cids = narf_aml::device_cids(&path);
        let cid_match = cids.iter().any(|c| c == "PNP0C50" || c == "ACPI0C50");
        let hid_match = match narf_aml::device_hid(&path) {
            Some(h) => VENDOR_HID_PREFIXES.iter().any(|p| h.starts_with(p)),
            None => false,
        };
        if cid_match || hid_match {
            seen.insert(path.clone());
            if bind_one(&path) {
                bound += 1;
            }
        }
    }
    bound
}

fn bind_one(path: &str) -> bool {
    // Refusals that run before any bus work (issue #2813) —
    // the ACPI blacklist and the Goodix touchscreen routing are
    // checked here, the single choke point for every bind
    // attempt, so neither the _HID pass nor the _CID pass can
    // claim such a device as HID-over-I2C.
    if let Some(hid) = narf_aml::device_hid(path) {
        if crate::i2c_hid_quirks::is_acpi_blacklisted(&hid) {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-bind: {path} _HID {hid} is on the i2c-hid ACPI blacklist; not binding"
            );
            return false;
        }
        if crate::goodix::is_goodix_touchscreen(&hid) {
            // Route to the direct-I2C Goodix driver (#2810
            // P2) instead of binding as HID.
            let bound = crate::goodix::bind_acpi_device(path);
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-bind: {path} _HID {hid} routed to goodix GT9xx (bound={bound})"
            );
            return bound;
        }
    }
    // A live pump already owns this path — `bind_all()` is
    // re-runnable (the re-bind entry point after a pump gives up),
    // but a second pump for the same device would double-deliver
    // every report.
    if BOUND_PATHS.lock().iter().any(|p| p == path) {
        return false;
    }
    // The selected HID device's firmware may initialize its identity,
    // descriptor register and resource buffers in _INI (SYNA8018 on ThinkPad).
    // Do this before _CRS/_DSM; do not initialize unrelated ACPI devices.
    match narf_aml::device_status(path) {
        Ok(status) if status & 1 != 0 => {}
        Ok(_) => return false,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-bind: {path} _STA failed: {error:?}"
            );
            return false;
        }
    }
    let ini = alloc::format!("{path}._INI");
    if let Err(error) = narf_aml::eval::evaluate_method(&ini, &[]) {
        if error != narf_aml::AmlError::MethodNotFound {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-bind: {path} _INI failed: {error:?}"
            );
            return false;
        }
    }
    let items = match narf_aml::prt_crs::evaluate_crs_for(path) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-bind: {}: _CRS eval failed ({:?})",
                path,
                e
            );
            return false;
        }
    };

    let mut gpio_path: Option<String> = None;
    let mut gpio_pin: Option<u16> = None;
    let mut gpio_irq_cfg: Option<GpioIrqConfig> = None;
    let mut gpio_pull: GpioPull = GpioPull::Default;
    // The `_CRS` GpioInt wake bit (SharedAndWake / ExclusiveAndWake):
    // Linux's wake capability for the IRQ (`acpi_dev_gpio_irq_wake_get`,
    // `drivers/gpio/gpiolib-acpi-core.c:1014-1015`), read here for the
    // wakeup-source configuration (issue #2823).
    let mut gpio_wake = false;

    for it in &items {
        if let ResourceItem::GpioInt {
            level_triggered,
            polarity,
            pin_config,
            pins,
            resource_source,
            wake,
            ..
        } = it
        {
            gpio_path = Some(resource_source.to_string());
            gpio_pin = pins.first().copied();
            gpio_wake = *wake;
            gpio_irq_cfg = Some(GpioIrqConfig {
                level_triggered: *level_triggered,
                polarity: *polarity,
            });
            gpio_pull = match pin_config {
                1 => GpioPull::Up,
                2 => GpioPull::Down,
                3 => GpioPull::None,
                _ => GpioPull::Default,
            };
        }
    }

    // i2c_acpi_register_devices made the device's client when its adapter
    // registered (named after the ACPI device, bound to it); i2c-hid binds
    // to that client. Firmware such as SYNA8018 fills a zero SlaveAddress
    // in _INI, after the adapter's cached enumeration. Retry only this
    // selected device with the resources read after _INI; keep the core's
    // adapter matching, address validation and duplicate-client checks.
    let Some(client) = narf_drivers_i2c::acpi::register_device(path, &items) else {
        let _ = writeln!(
            narf_console::Writer,
            "  i2c-hid-bind: {}: no I2C client enumerated from ACPI, skipping",
            path
        );
        return false;
    };
    if client.is_bound() {
        let _ = writeln!(
            narf_console::Writer,
            "  i2c-hid-bind: {}: I2C client already bound, skipping",
            path
        );
        return false;
    }
    let bus: Arc<dyn I2cBus> = client.bus().clone();
    let addr = client.addr();
    let bus_name = String::from(bus.name());

    let hid_desc_register = resolve_hid_desc_register(path).unwrap_or(DEFAULT_HID_DESC_REGISTER);

    // Allocate the per-device wake source. Its static lifetime matches the
    // existing GPIO callback table; each pending wait disarms on Drop.
    let wake_flag: &'static GpioWake = Box::leak(Box::new(GpioWake::new()));

    let mut gpio_line = None;
    if let (Some(gp), Some(pin), Some(cfg)) = (gpio_path.as_deref(), gpio_pin, gpio_irq_cfg) {
        if let Some(gpio) = narf_drivers_gpio::registry::find(gp) {
            PIN_WAKES.lock().push((pin, wake_flag));
            match gpio.register_irq(pin, gpio_pull, cfg, on_gpio_irq) {
                Ok(()) => {
                    gpio_line = Some(GpioIrqLine {
                        controller: gpio,
                        pin,
                    });
                    let _ = writeln!(
                        narf_console::Writer,
                        "  i2c-hid-bind: {} → bus={} addr={:#04x} hid_desc_reg={:#06x} gpio={}:{} (irq)",
                        path, bus_name, addr, hid_desc_register, gp, pin
                    );
                }
                Err(e) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  i2c-hid-bind: {}: GPIO register_irq failed ({:?}); polling",
                        path,
                        e
                    );
                    // Drop the dangling wake registration since the
                    // ISR will never fire — keeps the lookup table
                    // tidy.
                    remove_pin_wake(pin, wake_flag);
                }
            }
        }
    }

    if gpio_line.is_none() {
        let _ = writeln!(
            narf_console::Writer,
            "  i2c-hid-bind: {} → bus={} addr={:#04x} hid_desc_reg={:#06x} (polled)",
            path,
            bus_name,
            addr,
            hid_desc_register
        );
    }

    // Wakeup-source configuration (issue #2823, Linux
    // `i2c_device_probe`): the device may wake the system when its
    // `_CRS` GpioInt resource carries the wake bit AND an IRQ was
    // registered — Linux sets `I2C_CLIENT_WAKE` only `if (irq > 0
    // && wake_capable)`. The wake IRQ is the GPIO controller's
    // shared vector. A polled device (no IRQ) never wakes, even
    // with the wake bit set.
    let wakeup = match &gpio_line {
        Some(line) => crate::i2c_hid_pm::I2cHidWakeup {
            may_wakeup: gpio_wake,
            vector: line.controller.irq_vector(),
        },
        None => crate::i2c_hid_pm::I2cHidWakeup::default(),
    };
    if wakeup.may_wakeup {
        let _ = writeln!(
            narf_console::Writer,
            "  i2c-hid-bind: {}: GpioInt wake-capable; wake vector {:?}",
            path,
            wakeup.vector
        );
    }

    // i2c_device_probe → i2c_hid_acpi_probe: the driver takes the client.
    client.mark_bound();

    let device_path = path.to_string();
    let driver = I2cHidDriver::new(bus, addr, hid_desc_register);
    // Identity context for the evdev nodes the pump registers: the
    // ACPI _HID names the device, the ACPI leaf names its slot in the
    // I2C topology. Vendor/product/version join them once the pump
    // reads the HID descriptor.
    let acpi_hid = narf_aml::device_hid(path).unwrap_or_else(|| String::from("PNP0C50"));
    let identity = I2cHidIdentity {
        client_path: narf_drivers_i2c::i2c_dev::client_sysfs_path(&client).unwrap_or_default(),
        client_name: String::from(client.kind()),
        client,
        acpi_hid,
        phys: {
            let leaf = path
                .trim_end_matches('\\')
                .rsplit(['\\', '.'])
                .next()
                .unwrap_or("hid");
            alloc::format!("i2c-{leaf}/input0")
        },
    };
    // Stackful: per-device i2c-hid bind+pump task. Split phases
    // (#4011 S4): this task starts in FRAME for bring-up and
    // registration (HID/evdev/sensor nodes escape to every
    // domain, so they are created pre-runtime in FRAME), then
    // `pump_task_inner` nests DRIVER_3 for the report loop, and
    // teardown after the inner returns runs in FRAME again.
    BOUND_PATHS.lock().push(device_path.clone());
    narf_scheduler::spawn_stackful(pump_task(
        device_path,
        identity,
        driver,
        wake_flag,
        gpio_line,
        gpio_pin,
        wakeup,
    ));
    true
}

/// ACPI-derived identity shared by every evdev collection one
/// HID-over-I2C device presents.
#[derive(Clone, Debug)]
struct I2cHidIdentity {
    acpi_hid: String,
    /// The ACPI device name the I2C client takes (`SYNA8018:00`), which
    /// names the HID device (`HID_NAME`, `HID_PHYS`).
    client_name: String,
    /// The I2C client's sysfs directory, the HID device's parent (empty
    /// while its adapter is not in sysfs).
    client_path: String,
    /// The I2C client the driver is bound to.
    client: Arc<narf_drivers_i2c::client::I2cClient>,
    phys: String,
}

/// A device's place in the HID registry for as long as its pump runs:
/// dropping it is `hid_destroy_device`, so every pump exit unregisters.
struct HidRegistration(Arc<narf_input::hid_device::HidDevice>);

impl Drop for HidRegistration {
    fn drop(&mut self) {
        narf_input::hid_device::unregister(&self.0);
    }
}

impl I2cHidIdentity {
    /// A caps template carrying this device's real identity for one
    /// collection class (`"Touchpad"`, `"Touchscreen"`, `"Pen"`,
    /// `"Keyboard"`): `<_HID> <class>` as the name, the I2C topology
    /// string as phys, and the HID descriptor's vendor/product/version
    /// on `BUS_I2C`.
    fn caps(
        &self,
        class: &str,
        desc: &crate::i2c_hid::HidDescriptor,
    ) -> narf_input::evdev::DeviceCaps {
        let mut caps = narf_input::evdev::DeviceCaps::new();
        caps.set_identity(
            &alloc::format!("{} I2C-HID {}", self.acpi_hid, class),
            &self.phys,
            "",
            narf_input::evdev::InputId::new(
                narf_input::evdev::bus::I2C,
                desc.w_vendor_id,
                desc.w_product_id,
                desc.w_version_id,
            ),
        );
        caps
    }
}

/// One probed sensor collection on an I2C-HID device: its decode
/// profile plus the descriptor unit exponent its reports carry.
pub(crate) struct SensorRoute {
    profile: crate::hid_sensor::HidSensorProfile,
    unit_exp: i32,
}

/// Per-device publication key source. Each bound PNP0C50 device
/// takes a unique key so its sensors never alias another hub's in
/// the `hid_sensor_pub` registry.
static NEXT_SENSOR_DEVICE_KEY: AtomicU32 = AtomicU32::new(0);

/// Route one raw input report to a sensor collection, if it carries
/// one of the routes' report IDs. On a successful decode the reading
/// is unit-rescaled and published through `hid_sensor_pub`; returns
/// `true` when the report was consumed as a sensor report.
///
/// A report whose ID matches a route but fails to decode is dropped
/// (`false`, no fall-through aliasing onto another class). Reports
/// on a no-report-ID descriptor are tried against each route in
/// order until one decodes.
pub(crate) fn route_sensor_report(
    routes: &[SensorRoute],
    device_key: u32,
    payload: &[u8],
    timestamp_ns: u64,
) -> bool {
    for route in routes {
        let rid = route.profile.input_report_id;
        if rid != 0 && payload.first() != Some(&rid) {
            continue;
        }
        match crate::hid_sensor::decode_report(&route.profile, payload, timestamp_ns) {
            Ok(ev) => {
                let ev = crate::hid_sensor::rescale_event(ev, route.unit_exp);
                crate::hid_sensor_pub::publish(
                    crate::hid_sensor_pub::SensorSource::I2cHid,
                    device_key,
                    route.profile.kind,
                    ev,
                );
                return true;
            }
            Err(_) => {
                if rid != 0 {
                    return false;
                }
            }
        }
    }
    false
}

/// Linux `i2c_hid_open` / `i2c_hid_close` analogue (issue
/// #2824, G39): an evdev node receives reports only while
/// someone has it open, as `eventN`, `mouseN`, `mice` or `jsN`. Linux
/// `i2c_hid_get_input` (`drivers/hid/i2c-hid/i2c-hid-core.c`, v7.4-rc5) delivers a
/// report to the HID core only while `I2C_HID_STARTED` is set,
/// and that bit is set by `i2c_hid_open` — when a handle (input
/// or hidraw) opens the device — and cleared by `i2c_hid_close`.
/// The transport-level STARTED gate on bus I/O already exists
/// (issue #2814); this is the delivery half: without it the pump
/// queues events into a node's ring from bind time, and a reader
/// opening later replays stale touch/key state Linux never
/// queued.
///
/// The gate is per node, and it gates only the evdev-node
/// dispatch — never the global-ring feeds or the hidraw tee:
/// the pointer ring's consumer is the always-on in-kernel fb
/// cursor pump, which never opens an input node, and the hidraw
/// bridge already drops reports while no fd is open
/// (`filesystem/src/hidraw.rs`, `report_event` iterates open
/// lists only). So a touchpad keeps driving the cursor with no
/// evdev reader, while its `/dev/input/event*` node stays silent
/// until libinput opens it — exactly Linux's split between the
/// always-bound input handlers and the per-client evdev queue.
///
/// A keyboard and its consumer row are not gated: Linux's `kbd`
/// handler opens every keyboard it connects to (`kbd_connect`), so
/// they type on the VT whether or not a client is there.
///
/// Callers use the `Option` form where the pump fn already takes
/// one (`pump_contacts`, the touchscreen/pen pumps): `None`
/// keeps the shared slot bookkeeping + global-ring stream
/// advancing and skips only the node dispatch, so the next frame
/// after open re-reports every live contact in full. Callers
/// whose pump fn is evdev-only (PTP) skip the call outright on
/// `None`, freezing the diff baseline.
fn evdev_open(node: &narf_input::evdev::DeviceNode) -> bool {
    node.is_open()
}

/// Push the keyboard node's LED state to the device when it moved
/// since the last successful send. Runs in pump (task) context —
/// the pump owns the driver, so unlike the i8042 path no sink hook
/// is registered on the node; the input core still owns the state
/// (`Router::set_leds` for the console's lock keys and evdev
/// `write()`s of `EV_LED` records set it). A userspace-driven change
/// is picked up at the next keyboard/consumer report. A failed send
/// leaves `sent` stale so the next report retries.
async fn sync_kbd_leds(
    driver: &I2cHidDriver,
    node: &narf_input::evdev::DeviceNode,
    profile: &Option<narf_hid::keyboard::LedOutputProfile>,
    sent: &mut u16,
) {
    let want = node.led_state();
    if want == *sent {
        return;
    }
    match profile {
        Some(lp) => {
            let body = crate::i2c_hid_keyboard::led_report_body(lp, want);
            if driver.set_output_report(lp.report_id, &body).await.is_ok() {
                *sent = want;
            }
        }
        // No LED Output field in this descriptor: latch the state
        // so we don't re-check on every report; the core bitmap
        // (EVIOCGLED) still reflects reality.
        None => *sent = want,
    }
}

/// Push the Elan touchpad node's mute-LED state to the device
/// when it moved since the last successful send. Runs in pump
/// (task) context — the pump owns the driver. Mirrors
/// `sync_kbd_leds`: the input core owns the mute state (`EV_LED`
/// `LED_MUTE` bit on the node's bitmap, written by userspace
/// `EV_LED` writes or by the `elan:red:mute` LED class device);
/// the pump diffs it against the last driven state after every
/// Elan report and issues the 0xBC feature report only on change.
/// A failed send leaves the driven state stale so the next report
/// retries. Non-LED devices never reach here — their
/// `ElanMuteLed` answers `None` to every decision — but the
/// guard holds even if one did.
pub(crate) async fn sync_elan_mute_led(
    driver: &I2cHidDriver,
    node: &narf_input::evdev::DeviceNode,
    led: &mut crate::hid_elan::ElanMuteLed,
) {
    let Some(on) = led.pending_drive(crate::hid_elan::mute_from_led_bitmap(node.led_state()))
    else {
        return;
    };
    let body = crate::hid_elan::encode_mute_led(on);
    if driver
        .set_feature_report(crate::hid_elan::ELAN_MUTE_LED_REPORT, &body[1..])
        .await
        .is_ok()
    {
        led.mark_driven(on);
    }
}

/// Flush pending LED output on a wake that produced no input
/// report (issue #2824, G42). The LED sink
/// (`led_sink_wake_pumps`) wakes the pump on every LED-state
/// change; the wake usually arrives with no report behind it,
/// so the loop's `n == 0` arm runs this instead of waiting for
/// the next report of the matching class. Both syncs diff
/// against their last driven state and no-op when nothing
/// moved, so calling this on every empty read is cheap.
async fn sync_leds_on_wake(
    driver: &I2cHidDriver,
    kbd_node: &Option<Arc<narf_input::evdev::DeviceNode>>,
    led_profile: &Option<narf_hid::keyboard::LedOutputProfile>,
    kbd_led_sent: &mut u16,
    elan_node: &Option<Arc<narf_input::evdev::DeviceNode>>,
    elan_mute_led: &mut Option<crate::hid_elan::ElanMuteLed>,
) {
    if let Some(node) = kbd_node {
        sync_kbd_leds(driver, node, led_profile, kbd_led_sent).await;
    }
    if let (Some(node), Some(led)) = (elan_node, elan_mute_led.as_mut()) {
        sync_elan_mute_led(driver, node, led).await;
    }
}

/// Per-device pump future. Owns the driver. Loops forever — exits
/// only if the bus returns a fatal error.
///
/// Lifecycle teardown lives here, not in the inner pump: on any
/// exit the GPIO wake entry and the bound-path record are removed
/// so a later `bind_all()` re-run can re-bind the device fresh.
/// Every evdev node the inner pump registered — the RMI/Elan
/// vendor touchpad node included — is owned by `bound`, and
/// [`release_device`] unregisters them all and drops the device's
/// PM snapshot on every exit (issue #2821), as Linux
/// `i2c_hid_remove` destroys the HID device (and with it every
/// input device) and frees the driver data.
async fn pump_task(
    path: String,
    identity: I2cHidIdentity,
    driver: I2cHidDriver,
    wake: &'static GpioWake,
    gpio_line: Option<GpioIrqLine>,
    gpio_pin: Option<u16>,
    wakeup: crate::i2c_hid_pm::I2cHidWakeup,
) {
    // LED-change wakes (issue #2824, G42): the pump's wake is
    // signalled by the LED sink while the pump lives, and
    // removed when it exits, mirroring the GPIO pin-wake
    // bookkeeping below.
    register_led_pump_wake(wake);
    let client = identity.client.clone();
    // The PM snapshot is keyed by (bus, slave address); keep both
    // so the teardown can forget it after the driver is gone.
    let pm_bus = driver.bus().clone();
    let pm_addr = driver.addr();
    let mut bound = BoundNodes::new();
    pump_task_inner(
        path.clone(),
        identity,
        driver,
        wake,
        gpio_line.as_ref(),
        wakeup,
        &mut bound,
    )
    .await;
    release_device(&mut bound, &pm_bus, pm_addr);
    remove_led_pump_wake(wake);
    drop(gpio_line);
    if let Some(pin) = gpio_pin {
        remove_pin_wake(pin, wake);
    }
    // device_release_driver: the client stays, unbound.
    client.mark_unbound();
    BOUND_PATHS.lock().retain(|p| *p != path);
}

async fn pump_task_inner(
    path: String,
    identity: I2cHidIdentity,
    mut driver: I2cHidDriver,
    wake: &'static GpioWake,
    gpio_line: Option<&GpioIrqLine>,
    wakeup: crate::i2c_hid_pm::I2cHidWakeup,
    bound: &mut BoundNodes,
) {
    // Bounded bring-up (issue #771): descriptor + RESET with
    // retry/backoff + POWER_ON. A device that cannot RESET after
    // the bounded budget is wedged — the pump exits instead of
    // limping on with a half-initialised device, as the old code
    // did by swallowing the RESET failure.
    let hid_desc = match driver.bring_up(&RetryPolicy::default()).await {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pump: {}: bring-up failed ({:?}); pump exiting",
                path,
                e
            );
            return;
        }
    };

    let mut report_desc_blob = match driver.read_report_descriptor().await {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pump: {}: read_report_descriptor failed ({:?}); pump exiting",
                path,
                e
            );
            return;
        }
    };
    // `hid_add_device`: "we need to kill them here, or they will be bound to
    // the generic driver", then what other devices need changed in their
    // descriptors.
    let id = narf_hid::quirks::Id {
        bus: narf_hid::quirks::BUS_I2C,
        vendor: hid_desc.w_vendor_id,
        product: hid_desc.w_product_id,
    };
    let details = narf_hid::quirks::Details {
        version: hid_desc.w_version_id,
        protocol: None,
        name: &identity.client_name,
    };
    if narf_hid::quirks::ignored(id, &details) {
        return;
    }
    narf_hid::fixup::apply(id, None, &mut report_desc_blob);
    // Goodix GT7868Q report-descriptor fixup (Linux
    // `mt_report_fixup`, `hid-multitouch.c:3238-3303`): patch the
    // blob in hand before `narf_hid::parse` — the parsed
    // descriptor and the `hid_info` blob registered below both
    // carry the patched byte, as in Linux where the fixup runs
    // before `hid_parse_report`. Non-Goodix devices pass through
    // untouched.
    match crate::hid_goodix::fixup_report_descriptor(
        hid_desc.w_vendor_id,
        hid_desc.w_product_id,
        &mut report_desc_blob,
    ) {
        crate::hid_goodix::ReportDescriptorFixup::NotApplicable => {}
        crate::hid_goodix::ReportDescriptorFixup::SkippedUndersize => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pump: {}: GT7868Q fixup: report descriptor is only {} bytes, skipping",
                path,
                report_desc_blob.len()
            );
        }
        crate::hid_goodix::ReportDescriptorFixup::Patched => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pump: {}: GT7868Q report descriptor fixup is applied.",
                path
            );
        }
        crate::hid_goodix::ReportDescriptorFixup::UnexpectedByte(got) => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pump: {}: The byte is not expected for fixing the report descriptor. It's possible that the touchpad firmware is not suitable for applying the fix. got: {:x}",
                path,
                got
            );
        }
    }
    let parsed = match narf_hid::parse(&report_desc_blob) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pump: {}: HID descriptor parse failed ({:?}); pump exiting",
                path,
                e
            );
            return;
        }
    };
    // `i2c_hid_start`: size the transfer buffer for the longest report,
    // then `hid_add_device` — the device joins the HID registry with the
    // identity `__i2c_hid_core_probe` gives it. The transport drives its
    // own driver over the same bus and descriptor.
    driver.set_bufsize(crate::i2c_hid_transport::bufsize_for(&parsed));
    let hid = HidRegistration(narf_input::hid_device::register(
        crate::i2c_hid_transport::hid_info(
            &identity.client_name,
            &identity.client_path,
            &hid_desc,
            report_desc_blob.clone(),
        ),
        narf_lib::sync::shared_arc(crate::i2c_hid_transport::I2cHidTransport::new({
            let mut raw = I2cHidDriver::from_descriptor(
                driver.bus().clone(),
                driver.addr(),
                driver.hid_desc_register(),
                hid_desc,
            );
            raw.set_bufsize(driver.bufsize());
            // The pump's `bring_up` above already started this
            // device; the transport handle mirrors that so hidraw
            // I/O passes the STARTED gate (issue #2814).
            raw.mark_started();
            raw
        })),
    ));
    let ptp = narf_hid::ptp::detect(&parsed);
    let touchscreen = narf_hid::touchscreen::detect(&parsed);
    let pen = narf_hid::pen::detect(&parsed);
    // HID device group (issue #2822): Linux `hid_scan_report`
    // (`drivers/hid/hid-core.c:934-998`) derives the group from
    // the report descriptor's usages plus the descriptor VID:PID
    // before driver matching. The pump routes on it below — RMI
    // sessions and the hid-multitouch attach are group-gated —
    // and never on the ACPI `_HID` string.
    let hid_group = narf_hid::scan_group(&parsed, hid_desc.w_vendor_id, hid_desc.w_product_id);
    // Sensor collections (HID Usage Page 0x20). A generic I2C-HID
    // sensor hub's collections were previously never probed at all
    // (issue #773): enumerate them here, register each with the
    // publication layer, and let the report loop route their
    // reports through `route_sensor_report`.
    let sensor_device_key = NEXT_SENSOR_DEVICE_KEY.fetch_add(1, Ordering::Relaxed);
    let sensor_routes: Vec<SensorRoute> = crate::hid_sensor::enumerate_sensors(&parsed)
        .into_iter()
        .map(|profile| {
            crate::hid_sensor_pub::register_sensor(
                crate::hid_sensor_pub::SensorSource::I2cHid,
                sensor_device_key,
                profile.kind,
            );
            let unit_exp = profile.fields.first().map(|f| f.unit_exp).unwrap_or(0);
            SensorRoute { profile, unit_exp }
        })
        .collect();
    if !sensor_routes.is_empty() {
        let _ = writeln!(
            narf_console::Writer,
            "  i2c-hid-pump: {}: {} sensor collection(s) published via hid_sensor_pub",
            path,
            sensor_routes.len()
        );
    }
    // Keyboard + Fn/media collections. A laptop's built-in keyboard
    // attaches over this same i2c-HID transport; a 2-in-1 device may
    // present BOTH a keyboard and a touch collection on one PNP0C50
    // node, so detection is additive and independent of the touch
    // routing above.
    let keyboard = narf_hid::keyboard::detect(&parsed);
    let consumer = narf_hid::keyboard::detect_consumer(&parsed);
    let _ = writeln!(
        narf_console::Writer,
        "  i2c-hid-pump: {}: descriptor parsed, fields={}, group={:?}, ptp={}, touchscreen={}, pen={}, keyboard={}, consumer={}",
        path,
        parsed.fields.len(),
        hid_group,
        ptp.is_some(),
        touchscreen.is_some(),
        pen.is_some(),
        keyboard.is_some(),
        consumer.is_some(),
    );

    // Vendor touchpad transports (issue #765). A Synaptics RMI4
    // or Elan device in vendor format presents no PTP collection,
    // so the generic branches below would never fire for it —
    // without this step the pad binds as a silent generic device.
    // Detection keys off the explicit VID:PID table, plus — for
    // RMI only — the HID-group route: an unlisted Synaptics VID
    // whose report descriptor carries the `HID_GROUP_RMI`
    // signals (issue #2813, Linux `hid-rmi.c:1447`). The three
    // RMI reports are validated (`validate_rmi_reports`)
    // BEFORE the session is built (issue #2791), so no mode-set
    // traffic reaches an unvalidated device. A failed RMI vendor
    // probe falls back to the generic routing instead of
    // dropping the device. A failed Elan probe does NOT fall
    // back (issue #2846): Linux `hid-elan.c` fails the probe
    // (`goto err` → `hid_hw_stop`), so the pump exits below and
    // the device stays unbound instead of binding as a generic
    // device, possibly in mouse-emulation mode.
    //
    // Goodix GT7868Q is a Win8 PTP device, so it needs no vendor
    // session here — it rides the generic PTP branch below. The
    // classification is recorded so the boot log shows the NSMU
    // class the multitouch path binds it to; the descriptor
    // fixup already ran on the same VID:PID above.
    if let Some(class) = crate::hid_goodix::classify_device(
        &identity.acpi_hid,
        hid_desc.w_vendor_id,
        hid_desc.w_product_id,
    ) {
        let _ = writeln!(
            narf_console::Writer,
            "  i2c-hid-pump: {}: Goodix GT7868Q detected (multitouch class {:?})",
            path,
            class
        );
    }
    let mut rmi_session: Option<crate::hid_rmi::HidRmiSession<'_>> = None;
    let mut rmi_probe: Option<crate::rmi4_core::Rmi4DeviceProbe> = None;
    let mut rmi_node: Option<Arc<narf_input::evdev::DeviceNode>> = None;
    let mut rmi_state = crate::rmi4_core::Rmi4PumpState::new();
    // HID-layer physical buttons of a `HAS_PHYS_BUTTONS` RMI
    // device (issue #2781): `Some` only when the quirk is set and
    // the descriptor declares Mouse / Pointer buttons.
    let mut rmi_phys_buttons: Option<crate::hid_rmi::PhysButtonMap> = None;
    let mut elan_params: Option<crate::hid_elan::ElanDeviceParams> = None;
    let mut elan_node: Option<Arc<narf_input::evdev::DeviceNode>> = None;
    let mut elan_mute_led: Option<crate::hid_elan::ElanMuteLed> = None;
    let mut elan_state = crate::rmi4_core::Rmi4PumpState::new();
    // USB-format Elan report dispatch (issue #2851): the 0x82
    // first-finger stash for 8-byte 0x81/0x82/0x83 reports
    // arriving on i2c. The dispatch itself is shared
    // (`hid_elan::ElanUsbReportDispatch`); only the stash lives
    // here because the pump loop owns the report stream.
    let mut elan_usb_dispatch = crate::hid_elan::ElanUsbReportDispatch::new();
    let standard_multitouch = ptp.is_some() || touchscreen.is_some();
    // RMI binding is group-gated inside `classify_device`
    // (issue #2822): only a descriptor scanning to group RMI
    // takes this branch. The old `!standard_multitouch` filter
    // is subsumed by the group — a Synaptics Win8 PTP device
    // scans to MultitouchWin8, not RMI — and is dropped here so
    // the group is the single authority for RMI routing.
    // The group route (issue #2813) is the fallback for an
    // unlisted Synaptics VID: `classify_device` is table-only
    // once the group says RMI, so a descriptor carrying the
    // `HID_GROUP_RMI` signals still binds via `classify_group`.
    let rmi_match = crate::hid_rmi::classify_device(
        &identity.acpi_hid,
        hid_desc.w_vendor_id,
        hid_desc.w_product_id,
        hid_group,
    )
    .or_else(|| crate::hid_rmi::classify_group(hid_desc.w_vendor_id, &parsed));
    if let Some(quirks) = rmi_match {
        // Report validation BEFORE the session exists (issue
        // #2791; Linux `rmi_probe` validates the 0x0F/0x0C/0x09
        // reports + sizes before `rmi_input_configured` sets
        // ATTN mode). A failure falls back to generic HID —
        // exactly Linux's `goto start` — and no RMI traffic
        // is sent to the device.
        match crate::hid_rmi::validate_rmi_reports(&parsed) {
            Ok(rmi_sizes) => {
                let mut session = crate::hid_rmi::HidRmiSession::new(&driver, rmi_sizes, quirks);
                match session.probe().await {
                    Ok(probe) => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "  i2c-hid-pump: {}: RMI4-over-HID bound (manufacturer={}, f11={}, f12={}, f30={}, max={}x{}, slots={}, out={}B in={}B)",
                            path,
                            probe.product.manufacturer_id,
                            probe.f11.is_some(),
                            probe.f12.is_some(),
                            probe.f30.is_some(),
                            probe.sensor_axis_maxima().0,
                            probe.sensor_axis_maxima().1,
                            probe.sensor_slots(),
                            rmi_sizes.output_report_size,
                            rmi_sizes.input_report_size,
                        );
                        let mut caps = crate::i2c_hid_touch::build_rmi_caps(
                            &probe,
                            &identity.caps("Touchpad", &hid_desc),
                        );
                        // HAS_PHYS_BUTTONS (issue #2781): the probe
                        // left F$30 disabled; the buttons are the
                        // descriptor's Mouse / Pointer usages, on
                        // this same node (Linux hid-input reports
                        // them into the RMI input device).
                        rmi_phys_buttons =
                            crate::hid_rmi::PhysButtonMap::for_quirks(quirks, &parsed);
                        if let Some(phys) = &rmi_phys_buttons {
                            crate::i2c_hid_touch::add_rmi_phys_button_caps(&mut caps, phys);
                        }
                        // Owned by `bound` (issue #2821) so every
                        // pump exit unregisters it with the rest.
                        let node = bound.register(caps);
                        // Size the pump's slot table to the advertised
                        // object/finger count (issue #2787): the old
                        // fixed 10-slot table silently dropped contacts
                        // past the 10th on >10-object parts.
                        rmi_state =
                            crate::rmi4_core::Rmi4PumpState::new_with_slots(probe.sensor_slots());
                        rmi_node = Some(node);
                        rmi_probe = Some(probe);
                        rmi_session = Some(session);
                    }
                    Err(e) => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "  i2c-hid-pump: {}: RMI4 probe failed ({:?}); falling back to generic HID",
                            path,
                            e
                        );
                    }
                }
            }
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  i2c-hid-pump: {}: RMI report validation failed ({:?}); falling back to generic HID",
                    path,
                    e
                );
            }
        }
    } else if let Some(elan_match) = crate::hid_elan::classify_device(
        &identity.acpi_hid,
        crate::hid_elan::ElanBus::I2cHid,
        hid_desc.w_vendor_id,
        hid_desc.w_product_id,
    )
    .filter(|_| !standard_multitouch)
    {
        match elan_probe(&driver).await {
            Ok(params) => {
                // HAS_LED comes from the device-id row (Linux
                // `ELAN_HAS_LED` driver_data). Only the two USB HP
                // X2 rows carry it, and bus-qualified matching
                // (issue #2847) means those rows can never match
                // on i2c-HID — so an i2c-HID Elan never gets a
                // mute LED it may not have, matching Linux.
                let elan_has_led = elan_match
                    .quirks
                    .contains(crate::hid_elan::ElanQuirks::HAS_LED);
                let _ = writeln!(
                    narf_console::Writer,
                    "  i2c-hid-pump: {}: Elan vendor-format bound (max_x={}, max_y={}, mute_led={})",
                    path,
                    params.max_x,
                    params.max_y,
                    elan_has_led,
                );
                let caps = crate::i2c_hid_touch::build_elan_caps(
                    &params,
                    &identity.caps("Touchpad", &hid_desc),
                    elan_has_led,
                );
                // Owned by `bound` (issue #2821) so every pump
                // exit unregisters it with the rest.
                let node = bound.register(caps);
                if elan_has_led {
                    // Publishes /sys/class/leds/elan:red:mute/;
                    // brightness writes land on the node's LED_MUTE
                    // bit, which the pump syncs to hardware below.
                    bound.mute_led = Some(crate::hid_elan::register_mute_led(node.clone()));
                    // LED-change wake (issue #2824, G42): the
                    // class device's brightness write must reach
                    // the device even when no Elan report follows.
                    node.set_led_sink(led_sink_wake_pumps);
                }
                elan_mute_led = Some(crate::hid_elan::ElanMuteLed::new(elan_has_led));
                elan_node = Some(node);
                elan_params = Some(params);
            }
            Err(e) => {
                // Fail the probe, no generic fallback (issue
                // #2846, Linux `hid-elan.c` `elan_probe` `goto
                // err` → `hid_hw_stop`): the pump exits, which
                // drops the `HidRegistration` (unregistering the
                // HID device) and frees the bound path so a later
                // `bind_all()` re-run can re-bind fresh. Binding
                // as generic HID here would leave a live device
                // possibly in mouse-emulation mode after the
                // absolute-mode SET already landed.
                let _ = writeln!(
                    narf_console::Writer,
                    "  i2c-hid-pump: {}: Elan probe failed ({:?}); pump exiting, no generic fallback",
                    path,
                    e
                );
                return;
            }
        }
    }

    // Register an evdev device node for the keyboard (and, if present,
    // the consumer row) so EV_KEY events reach `/dev/input/event*`
    // consumers — the same path the i8042 PS/2 driver uses. Every
    // node is owned by `bound` (the RMI/Elan vendor node above
    // too): if the pump later gives up on a wedged device,
    // `bound.unregister_all()` removes them all (issue #771), and
    // the outer `pump_task` releases them on every other exit
    // (issue #2821).
    let kbd_node = if keyboard.is_some() || consumer.is_some() {
        let mut caps = crate::i2c_hid_keyboard::build_keyboard_caps();
        if consumer.is_some() {
            crate::i2c_hid_keyboard::add_consumer_caps(&mut caps);
        }
        let template = identity.caps("Keyboard", &hid_desc);
        caps.set_identity(&template.name, &template.phys, &template.uniq, template.id);
        let node = bound.register(caps);
        // LED-change wake (issue #2824, G42): a userspace EV_LED
        // write or the console's lock flags must reach the device even
        // when no keyboard report follows it.
        node.set_led_sink(led_sink_wake_pumps);
        if let Some(kp) = &keyboard {
            crate::i2c_hid_keyboard::log_boot_summary(
                &path,
                kp.keys.report_count,
                kp.modifiers.is_some(),
                consumer.is_some(),
            );
        }
        Some(node)
    } else {
        None
    };

    // Multitouch class for the touchpad shape: the Goodix table
    // row when the VID:PID matches, else generic Win8 (issue
    // #2803 — the evdev pump and the caps need the same quirks
    // the class driver binds).
    let ptp_class = ptp.as_ref().map(|_| {
        mt_class_for_ptp(
            &identity.acpi_hid,
            hid_desc.w_vendor_id,
            hid_desc.w_product_id,
        )
    });
    let ptp_quirks = ptp_class
        .map(|c| {
            crate::hid_multitouch::quirks_with_confidence(
                crate::hid_multitouch::lookup_class(c).quirks,
                c.is_win8_ptp(),
                ptp.as_ref()
                    .is_some_and(|p| p.contacts.iter().any(|ct| ct.confidence.is_some())),
            )
        })
        .unwrap_or(crate::hid_multitouch::MtQuirks::EMPTY);

    // MT feature get/set at probe (issue #2801): Linux `mt_probe`
    // (hid-multitouch.c:2116) fetches ContactMax / Button Type /
    // the Win8 blob (`mt_feature_mapping`) and then applies the
    // modes (`mt_set_modes`, NORMAL + ALL) before input
    // registration. One device-wide input mode: touchpad when a
    // Touch Pad application exists, else touchscreen
    // (`mt_allocate_application` sets TOUCHPAD; the probe default
    // is TOUCHSCREEN). The wire values feed `MtDevice::attach`
    // below and the PM snapshot, so suspend/resume re-apply the
    // same modes instead of only the PTP mode byte. The fetch
    // runs before evdev node registration so the PTP caps can
    // publish the Button Type props (issue #2804).
    let mt_probe = if ptp.is_some() || touchscreen.is_some() {
        let class = ptp
            .as_ref()
            .map(|_| {
                mt_class_for_ptp(
                    &identity.acpi_hid,
                    hid_desc.w_vendor_id,
                    hid_desc.w_product_id,
                )
            })
            .unwrap_or(crate::hid_multitouch::MtClass::Default);
        let input_mode = if ptp.is_some() {
            narf_hid::ptp::mode::MULTI_TOUCH
        } else {
            crate::hid_mt_features::mode::TOUCHSCREEN
        };
        let features = apply_mt_feature_modes(&driver, &parsed, &path, class, input_mode).await;
        Some((features, input_mode, class))
    } else {
        None
    };

    // Register evdev nodes for the digitizer collections so userspace
    // (libinput) enumerates a real touchpad / touchscreen / pen with
    // this device's identity — previously these collections reached
    // only the in-kernel global ring and no `/dev/input/event*` node
    // existed for them at all (issue #764).
    let ptp_node = ptp.as_ref().map(|profile| {
        let button_type = mt_probe
            .as_ref()
            .map(|(features, _, _)| features.button_type)
            .unwrap_or_default();
        let mut caps = crate::i2c_hid_touch::build_ptp_caps(
            profile,
            &identity.caps("Touchpad", &hid_desc),
            button_type,
        );
        // Hovering classes report `ABS_MT_DISTANCE` per slot
        // (Linux `mt_touch_input_mapping`).
        if ptp_quirks.contains(crate::hid_multitouch::MtQuirks::HOVERING) {
            crate::i2c_hid_touch::add_mt_distance_axis(&mut caps);
        }
        bound.register(caps)
    });
    let touch_node = touchscreen.as_ref().map(|profile| {
        let caps = crate::i2c_hid_touch::build_touchscreen_caps(
            profile,
            &identity.caps("Touchscreen", &hid_desc),
        );
        bound.register(caps)
    });
    let pen_node = pen.as_ref().map(|profile| {
        let caps = crate::i2c_hid_touch::build_pen_caps(profile, &identity.caps("Pen", &hid_desc));
        bound.register(caps)
    });

    // Record the device for system suspend/resume (#770): the PM
    // hooks rebuild a throwaway driver from this snapshot (bus +
    // descriptor + the parsed report descriptor and mode
    // arguments) because the pump owns its driver instance.
    crate::i2c_hid_pm::record_device(
        &driver,
        mt_probe.as_ref().map(|(_, input_mode, class)| {
            crate::i2c_hid_pm::MtModesSnapshot::from_probe(&parsed, *input_mode, *class)
        }),
        // Vendor mode for resume re-apply (issue #2818): set
        // only when the vendor probe actually bound.
        if rmi_session.is_some() {
            crate::i2c_hid_pm::VendorMode::RmiAttn
        } else if elan_params.is_some() {
            crate::i2c_hid_pm::VendorMode::ElanAbsolute
        } else {
            crate::i2c_hid_pm::VendorMode::None
        },
        wakeup,
    );

    // MT class driver attach (issue #2799): Linux `mt_probe`
    // (hid-multitouch.c:2116) binds the class driver at probe —
    // parse -> set modes -> input registration — and every report
    // then flows through `mt_report`. The mode-set above already
    // ran; attach here, one `MtDevice` per digitizer shape the
    // descriptor exposes, and register each so the report loop
    // below can route reports through `pump_ptp` / `pump_screen`.
    // Class: the Goodix table row when the VID:PID matches, else
    // the generic Win8 PTP class for touchpads and Default for
    // touchscreens. The wire feature values come from the probe
    // fetch above (issue #2801).
    //
    // Group gate (issue #2822): hid-multitouch binds only the
    // Multitouch / MultitouchWin8 groups in Linux
    // (`hid-multitouch.c` device table, matched on
    // `hdev->group`), so the attach runs only when the scanned
    // group routes to it. A digitizer profile on a Generic- or
    // SensorHub-group device keeps the transport's own pump
    // (which still decodes the profile) but gets no MT class
    // device — exactly as Linux leaves it to hid-generic.
    let mt_features_default = crate::hid_mt_features::MtFeatureValues::default();
    let mt_features = mt_probe
        .as_ref()
        .map(|(features, _, _)| features)
        .unwrap_or(&mt_features_default);
    if (ptp.is_some() || touchscreen.is_some()) && !hid_group.is_multitouch() {
        let _ = writeln!(
            narf_console::Writer,
            "  i2c-hid-pump: {}: descriptor group {:?} does not route to hid-multitouch; keeping transport pump",
            path,
            hid_group,
        );
    }
    let mt_pad = ptp_class
        .filter(|_| hid_group.is_multitouch())
        .and_then(|class| {
            attach_mt_device(
                &parsed,
                class,
                crate::hid_multitouch::MtShape::TouchPad,
                &path,
                mt_features,
            )
        });
    let mt_screen = touchscreen
        .as_ref()
        .filter(|_| hid_group.is_multitouch())
        .and_then(|_| {
            attach_mt_device(
                &parsed,
                crate::hid_multitouch::MtClass::Default,
                crate::hid_multitouch::MtShape::TouchScreen,
                &path,
                mt_features,
            )
        });

    if let Some(ts_profile) = &touchscreen {
        // One-line boot summary per the touchscreen Stage-0 spec.
        crate::i2c_hid_touch::log_boot_summary(&path, ts_profile);
    }

    if pen.is_some() {
        let _ = writeln!(
            narf_console::Writer,
            "  i2c-hid-pump: {}: pen/stylus digitizer detected",
            path
        );
    }

    let max_input = driver
        .descriptor()
        .map(|d| d.w_max_input_length as usize)
        .unwrap_or(64);
    let mut buf: Vec<u8> = alloc::vec![0; max_input];

    // Per-device delta tracking (PTP path emits PointerEvent based
    // on first contact movement).
    let mut last_x: Option<i32> = None;
    let mut last_y: Option<i32> = None;
    let mut last_button = 0u8;
    // Per-device PTP evdev slot tracker (the evdev node gets every
    // contact; the global-ring feed keeps first-contact
    // relative-pointer semantics for in-kernel consumers — that is
    // intentional, issue #2809: the cursor is a single pointer, and
    // the full contact set reaches the ring as slot-B TouchEvents
    // via the class driver, not through this feed). The bound
    // class's quirks drive the pump's validity, hover, slot
    // computation, `NOT_SEEN_MEANS_UP` sweep and sticky-finger
    // timer (issue #2803).
    let mut ptp_state = crate::i2c_hid_touch::PtpPumpState::new(
        ptp.as_ref().map(|p| p.contacts_max).unwrap_or(1),
        ptp_quirks,
    );
    // Per-device touchscreen slot tracker (touchscreen path emits
    // TouchEvent per contact with normalised coordinates).
    let mut touch_state = crate::i2c_hid_touch::TouchPumpState::new(
        crate::hid_multitouch::lookup_class(crate::hid_multitouch::MtClass::Default).quirks,
    );
    // Per-device pen/stylus state tracker.
    let mut pen_state = crate::i2c_hid_touch::PenPumpState::default();
    // Per-device keyboard + consumer report-diff trackers.
    let mut kbd_state = crate::i2c_hid_keyboard::KeyboardPumpState::new();
    let mut consumer_state = crate::i2c_hid_keyboard::ConsumerPumpState::new();
    // Keyboard LED Output profile (descriptor LED-page Output
    // field), resolved once; `kbd_led_sent` is the last LED bitmap
    // the device was successfully sent. The pump diffs the node's
    // core LED state against it after every keyboard/consumer
    // report — the same pattern as virtio-input's `sync_leds`.
    let led_profile = if keyboard.is_some() {
        narf_hid::keyboard::detect_led_output(&parsed)
    } else {
        None
    };
    let mut kbd_led_sent: u16 = 0;

    // Report-loop recovery state (issue #771). A wedged device
    // used to spin this loop forever on bus errors; now transient
    // errors back off, persistent ones escalate to RESET/re-bind,
    // and a device that cannot RESET gives up boundedly — the
    // pump unregisters its nodes and exits.
    let mut recovery = PumpRecovery::new(RetryPolicy::default());
    // Resume generation last observed by this pump (issue
    // #2805): when the PM resume hook bumps it, contacts held
    // at suspend are released below before the next report is
    // read, as Linux `mt_reset_resume` releases them.
    let mut seen_resume_generation = crate::i2c_hid_pm::resume_generation();
    // Set while recovering: the next read must be attempted
    // immediately, not gated on the GPIO wake flag — a wedged
    // device never raises INT.
    let mut recovery_pending = false;

    // Runtime phase (#4011 S4): registration is complete, so the
    // report loop runs nested in DRIVER_3 for its whole life.
    // Crossings out of the loop are by value: evdev events into
    // the preallocated node rings, sensor publication by value,
    // the hidraw tee copies the report, LED sync reads node LED
    // state and writes the device. The PM snapshot was recorded
    // in the FRAME bind phase above. On exit this scope drops
    // before `hid` (reverse declaration order), so HID
    // unregistration and the outer `release_device` teardown run
    // in FRAME; the in-loop `bound.unregister_all()` give-up
    // paths nest a FRAME crossing explicitly.
    let _runtime_scope =
        narf_scheduler::domain_scope::StackfulNestedScope::enter(narf_lib::id::DomainId::DRIVER_3);
    // What was lit when the node was registered.
    sync_leds_on_wake(
        &driver,
        &kbd_node,
        &led_profile,
        &mut kbd_led_sent,
        &elan_node,
        &mut elan_mute_led,
    )
    .await;
    loop {
        // A report that came in while a register was read goes first; its
        // interrupt has been served already.
        let aside = rmi_session
            .as_mut()
            .and_then(|session| session.take_aside());
        if let Some(line) = gpio_line.filter(|_| !recovery_pending && aside.is_none()) {
            if let Err(error) = line.controller.rearm_irq(line.pin) {
                let _ = writeln!(
                    narf_console::Writer,
                    "  i2c-hid-pump: {path}: GPIO rearm failed ({error:?}); exiting"
                );
                return;
            }
            // Arm before consuming/rechecking the IRQ flag. Pending parks
            // without a self-wake; a delivery before/during arm is durable.
            // While a sticky-finger timer is armed (a touch is held on a
            // `STICKY_FINGERS` class), do not park indefinitely: a device
            // that stops reporting a lifted contact would leave the
            // evdev slots stuck until the next IRQ, which may never
            // come. Poll the wake flag every `INPUT_POLL_INTERVAL_MS`
            // instead, so the expiry check below runs and releases
            // the stuck slots ~100 ms after the last frame (issue
            // #2803). Polling stops as soon as no slot is held, so
            // an idle device still parks on its IRQ.
            if ptp_state.sticky_armed() || touch_state.sticky_armed() {
                loop {
                    if wake.take_pending() {
                        break;
                    }
                    narf_time::sleep_ms(INPUT_POLL_INTERVAL_MS).await;
                    let now = narf_time::monotonic_ns();
                    if let Some(node) = &ptp_node {
                        ptp_state.expire_sticky(now, node);
                    }
                    touch_state.expire_sticky(now, touch_node.as_deref());
                    if !ptp_state.sticky_armed() && !touch_state.sticky_armed() {
                        break;
                    }
                }
            } else {
                wake.wait().await;
            }
        } else if recovery_pending || aside.is_some() {
            // Keep recovery's existing immediate retry after its backoff.
            narf_scheduler::yield_now().await;
        } else {
            // A missing IRQ must not turn empty report reads into a spin.
            narf_time::sleep_ms(INPUT_POLL_INTERVAL_MS).await;
        }
        if aside.is_none() {
            // The read that recovery asked for comes now. A report put aside
            // earlier is not it.
            recovery_pending = false;
        }

        // Sticky-finger expiry (issue #2803, Linux
        // `mt_expired_timeout`): a device that stops reporting a
        // lifted contact without a tip=0 frame leaves a stuck slot
        // in the evdev pumps — release every held contact once
        // `STICKY_FINGERS_TIMEOUT_MS` passes with no frame. The
        // class driver's own slots are released by its timer-wheel
        // timer (`MtDevice`); this covers the evdev slot tables,
        // which the wheel cannot reach.
        {
            let now = narf_time::monotonic_ns();
            if let Some(node) = &ptp_node {
                ptp_state.expire_sticky(now, node);
            }
            touch_state.expire_sticky(now, touch_node.as_deref());
        }

        // Contact release on resume (issue #2805, Linux
        // `mt_reset_resume` -> `mt_release_contacts`): the PM
        // hook cannot reach these pump-owned slot tables, so it
        // bumps a generation and the pump releases everything
        // it still holds — evdev PTP/touchscreen slots, the MT
        // class devices, and the RMI pump — before reading the
        // next report. A finger the firmware dropped across
        // suspend/reset must not stay down in userspace.
        {
            let generation = crate::i2c_hid_pm::resume_generation();
            if generation != seen_resume_generation {
                seen_resume_generation = generation;
                if let Some(node) = &ptp_node {
                    ptp_state.release_all(node);
                }
                touch_state.release_all(touch_node.as_deref());
                if let Some(mt) = &mt_pad {
                    mt.release_contacts();
                }
                if let Some(mt) = &mt_screen {
                    mt.release_contacts();
                }
                if let (Some(probe), Some(node)) = (&rmi_probe, &rmi_node) {
                    rmi_state.release_all(Some(node.as_ref()), probe.sensor_bounds());
                }
                last_x = None;
                last_y = None;
                last_button = 0;
            }
        }

        // Pump pause gate (issue #2817): while suspend has
        // quiesced the device, park instead of reading the
        // input register of a sleeping device; resume clears
        // the gate after power/mode restore.
        if crate::i2c_hid_pm::pump_suspended() {
            narf_time::sleep_ms(INPUT_POLL_INTERVAL_MS).await;
            continue;
        }
        // In-flight accounting + generation fence (issue
        // #2817): count this read so suspend's drain waits
        // for it, and stamp it so a completion that lands
        // after the suspend boundary is dropped as stale
        // rather than delivered against post-resume state.
        // The gate check above is not enough on its own: a
        // suspend landing between it and the read must see
        // this read in the drain count (`pump_read_begin`
        // re-checks the gate after counting).
        if !crate::i2c_hid_pm::pump_read_begin() {
            narf_time::sleep_ms(INPUT_POLL_INTERVAL_MS).await;
            continue;
        }
        let Some(pump_stamp) = crate::i2c_hid_pm::pump_stamp() else {
            crate::i2c_hid_pm::pump_read_end();
            narf_time::sleep_ms(INPUT_POLL_INTERVAL_MS).await;
            continue;
        };

        let read_result = match &aside {
            Some(report) => {
                let n = report.len().min(buf.len());
                buf[..n].copy_from_slice(&report[..n]);
                Ok(n)
            }
            None => driver.read_input_report(&mut buf).await,
        };
        crate::i2c_hid_pm::pump_read_end();
        if crate::i2c_hid_pm::pump_admit(pump_stamp)
            != crate::i2c_hid_pump_fence::CompletionAdmission::Deliver
        {
            // Stale/paused completion: the report predates
            // the suspend boundary; drop it (counted in the
            // fence) and let resume's generation release
            // held contacts before the next fresh report.
            continue;
        }
        let n = match read_result {
            Ok(n) => {
                recovery.on_report_ok();
                n
            }
            Err(I2cHidError::Bus(_)) => {
                match recovery.on_bus_error() {
                    RecoveryAction::Backoff(ms) => {
                        narf_time::sleep_ms(ms).await;
                        recovery_pending = true;
                        continue;
                    }
                    RecoveryAction::Reset => {
                        // NOTE: this is `bring_up` minus the descriptor
                        // re-read. `bring_up` takes `&mut self` only
                        // for `read_descriptor` (it writes
                        // `self.descriptor`); the vendor sessions
                        // (`rmi_session`, `elan_*`) borrow `driver`
                        // for the whole pump loop, so a `&mut` borrow
                        // cannot coexist here. The descriptor is
                        // static firmware data already read at bind
                        // time, so the Reset path performs bring_up's
                        // remaining steps — RESET with bounded retry
                        // + best-effort POWER_ON — through the `&self`
                        // methods.
                        match driver.reset_with_retry(&RetryPolicy::default()).await {
                            Ok(_) => {
                                // SET_POWER is best-effort (same as
                                // `bring_up`): some devices ignore it
                                // and still report.
                                if let Err(e) = driver.wakeup_after_reset().await {
                                    let _ = writeln!(
                                        narf_console::Writer,
                                        "  i2c-hid-pump: {}: RESET/re-bind SET_POWER(ON) failed ({:?}); continuing",
                                        path,
                                        e
                                    );
                                }
                                // A RESET drops the device mode
                                // (issue #2820): re-establish it
                                // here, not just on resume —
                                // RMI ATTN + function config (the
                                // F$01-reset recovery shape), Elan
                                // absolute mode, and the MT modes.
                                // Best-effort: the pump fallbacks
                                // (F$01 ATTN, mouse-report re-arm)
                                // recover a refusal.
                                if let (Some(session), Some(probe)) = (&mut rmi_session, &rmi_probe)
                                {
                                    session.invalidate_page_cache();
                                    let _ = session
                                        .set_mode(crate::hid_rmi::RMI_MODE_ATTN_REPORTS)
                                        .await;
                                    let _ = session.configure_functions(probe).await;
                                } else if elan_params.is_some() {
                                    let abs_body = crate::hid_elan::encode_absolute_mode_feature();
                                    let _ = driver
                                        .set_feature_report(
                                            crate::hid_elan::ELAN_FEATURE_REPORT,
                                            &abs_body[1..],
                                        )
                                        .await;
                                }
                                if let Some((_, input_mode, class)) = &mt_probe {
                                    let _ = apply_mt_feature_modes(
                                        &driver,
                                        &parsed,
                                        &path,
                                        *class,
                                        *input_mode,
                                    )
                                    .await;
                                }
                                let _ = writeln!(
                                    narf_console::Writer,
                                    "  i2c-hid-pump: {}: RESET/re-bind recovered the device",
                                    path
                                );
                                recovery.on_reset_ok();
                            }
                            Err(e) => {
                                let _ = writeln!(
                                    narf_console::Writer,
                                    "  i2c-hid-pump: {}: RESET/re-bind failed ({:?})",
                                    path,
                                    e
                                );
                                // Fall through to the next read: the
                                // state machine advances toward GiveUp
                                // on the next bus error.
                            }
                        }
                        recovery_pending = true;
                        continue;
                    }
                    RecoveryAction::GiveUp => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "  i2c-hid-pump: {}: recovery budget spent; unregistering device, pump exiting",
                            path
                        );
                        let _teardown = narf_scheduler::domain_scope::NestedDomainScope::enter(
                            narf_lib::id::DomainId::FRAME,
                        );
                        bound.unregister_all();
                        return;
                    }
                }
            }
            Err(I2cHidError::DeviceDead | I2cHidError::NotStarted) => {
                // The transport gave up (or was stopped) — a
                // defined failed state, not a transient error:
                // give up boundedly instead of spinning on the
                // `Err(_) => continue` arm below (issue #2814).
                let _ = writeln!(
                    narf_console::Writer,
                    "  i2c-hid-pump: {}: transport dead/stopped; unregistering device, pump exiting",
                    path
                );
                let _teardown = narf_scheduler::domain_scope::NestedDomainScope::enter(
                    narf_lib::id::DomainId::FRAME,
                );
                bound.unregister_all();
                return;
            }
            Err(I2cHidError::BufferTooSmall) => {
                // Resize once, retry next loop.
                buf.resize(buf.len().saturating_mul(2).min(4096), 0);
                continue;
            }
            Err(_) => continue,
        };
        if n == 0 {
            // LED-only wake (issue #2824, G42): the LED sink woke
            // the pump for a state change with no report behind
            // it — flush the pending LED output, then park again.
            sync_leds_on_wake(
                &driver,
                &kbd_node,
                &led_profile,
                &mut kbd_led_sent,
                &elan_node,
                &mut elan_mute_led,
            )
            .await;
            continue;
        }

        // Linux `i2c_hid_get_input` (`i2c-hid-core.c:579-581`): an
        // input report on a started device is a wakeup event —
        // except RMI, whose own `rmi_input_event`
        // (`hid-rmi.c:341-350`) reports only ATTN reports. The pump
        // loop only runs after bring-up marked the transport
        // started, so every report read here is a started-device
        // report; the RMI branches below drop non-ATTN reports
        // before they could count.
        let payload = &buf[..n];
        let is_rmi_attn =
            rmi_probe.is_some() && payload.first() == Some(&crate::hid_rmi::RMI_ATTN_REPORT_ID);
        if rmi_probe.is_none() || is_rmi_attn {
            crate::i2c_hid_pm::note_input_wakeup_event(&driver);
        }
        // Every report, unparsed, to raw HID users first
        // (`hid_input_report` → `hidraw_report_event`).
        hid.0.report_in(payload);
        // Route by report id when the descriptor uses them. Keyboard,
        // consumer, PTP, Touch Screen and pen are distinct top-level
        // collections with distinct report ids, so the branches are
        // mutually exclusive per report.
        //
        // Keyboard first: a laptop's built-in keyboard shares this
        // transport, and a 2-in-1 may present keyboard + touch on one
        // node — routing the keyboard report here doesn't disturb the
        // touch branches below.
        if let (Some(profile), Some(node)) = (&keyboard, &kbd_node) {
            if profile.input_report_id == 0 || payload.first() == Some(&profile.input_report_id) {
                if let Ok(decoded) = narf_hid::keyboard::decode_input(profile, payload) {
                    // Not gated: the console has it open.
                    crate::i2c_hid_keyboard::pump_report(node, &mut kbd_state, &decoded);
                    sync_kbd_leds(&driver, node, &led_profile, &mut kbd_led_sent).await;
                    continue;
                }
            }
        }
        if let (Some(profile), Some(node)) = (&consumer, &kbd_node) {
            if payload.first() == Some(&profile.input_report_id) {
                if let Ok(active) = narf_hid::keyboard::decode_consumer(profile, payload) {
                    // Not gated, as the keyboard row above.
                    crate::i2c_hid_keyboard::pump_consumer_report(
                        node,
                        &mut consumer_state,
                        &active,
                    );
                    sync_kbd_leds(&driver, node, &led_profile, &mut kbd_led_sent).await;
                    continue;
                }
            }
        }
        // Vendor transports: their report IDs never collide with
        // PTP / touchscreen / pen IDs on the same device, and a
        // vendor-format device must not fall through to the
        // generic PTP decoder (its bytes are not PTP reports).
        // A report the vendor path does not recognise falls
        // through to the generic branches below (combo devices).
        if let (Some(session), Some(probe), Some(node)) = (&mut rmi_session, &rmi_probe, &rmi_node)
        {
            if payload.first() == Some(&crate::hid_rmi::RMI_ATTN_REPORT_ID) {
                // Sanity-trim trailing 0xFF (issue #2792, Linux
                // `rmi_check_sanity`, `hid-rmi.c:379`) before
                // decoding: a sentinel-filled tail would
                // otherwise decode as extra finger objects.
                let len = crate::hid_rmi::sanitize_report_len(payload);
                if len >= 2 {
                    if let Some(attn) = crate::hid_rmi::AttnReport::decode(&payload[..len]) {
                        // Delivery gate (issue #2824, G39):
                        // `None` keeps the slot bookkeeping +
                        // global-ring stream advancing and skips
                        // only the evdev dispatch.
                        let evdev = evdev_open(node).then_some(node.as_ref());
                        pump_rmi_attn(session, probe, &attn, &mut rmi_state, evdev).await;
                    }
                }
                continue;
            }
            // A read-data report (0x0B) arriving at the pump loop
            // is unsolicited: register reads run to completion
            // inside `HidRmiSession::read_block` (which holds
            // `RMI_READ_REQUEST_PENDING` for their duration), so
            // no read is ever pending here. Linux drops it in
            // `rmi_read_data_event` (`hid-rmi.c:363`); falling
            // through to the PTP / touchscreen / pen branches
            // would feed register bytes to the wrong decoder.
            if payload.first() == Some(&crate::hid_rmi::RMI_READ_DATA_REPORT_ID) {
                continue;
            }
        }
        if let (Some(params), Some(node)) = (&elan_params, &elan_node) {
            // Elan report dispatch (issue #2851): Linux
            // `elan_raw_event` (`drivers/hid/hid-elan.c`, v7.4-rc5)
            // dispatches all four Elan report IDs on either bus —
            // 0x81/0x82/0x83 at 8 bytes via `elan_usb_report_input`
            // and 0x5D at 32 bytes via `elan_i2c_report_input` —
            // with no bus check. The 0x5D arm is the pre-existing
            // i2c path; the 8-byte arm feeds the shared USB-format
            // dispatch. A wrong-size USB-format report is not
            // consumed: Linux `raw_event` returns 0 for it, so it
            // falls through to the generic branches below.
            let is_usb_elan_id = matches!(
                payload.first().copied(),
                Some(crate::hid_elan::ELAN_SINGLE_FINGER)
                    | Some(crate::hid_elan::ELAN_MT_FIRST_FINGER)
                    | Some(crate::hid_elan::ELAN_MT_SECOND_FINGER)
            );
            let mut consumed = false;
            let decoded = if payload.first() == Some(&crate::hid_elan::ELAN_MT_I2C) {
                consumed = true;
                crate::hid_elan::ElanReport::decode_i2c(payload, params.max_y)
            } else if is_usb_elan_id && payload.len() == crate::hid_elan::ELAN_INPUT_REPORT_SIZE {
                consumed = true;
                elan_usb_dispatch.feed(payload, params.max_y)
            } else {
                None
            };
            if let Some(report) = decoded {
                let contacts: Vec<crate::rmi4_core::Rmi4Contact> = report
                    .fingers
                    .iter()
                    .map(|f| crate::rmi4_core::Rmi4Contact {
                        present: f.present,
                        x: f.x as i32,
                        y: f.y as i32,
                        pressure: f.pressure as i32,
                        touch_major: Some(f.w_x.max(f.w_y) as i32),
                        touch_minor: None,
                        tool_type: None,
                    })
                    .collect();
                // Delivery gate (issue #2824, G39):
                // `None` keeps the slot bookkeeping +
                // global-ring stream advancing and skips
                // only the evdev dispatch.
                let evdev = evdev_open(node).then_some(node.as_ref());
                elan_state.pump_contacts(
                    evdev,
                    &contacts,
                    Some((report.btn_left, false, false)),
                    crate::rmi4_core::Rmi4PumpBounds {
                        x_min: 0,
                        x_max: params.max_x as i32,
                        y_min: 0,
                        y_max: params.max_y as i32,
                    },
                );
                // Mute LED follows the node's LED_MUTE bit
                // (issue #1684); a change since the last send
                // issues the 0xBC feature report, a failure
                // retries on the next Elan report.
                if let Some(mute) = elan_mute_led.as_mut() {
                    sync_elan_mute_led(&driver, node, mute).await;
                }
            }
            if consumed {
                continue;
            }
        }
        if let Some(profile) = &ptp {
            if payload.first() == Some(&profile.input_report_id) {
                if let Ok(decoded) = narf_hid::ptp::decode_input(profile, payload) {
                    // MT class driver (issue #2799): the decoded
                    // report flows through `mt_report` — slot-B
                    // `TouchEvent`s on the global ring, with the
                    // class slot table + NSMU sweep. The relative
                    // pointer feed and the evdev frame below stay:
                    // the class driver emits neither relative
                    // motion nor evdev events.
                    if let Some(mt) = &mt_pad {
                        mt.pump_ptp(&decoded);
                    }
                    push_ptp_pointer(&decoded, &mut last_x, &mut last_y, &mut last_button);
                    // Delivery gate (issue #2824, G39): the
                    // frame accumulator freezes while the node
                    // is closed — the class driver + relative
                    // pointer feed above stay live, so the
                    // cursor keeps moving.
                    if let Some(node) = &ptp_node {
                        if evdev_open(node) {
                            crate::i2c_hid_touch::pump_ptp_report_to_evdev(
                                profile,
                                &mut ptp_state,
                                node,
                                &decoded,
                            );
                        }
                    }
                }
                continue;
            }
        }
        if let Some(ts_profile) = &touchscreen {
            // Touchscreen descriptors with Report ID prefix every
            // wire report with one byte; descriptors without IDs
            // deliver bytes directly. `decode_input` accepts both.
            if ts_profile.input_report_id == 0
                || payload.first() == Some(&ts_profile.input_report_id)
            {
                if let Ok(decoded) = narf_hid::touchscreen::decode_input(ts_profile, payload) {
                    // Delivery gate (issue #2824, G39): the
                    // node reaches the pumps only while a
                    // reader has it open; `None` keeps the slot
                    // bookkeeping + global-ring stream advancing
                    // and skips only the evdev dispatch.
                    let evdev = touch_node.as_deref().filter(|n| evdev_open(n));
                    match &mt_screen {
                        // MT class driver (issue #2799): it owns
                        // the global-ring `TouchEvent` stream now,
                        // so the live pump keeps only the evdev
                        // frame — calling the combined pump too
                        // would double-deliver every contact.
                        Some(mt) => {
                            mt.pump_screen(&decoded);
                            crate::i2c_hid_touch::pump_touchscreen_frame_to_evdev(
                                ts_profile,
                                &mut touch_state,
                                &decoded,
                                evdev,
                            );
                        }
                        // No class device (attach failed): the
                        // combined pump preserves the old
                        // behaviour exactly.
                        None => {
                            crate::i2c_hid_touch::pump_report_to_evdev(
                                ts_profile,
                                &mut touch_state,
                                &decoded,
                                evdev,
                            );
                        }
                    }
                }
                continue;
            }
        }
        if let Some(pen_profile) = &pen {
            // Pen report IDs are always non-zero for spec-compliant
            // devices; the decode rejects mismatched IDs for us.
            if payload.first() == Some(&pen_profile.input_report_id) {
                if let Ok(decoded) = narf_hid::pen::decode_input(pen_profile, payload) {
                    // Delivery gate (issue #2824, G39): `None`
                    // keeps the global-ring stream advancing and
                    // skips only the evdev dispatch.
                    crate::i2c_hid_touch::pump_pen_report_to_evdev(
                        &mut pen_state,
                        &decoded,
                        pen_node.as_deref().filter(|n| evdev_open(n)),
                    );
                }
            }
        }
        // Physical buttons of a `HAS_PHYS_BUTTONS` RMI device
        // (issue #2781, Linux `rmi_event`, `hid-rmi.c:419`): the
        // Mouse / Pointer report's Button usages go to the RMI
        // node — the device's only button source, F$30 being
        // disabled — instead of re-arming ATTN mode. Linux
        // schedules the ATTN-mode reset only when the report
        // carries something other than buttons and a zero X / Y
        // (`needs_reset`); that reset re-sets the mode, configures
        // every function again and keeps the tracked contacts, as Linux's `rmi_reset_attn_mode`
        // does, so a click never drops a finger that is still
        // down. Same precedence as the re-arm below: a report a
        // generic profile claimed already routed there.
        if let (Some(session), Some(probe), Some(node), Some(phys)) =
            (&mut rmi_session, &rmi_probe, &rmi_node, &rmi_phys_buttons)
        {
            if let Some(rep) = phys.decode(payload) {
                // Delivery gate (issue #2824, G39): the button
                // state still advances while the node is closed.
                let evdev = evdev_open(node).then_some(node.as_ref());
                if probe.f11_report_rel() {
                    rmi_state.pump_rel(evdev, &[], Some(rep.buttons.0));
                } else {
                    rmi_state.pump_contacts(evdev, &[], Some(rep.buttons), probe.sensor_bounds());
                }
                if rep.needs_reset {
                    session.invalidate_page_cache();
                    if session
                        .set_mode(crate::hid_rmi::RMI_MODE_ATTN_REPORTS)
                        .await
                        .is_ok()
                    {
                        let _ = session.configure_functions(probe).await;
                    }
                }
                continue;
            }
        }
        // Mouse-emulation fallback re-arm (issue #2792, Linux
        // `rmi_event`, `hid-rmi.c:419`): a device that fell out
        // of RMI mode sends report 0x01; re-enter ATTN mode.
        // Placed after the PTP / touchscreen / pen branches so
        // a 0x01 claimed by a real generic profile still routes
        // there first — this only catches otherwise-unrouted
        // 0x01 reports on an RMI-bound device (a session only
        // exists once the RMI probe succeeded, so `rmi_probe`
        // and `rmi_node` are `Some` here too). The mode switch
        // invalidates the host's picture of touch state — the
        // device stopped sending ATTN — so live contacts are
        // released, mirroring the F$01-reset recovery above. The
        // functions are configured again too (Linux
        // `rmi_reset_attn_mode` runs the reset handler after the
        // mode set).
        if let (Some(session), Some(probe), Some(node)) = (&mut rmi_session, &rmi_probe, &rmi_node)
        {
            if payload.first() == Some(&crate::hid_rmi::RMI_MOUSE_REPORT_ID) {
                session.invalidate_page_cache();
                if session
                    .set_mode(crate::hid_rmi::RMI_MODE_ATTN_REPORTS)
                    .await
                    .is_ok()
                {
                    let _ = session.configure_functions(probe).await;
                }
                // Delivery gate (issue #2824, G39): the release
                // still forgets the slots; only the evdev
                // dispatch is skipped while the node is closed.
                let evdev = evdev_open(node).then_some(node.as_ref());
                rmi_state.release_all(evdev, probe.sensor_bounds());
                continue;
            }
        }
        // Sensor collections last: their report IDs are distinct
        // from every class above in a well-formed descriptor, and an
        // unrouted report simply falls off the end of the loop.
        if !sensor_routes.is_empty()
            && route_sensor_report(
                &sensor_routes,
                sensor_device_key,
                payload,
                narf_time::monotonic_ns(),
            )
        {
            continue;
        }
    }
}

/// Translate a PTP `DecodedReport` to a single `PointerEvent` and
/// push it to the global input ring. First active contact (or
/// contact 0 when no contact is active) drives the cursor — relative
/// motion derived from the previous position.
///
/// First-contact-only is intentional, not a gap (issue #2809): the
/// in-kernel cursor is a single pointer, and the full contact set
/// reaches every consumer through the MT streams — slot-B
/// `TouchEvent`s on the global ring (`MtDevice::pump_ptp`, called
/// just above this feed in the report loop) and the slot-protocol-B
/// frame on the evdev node (`pump_ptp_report_to_evdev`). Linux
/// `hid-multitouch` likewise emits no relative pointer feed at all;
/// the pointer is userspace's job (libinput from the MT frame).
fn push_ptp_pointer(
    decoded: &narf_hid::ptp::DecodedReport,
    last_x: &mut Option<i32>,
    last_y: &mut Option<i32>,
    last_button: &mut u8,
) {
    let active = decoded
        .contacts
        .iter()
        .take(decoded.contact_count as usize)
        .find(|c| c.tip_switch && c.in_range && c.confidence);
    let (dx, dy) = match active {
        Some(c) => {
            let dx = match *last_x {
                Some(prev) => c.x - prev,
                None => 0,
            };
            let dy = match *last_y {
                Some(prev) => c.y - prev,
                None => 0,
            };
            *last_x = Some(c.x);
            *last_y = Some(c.y);
            (dx, dy)
        }
        None => {
            *last_x = None;
            *last_y = None;
            (0, 0)
        }
    };
    let mut buttons = narf_input::PointerButtons::EMPTY;
    if decoded.button1 || decoded.button2 {
        buttons |= narf_input::PointerButtons::LEFT;
    }
    if decoded.button3 {
        buttons |= narf_input::PointerButtons::RIGHT;
    }
    // Emit on any motion or any button transition; suppress
    // zero-delta no-button-change frames so the ring doesn't fill
    // with idle hover noise.
    let button_changed = buttons.bits() != *last_button;
    *last_button = buttons.bits();
    if dx == 0 && dy == 0 && !button_changed {
        return;
    }
    let _ = narf_input::push_global(narf_input::InputEvent::Pointer(narf_input::PointerEvent {
        dx,
        dy,
        buttons,
    }));
}

/// Microsoft HID-over-I2C `_DSM` UUID, in the byte order ACPI
/// expects (mixed-endian Microsoft GUID): the first 4-byte group is
/// little-endian, the next two 2-byte groups are little-endian, and
/// the trailing 8 bytes are big-endian. Source UUID:
/// 3CDFF6F7-4267-4555-AD05-B30A3D8938DE — the UUID real-HW DSDTs
/// publish for HID-over-I2C (matches Linux
/// `drivers/hid/i2c-hid/i2c-hid-acpi.c::i2c_hid_acpi_dsm_uuid`,
/// referenced here post-relicense for the byte order only).
const HID_OVER_I2C_DSM_UUID: [u8; 16] = [
    0xF7, 0xF6, 0xDF, 0x3C, // 3CDFF6F7 (LE)
    0x67, 0x42, // 4267      (LE)
    0x55, 0x45, // 4555      (LE)
    0xAD, 0x05, // AD05      (BE)
    0xB3, 0x0A, 0x3D, 0x89, 0x38, 0xDE, // B30A3D8938DE (BE)
];

/// Function index for "return the HID descriptor register address",
/// per the Microsoft spec §3.1.1.
const HID_OVER_I2C_DSM_FUNC_DESC_REG: u64 = 1;

/// Try to evaluate `<path>._DSM(HID-over-I2C UUID, rev=1, func=1, ())`
/// to discover the device's HID descriptor register. Returns `None`
/// when `_DSM` is absent, when it returns a non-Integer value (the
/// AML idiom for "function not implemented"), or when the integer
/// doesn't fit in u16.
fn resolve_hid_desc_register(path: &str) -> Option<u16> {
    let r = narf_aml::eval::evaluate_dsm(
        path,
        HID_OVER_I2C_DSM_UUID,
        1,
        HID_OVER_I2C_DSM_FUNC_DESC_REG,
        narf_aml::Value::Package(narf_aml::shared_vec()),
    )
    .ok()?;
    let n = r.as_integer();
    if n == 0 || n > u16::MAX as u64 {
        return None;
    }
    Some(n as u16)
}

#[doc(hidden)]
pub fn __reset_for_test() {
    PIN_WAKES.lock().clear();
    BOUND_PATHS.lock().clear();
}

/// Probe-time MT feature get/set (issue #2801): fetch the wire
/// values, then apply the modes. Non-fatal throughout — a device
/// that will not answer `GET_FEATURE` still gets its mode byte
/// from the zeroed-body fallback inside `set_modes`, and a failed
/// SET is logged while the bind continues (the device stays in
/// its firmware-default mode, usually legacy mouse-emulation).
/// Returns the fetched values for `MtDevice::attach`.
pub async fn apply_mt_feature_modes(
    driver: &I2cHidDriver,
    parsed: &narf_hid::descriptor::ReportDescriptor,
    path: &str,
    class: crate::hid_multitouch::MtClass,
    input_mode: u8,
) -> crate::hid_mt_features::MtFeatureValues {
    use crate::hid_mt_features::{feature_mapping, set_modes, LatencyMode, MtModeArgs, ReportMode};
    use crate::hid_multitouch::{lookup_class, MtQuirks};
    let entry = lookup_class(class);
    let features = feature_mapping(parsed, driver).await;
    let args = MtModeArgs {
        input_mode,
        class_max: if entry.max_contacts > 0 {
            Some(entry.max_contacts)
        } else {
            None
        },
        force_get_feature: entry.quirks.contains(MtQuirks::FORCE_GET_FEATURE),
        latency: LatencyMode::Normal,
        report_mode: ReportMode::ALL,
    };
    match set_modes(parsed, driver, &args).await {
        Ok(written) => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pump: {}: MT modes set (input_mode={:#04x}, max_contacts wire={:?}, button_type={:?}, win8_blob={}, reports={:?})",
                path,
                input_mode,
                features.wire_max_contacts,
                features.button_type,
                features.win8_blob_fetched,
                written,
            );
        }
        Err(_) => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pump: {}: MT mode-set failed; device may stay in its firmware-default mode",
                path,
            );
        }
    }
    features
}

// ── Vendor-transport probe + pump helpers (issue #765) ─────────────

/// Elan probe over the async I2C-HID driver: run the SET+GET
/// parameter cycle for max-X / max-Y / resolution first, then
/// switch the device into absolute multi-touch mode. Mirrors
/// `hid_elan::read_device_params` / `enable_absolute_mode`, which
/// are written against the sync `ElanHidIo` trait the async
/// driver cannot implement. The order is Linux's
/// (`drivers/hid/hid-elan.c`, v7.4-rc5): `elan_input_configured`
/// queries the parameters during `hid_hw_start`, and only after
/// that does `elan_probe` enable absolute mode via
/// `elan_start_multitouch` — so a param-query failure returns
/// before the mode switch ever lands. A failure here means the
/// device does not answer the vendor protocol; the caller fails
/// the probe (Linux `elan_probe` `goto err` → `hid_hw_stop`),
/// it does not fall back to generic HID (issue #2846).
pub(crate) async fn elan_probe(
    driver: &I2cHidDriver,
) -> Result<crate::hid_elan::ElanDeviceParams, I2cHidError> {
    use crate::hid_elan::{
        convert_resolution, encode_absolute_mode_feature, encode_param_query, param,
        ElanDeviceParams, ELAN_FEATURE_REPORT, ELAN_FEATURE_SIZE,
    };
    let max_x = elan_read_one_param(driver, param::MAX_X).await?;
    let max_y = elan_read_one_param(driver, param::MAX_Y).await?;
    let set = encode_param_query(param::RES);
    driver
        .set_feature_report(ELAN_FEATURE_REPORT, &set[1..])
        .await?;
    let resp = driver.get_feature_report(ELAN_FEATURE_REPORT).await?;
    if resp.len() < ELAN_FEATURE_SIZE {
        return Err(I2cHidError::ShortReport);
    }
    let res_x = convert_resolution(resp[3]);
    let res_y = convert_resolution(resp[4]);
    // Absolute mode last (Linux `elan_start_multitouch`, after
    // the parameters): a device that fails the queries above is
    // never switched out of mouse-emulation mode.
    let abs_body = encode_absolute_mode_feature();
    driver
        .set_feature_report(ELAN_FEATURE_REPORT, &abs_body[1..])
        .await?;
    Ok(ElanDeviceParams {
        max_x,
        max_y,
        res_x_dots_per_mm: res_x,
        res_y_dots_per_mm: res_y,
    })
}

/// One SET+GET parameter cycle (Linux `elan_get_device_param()`,
/// `hid-elan.c:79-107`). The GET response is the 5-byte feature
/// report with the value LE at bytes [4:3].
async fn elan_read_one_param(driver: &I2cHidDriver, param_code: u8) -> Result<u16, I2cHidError> {
    use crate::hid_elan::{decode_param_response_le16, encode_param_query, ELAN_FEATURE_REPORT};
    let set = encode_param_query(param_code);
    driver
        .set_feature_report(ELAN_FEATURE_REPORT, &set[1..])
        .await?;
    let resp = driver.get_feature_report(ELAN_FEATURE_REPORT).await?;
    decode_param_response_le16(&resp).ok_or(I2cHidError::ShortReport)
}

/// Route one RMI4 ATTN report through the F$11 / F$12 decoders
/// and the shared contact pump.
///
/// Packing contract: an ATTN report whose interrupt mask has
/// exactly one bit set — the 2D sensor's — carries only that
/// function's packed data, decoded in place from `attn.data`.
/// When several functions fired at once (touch + button, or a
/// status change alongside the touch), the packed layout depends
/// on PDT order, so the 2D data is read back from its data
/// register instead — correct regardless of packing. Buttons
/// always come from an F$30 register read when the F$30 source
/// bit is set, never from the packed tail.
/// `node` is `Some` while a reader has the evdev node open
/// and `None` while it is closed (issue #2824, G39): the
/// slot bookkeeping + global-ring stream advance either way,
/// and only the evdev dispatch is skipped — the pump loop
/// passes the gated node, never a live one, when closed.
/// Transport maintenance in this fn (F$01 status read, mode
/// re-set, control-byte rewrite) runs regardless of the gate.
pub(crate) async fn pump_rmi_attn(
    session: &mut crate::hid_rmi::HidRmiSession<'_>,
    probe: &crate::rmi4_core::Rmi4DeviceProbe,
    attn: &crate::hid_rmi::AttnReport<'_>,
    state: &mut crate::rmi4_core::Rmi4PumpState,
    node: Option<&narf_input::evdev::DeviceNode>,
) {
    use crate::rmi4_core::{
        decode_f12_data1, f12_packed_object_count, find_function, F01DeviceStatus, Rmi4Contact,
        F01_DEVICE_CONTROL, F11_2D_TOUCHPAD, F12_2D_TOUCHPAD_NEXT, F12_OBJECT_SIZE,
    };
    use narf_input::rmi4::{F11RelReport, TouchpadReport};

    // The ATTN report carries one interrupt-status byte; AND
    // it with the probe's host-side enabled mask before
    // dispatch, the way Linux `rmi_process_interrupt_requests`
    // ANDs the status registers with `fn_irq_bits`
    // (`rmi_driver.c:151-152`) — sources Linux disabled (an
    // F$11/F$12 rel source, F$54) must not dispatch here
    // either (issue #2786).
    let sources = attn.interrupt_sources as u32 & probe.enabled_irq_mask();

    // F$01-source ATTN: the device's own status changed — read
    // the device-status byte (issue #2774, Linux
    // `rmi_f01_attention`, `rmi_f01.c:1244`). On a reset, recover
    // the way Linux `rmi_hid_reset` (`hid-rmi.c:507`) does:
    // re-set ATTN mode + the core reset handler — here: drop the
    // stale page cache, re-set ATTN mode, release stale
    // contacts, and re-run the whole per-function config (issue
    // #2776). The pass ends here: any packed data in this ATTN
    // is pre-reset state. A failed status read falls through to
    // normal pumping — a wedged status byte must not wedge the
    // pump.
    let f01_mask = probe.source_mask_for(F01_DEVICE_CONTROL);
    if f01_mask != 0 && sources & f01_mask != 0 {
        if let Some(f01) = find_function(&probe.table, F01_DEVICE_CONTROL) {
            let mut status = [0u8; 1];
            if session
                .read_block(f01.data_addr(), &mut status)
                .await
                .is_ok()
            {
                let dev_status = F01DeviceStatus::decode(status[0]);
                if dev_status.reset_detected() {
                    session.invalidate_page_cache();
                    let _ = session
                        .set_mode(crate::hid_rmi::RMI_MODE_ATTN_REPORTS)
                        .await;
                    // Rel-only sensors track no contacts —
                    // release just the button (issue #2788).
                    if probe.f11_report_rel() {
                        state.release_rel(node);
                    } else {
                        state.release_all(node, probe.sensor_bounds());
                    }
                    // A failed config is ignored here, as the
                    // blind control-byte write was before: the
                    // pump must not wedge on it, and the next
                    // F$01-source ATTN retries the recovery.
                    let _ = session.configure_functions(probe).await;
                    return;
                }
            }
        }
    }

    let f12_mask = probe.source_mask_for(F12_2D_TOUCHPAD_NEXT);
    let f11_mask = probe.source_mask_for(F11_2D_TOUCHPAD);
    let read = read_rmi_buttons(session, probe, sources).await;
    let buttons = read.map(|(buttons, _)| buttons);
    if let Some((_, extra)) = read {
        state.set_extra_buttons(extra);
    }
    // Rel-only F$11 pump takes the left button alone (issue
    // #2788) — same projection as the SMBus pump.
    let btn_left = buttons.map(|(left, _, _)| left);

    // Axis alignment (issues #2789, #2780): the probe's
    // platform data carries Linux's `axis_align` — `flip_y`
    // set by the laptop default, the rest property-driven —
    // applied here, at contact construction, not in the shared
    // pump: the Elan caller shares that pump and its contacts
    // arrive already flipped from the Elan decoder.

    // F$12 (modern 2D sensor) takes precedence — a device never
    // exposes both F$11 and F$12 as its touch sensor.
    if f12_mask != 0 && sources & f12_mask != 0 {
        if let Some(f12) = &probe.f12 {
            let single_source = sources == f12_mask;
            // Bound the packed decode by the descriptor object
            // count (issue #2793): a HID ATTN carries Data 1
            // *and* trailing Data 5 bytes (Linux `rmi_f12.c:468-477`),
            // so counting objects from the payload length alone
            // decodes the Data 5 tail as phantom finger objects.
            // Data 1 starts at offset 0 in the HID ATTN — Linux's
            // offset loop skips every register except Data 1/Data 5
            // for HID, and Data 1 precedes Data 5 — so the clamp
            // alone skips Data 5 (Linux `rmi_f12_process_objects`,
            // `rmi_f12.c:205`: `min(num_subpackets, size / 8)`).
            // `probe.f12_max_objects()` is that descriptor count
            // (clamped to the pump's 10-slot table).
            let nobj = f12_packed_object_count(attn.data.len(), probe.f12_max_objects());
            let decoded = if single_source && nobj > 0 {
                decode_f12_data1(attn.data, nobj).ok()
            } else {
                // Multi-source ATTN: read Data 1 back from the
                // register — `probe.f12_max_objects()` objects,
                // decoded at probe time from the F$12 Data-1
                // descriptor (fallback 5). A failed read-back
                // is logged, not swallowed: Linux
                // `rmi_f12_attention` (`rmi_f12.c:256`) logs the
                // error and returns `IRQ_RETVAL(error)`.
                let nobj = probe.f12_max_objects();
                let mut buf = alloc::vec![0u8; nobj * F12_OBJECT_SIZE];
                match session.read_block(f12.data_addr(), &mut buf).await {
                    Ok(()) => decode_f12_data1(&buf, nobj).ok(),
                    Err(e) => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "  hid-rmi: multi-source F12 ATTN read-back failed ({:?}); frame dropped",
                            e
                        );
                        None
                    }
                }
            };
            if let Some(objs) = decoded {
                let contacts: Vec<Rmi4Contact> = objs
                    .iter()
                    .map(|o| {
                        let (x, y) = probe.align_contact(o.x as i32, o.y as i32);
                        Rmi4Contact {
                            present: o.present && o.tool_type().is_some(),
                            x,
                            y,
                            pressure: o.z as i32,
                            touch_major: Some(o.w_x.max(o.w_y) as i32),
                            touch_minor: None,
                            tool_type: o.tool_type(),
                        }
                    })
                    .collect();
                state.pump_contacts(node, &contacts, buttons, probe.sensor_bounds());
            }
        }
        return;
    }
    if f11_mask != 0 && sources & f11_mask != 0 {
        if let Some(f11) = &probe.f11 {
            let single_source = sources == f11_mask;
            let max_fingers = probe.f11_max_fingers();
            if probe.f11_report_rel() {
                // Rel-only F$11 sensor (issue #2788): the frame
                // is `ceil(n/4)` finger-state bytes + 2 bytes of
                // relative motion per finger — no absolute blocks
                // (`F11RelReport::rel_frame_size` with `has_abs`
                // false, Linux `f11_2d_construct_data`). The
                // single-source path parses the device-supplied
                // ATTN bytes as-is; the multi-source path reads
                // the rel frame back from the data register.
                let decoded = if single_source {
                    F11RelReport::parse(attn.data, max_fingers, false).ok()
                } else {
                    let mut buf =
                        alloc::vec![0u8; F11RelReport::rel_frame_size(max_fingers, false)];
                    match session.read_block(f11.data_base as u16, &mut buf).await {
                        Ok(()) => F11RelReport::parse(&buf, max_fingers, false).ok(),
                        Err(_) => None,
                    }
                };
                if let Some(rep) = decoded {
                    state.pump_rel(node, &rep.fingers, btn_left);
                }
                return;
            }
            // F$11 frame: `TouchpadReport::frame_size` —
            // `ceil(n/4)` finger-state bytes + 5 bytes per
            // finger; the finger count comes from the F$11
            // Query 1 register at probe time (fallback 5).
            // The old `1 + n * 5` read-back buffer was one
            // state byte short for every >= 5-finger part, so
            // the multi-source read-back never parsed (issue
            // #2773). The single-source path parses the
            // device-supplied ATTN bytes as-is; a short ATTN
            // now reports its complete fingers instead of
            // dropping the frame (`TouchpadReport::parse`).
            let decoded = if single_source {
                TouchpadReport::parse(attn.data, max_fingers).ok()
            } else {
                let mut buf = alloc::vec![0u8; TouchpadReport::frame_size(max_fingers)];
                match session.read_block(f11.data_addr(), &mut buf).await {
                    Ok(()) => TouchpadReport::parse(&buf, max_fingers).ok(),
                    Err(e) => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "  hid-rmi: multi-source F11 ATTN read-back failed ({:?}); frame dropped",
                            e
                        );
                        None
                    }
                }
            };
            if let Some(rep) = decoded {
                let contacts: Vec<Rmi4Contact> = rep
                    .fingers
                    .iter()
                    .map(|f| {
                        let (x, y) = probe.align_contact(f.x as i32, f.y as i32);
                        Rmi4Contact {
                            present: f.present,
                            x,
                            y,
                            pressure: f.z as i32,
                            touch_major: Some(f.w_x.max(f.w_y) as i32),
                            touch_minor: None,
                            tool_type: None,
                        }
                    })
                    .collect();
                state.pump_contacts(node, &contacts, buttons, probe.sensor_bounds());
            }
        }
        return;
    }
    // Buttons-only ATTN: no 2D source fired, but the F$30
    // state changed — pump it with no contacts rather than
    // dropping the button edges (SMBus pump parity).
    if buttons.is_some() {
        if probe.f11_report_rel() {
            state.pump_rel(node, &[], btn_left);
        } else {
            state.pump_contacts(node, &[], buttons, probe.sensor_bounds());
        }
    }
}

/// Read the F$30 button bitmap when the F$30 source bit fired in
/// this ATTN and map it through the probe-time per-GPIO key map
/// (issue #2782). Returns `Some((left, right, middle))` on a
/// successful read and `None` when the button state is unknown
/// this frame (no F$30 function, no F$30 source, or the register
/// read failed) — the pump then holds the previous button state
/// instead of synthesising a release. Lines the key map leaves
/// reserved (LED lines, non-button GPIOs) contribute nothing.
/// Always `None` when F$30 is disabled
/// ([`crate::rmi4_core::Rmi4DeviceProbe::f30_gpio_disabled`]).
async fn read_rmi_buttons(
    session: &mut crate::hid_rmi::HidRmiSession<'_>,
    probe: &crate::rmi4_core::Rmi4DeviceProbe,
    sources: u32,
) -> Option<((bool, bool, bool), [bool; 3])> {
    use crate::rmi4_core::{decode_f30_buttons, F30_GPIO_LED};
    // A disabled F$30 (`HAS_PHYS_BUTTONS`, issue #2781) is never
    // read: the buttons come from the HID layer, and a read here
    // would race them with a second BTN_LEFT source.
    if probe.f30_gpio_disabled {
        return None;
    }
    let f30 = probe.f30.as_ref()?;
    if sources & probe.source_mask_for(F30_GPIO_LED) == 0 {
        return None;
    }
    // F$30 data registers: one bit per GPIO, active-low. Read
    // enough bytes for the probe-time GPIO/LED line count
    // (capped at 32 lines / 4 bytes).
    let nbytes = (probe.f30_gpio_count.min(32) as usize).div_ceil(8).max(1);
    let mut buf = alloc::vec![0u8; nbytes];
    if session.read_block(f30.data_addr(), &mut buf).await.is_err() {
        return None;
    }
    match decode_f30_buttons(&buf, probe.f30_gpio_count) {
        Ok(bitmap) => Some((
            probe.f30_buttons.buttons(bitmap),
            probe.f30_buttons.extra_buttons(bitmap),
        )),
        Err(_) => None,
    }
}

/// Resolve the MT class Linux binds to a PTP touchpad on this
/// transport (issue #2799). A Goodix GT7868Q VID:PID hit returns
/// its table class (`Win8ForceMultiInputNsmu`); everything else
/// falls back to the generic Win8 PTP class — the Linux generic
/// fallback for unlisted Precision Touchpads. The full VID/PID
/// class table is a separate issue; this lane wires the attach,
/// it does not build the table.
pub fn mt_class_for_ptp(
    acpi_hid: &str,
    vendor: u16,
    product: u16,
) -> crate::hid_multitouch::MtClass {
    crate::hid_goodix::classify_device(acpi_hid, vendor, product)
        .unwrap_or(crate::hid_multitouch::MtClass::Win8)
}

/// Attach one MT class device for `shape` and register it (issue
/// #2799). Returns `None` (with a log line) when the descriptor
/// carries no profile for the shape — the transport keeps its own
/// pump for that shape, exactly as before the wiring. `features`
/// carries the probe-time `GET_FEATURE` values (issue #2801).
fn attach_mt_device(
    parsed: &narf_hid::descriptor::ReportDescriptor,
    class: crate::hid_multitouch::MtClass,
    shape: crate::hid_multitouch::MtShape,
    path: &str,
    features: &crate::hid_mt_features::MtFeatureValues,
) -> Option<Arc<crate::hid_multitouch::MtDevice>> {
    match crate::hid_multitouch::MtDevice::attach_shape(parsed, class, shape, features) {
        Some(dev) => {
            crate::hid_multitouch::register_device(dev.clone());
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pump: {}: multitouch {:?} bound (class {:?}, max_contacts={})",
                path,
                shape,
                class,
                dev.max_contacts,
            );
            Some(dev)
        }
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pump: {}: multitouch {:?} attach failed; keeping transport pump",
                path,
                shape,
            );
            None
        }
    }
}

#[doc(hidden)]
pub fn __push_ptp_pointer_for_test(
    decoded: &narf_hid::ptp::DecodedReport,
    last_x: &mut Option<i32>,
    last_y: &mut Option<i32>,
    last_button: &mut u8,
) {
    push_ptp_pointer(decoded, last_x, last_y, last_button);
}

// ── Tests ────────────────────────────────────────────────────────

pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    // Publication round trip for the I2C-HID sensor path (issue
    // #773), exercising exactly the pump's sequence — parse →
    // enumerate → register → route — minus the I2C read. The
    // descriptor is built from the HID Sensor Usages shapes (accel
    // collection, report ID 1, usages 0x0453..=0x0455; ALS
    // collection, report ID 2, usage 0x04D1) via the decode layer's
    // spec-shaped builder, concatenated as one two-collection hub
    // descriptor. No unit exponent is declared, so the rescale is
    // the exponent-0 case of the unit contract:
    //   accel milli-g = raw × 10^6 / 9807 (truncating)
    //     raw  10 → 1019, raw −20 → −2039, raw 30 → 3059
    //   ALS lux passes through whole.
    fn smoke_i2c_hid_sensor_publication_round_trip() -> TestResult {
        crate::hid_sensor_pub::__reset_for_test();
        narf_filesystem::sysfs::__reset_for_test();
        crate::hid_sensor::init_sensor_ring();
        crate::hid_sensor::__reset_sensor_ring_for_test();

        let mut desc = crate::hid_sensor::build_test_descriptor(
            0x0073, // ACCEL_3D
            &[0x0453, 0x0454, 0x0455],
            1,
            true,
        );
        desc.extend_from_slice(&crate::hid_sensor::build_test_descriptor(
            0x0041, // ALS
            &[0x04D1],
            2,
            false,
        ));
        let parsed = match narf_hid::parse(&desc) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("hub descriptor did not parse"),
        };
        // Mirror the pump: register every enumerated collection and
        // build the route table under one device key.
        let device_key = 4242;
        let routes: Vec<SensorRoute> = crate::hid_sensor::enumerate_sensors(&parsed)
            .into_iter()
            .map(|profile| {
                crate::hid_sensor_pub::register_sensor(
                    crate::hid_sensor_pub::SensorSource::I2cHid,
                    device_key,
                    profile.kind,
                );
                let unit_exp = profile.fields.first().map(|f| f.unit_exp).unwrap_or(0);
                SensorRoute { profile, unit_exp }
            })
            .collect();
        if routes.len() != 2 {
            return TestResult::Fail("hub descriptor did not yield two sensor routes");
        }
        let infos = crate::hid_sensor_pub::sensors();
        let find = |kind: crate::hid_sensor::HidSensorKind| {
            infos.iter().find(|i| i.kind == kind).map(|i| i.id)
        };
        let (Some(accel), Some(als)) = (
            find(crate::hid_sensor::HidSensorKind::Accelerometer3D),
            find(crate::hid_sensor::HidSensorKind::AmbientLight),
        ) else {
            return TestResult::Fail("routes were not registered");
        };
        let show = |id: crate::hid_sensor_pub::SensorId, attr: &str| {
            narf_filesystem::sysfs::class_register("iio")
                .get_child(&alloc::format!("iio:device{}", id.0))
                .and_then(|k| k.attr_show(attr))
        };

        // Accel report: [rid=1][x=10][y=−20][z=30] as i16 LE.
        let mut accel_report = alloc::vec![1u8];
        for v in [10i16, -20, 30] {
            accel_report.extend_from_slice(&v.to_le_bytes());
        }
        if !route_sensor_report(&routes, device_key, &accel_report, 99) {
            return TestResult::Fail("accel report not routed");
        }
        if crate::hid_sensor_pub::latest(accel)
            != Some(crate::hid_sensor::SensorEvent::Accel3d {
                x_milli_g: 1019,
                y_milli_g: -2039,
                z_milli_g: 3059,
                timestamp_ns: 99,
            })
        {
            return TestResult::Fail("accel reading wrong after route + rescale");
        }
        if show(accel, "in_accel_z_raw").as_deref() != Some("3059\n") {
            return TestResult::Fail("accel reading not on the sysfs surface");
        }
        // ALS report: [rid=2][250 u16 LE] → 250 lux, accel untouched.
        if !route_sensor_report(&routes, device_key, &[2, 250, 0], 100) {
            return TestResult::Fail("ALS report not routed");
        }
        if show(als, "in_illuminance_raw").as_deref() != Some("250\n") {
            return TestResult::Fail("ALS reading not on the sysfs surface");
        }
        if show(accel, "in_accel_z_raw").as_deref() != Some("3059\n") {
            return TestResult::Fail("ALS publish aliased onto the accel device");
        }
        // Unknown report ID: not consumed, nothing changes.
        if route_sensor_report(&routes, device_key, &[9, 1, 2, 3], 101) {
            return TestResult::Fail("unknown report ID was consumed as a sensor report");
        }
        // Truncated report for a known ID: dropped, not published.
        if route_sensor_report(&routes, device_key, &[1, 5], 102) {
            return TestResult::Fail("truncated report was consumed");
        }
        if show(accel, "in_accel_x_raw").as_deref() != Some("1019\n") {
            return TestResult::Fail("truncated report disturbed the published reading");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_i2c_hid_sensor_publication_round_trip);

    // ── Issue #771: pump recovery + unregister ───────────────────
    //
    // Fixtures built from the lifecycle semantics themselves: the
    // recovery state machine is driven through its full
    // error → backoff → RESET → give-up sequence with no bus at
    // all, and `BoundNodes` is proven to remove a device from the
    // router + sysfs (the hook chain into `unpublish_input_device`
    // is exercised end to end).

    fn smoke_pump_recovery_backoff_then_reset_then_give_up() -> TestResult {
        let policy = RetryPolicy {
            max_attempts: 3,
            base_backoff_ms: 100,
            max_backoff_ms: 30_000,
        };
        let mut r = PumpRecovery::new(policy);
        // One wedged epoch, driven to exhaustion: 3 backoffs
        // (100/200/400), RESET, 3 backoffs, RESET, 3 backoffs,
        // RESET, 3 backoffs, then GiveUp. Exactly 3 RESETs —
        // the pump never spins forever on a wedged device.
        let want = [
            RecoveryAction::Backoff(100),
            RecoveryAction::Backoff(200),
            RecoveryAction::Backoff(400),
            RecoveryAction::Reset,
            RecoveryAction::Backoff(100),
            RecoveryAction::Backoff(200),
            RecoveryAction::Backoff(400),
            RecoveryAction::Reset,
            RecoveryAction::Backoff(100),
            RecoveryAction::Backoff(200),
            RecoveryAction::Backoff(400),
            RecoveryAction::Reset,
            RecoveryAction::Backoff(100),
            RecoveryAction::Backoff(200),
            RecoveryAction::Backoff(400),
            RecoveryAction::GiveUp,
        ];
        for w in want.iter() {
            if r.on_bus_error() != *w {
                return TestResult::Fail("recovery action sequence wrong");
            }
        }
        // A successful report forgives transient errors: the
        // next error backs off from 100 again, not 800.
        let mut r2 = PumpRecovery::new(policy);
        let _ = r2.on_bus_error();
        let _ = r2.on_bus_error();
        r2.on_report_ok();
        if r2.on_bus_error() != RecoveryAction::Backoff(100) {
            return TestResult::Fail("successful report did not reset the error count");
        }
        // A successful RESET starts a fresh epoch: the next
        // error backs off from 100 and a full 3 RESETs are
        // available again.
        let mut r3 = PumpRecovery::new(policy);
        let _ = r3.on_bus_error();
        let _ = r3.on_bus_error();
        let _ = r3.on_bus_error();
        if r3.on_bus_error() != RecoveryAction::Reset {
            return TestResult::Fail("expected Reset after 3 consecutive errors");
        }
        r3.on_reset_ok();
        if r3.on_bus_error() != RecoveryAction::Backoff(100) {
            return TestResult::Fail("successful RESET did not start a fresh epoch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input",
        smoke_pump_recovery_backoff_then_reset_then_give_up
    );

    fn smoke_bound_nodes_unregister_removes_router_and_sysfs() -> TestResult {
        use narf_input::evdev::{DeviceCaps, InputId, ROUTER};
        crate::i2c_hid_bind::__reset_for_test();
        narf_filesystem::sysfs::__reset_for_test();
        narf_filesystem::sysfs::populate_input_class();

        let mut bound = BoundNodes::new();
        let mut caps = DeviceCaps::new();
        caps.set_identity(
            "test i2c-hid touchpad",
            "i2c-TEST/input0",
            "",
            InputId::new(narf_input::evdev::bus::I2C, 0x04F3, 0x3045, 0x0001),
        );
        caps.add_key(30);
        let node = bound.register(caps);
        if bound.ids().len() != 1 {
            return TestResult::Fail("bound node id was not recorded");
        }
        let id = bound.ids()[0];
        let n = id.0 - 1;
        let sysfs_input_present = || {
            narf_filesystem::sysfs::get_root()
                .get_child("devices")
                .and_then(|d| d.get_child("platform"))
                .and_then(|p| p.get_child("narf-input"))
                .and_then(|ni| ni.get_child(&alloc::format!("input{}", n)))
                .is_some()
        };
        if ROUTER.caps(id).is_none() || !node.is_alive() || !sysfs_input_present() {
            return TestResult::Fail("registered node missing from router or sysfs");
        }
        // The give-up path: unregister everything the device owns.
        bound.unregister_all();
        if !bound.ids().is_empty() {
            return TestResult::Fail("unregister_all did not drain the id list");
        }
        if ROUTER.caps(id).is_some()
            || ROUTER.device_ids().contains(&id)
            || node.is_alive()
            || sysfs_input_present()
        {
            return TestResult::Fail("unregistered node still visible in router or sysfs");
        }
        // Idempotent: a second call is a no-op, not a panic.
        bound.unregister_all();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input",
        smoke_bound_nodes_unregister_removes_router_and_sysfs
    );

    // ── Issue #2821: give-up releases vendor nodes + PM snapshot ──
    //
    // The RMI/Elan vendor touchpad node used to be registered
    // straight on the router with its id discarded, and the PM
    // snapshot had no removal path, so a pump that gave up left a
    // live touchpad node and a stale power/mode snapshot behind.
    // `release_device` is the pump's exit teardown: it must remove
    // every node `BoundNodes` owns and forget the PM snapshot.

    /// Bus that answers every transfer: the teardown never touches
    /// the wire, it only needs a bus name to key the PM snapshot.
    #[derive(Debug)]
    struct ReleaseTestBus;

    #[async_trait::async_trait]
    impl I2cBus for ReleaseTestBus {
        async fn transfer(
            &self,
            _addr: u8,
            _ops: &mut [narf_drivers_i2c::I2cOp<'_>],
        ) -> Result<(), narf_drivers_i2c::I2cError> {
            Ok(())
        }
        fn name(&self) -> &str {
            "i2c-hid-release-test"
        }
    }

    fn smoke_release_device_drops_vendor_node_and_pm_snapshot() -> TestResult {
        use narf_input::evdev::{DeviceCaps, InputId, ROUTER};
        crate::i2c_hid_bind::__reset_for_test();
        crate::i2c_hid_pm::__reset_for_test();
        narf_filesystem::sysfs::__reset_for_test();
        narf_filesystem::sysfs::populate_input_class();

        // The probe-time PM snapshot of a Synaptics RMI4-over-HID
        // touchpad, recorded the way the pump records it.
        let bus: Arc<dyn I2cBus> = Arc::new(ReleaseTestBus);
        let descriptor = crate::i2c_hid::HidDescriptor {
            w_hid_desc_length: crate::i2c_hid::HID_DESC_LENGTH as u16,
            bcd_version: 0x0100,
            w_report_desc_length: 100,
            w_report_desc_register: 0x0002,
            w_input_register: 0x0003,
            w_max_input_length: 32,
            w_output_register: 0x0004,
            w_max_output_length: 32,
            w_command_register: 0x0005,
            w_data_register: 0x0006,
            w_vendor_id: 0x06CB,
            w_product_id: 0x7E7E,
            w_version_id: 0x0001,
        };
        let driver =
            I2cHidDriver::from_descriptor(bus.clone(), 0x2c, DEFAULT_HID_DESC_REGISTER, descriptor);
        crate::i2c_hid_pm::record_device(
            &driver,
            None,
            crate::i2c_hid_pm::VendorMode::None,
            crate::i2c_hid_pm::I2cHidWakeup::default(),
        );
        if crate::i2c_hid_pm::__device_count_for_test() != 1 {
            return TestResult::Fail("PM snapshot was not recorded");
        }

        // The vendor touchpad node, registered through `BoundNodes`
        // exactly as the RMI/Elan branches of the pump now do.
        let mut bound = BoundNodes::new();
        let mut caps = DeviceCaps::new();
        caps.set_identity(
            "test RMI4 touchpad",
            "i2c-TEST/input0",
            "",
            InputId::new(narf_input::evdev::bus::I2C, 0x06CB, 0x7E7E, 0x0001),
        );
        caps.add_key(0x110); // BTN_LEFT
        let node = bound.register(caps);
        let Some(&id) = bound.ids().first() else {
            return TestResult::Fail("vendor node id was not recorded");
        };
        if ROUTER.caps(id).is_none() || !node.is_alive() {
            return TestResult::Fail("vendor node missing from the router");
        }

        // The give-up exit.
        release_device(&mut bound, &bus, 0x2c);
        if ROUTER.caps(id).is_some() || ROUTER.device_ids().contains(&id) || node.is_alive() {
            return TestResult::Fail("vendor node still registered after give-up");
        }
        if crate::i2c_hid_pm::__device_count_for_test() != 0 {
            return TestResult::Fail("stale PM snapshot survived give-up");
        }
        // Idempotent: a second release is a no-op.
        release_device(&mut bound, &bus, 0x2c);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input",
        smoke_release_device_drops_vendor_node_and_pm_snapshot
    );

    // ── Issue #2799: MT class driver attach ──────────────────────
    //
    // Fixtures for the probe-time wiring the pump does once the
    // descriptor is parsed and the PTP mode is set: class
    // resolution (Goodix table row vs generic Win8 fallback) and
    // the attach + register sequence itself, driven with the real
    // PTP blob and no bus.

    fn smoke_mt_class_for_ptp_goodix_and_generic() -> TestResult {
        use crate::hid_multitouch::MtClass;
        // Goodix GT7868Q rows bind the NSMU class.
        if mt_class_for_ptp("PNP0C50", 0x27c6, 0x01e8) != MtClass::Win8ForceMultiInputNsmu {
            return TestResult::Fail("27c6:01e8 must resolve to Win8ForceMultiInputNsmu");
        }
        if mt_class_for_ptp("PNP0C50", 0x27c6, 0x01e9) != MtClass::Win8ForceMultiInputNsmu {
            return TestResult::Fail("27c6:01e9 must resolve to Win8ForceMultiInputNsmu");
        }
        // 0d42 carries only the resume quirk — no table row, so it
        // falls back to the generic class, never the GT7868Q one.
        if mt_class_for_ptp("PNP0C50", 0x27c6, 0x0d42) != MtClass::Win8 {
            return TestResult::Fail("27c6:0d42 must fall back to Win8");
        }
        // Unlisted vendors / generic PTP hardware: Win8 fallback.
        if mt_class_for_ptp("PNP0C50", 0x04f3, 0x3045) != MtClass::Win8 {
            return TestResult::Fail("unlisted Elan VID:PID must fall back to Win8");
        }
        if mt_class_for_ptp("ELAN09BD", 0x04f3, 0x0000) != MtClass::Win8 {
            return TestResult::Fail("vendor _HID alone must not select a vendor class");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_mt_class_for_ptp_goodix_and_generic);

    fn smoke_i2c_hid_mt_attach_binds_goodix_class() -> TestResult {
        use crate::hid_multitouch::{
            __reset_registry_for_test, attached_device_count, MtClass, MtShape,
        };
        __reset_registry_for_test();
        // Mirror the pump's probe sequence minus the bus: parse →
        // detect → class → attach → register.
        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match narf_hid::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("PTP blob parse"),
        };
        if narf_hid::ptp::detect(&parsed).is_none() {
            return TestResult::Fail("PTP detect rejected the blob");
        }
        let class = mt_class_for_ptp("PNP0C50", 0x27c6, 0x01e8);
        if class != MtClass::Win8ForceMultiInputNsmu {
            return TestResult::Fail("Goodix class resolution wrong");
        }
        let dev = match attach_mt_device(
            &parsed,
            class,
            MtShape::TouchPad,
            "test-GDIX",
            &crate::hid_mt_features::MtFeatureValues::default(),
        ) {
            Some(d) => d,
            None => return TestResult::Fail("attach_mt_device rejected the PTP blob"),
        };
        if dev.class != MtClass::Win8ForceMultiInputNsmu || dev.shape != MtShape::TouchPad {
            return TestResult::Fail("attached device has wrong class/shape");
        }
        if attached_device_count() != 1 {
            return TestResult::Fail("attached device missing from registry");
        }
        __reset_registry_for_test();
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_i2c_hid_mt_attach_binds_goodix_class);

    // ── Issue #2824, G39: evdev delivery gate ─────────────────
    //
    // The gate predicate the pump loop keys on: a node reads open
    // exactly while a reader has it open, and closed again once
    // the last reader drops. The loop's branch wiring (skip the
    // evdev-only pumps while closed, pass `None` to the
    // `Option`-taking ones) is inspection-verified — no harness
    // runs the never-returning pump loop — but the predicate it
    // keys on is proven here against the real router.

    fn smoke_i2c_hid_evdev_delivery_gate_follows_readers() -> TestResult {
        use narf_input::evdev::{DeviceCaps, ROUTER};
        let (id, node) = ROUTER.register_device(DeviceCaps::new());
        if evdev_open(&node) {
            ROUTER.unregister_device(id);
            return TestResult::Fail("evdev node with no reader must read closed");
        }
        let reader = match ROUTER.open_reader(id) {
            Some(r) => r,
            None => {
                ROUTER.unregister_device(id);
                return TestResult::Fail("open_reader failed on a live node");
            }
        };
        if !evdev_open(&node) {
            return TestResult::Fail("evdev node with a reader must read open");
        }
        drop(reader);
        if evdev_open(&node) {
            ROUTER.unregister_device(id);
            return TestResult::Fail("evdev node must read closed after the last reader drops");
        }
        ROUTER.unregister_device(id);
        // `mice` counts as well: Linux starts the device for any handler.
        let mut caps = DeviceCaps::new();
        caps.add_key(narf_input::btn::BTN_LEFT);
        caps.add_rel(narf_input::evdev::rel::REL_X);
        caps.add_rel(narf_input::evdev::rel::REL_Y);
        let (id, node) = ROUTER.register_device(caps);
        let mice = narf_input::mousedev::MouseReader::open_mice();
        let while_open = evdev_open(&node);
        drop(mice);
        let after = evdev_open(&node);
        ROUTER.unregister_device(id);
        if !while_open || after {
            return TestResult::Fail("evdev node must be open while mice is");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_evdev_delivery_gate_follows_readers
    );

    // ── Issue #2824, G42: LED-change wake ─────────────────────
    //
    // The LED sink wakes a parked pump: register this pump's wake,
    // arm the wait, dispatch an `EV_LED` change on the node, and
    // the wait must complete. A repeat of the same value changes
    // nothing, so the sink must not fire twice. The wake is
    // leaked exactly like production (`Box::leak` in `bind_one`);
    // only the table entry is removed, mirroring `pump_task`.

    #[derive(Default)]
    struct LedWakeCount(core::sync::atomic::AtomicU32);

    impl alloc::task::Wake for LedWakeCount {
        fn wake(self: alloc::sync::Arc<Self>) {
            self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        fn wake_by_ref(self: &alloc::sync::Arc<Self>) {
            self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }

    fn smoke_i2c_hid_led_sink_wakes_pump() -> TestResult {
        use core::future::Future;
        use core::pin::Pin;
        use core::sync::atomic::Ordering;
        use core::task::{Context, Poll, Waker};
        use narf_input::evdev::{led, DeviceCaps, EvdevEvent, EventType, ROUTER};

        let wake: &'static GpioWake =
            alloc::boxed::Box::leak(alloc::boxed::Box::new(GpioWake::new()));
        register_led_pump_wake(wake);

        let mut caps = DeviceCaps::new();
        caps.add_led(led::LED_CAPSL);
        let (id, node) = ROUTER.register_device(caps);
        node.set_led_sink(led_sink_wake_pumps);

        let count = alloc::sync::Arc::new(LedWakeCount::default());
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut waiting = wake.wait();
        if Pin::new(&mut waiting).poll(&mut cx) != Poll::Pending {
            remove_led_pump_wake(wake);
            ROUTER.unregister_device(id);
            return TestResult::Fail("pump wait must park before the LED change");
        }
        node.dispatch(EvdevEvent {
            time: narf_time::monotonic_ns(),
            type_: EventType::Led,
            code: led::LED_CAPSL,
            value: 1,
        });
        if count.0.load(Ordering::Relaxed) != 1 {
            remove_led_pump_wake(wake);
            ROUTER.unregister_device(id);
            return TestResult::Fail("LED change did not wake the pump");
        }
        if Pin::new(&mut waiting).poll(&mut cx) != Poll::Ready(())
            || wake.waiters.waiter_count() != 0
        {
            remove_led_pump_wake(wake);
            ROUTER.unregister_device(id);
            return TestResult::Fail("LED wake did not complete and disarm the pump wait");
        }
        // Same value again: no state change, so no second wake.
        node.dispatch(EvdevEvent {
            time: narf_time::monotonic_ns(),
            type_: EventType::Led,
            code: led::LED_CAPSL,
            value: 1,
        });
        if count.0.load(Ordering::Relaxed) != 1 {
            remove_led_pump_wake(wake);
            ROUTER.unregister_device(id);
            return TestResult::Fail("unchanged LED value must not re-wake the pump");
        }
        remove_led_pump_wake(wake);
        ROUTER.unregister_device(id);
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/i2c-hid", smoke_i2c_hid_led_sink_wakes_pump);

    // ── Issue #2851: USB-format Elan reports on i2c ───────────────
    //
    // Linux `elan_raw_event` (`drivers/hid/hid-elan.c`,
    // v7.4-rc5) dispatches 0x81/0x82/0x83 at 8 bytes on either
    // bus. The vectors are the USB pump's own fixtures
    // (`drivers/usb/src/hid/rmi_elan.rs`, same max_y 0x5678),
    // driven through the shared `ElanUsbReportDispatch` the
    // i2c pump now feeds: 0x81 decodes x=0x0100,
    // y = max_y - 0x0478 = 0x5200, pressure 0x80; the 0x82+0x83
    // pair yields finger 0 from the stash and finger 1
    // (x=0x0200, y = max_y - 0x0468 = 0x5210, pressure 0x70)
    // from the 0x83 record at [1..6].

    fn smoke_elan_usb_format_dispatch_on_i2c() -> TestResult {
        use crate::hid_elan::ElanUsbReportDispatch;
        let max_y: u16 = 0x5678;

        // 0x81 single-finger down: finger 0 present (bit 3) +
        // button (bit 0).
        let mut dispatch = ElanUsbReportDispatch::new();
        let down = dispatch.feed(&[0x81, 0x00, 0x09, 0x14, 0x00, 0x78, 0x00, 0x80], max_y);
        let Some(rep) = down else {
            return TestResult::Fail("0x81 report was not decoded");
        };
        if rep.fingers.len() != 5 || !rep.fingers[0].present || !rep.btn_left {
            return TestResult::Fail("0x81 down frame wrong (finger 0 / button)");
        }
        if rep.fingers[0].x != 0x0100
            || rep.fingers[0].y != 0x5200
            || rep.fingers[0].pressure != 0x80
        {
            return TestResult::Fail("0x81 down contact coordinates / pressure wrong");
        }
        if rep.fingers[1..].iter().any(|f| f.present) {
            return TestResult::Fail("0x81 down frame carried phantom fingers");
        }
        // 0x81 lift: no presence bits, no button.
        let lift = dispatch.feed(&[0x81, 0x00, 0x00, 0x14, 0x00, 0x78, 0x00, 0x80], max_y);
        let Some(rep) = lift else {
            return TestResult::Fail("0x81 lift report was not decoded");
        };
        if rep.fingers.iter().any(|f| f.present) || rep.btn_left {
            return TestResult::Fail("0x81 lift frame still carried a contact / button");
        }

        // 0x82 stashes without emitting; 0x83 completes the pair.
        let mut dispatch = ElanUsbReportDispatch::new();
        if dispatch
            .feed(&[0x82, 0x00, 0x18, 0x14, 0x00, 0x78, 0x00, 0x80], max_y)
            .is_some()
        {
            return TestResult::Fail("0x82 half must stash without emitting");
        }
        let second = [0x83, 0x24, 0x00, 0x68, 0x00, 0x70, 0x00, 0x00];
        let Some(rep) = dispatch.feed(&second, max_y) else {
            return TestResult::Fail("0x82+0x83 pair did not emit");
        };
        if !rep.fingers[0].present || !rep.fingers[1].present || rep.btn_left {
            return TestResult::Fail("0x82+0x83 pair frame wrong (fingers / button)");
        }
        if rep.fingers[0].x != 0x0100
            || rep.fingers[0].y != 0x5200
            || rep.fingers[0].pressure != 0x80
        {
            return TestResult::Fail("pair finger 0 (from stashed 0x82) wrong");
        }
        if rep.fingers[1].x != 0x0200
            || rep.fingers[1].y != 0x5210
            || rep.fingers[1].pressure != 0x70
        {
            return TestResult::Fail("pair finger 1 (from 0x83 record) wrong");
        }
        if rep.fingers[2..].iter().any(|f| f.present) {
            return TestResult::Fail("pair frame carried phantom fingers");
        }
        // Linux never clears `prev_report`: a repeated 0x83
        // re-emits the same pair.
        let Some(rep2) = dispatch.feed(&second, max_y) else {
            return TestResult::Fail(
                "repeated 0x83 must re-emit the pair (Linux keeps prev_report)",
            );
        };
        if rep2 != rep {
            return TestResult::Fail("repeated 0x83 re-emitted a different frame");
        }
        // A second 0x82 overwrites the stash: the next 0x83
        // completes from the new half (finger 0 only, x=0x0200,
        // y = max_y - 0x0568 = 0x5110).
        if dispatch
            .feed(&[0x82, 0x00, 0x08, 0x25, 0x00, 0x68, 0x00, 0x80], max_y)
            .is_some()
        {
            return TestResult::Fail("second 0x82 half must stash without emitting");
        }
        let Some(rep) = dispatch.feed(&second, max_y) else {
            return TestResult::Fail("0x83 after second 0x82 did not emit");
        };
        if !rep.fingers[0].present
            || rep.fingers[0].x != 0x0200
            || rep.fingers[0].y != 0x5110
            || rep.fingers[1..].iter().any(|f| f.present)
        {
            return TestResult::Fail("0x83 completed from the stale 0x82, not the new one");
        }

        // A lone 0x83 with no stashed 0x82 emits nothing.
        let mut dispatch = ElanUsbReportDispatch::new();
        if dispatch.feed(&second, max_y).is_some() {
            return TestResult::Fail("lone 0x83 must not emit");
        }
        // Wrong size: not consumed by this dispatch (Linux
        // `raw_event` returns 0, so the report falls through).
        if dispatch
            .feed(&[0x81, 0x00, 0x09, 0x14, 0x00, 0x78, 0x00], max_y)
            .is_some()
        {
            return TestResult::Fail("7-byte 0x81 must not decode");
        }
        // 0x5D is not a USB-format report: the i2c arm owns it.
        let mut i2c_report = [0u8; 32];
        i2c_report[0] = 0x5D;
        if dispatch.feed(&i2c_report, max_y).is_some() {
            return TestResult::Fail("0x5D must not decode through the USB-format dispatch");
        }
        // Unknown ID at 8 bytes: not an Elan report.
        if dispatch
            .feed(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], max_y)
            .is_some()
        {
            return TestResult::Fail("unknown report ID must not decode");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_elan_usb_format_dispatch_on_i2c
    );
}

#[path = "i2c_hid_irq_wait_tests.rs"]
mod irq_wait_tests;
