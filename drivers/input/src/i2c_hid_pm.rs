// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! System power management for HID-over-I2C devices (issue #770).
//!
//! Why this is an [`AsyncSystemPm`] hook and not a `device_pm`
//! `register_device_pm` entry: the `device_pm` fan-out runs
//! synchronously with interrupts gated, which — per
//! `power/src/system_pm.rs` — "cannot carry an interrupt-driven
//! firmware exchange". An I2C-HID quiesce is exactly that: a
//! SET_POWER command over an async I2C bus whose transfers yield
//! to the executor. Every other async-bus driver in the tree
//! (CDC-ACM, USB serial, iwlwifi, ath10k/ath11k, brcmfmac,
//! cyw43439, mt76, AMDGPU Navi48, Intel GPU GT) registers the
//! same way, so this follows the established pattern instead of
//! inventing a sync bridge that could wedge suspend on a bus
//! mutex held by a pump task parked mid-transfer.
//!
//! Sequences (all framing reused verbatim from `I2cHidDriver`,
//! itself grounded in the Microsoft HID-over-I2C spec §7.2):
//! - **Prepare (suspend):** the MT modes first (Linux
//!   `mt_suspend`, `hid-multitouch.c:2211`: HIGH latency, no
//!   reports unless the class keeps wakeup and the device may
//!   wake up), then `SET_POWER(SLEEP)` — opcode 0x08,
//!   data [`POWER_SLEEP`] (0x01) — per bound device; then, for a
//!   device whose wakeup source was configured at probe time
//!   (issue #2823), arm its GPIO wake IRQ
//!   (`GpioController::set_irq_wake`) so an attention
//!   interrupt during the suspend window latches a system wakeup.
//!   A device that may not wake is never armed.
//! - **Resume:** disarm the wake IRQ first, then wake the device
//!   the way Linux `i2c_hid_core_resume` does (issue #2816): a
//!   device with `I2C_HID_QUIRK_RESET_ON_RESUME` is `RESET` +
//!   re-initialised through the transport reset entry point
//!   (`I2cHidDriver::reset_transport`, issue #2814: RESET opcode
//!   0x01, then poll the Input register for the zero-length
//!   sentinel, exactly as `I2cHidDriver::reset` does; re-read the
//!   HID descriptor; `SET_POWER(ON)` 0x08/0x00); every other
//!   device only gets `SET_POWER(ON)`, so it keeps the state it
//!   retained across suspend. Then, either way, the full MT mode
//!   restore (`mt_set_modes`, NORMAL + ALL, issue #2801 — Linux
//!   `mt_reset_resume`, which `i2c_hid_core_resume` runs on every
//!   resume) — after a RESET the modes are gone, so without the
//!   re-apply the touchpad falls back to legacy mouse-emulation
//!   reporting. The vendor mode (RMI ATTN / Elan absolute, issue
//!   #2818) is likewise re-established on resume, and suspend
//!   skips `SET_POWER(SLEEP)` for `NO_SLEEP_ON_SUSPEND` devices
//!   (issue #2816).
//!
//! State: the pump task owns its `I2cHidDriver` and this module
//! never touches it. At probe time the pump records a snapshot
//! (bus + slave address + descriptor-register address + the
//! descriptor it read + the precomputed PTP mode report bytes)
//! via [`record_device`], and forgets it via [`forget_device`] on
//! every pump exit (issue #2821), so a given-up device is neither
//! suspended nor resumed and leaves no stale snapshot behind for a
//! later re-probe. The hooks rebuild a throwaway driver
//! from the snapshot with `I2cHidDriver::from_descriptor` and
//! drive it — no lock is held across an `.await`, and the pump
//! keeps working with its own instance afterwards (its next
//! `read_input_report` just works on the re-armed device; a
//! transient read racing the resume RESET is already tolerated
//! by the pump's bus-error retry).

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_drivers_gpio::GpioController;
use narf_drivers_i2c::I2cBus;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::DeviceSuspendError;
use narf_power::system_pm::{AsyncSystemPm, SystemPmFuture};

use crate::i2c_hid::{HidDescriptor, I2cHidDriver, POWER_ON, POWER_SLEEP};

/// Wakeup-source configuration for one bound device (issue #2823).
///
/// Linux `i2c_device_probe` (`drivers/i2c/i2c-core-base.c`,
/// v7.4-rc5): an ACPI IRQ that is wake-capable sets
/// `I2C_CLIENT_WAKE`, and then `device_init_wakeup(dev, true)` +
/// `dev_pm_set_wake_irq(dev, irq)` configure the source.
/// Wake-capable for a GPIO IRQ means the GpioInt resource
/// specifies SharedAndWake or ExclusiveAndWake
/// (`acpi_dev_gpio_irq_wake_get`,
/// `drivers/gpio/gpiolib-acpi-core.c:1014-1015`) — the GpioInt
/// Interrupt-and-IO-Flags wake bit, which NARF's `_CRS` parser
/// already exposes as `ResourceItem::GpioInt::wake`. The probe
/// decision does not consult `_PRW`: Linux reads wake capability
/// off the IRQ resource, and `_PRW` drives the ACPI-core GPE path
/// instead (which NARF's ACPI PM evaluates separately through
/// `AcpiDevice::can_wakeup`).
///
/// The wake IRQ is the pin's (`GpioController::set_irq_wake`): its
/// controller lets the pin interrupt in the sleep, and arms its own
/// vector, as `enable_irq_wake(client->irq)` does.
#[derive(Clone, Debug, Default)]
pub struct I2cHidWakeup {
    /// The `_CRS` GpioInt wake bit, with a registered IRQ behind
    /// it (Linux `I2C_CLIENT_WAKE`). `false` for polled devices.
    pub may_wakeup: bool,
    /// The GPIO controller and the pin that the device interrupts
    /// through; `None` for polled devices (nothing to arm).
    pub line: Option<WakeLine>,
}

/// A pin of a GPIO controller.
pub type WakeLine = (Arc<dyn GpioController>, u16);

/// One bound HID-over-I2C device's resume/suspend snapshot.
///
/// `mt_modes` carries the probe-time MT mode state (issue #2801)
/// for touchpad/touchscreen devices — `None` for devices with no
/// MT shape (keyboard-only / sensor / pen). `wakeup` is the
/// probe-time wakeup-source configuration (issue #2823).
/// Vendor mode a bound device was left in at probe time, to
/// re-establish on resume (issue #2818): Linux
/// `rmi_post_resume` (`rmi_driver.c`) re-issues ATTN mode and
/// the Elan absolute-mode feature is re-sent after a reset
/// (`elan_start_multitouch`). `None` for generic/MT devices,
/// whose mode restore is the MT snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VendorMode {
    #[default]
    None,
    /// Synaptics RMI4-over-HID: `RMI_MODE_ATTN_REPORTS`.
    RmiAttn,
    /// Elan vendor format: absolute multi-touch mode.
    ElanAbsolute,
}

#[derive(Clone, Debug)]
pub struct I2cHidPmDevice {
    bus: Arc<dyn I2cBus>,
    addr: u8,
    hid_desc_register: u16,
    descriptor: HidDescriptor,
    mt_modes: Option<MtModesSnapshot>,
    vendor_mode: VendorMode,
    wakeup: I2cHidWakeup,
}

/// Probe-time MT mode state for one bound device (issue #2801),
/// so suspend/resume can re-apply the exact `mt_set_modes` end
/// states without re-parsing or re-fetching: the parsed report
/// descriptor plus the device-wide input mode and class data the
/// per-usage rules need.
#[derive(Clone, Debug)]
pub struct MtModesSnapshot {
    descriptor: narf_hid::descriptor::ReportDescriptor,
    input_mode: u8,
    class_max: Option<u8>,
    force_get_feature: bool,
    disable_wakeup: bool,
}

impl MtModesSnapshot {
    /// Build the snapshot from the probe-time values: the parsed
    /// descriptor, the device-wide input mode, and the MT class
    /// the bind resolved.
    pub fn from_probe(
        descriptor: &narf_hid::descriptor::ReportDescriptor,
        input_mode: u8,
        class: crate::hid_multitouch::MtClass,
    ) -> Self {
        let entry = crate::hid_multitouch::lookup_class(class);
        Self {
            descriptor: descriptor.clone(),
            input_mode,
            class_max: if entry.max_contacts > 0 {
                Some(entry.max_contacts)
            } else {
                None
            },
            force_get_feature: entry
                .quirks
                .contains(crate::hid_multitouch::MtQuirks::FORCE_GET_FEATURE),
            disable_wakeup: entry
                .quirks
                .contains(crate::hid_multitouch::MtQuirks::DISABLE_WAKEUP),
        }
    }

    /// [`MtModeArgs`](crate::hid_mt_features::MtModeArgs) for one
    /// transition from the stored probe-time values.
    fn mode_args(
        &self,
        latency: crate::hid_mt_features::LatencyMode,
        report_mode: crate::hid_mt_features::ReportMode,
    ) -> crate::hid_mt_features::MtModeArgs {
        crate::hid_mt_features::MtModeArgs {
            input_mode: self.input_mode,
            class_max: self.class_max,
            force_get_feature: self.force_get_feature,
            latency,
            report_mode,
        }
    }
}

impl I2cHidPmDevice {
    /// Key for idempotent re-registration: one entry per
    /// (bus, slave address).
    fn key(&self) -> (alloc::string::String, u8) {
        (alloc::string::String::from(self.bus.name()), self.addr)
    }
}

/// Bound devices, in bind order. Populated by the pump at probe
/// time; read (cloned, lock dropped) by the PM hooks.
static PM_DEVICES: IrqSafeSpinLock<Vec<I2cHidPmDevice>> = IrqSafeSpinLock::new(Vec::new());

/// Device keys whose wake IRQ is currently armed, with the pin
/// each arm took: one `set_irq_wake(pin, true)` without a matching
/// `set_irq_wake(pin, false)` yet. Keyed the same way as
/// [`I2cHidPmDevice::key`]. The set (not a bare depth check)
/// pairs each arm with its own disarm, so a suspend that armed
/// and a resume that never ran — or two devices sharing one GPIO
/// vector — cannot unbalance the wake depth of a device that
/// never armed. The pin is stored with the key (not re-read
/// from the snapshot) so a re-record between arm and disarm
/// still disarms exactly what was armed.
static WAKE_ARMED: IrqSafeSpinLock<Vec<((alloc::string::String, u8), WakeLine)>> =
    IrqSafeSpinLock::new(Vec::new());

/// Wakeup events recorded on input, per device key — this
/// driver's own wakeup-source record (Linux `struct wakeup_source`'s
/// `event_count`, `drivers/base/power/wakeup.c`). The bus crate's
/// `pm_wakeup_event` needs a `BusDevice`, which ACPI I2C devices
/// do not have, so the count lives here, keyed the same way as the
/// PM snapshot. Only counts while the device has a configured
/// source (`may_wakeup`): Linux's `pm_wakeup_event` is a no-op
/// without one.
static WAKEUP_EVENTS: IrqSafeSpinLock<Vec<((alloc::string::String, u8), u64)>> =
    IrqSafeSpinLock::new(Vec::new());

/// Resume generation, bumped once per device resume (issue
/// #2805). The PM hooks rebuild a throwaway driver from the
/// probe snapshot and cannot touch the pump-owned slot tables,
/// so contact release on resume (Linux `mt_reset_resume` ->
/// `mt_release_contacts`) is handed to the pump through this
/// counter: each bind pump records the generation it last saw
/// and releases its held contacts when it changes.
static RESUME_GENERATION: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Current resume generation (see [`RESUME_GENERATION`]).
pub fn resume_generation() -> u64 {
    RESUME_GENERATION.load(core::sync::atomic::Ordering::Acquire)
}

/// Pump pause gate (issue #2817): set by `suspend_one`
/// before the MT mode-set / `SET_POWER(SLEEP)` exchange and
/// cleared by `resume_one` only after power and modes are
/// restored — Linux `i2c_hid_suspend` disables the IRQ and
/// drains in-flight work before SLEEP, and
/// `i2c_hid_resume` re-enables it after the power state is
/// restored. The bind pump parks instead of reading the
/// input register of a sleeping device. Global rather than
/// per-device: system suspend quiesces every bound device.
static PUMP_SUSPENDED: AtomicBool = AtomicBool::new(false);

/// Whether the i2c-hid pumps are paused for suspend (see
/// [`PUMP_SUSPENDED`]).
pub fn pump_suspended() -> bool {
    PUMP_SUSPENDED.load(core::sync::atomic::Ordering::Acquire)
}

/// In-flight pump reads (issue #2817): Linux
/// `i2c_hid_suspend` disables the IRQ and waits for
/// in-flight work to drain before `SET_POWER(SLEEP)`. The
/// pause gate above stops new reads; this counter is the
/// drain half — a read that began before suspend is
/// counted until it ends, and suspend may only sleep the
/// device once [`pump_drained`] holds.
static PUMP_IN_FLIGHT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Begin one pump read: `false` when suspended (the pump
/// parks instead), otherwise the read is counted in flight
/// until [`pump_read_end`].
pub fn pump_read_begin() -> bool {
    if pump_suspended() {
        return false;
    }
    PUMP_IN_FLIGHT.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    // Re-check after counting: a suspend that raced the
    // first check must see this read in the drain count,
    // and this read must not proceed into a sleeping
    // device.
    if pump_suspended() {
        pump_read_end();
        return false;
    }
    true
}

/// End one pump read begun with [`pump_read_begin`].
/// Saturating: an unmatched end never wraps the count.
pub fn pump_read_end() {
    let _ = PUMP_IN_FLIGHT.fetch_update(
        core::sync::atomic::Ordering::AcqRel,
        core::sync::atomic::Ordering::Acquire,
        |n| Some(n.saturating_sub(1)),
    );
}

/// Whether no pump read is in flight — the drain predicate
/// suspend waits on before `SET_POWER(SLEEP)`.
pub fn pump_drained() -> bool {
    PUMP_IN_FLIGHT.load(core::sync::atomic::Ordering::Acquire) == 0
}

/// Pump transfers abandoned by a drain timeout (issue #2817,
/// [`crate::i2c_hid_quiesce::DrainDecision::ProceedAbandoning`]).
pub static PUMP_DRAIN_ABANDONED: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Generation fence for pump completions (issue #2817,
/// `i2c_hid_pump_fence`): suspend drains then pauses it,
/// advancing the generation so a report whose transfer began
/// before suspend is dropped as stale instead of delivered
/// against post-resume state; resume reopens it. Global like
/// [`PUMP_SUSPENDED`]: system suspend quiesces every device.
static PUMP_FENCE: IrqSafeSpinLock<crate::i2c_hid_pump_fence::PumpFence> =
    IrqSafeSpinLock::new(crate::i2c_hid_pump_fence::PumpFence::new());

/// Stamp one pump transfer (issue #2817). `None` while the
/// fence is draining/paused — the pump parks instead of
/// starting a transfer into a sleeping device. Pairs with
/// [`pump_read_begin`]/[`pump_read_end`] accounting.
pub fn pump_stamp() -> Option<u32> {
    PUMP_FENCE.lock().stamp()
}

/// Admit one stamped pump completion (issue #2817): only a
/// current-generation completion while running is delivered.
pub fn pump_admit(stamp: u32) -> crate::i2c_hid_pump_fence::CompletionAdmission {
    PUMP_FENCE.lock().admit(stamp)
}

/// Drain in-flight pump reads before `SET_POWER(SLEEP)`
/// (issue #2817): execute the merged quiesce plan's drain
/// step — wait bounded by
/// [`crate::i2c_hid_quiesce::DRAIN_TIMEOUT_MS`], then proceed
/// abandoning (counted) rather than wedging suspend on a
/// transfer that will never complete. The pause gate is
/// already set, so no new read can join the count.
async fn drain_pump() {
    let plan = crate::i2c_hid_quiesce::plan_quiesce(crate::i2c_hid_quiesce::QuiesceInputs {
        system_suspend: true,
        wake_armed: false,
        in_flight: PUMP_IN_FLIGHT.load(core::sync::atomic::Ordering::Acquire),
        live_contacts: 0,
        recovery_pending: false,
    });
    // MaskIrq/PausePump are the caller's gate store above;
    // this executor owns the DrainInFlight step in plan order.
    debug_assert!(
        plan.position(crate::i2c_hid_quiesce::QuiesceStep::PausePump)
            < plan.position(crate::i2c_hid_quiesce::QuiesceStep::SetPowerSleep)
    );
    let mut elapsed_ms = 0u32;
    loop {
        match crate::i2c_hid_quiesce::drain_decision(
            PUMP_IN_FLIGHT.load(core::sync::atomic::Ordering::Acquire),
            elapsed_ms,
        ) {
            crate::i2c_hid_quiesce::DrainDecision::Drained => break,
            crate::i2c_hid_quiesce::DrainDecision::Wait => {
                narf_time::sleep_ms(1).await;
                elapsed_ms = elapsed_ms.saturating_add(1);
            }
            crate::i2c_hid_quiesce::DrainDecision::ProceedAbandoning { abandoned } => {
                PUMP_DRAIN_ABANDONED.fetch_add(abandoned, core::sync::atomic::Ordering::Relaxed);
                break;
            }
        }
    }
    // Pause the fence: generation advances, so every
    // pre-suspend stamp (including abandoned transfers) is
    // stale from here on.
    let mut fence = PUMP_FENCE.lock();
    if fence.begin_drain() {
        let _ = fence.finish_pause();
    }
}

/// Whether the "i2c-hid" async hook is registered. `register_pm`
/// is called once from the `i2c-hid-probe` initcalls; the flag
/// keeps a second call (e.g. a re-run of the initcalls) from
/// double-registering — `register_async_system_pm` is idempotent
/// on name anyway, this just avoids pointless churn.
static HOOK_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Snapshot one bound device for suspend/resume. Called by the
/// pump after it has read the descriptor, parsed the report
/// descriptor, and (for MT devices) run the probe-time feature
/// get/set. Re-recording the same (bus, address) replaces the
/// prior snapshot so a pump restart can't double-quiesce a device.
/// `wakeup` is the probe-time wakeup-source configuration
/// (issue #2823): the `_CRS` GpioInt wake bit plus the GPIO pin.
pub fn record_device(
    driver: &I2cHidDriver,
    mt_modes: Option<MtModesSnapshot>,
    vendor_mode: VendorMode,
    wakeup: I2cHidWakeup,
) {
    let Some(descriptor) = driver.descriptor() else {
        return;
    };
    let device = I2cHidPmDevice {
        bus: driver.bus().clone(),
        addr: driver.addr(),
        hid_desc_register: driver.hid_desc_register(),
        descriptor,
        mt_modes,
        vendor_mode,
        wakeup,
    };
    let key = device.key();
    let mut g = PM_DEVICES.lock();
    if let Some(slot) = g.iter_mut().find(|d| d.key() == key) {
        *slot = device;
    } else {
        g.push(device);
    }
}

/// Drop one device's snapshot when its pump exits (issue #2821).
///
/// Linux `i2c_hid_remove` (`drivers/hid/i2c-hid/i2c-hid-core.c`)
/// destroys the HID device and frees the driver data, so no PM
/// state outlives the binding: the PM core never suspends or
/// resumes an unbound device, and a later re-probe starts from
/// nothing. NARF keeps the snapshot in [`PM_DEVICES`], so the pump
/// must forget it on every exit — otherwise the suspend hook keeps
/// sending SLEEP/RESET and MT mode-sets to a device that was given
/// up on (a wedged device fails `prepare_suspend` and aborts system
/// suspend), and a re-probe that fails before [`record_device`]
/// leaves the old power/mode snapshot in place as if current.
///
/// Also drops the device's wakeup-event count and, if its wake
/// vector is still armed (the pump died inside a suspend window),
/// disarms it so the vector's wake depth stays balanced. Keyed by
/// (bus name, slave address), like [`record_device`]; a no-op for
/// a device that was never recorded.
pub fn forget_device(bus: &Arc<dyn I2cBus>, addr: u8) {
    let key = (alloc::string::String::from(bus.name()), addr);
    PM_DEVICES.lock().retain(|d| d.key() != key);
    WAKEUP_EVENTS.lock().retain(|(k, _)| *k != key);
    disarm_wake_key(&key);
}

/// Register the "i2c-hid" async system-PM hook. Called once from
/// `i2c_hid::register_initcalls`; idempotent.
pub fn register_pm() {
    if HOOK_REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    narf_power::system_pm::register_async_system_pm("i2c-hid", Arc::new(I2cHidSystemPm));
}

/// Test hook: drop every recorded device (and the hook flag, so a
/// test can re-register from a clean slate). Also disarms every
/// armed wake vector and drops the recorded wakeup events, so no
/// wake depth leaks across tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let armed = core::mem::take(&mut *WAKE_ARMED.lock());
    for (_, (controller, pin)) in armed {
        let _ = controller.set_irq_wake(pin, false);
    }
    WAKEUP_EVENTS.lock().clear();
    PM_DEVICES.lock().clear();
    HOOK_REGISTERED.store(false, Ordering::Release);
}

/// Test hook: how many devices are recorded.
#[doc(hidden)]
pub fn __device_count_for_test() -> usize {
    PM_DEVICES.lock().len()
}

/// Test hook: drive one device's suspend sequence directly
/// (prepare path for a single snapshot).
#[doc(hidden)]
pub async fn __suspend_one_for_test(device: &I2cHidPmDevice) -> Result<(), DeviceSuspendError> {
    suspend_one(device).await
}

/// Test hook: drive one device's resume sequence directly.
#[doc(hidden)]
pub async fn __resume_one_for_test(device: &I2cHidPmDevice) -> Result<(), DeviceSuspendError> {
    resume_one(device).await
}

/// Test hook: snapshot the recorded devices.
#[doc(hidden)]
pub fn __devices_for_test() -> Vec<I2cHidPmDevice> {
    PM_DEVICES.lock().clone()
}

/// Test hook: how many input wakeup events `driver`'s device has
/// recorded.
#[doc(hidden)]
pub fn __wakeup_event_count_for_test(driver: &I2cHidDriver) -> u64 {
    let key = (
        alloc::string::String::from(driver.bus().name()),
        driver.addr(),
    );
    WAKEUP_EVENTS
        .lock()
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, n)| *n)
        .unwrap_or(0)
}

/// Linux `pm_wakeup_event(dev, 0)` at `i2c_hid_get_input`
/// (`drivers/hid/i2c-hid/i2c-hid-core.c:579-581`, v7.4-rc5): an
/// input report on a started device is a wakeup event — except
/// RMI, whose own `rmi_input_event` (`drivers/hid/hid-rmi.c:341-350`)
/// reports it. The pump calls this once per input report it
/// delivers (every report for a non-RMI device, ATTN reports
/// only for RMI — see the pump loop); the call itself takes no
/// RMI flag because the snapshot lookup already knows the device,
/// and the pump decides which reports qualify.
///
/// No-op without a recorded device or without a configured
/// wakeup source (`may_wakeup` false): Linux's `pm_wakeup_event`
/// is a no-op without an attached source, and the bus crate's
/// `pm_wakeup_event` needs a `BusDevice`, which ACPI I2C devices
/// do not have — so the event count lives in [`WAKEUP_EVENTS`].
/// The actual system wake is the armed vector: a delivery on it
/// during the suspend window (`narf_interrupts::wake`).
pub fn note_input_wakeup_event(driver: &I2cHidDriver) {
    let key = (
        alloc::string::String::from(driver.bus().name()),
        driver.addr(),
    );
    if !PM_DEVICES
        .lock()
        .iter()
        .any(|d| d.key() == key && d.wakeup.may_wakeup)
    {
        return;
    }
    let mut events = WAKEUP_EVENTS.lock();
    if let Some((_, n)) = events.iter_mut().find(|(k, _)| *k == key) {
        *n += 1;
    } else {
        events.push((key, 1));
    }
}

/// Arm `device`'s wake IRQ for suspend: Linux's PM core arms
/// wake IRQs at `dpm_suspend_noirq` (`device_wakeup_arm_wake_irqs`
/// for bus devices, `dev_pm_arm_wake_irq` → `enable_irq_wake`).
/// Here it comes before the late suspend of the GPIO controller,
/// which masks the pins that may not wake the system.
/// Idempotent per device — a second arm without a resume in
/// between is a no-op — and best-effort: a pin that cannot
/// arm (unrouted controller, already at depth) leaves the device
/// asleep without wake, but suspend itself still succeeds.
fn arm_wake(device: &I2cHidPmDevice) {
    if !device.wakeup.may_wakeup {
        return;
    }
    let Some((controller, pin)) = &device.wakeup.line else {
        return;
    };
    let key = device.key();
    let mut armed = WAKE_ARMED.lock();
    if armed.iter().any(|(k, _)| *k == key) {
        return;
    }
    if controller.set_irq_wake(*pin, true).is_ok() {
        armed.push((key, (controller.clone(), *pin)));
    }
}

/// Undo [`arm_wake`]: `disable_irq_wake` for the pin this
/// device armed, and only then — a device that never armed (no
/// wakeup source, or a suspend that failed before arming) touches
/// nothing, so a shared vector's depth stays balanced.
fn disarm_wake(device: &I2cHidPmDevice) {
    disarm_wake_key(&device.key());
}

/// [`disarm_wake`] by device key, for a device whose snapshot is
/// being dropped ([`forget_device`]).
fn disarm_wake_key(key: &(alloc::string::String, u8)) {
    let mut armed = WAKE_ARMED.lock();
    let Some(pos) = armed.iter().position(|(k, _)| k == key) else {
        return;
    };
    let (_, (controller, pin)) = armed.swap_remove(pos);
    drop(armed);
    let _ = controller.set_irq_wake(pin, false);
}

/// The hook object: stateless, the device list lives in
/// `PM_DEVICES`.
#[derive(Debug)]
struct I2cHidSystemPm;

impl AsyncSystemPm for I2cHidSystemPm {
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async move {
            // Attempt every device even if one fails, so a single
            // wedged touchpad doesn't leave its siblings powered
            // across suspend; the coordinator aborts the transition
            // on the returned error and unwinds the slept devices
            // via our resume.
            let devices = PM_DEVICES.lock().clone();
            let mut first_err = None;
            for device in &devices {
                if let Err(e) = suspend_one(device).await {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            match first_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async move {
            // Best-effort per device: every device gets its
            // re-arm attempt even if an earlier one fails.
            let devices = PM_DEVICES.lock().clone();
            let mut first_err = None;
            for device in &devices {
                if let Err(e) = resume_one(device).await {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            match first_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }
}

/// Quiesce one device: MT modes first (Linux `mt_suspend`,
/// `hid-multitouch.c:2211`: HIGH latency, no reports unless the
/// class keeps wakeup and the device may wake up), then
/// `SET_POWER(SLEEP)` over its bus, then arm its wake IRQ when
/// it may wake (issue #2823).
///
/// Linux `i2c_hid_core_suspend` (`i2c-hid-core.c:980-1000`) sends
/// SLEEP, disables the IRQ, and powers the device down only when
/// `force_poweroff || !device_may_wakeup(dev)`. NARF has no
/// regulator/GPIO power-down step for i2c-hid (a separate audit
/// gap), so the may-wakeup branch here is the arming the PM core
/// performs at `dpm_suspend_noirq`: the vector stays armed across
/// the suspend window, and an attention interrupt on it latches a
/// system wakeup. A device that may not wake is never armed — it
/// sleeps and cannot wake the system. A failed mode-set is logged
/// and the SLEEP still goes out — Linux's `mt_suspend` returns 0
/// unconditionally.
async fn suspend_one(device: &I2cHidPmDevice) -> Result<(), DeviceSuspendError> {
    // Pause the pumps before any bus exchange (issue #2817):
    // a pump read racing the mode-set / SET_POWER(SLEEP)
    // below would hit a device mid-power-down.
    PUMP_SUSPENDED.store(true, core::sync::atomic::Ordering::Release);
    // Drain reads that began before the gate closed (issue
    // #2817): Linux waits for in-flight work before SLEEP;
    // the gate alone left a mid-read pump racing the
    // mode-set / SET_POWER exchange below.
    drain_pump().await;
    // The release of a key that is down now may never come.
    narf_input::evdev::ROUTER.release_keys();
    let driver = I2cHidDriver::from_descriptor(
        device.bus.clone(),
        device.addr,
        device.hid_desc_register,
        device.descriptor,
    );
    if let Some(modes) = &device.mt_modes {
        // The device is started (the pump runs it); the snapshot
        // handle only mirrors that so the GET/SET pass the
        // STARTED gate (issue #2814).
        driver.mark_started();
        // Linux `mt_suspend`: reports stay on only when the class
        // keeps wakeup AND the device may actually wake the system
        // (issue #2823's probe-time `may_wakeup`); otherwise NONE.
        let report_mode = if modes.disable_wakeup || !device.wakeup.may_wakeup {
            crate::hid_mt_features::ReportMode::NONE
        } else {
            crate::hid_mt_features::ReportMode::ALL
        };
        if let Err(e) = crate::hid_mt_features::set_modes(
            &modes.descriptor,
            &driver,
            &modes.mode_args(crate::hid_mt_features::LatencyMode::High, report_mode),
        )
        .await
        {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-pm: suspend MT mode-set failed ({:?}); continuing to SLEEP",
                e
            );
        }
    }
    // Linux `i2c_hid_core_suspend`: `I2C_HID_QUIRK_NO_SLEEP_ON_SUSPEND`
    // devices (Cirque 0488:1063) are never sent SET_POWER(SLEEP)
    // (issue #2816); the wake arming below still applies.
    if !crate::i2c_hid_quirks::quirks_for(
        device.descriptor.w_vendor_id,
        device.descriptor.w_product_id,
    )
    .contains(crate::i2c_hid_quirks::I2cHidQuirks::NO_SLEEP_ON_SUSPEND)
    {
        driver
            .set_power(POWER_SLEEP)
            .await
            .map_err(|_| DeviceSuspendError::DriverError)?;
    }
    // Arm only after the quiesce succeeded: a failed SLEEP must
    // not leave a wake armed for a device the coordinator is
    // about to unwind.
    arm_wake(device);
    Ok(())
}

/// Re-arm one device (Linux `i2c_hid_core_resume`,
/// `drivers/hid/i2c-hid/i2c-hid-core.c`, v7.4-rc5, issue #2816):
///
/// - `I2C_HID_QUIRK_RESET_ON_RESUME` devices (any ALPS PID,
///   Synaptics SYNA2393) are RESET + re-initialised via the
///   transport reset entry point (`I2cHidDriver::reset_transport`,
///   issue #2814: RESET with bounded retry, descriptor re-read,
///   SET_POWER(ON)) — Linux's `i2c_hid_start_hwreset` +
///   `i2c_hid_finish_hwreset` ("some ALPS touchpads generate IRQ
///   storm without reset").
/// - Every other device is only powered on — Linux's
///   `i2c_hid_set_power(ihid, I2C_HID_PWR_ON)`: "Instead of
///   resetting device, simply powers the device on." No RESET, no
///   descriptor re-read; the device keeps what it retained across
///   suspend. A failed SET_POWER(ON) fails the resume, as Linux
///   returns that error.
///
/// Then, either way, the full MT mode restore (`mt_set_modes`,
/// NORMAL + ALL, issue #2801) when the device had MT modes at
/// probe time: Linux runs `hid_driver_reset_resume` →
/// `mt_reset_resume` after both branches.
///
/// Goodix 27c6:0d42 first waits 1500 ms before the wakeup (Linux
/// `I2C_HID_QUIRK_DELAY_WAKEUP_AFTER_RESUME`,
/// `i2c-hid-core.c:1851-1861`): "if we send wakeup too early, the
/// device will never trigger input interrupts." The delay goes
/// before the wakeup (SET_POWER(ON), or RESET for a reset-on-resume
/// device), not after it. 0d42 carries no `RESET_ON_RESUME`, so it
/// is only powered on. The 60 ms post-PWR_ON settle is already
/// inside `set_power`, so it applies to the POWER_ON below without
/// a second sleep here.
async fn resume_one(device: &I2cHidPmDevice) -> Result<(), DeviceSuspendError> {
    // Disarm before the wakeup: the device is awake again, its IRQ
    // is an ordinary IRQ now, and a wakeup-time delivery must not
    // latch a stale wakeup. Linux disarms wake IRQs in
    // `dpm_resume_noirq`, before the device resume callbacks run.
    disarm_wake(device);
    // Contacts held at suspend were dropped by the firmware
    // across the sleep/reset; tell the pump to release its
    // slot tables (issue #2805, Linux `mt_reset_resume`).
    RESUME_GENERATION.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    if crate::hid_goodix::needs_delayed_wakeup_after_resume(
        device.descriptor.w_vendor_id,
        device.descriptor.w_product_id,
    ) {
        narf_time::sleep_ms(crate::hid_goodix::GOODIX_RESUME_WAKEUP_DELAY_MS).await;
    }
    let mut driver = I2cHidDriver::from_descriptor(
        device.bus.clone(),
        device.addr,
        device.hid_desc_register,
        device.descriptor,
    );
    let quirks = crate::i2c_hid_quirks::quirks_for(
        device.descriptor.w_vendor_id,
        device.descriptor.w_product_id,
    );
    if quirks.contains(crate::i2c_hid_quirks::I2cHidQuirks::RESET_ON_RESUME) {
        driver
            .reset_transport(&crate::i2c_hid::RetryPolicy::default())
            .await
            .map_err(|_| DeviceSuspendError::DriverError)?;
    } else {
        driver
            .set_power(POWER_ON)
            .await
            .map_err(|_| DeviceSuspendError::DriverError)?;
        // The device is started (the pump runs it); the snapshot
        // handle only mirrors that so the mode restore's GET/SET
        // pass the STARTED gate (issue #2814). `reset_transport`
        // marks it started itself on the RESET branch.
        driver.mark_started();
    }
    // Vendor mode re-establish (issue #2818): a RESET drops RMI
    // ATTN / Elan absolute mode, and Linux re-issues it on
    // resume regardless (`rmi_post_resume`). Best-effort logged,
    // not fatal: the pump's own fallbacks (F$01 reset ATTN,
    // mouse-report re-arm) recover a device that refuses here,
    // and failing resume would leave the whole system
    // transition wedged.
    let vendor_result = match device.vendor_mode {
        VendorMode::None => Ok(()),
        VendorMode::RmiAttn => {
            driver
                .set_feature_report(
                    crate::hid_rmi::RMI_SET_RMI_MODE_REPORT_ID,
                    &[crate::hid_rmi::RMI_MODE_ATTN_REPORTS],
                )
                .await
        }
        VendorMode::ElanAbsolute => {
            let abs_body = crate::hid_elan::encode_absolute_mode_feature();
            driver
                .set_feature_report(crate::hid_elan::ELAN_FEATURE_REPORT, &abs_body[1..])
                .await
        }
    };
    if let Err(e) = vendor_result {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  i2c-hid-pm: resume vendor mode re-apply failed ({:?}); pump fallback will re-arm",
            e
        );
    }
    if let Some(modes) = &device.mt_modes {
        // Full mode restore (Linux `mt_resume` / `mt_reset_resume`,
        // `hid-multitouch.c:2227-2246`): NORMAL latency, ALL
        // reports — on both branches, as Linux runs
        // `hid_driver_reset_resume` after the reset and after the
        // plain power-on alike. A RESET drops the device modes, so
        // without this the pad falls back to legacy mouse-emulation
        // reporting. A failed restore is an error, as the old
        // single-mode restore was: resume must leave the modes
        // applied.
        crate::hid_mt_features::set_modes(
            &modes.descriptor,
            &driver,
            &modes.mode_args(
                crate::hid_mt_features::LatencyMode::Normal,
                crate::hid_mt_features::ReportMode::ALL,
            ),
        )
        .await
        .map_err(|_| DeviceSuspendError::DriverError)?;
    }
    // Power and modes are restored: unpause the pumps (issue
    // #2817, Linux re-enables the IRQ only after resume).
    // Reopen the fence first so the first post-resume stamp
    // is admitted in the new generation.
    let _ = PUMP_FENCE.lock().resume();
    PUMP_SUSPENDED.store(false, core::sync::atomic::Ordering::Release);
    Ok(())
}

// ── Tests ────────────────────────────────────────────────────────
//
// Wire-sequence fixtures for the PM sequences, built from the
// HID-over-I2C spec framing (not from impl constants): the
// expected bytes below are the spec-mandated command frames —
// [cmd_reg LE][data][opcode] for SET_POWER/RESET, the
// SET_REPORT frame for the PTP mode restore. The mock bus is a
// local copy of the `tests.rs` MockBus shape (record writes,
// serve canned reads) because that module is x86_64-only and
// this module is cross-arch.

pub mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use async_trait::async_trait;
    use narf_drivers_gpio::{GpioError, GpioIrqConfig, GpioIrqHandler, GpioPull};
    use narf_drivers_i2c::{I2cError, I2cOp};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Mock I2C bus: records every write payload, serves canned
    /// reads in order (zero-fill when the queue runs dry). Same
    /// shape as the `tests.rs` MockBus.
    #[derive(Debug)]
    struct MockBus {
        canned_reads: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
        captured_writes: IrqSafeSpinLock<Vec<Vec<u8>>>,
    }

    impl MockBus {
        fn new() -> Self {
            Self {
                canned_reads: IrqSafeSpinLock::new(VecDeque::new()),
                captured_writes: IrqSafeSpinLock::new(Vec::new()),
            }
        }
        fn stage_read(&self, data: Vec<u8>) {
            self.canned_reads.lock().push_back(data);
        }
        fn writes(&self) -> Vec<Vec<u8>> {
            self.captured_writes.lock().clone()
        }
    }

    #[async_trait]
    impl I2cBus for MockBus {
        async fn transfer(&self, _addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
            for op in ops.iter_mut() {
                match op {
                    I2cOp::Write(data) => {
                        self.captured_writes.lock().push((*data).to_vec());
                    }
                    I2cOp::Read(buf) => {
                        let canned = self
                            .canned_reads
                            .lock()
                            .pop_front()
                            .unwrap_or_else(|| alloc::vec![0u8; buf.len()]);
                        let n = canned.len().min(buf.len());
                        buf[..n].copy_from_slice(&canned[..n]);
                        for byte in buf.iter_mut().skip(n) {
                            *byte = 0;
                        }
                    }
                }
            }
            Ok(())
        }
        fn name(&self) -> &str {
            "mock-i2c"
        }
    }

    /// The pin [`gpio_line`] gives a device.
    const WAKE_PIN: u16 = 9;

    /// A GPIO controller with the interrupt `vector`, which notes the
    /// wake settings of its pins.
    #[derive(Debug)]
    struct FakeGpio {
        vector: Option<u8>,
        wake: IrqSafeSpinLock<Vec<(u16, bool)>>,
    }

    impl GpioController for FakeGpio {
        fn name(&self) -> &str {
            "mock-gpio"
        }
        fn pin_count(&self) -> u16 {
            WAKE_PIN + 1
        }
        fn read_pin(&self, _pin: u16) -> Result<bool, GpioError> {
            Ok(true)
        }
        fn set_pin(&self, _pin: u16, _value: bool) -> Result<(), GpioError> {
            Err(GpioError::WrongDirection)
        }
        fn register_irq(
            &self,
            _pin: u16,
            _pull: GpioPull,
            _irq: GpioIrqConfig,
            _handler: GpioIrqHandler,
        ) -> Result<(), GpioError> {
            Ok(())
        }
        fn irq_vector(&self) -> Option<u8> {
            self.vector
        }
        fn set_irq_wake(&self, pin: u16, on: bool) -> Result<(), GpioError> {
            self.wake.lock().push((pin, on));
            narf_drivers_gpio::set_vector_wake(self.vector, on)
        }
        fn unregister_irq(&self, _pin: u16) {}
    }

    fn fake_gpio(vector: Option<u8>) -> Arc<FakeGpio> {
        Arc::new(FakeGpio {
            vector,
            wake: IrqSafeSpinLock::new(Vec::new()),
        })
    }

    fn gpio_line(gpio: Arc<dyn GpioController>) -> Option<WakeLine> {
        Some((gpio, WAKE_PIN))
    }

    /// The descriptor bytes the `tests.rs` i2c-hid smokes use:
    /// wCommandRegister 0x0005, wInputRegister 0x0003,
    /// wDataRegister 0x0006, wReportDescLength 100.
    fn make_descriptor_bytes() -> Vec<u8> {
        make_descriptor_bytes_for(0x04F3, 0x3045)
    }

    /// Same descriptor with the caller's VID:PID at offsets 20/22
    /// (wVendorID / wProductID) — the PM snapshot keys power
    /// quirks off those fields, so a Goodix 27c6:0d42 device is
    /// built this way.
    fn make_descriptor_bytes_for(vendor: u16, product: u16) -> Vec<u8> {
        let mut buf = alloc::vec![0u8; crate::i2c_hid::HID_DESC_LENGTH];
        let put16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        put16(&mut buf, 0, crate::i2c_hid::HID_DESC_LENGTH as u16);
        put16(&mut buf, 2, 0x0100);
        put16(&mut buf, 4, 100);
        put16(&mut buf, 6, 0x0002);
        put16(&mut buf, 8, 0x0003);
        put16(&mut buf, 10, 32);
        put16(&mut buf, 12, 0x0004);
        put16(&mut buf, 14, 32);
        put16(&mut buf, 16, 0x0005);
        put16(&mut buf, 18, 0x0006);
        put16(&mut buf, 20, vendor);
        put16(&mut buf, 22, product);
        put16(&mut buf, 24, 0x0001);
        buf
    }

    /// Drive an async future to completion without the executor
    /// (the mock bus completes on first poll; `block_on_spin`
    /// re-polls on Pending, which is also how the FCH bus's
    /// yield-based waits make progress under a sync caller).
    fn run<F: core::future::Future>(fut: F) -> F::Output {
        narf_scheduler::block_on_spin(fut)
    }

    /// Build a recorded device on a mock bus: read the descriptor
    /// through a real driver instance, then snapshot it via
    /// `record_device` exactly as the pump does. Returns `None`
    /// when the setup descriptor read fails. No wakeup source: the
    /// default device may not wake, as a polled device would not.
    fn record_mock_device(mt_modes: Option<MtModesSnapshot>) -> Option<alloc::sync::Arc<MockBus>> {
        record_mock_device_for(mt_modes, 0x04F3, 0x3045)
    }

    /// Same, with the caller's VID:PID in the descriptor — the
    /// snapshot's power quirks key off those fields.
    fn record_mock_device_for(
        mt_modes: Option<MtModesSnapshot>,
        vendor: u16,
        product: u16,
    ) -> Option<alloc::sync::Arc<MockBus>> {
        record_mock_device_wakeup(mt_modes, vendor, product, 0x2c, I2cHidWakeup::default())
    }

    /// Same, with the caller's wakeup-source configuration and
    /// slave address — the snapshot's suspend arming and input
    /// wakeup events key off those fields.
    fn record_mock_device_wakeup(
        mt_modes: Option<MtModesSnapshot>,
        vendor: u16,
        product: u16,
        addr: u8,
        wakeup: I2cHidWakeup,
    ) -> Option<alloc::sync::Arc<MockBus>> {
        __reset_for_test();
        let bus = alloc::sync::Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes_for(vendor, product));
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut driver = I2cHidDriver::new(bus_dyn, addr, 0x0001);
        let desc = run(async move { driver.read_descriptor().await.ok() })?;
        // `record_device` only needs the cached descriptor, so the
        // snapshot driver is built from the descriptor the setup
        // read returned.
        let bus_dyn2: Arc<dyn I2cBus> = bus.clone();
        let snapshot_driver = I2cHidDriver::from_descriptor(bus_dyn2, addr, 0x0001, desc);
        record_device(&snapshot_driver, mt_modes, VendorMode::None, wakeup);
        Some(bus)
    }

    /// An MT modes snapshot built from the canonical PTP fixture
    /// descriptor (Device Mode Feature report ID 3, one body
    /// byte): the snapshot the pump records for a Win8 touchpad
    /// at probe time (issue #2801).
    fn snapshot_from_ptp_blob() -> MtModesSnapshot {
        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = narf_hid::parse(blob).expect("PTP blob parses");
        MtModesSnapshot::from_probe(
            &parsed,
            narf_hid::ptp::mode::MULTI_TOUCH,
            crate::hid_multitouch::MtClass::Win8,
        )
    }

    /// The `GET_FEATURE` response the mock serves for the mode
    /// report: length 4 (2 length bytes + report ID + 1 body
    /// byte), report ID 3, body 0x03 (MULTI_TOUCH — the device
    /// already runs in the mode the probe set).
    fn get_feature_mode_response() -> Vec<u8> {
        alloc::vec![0x04, 0x00, 0x03, 0x03]
    }

    fn smoke_i2c_hid_pm_suspend_sends_set_power_sleep() -> TestResult {
        let Some(bus) = record_mock_device(None) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        if __device_count_for_test() != 1 {
            return TestResult::Fail("record_device did not record exactly one device");
        }
        let devices = __devices_for_test();
        let r = run(__suspend_one_for_test(&devices[0]));
        if r.is_err() {
            return TestResult::Fail("suspend_one errored on a healthy mock bus");
        }
        let writes = bus.writes();
        // writes[0] is the descriptor-register pointer from the
        // setup read; writes[1] must be SET_POWER(SLEEP):
        // [cmd 0x0005 LE][data 0x01][opcode 0x08].
        if writes.len() != 2 {
            return TestResult::Fail("expected desc-pointer + SET_POWER writes");
        }
        if writes[1] != alloc::vec![0x05, 0x00, 0x01, 0x08] {
            return TestResult::Fail("SET_POWER(SLEEP) frame bytes wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_suspend_sends_set_power_sleep
    );

    fn smoke_i2c_hid_pm_suspend_applies_mt_modes_before_sleep() -> TestResult {
        // With an MT snapshot, suspend first re-applies the modes
        // (Linux `mt_suspend`: HIGH latency, no reports — the
        // fixture device has no wakeup source, so the report mode
        // is NONE — and the PTP blob has no Latency / Surface /
        // Button Switch fields anyway, so the wire still shows
        // one GET + one SET for the Device Mode report), then
        // SET_POWER(SLEEP).
        let Some(bus) = record_mock_device(Some(snapshot_from_ptp_blob())) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        bus.stage_read(get_feature_mode_response());
        let devices = __devices_for_test();
        let r = run(__suspend_one_for_test(&devices[0]));
        if r.is_err() {
            return TestResult::Fail("suspend_one errored on a healthy mock bus");
        }
        let writes = bus.writes();
        // [0] desc-pointer (setup); [1] GET_FEATURE(Device Mode):
        // [05 00][(0x03<<4)|0x03][GET_REPORT 0x02][06 00];
        // [2] SET_FEATURE(Device Mode): [05 00][0x33][0x03]
        // [06 00][len 4 LE][03][03]; [3] SET_POWER(SLEEP).
        if writes.len() != 4 {
            return TestResult::Fail("expected desc + GET + SET_FEATURE + SLEEP writes");
        }
        if writes[1] != alloc::vec![0x05, 0x00, 0x33, 0x02, 0x06, 0x00] {
            return TestResult::Fail("GET_FEATURE(Device Mode) frame bytes wrong");
        }
        if writes[2] != alloc::vec![0x05, 0x00, 0x33, 0x03, 0x06, 0x00, 0x04, 0x00, 0x03, 0x03] {
            return TestResult::Fail("suspend SET_FEATURE(Device Mode) frame bytes wrong");
        }
        if writes[3] != alloc::vec![0x05, 0x00, 0x01, 0x08] {
            return TestResult::Fail("SET_POWER(SLEEP) frame bytes wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_suspend_applies_mt_modes_before_sleep
    );

    /// Synaptics SYNA2393 (`06cb:7a13`): a Linux
    /// `I2C_HID_QUIRK_RESET_ON_RESUME` row, so its resume RESETs.
    const SYNA2393_VID: u16 = 0x06cb;
    const SYNA2393_PID: u16 = 0x7a13;

    fn smoke_i2c_hid_pm_resume_reset_on_resume_quirk_resets_and_restores_mt_modes() -> TestResult {
        // A RESET_ON_RESUME device (Linux `i2c_hid_core_resume`'s
        // quirk branch) with an MT modes snapshot from the
        // canonical PTP fixture (Device Mode Feature report ID 3,
        // one body byte).
        if !crate::i2c_hid_quirks::quirks_for(SYNA2393_VID, SYNA2393_PID)
            .contains(crate::i2c_hid_quirks::I2cHidQuirks::RESET_ON_RESUME)
        {
            return TestResult::Fail("SYNA2393 fixture must carry RESET_ON_RESUME");
        }
        let Some(bus) =
            record_mock_device_for(Some(snapshot_from_ptp_blob()), SYNA2393_VID, SYNA2393_PID)
        else {
            return TestResult::Fail("setup descriptor read failed");
        };
        // RESET's sentinel poll reads the Input register; stage a
        // zero-length report so reset() returns on first poll.
        // `reset_transport` then re-reads the HID descriptor
        // (issue #2814), so stage the descriptor bytes after the
        // sentinel, in the order the resume consumes them. The
        // mode restore then GETs the Device Mode report before
        // SETting it (read-modify-write), so stage that response
        // last.
        bus.stage_read(alloc::vec![0u8, 0u8]);
        bus.stage_read(make_descriptor_bytes_for(SYNA2393_VID, SYNA2393_PID));
        bus.stage_read(get_feature_mode_response());
        let devices = __devices_for_test();
        let r = run(__resume_one_for_test(&devices[0]));
        if r.is_err() {
            return TestResult::Fail("resume_one errored on a healthy mock bus");
        }
        let writes = bus.writes();
        // writes[0] = desc-pointer (setup). Then:
        // [1] SET_POWER(ON) [05 00 00 08] — the reset preamble
        // (reset() powers the device before RESET, and the
        // trailing SET_POWER(ON) in reset_transport is a no-op
        // once the preamble has set the state); [2] RESET
        // [05 00 00 01]; the sentinel poll is a receive-only read
        // with no input-register pointer write; [3] descriptor
        // re-read pointer [01 00] (reset_transport re-runs init);
        // [4] GET_FEATURE(Device Mode): [05 00][(0x03<<4)|0x03]
        //     [GET_REPORT 0x02][06 00];
        // [5] SET_FEATURE(Device Mode): [05 00][0x33][0x03]
        //     [06 00][len 2+1+1=4 LE][03][03].
        if writes.len() != 6 {
            return TestResult::Fail(
                "expected desc + ON + RESET + re-read + GET + SET_FEATURE writes",
            );
        }
        if writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
            return TestResult::Fail("SET_POWER(ON) preamble frame bytes wrong");
        }
        if writes[2] != alloc::vec![0x05, 0x00, 0x00, 0x01] {
            return TestResult::Fail("RESET frame bytes wrong");
        }
        if writes[3] != alloc::vec![0x01, 0x00] {
            return TestResult::Fail("reset_transport descriptor re-read pointer wrong");
        }
        if writes[4] != alloc::vec![0x05, 0x00, 0x33, 0x02, 0x06, 0x00] {
            return TestResult::Fail("GET_FEATURE(Device Mode) frame bytes wrong");
        }
        if writes[5] != alloc::vec![0x05, 0x00, 0x33, 0x03, 0x06, 0x00, 0x04, 0x00, 0x03, 0x03] {
            return TestResult::Fail("MT mode SET_FEATURE(Device Mode) frame bytes wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_resume_reset_on_resume_quirk_resets_and_restores_mt_modes
    );

    /// The RESET command frame: [cmd 0x0005 LE][data 0x00][opcode
    /// 0x01]. Resume of a device without `RESET_ON_RESUME` must
    /// never put it on the wire (issue #2816).
    fn is_reset_frame(w: &[u8]) -> bool {
        *w == [0x05u8, 0x00, 0x00, 0x01]
    }

    fn smoke_i2c_hid_pm_resume_without_reset_quirk_powers_on_and_restores_mt_modes() -> TestResult {
        // Issue #2816: a device without RESET_ON_RESUME (the
        // fixture is an Elan 04f3:3045 PTP pad, whose Linux row
        // carries NO_WAKEUP_AFTER_RESET + BOGUS_IRQ only) is just
        // powered on — Linux `i2c_hid_core_resume`'s
        // `i2c_hid_set_power(ihid, I2C_HID_PWR_ON)` branch — and
        // then gets the MT mode restore (`mt_reset_resume`). No
        // RESET, no descriptor re-read: the mode GET is the first
        // read the resume does, so only its response is staged.
        if crate::i2c_hid_quirks::quirks_for(0x04F3, 0x3045)
            .contains(crate::i2c_hid_quirks::I2cHidQuirks::RESET_ON_RESUME)
        {
            return TestResult::Fail("Elan fixture must not carry RESET_ON_RESUME");
        }
        let Some(bus) = record_mock_device(Some(snapshot_from_ptp_blob())) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        bus.stage_read(get_feature_mode_response());
        let devices = __devices_for_test();
        if run(__resume_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("resume_one errored on a healthy mock bus");
        }
        let writes = bus.writes();
        if writes.iter().any(|w| is_reset_frame(w.as_slice())) {
            return TestResult::Fail("resume RESET a device without RESET_ON_RESUME");
        }
        // [0] desc-pointer (setup); [1] SET_POWER(ON)
        // [05 00 00 08]; [2] GET_FEATURE(Device Mode);
        // [3] SET_FEATURE(Device Mode).
        if writes.len() != 4 {
            return TestResult::Fail("expected desc + ON + GET + SET_FEATURE writes");
        }
        if writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
            return TestResult::Fail("SET_POWER(ON) frame bytes wrong");
        }
        if writes[2] != alloc::vec![0x05, 0x00, 0x33, 0x02, 0x06, 0x00] {
            return TestResult::Fail("GET_FEATURE(Device Mode) frame bytes wrong");
        }
        if writes[3] != alloc::vec![0x05, 0x00, 0x33, 0x03, 0x06, 0x00, 0x04, 0x00, 0x03, 0x03] {
            return TestResult::Fail("MT mode SET_FEATURE(Device Mode) frame bytes wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_resume_without_reset_quirk_powers_on_and_restores_mt_modes
    );

    fn smoke_i2c_hid_pm_resume_reset_on_resume_alps_wildcard_resets() -> TestResult {
        // Any ALPS PID (Linux `USB_VENDOR_ID_ALPS_JP`, `HID_ANY_ID`
        // row) carries RESET_ON_RESUME: a non-MT ALPS device is
        // powered on, RESET and re-read, with no mode restore.
        let Some(bus) = record_mock_device_for(None, 0x044e, 0x1234) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        bus.stage_read(alloc::vec![0u8, 0u8]);
        bus.stage_read(make_descriptor_bytes_for(0x044e, 0x1234));
        let devices = __devices_for_test();
        if run(__resume_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("resume_one errored on a healthy mock bus");
        }
        let writes = bus.writes();
        // desc-pointer + ON preamble + RESET + re-read; the
        // trailing SET_POWER(ON) is a no-op after the preamble.
        if writes.len() != 4 {
            return TestResult::Fail("expected desc + ON + RESET + re-read writes");
        }
        if writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
            return TestResult::Fail("SET_POWER(ON) preamble frame bytes wrong");
        }
        if !is_reset_frame(&writes[2]) {
            return TestResult::Fail("ALPS resume did not RESET");
        }
        if writes[3] != alloc::vec![0x01, 0x00] {
            return TestResult::Fail("reset_transport descriptor re-read pointer wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_resume_reset_on_resume_alps_wildcard_resets
    );

    fn smoke_i2c_hid_pm_resume_without_mt_modes_skips_restore() -> TestResult {
        let Some(bus) = record_mock_device(None) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        let devices = __devices_for_test();
        if run(__resume_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("resume_one errored on a healthy mock bus");
        }
        let writes = bus.writes();
        // desc-pointer + SET_POWER(ON) only: no RESET (no
        // RESET_ON_RESUME quirk), and no GET/SET_FEATURE follows
        // without MT modes.
        if writes.len() != 2 {
            return TestResult::Fail("non-MT resume must emit only SET_POWER(ON)");
        }
        if writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
            return TestResult::Fail("SET_POWER(ON) frame bytes wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_resume_without_mt_modes_skips_restore
    );

    fn smoke_i2c_hid_pm_suspend_no_sleep_quirk_skips_sleep() -> TestResult {
        // Cirque 0488:1063 carries NO_SLEEP_ON_SUSPEND: suspend
        // must not send SET_POWER(SLEEP) (issue #2816).
        let Some(bus) = record_mock_device_for(None, 0x0488, 0x1063) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        let devices = __devices_for_test();
        if run(__suspend_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("suspend_one errored on a healthy mock bus");
        }
        // Only the setup descriptor-pointer write.
        if bus.writes().len() != 1 {
            return TestResult::Fail("NO_SLEEP_ON_SUSPEND suspend emitted a write");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_suspend_no_sleep_quirk_skips_sleep
    );

    fn smoke_i2c_hid_pm_resume_reapplies_vendor_mode() -> TestResult {
        // Issue #2818: resume re-establishes the vendor mode —
        // RMI ATTN (feature 0x0F = 1) and Elan absolute (feature
        // 0x0D magic body) — after the wakeup, before any MT
        // restore. The fixture device (Elan 04f3:3045) carries
        // no RESET_ON_RESUME, so the wakeup is SET_POWER(ON)
        // only: no RESET, no descriptor re-read to stage.
        for (vendor_mode, frame) in [
            (
                VendorMode::RmiAttn,
                alloc::vec![0x05, 0x00, 0x3F, 0x03, 0x0F, 0x06, 0x00, 0x04, 0x00, 0x0F, 0x01],
            ),
            (
                VendorMode::ElanAbsolute,
                alloc::vec![
                    0x05, 0x00, 0x3D, 0x03, 0x06, 0x00, 0x07, 0x00, 0x0D, 0x00, 0x03, 0x21, 0x00,
                ],
            ),
        ] {
            let Some(bus) = record_mock_device(None) else {
                return TestResult::Fail("setup descriptor read failed");
            };
            // Re-record with the vendor mode, as the pump does
            // after a successful vendor probe.
            let bus_dyn: Arc<dyn I2cBus> = bus.clone();
            let driver = I2cHidDriver::from_descriptor(
                bus_dyn,
                0x2c,
                0x0001,
                HidDescriptor::parse(&make_descriptor_bytes()).unwrap(),
            );
            record_device(&driver, None, vendor_mode, I2cHidWakeup::default());
            let devices = __devices_for_test();
            if run(__resume_one_for_test(&devices[0])).is_err() {
                return TestResult::Fail("resume_one errored on a healthy mock bus");
            }
            let writes = bus.writes();
            // desc-pointer + SET_POWER(ON) + vendor mode SET.
            if writes.iter().any(|w| is_reset_frame(w.as_slice())) {
                return TestResult::Fail("vendor resume RESET a device without RESET_ON_RESUME");
            }
            if writes.len() != 3 {
                return TestResult::Fail("vendor resume must emit desc + ON + mode SET");
            }
            if writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
                return TestResult::Fail("SET_POWER(ON) frame bytes wrong");
            }
            if writes[2] != frame {
                return TestResult::Fail("vendor mode SET_FEATURE frame bytes wrong");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_resume_reapplies_vendor_mode
    );

    /// Elapsed wall time of a resume in nanoseconds, measured on
    /// the TSC clock the sleeps themselves use
    /// (`Deadline::after_ms` → `ns_to_cycles`, `cycles_to_ns`
    /// back) — so the floor is self-consistent even before timer
    /// calibration. Floors sit below the nominal sleeps to absorb
    /// wheel granularity; there is no ceiling (a slow CI host only
    /// makes the sleeps longer, never shorter).
    fn elapsed_ns_since(start: narf_time::Instant) -> u64 {
        narf_time::cycles_to_ns(narf_time::Instant::now().cycles_since(start))
    }

    fn smoke_i2c_hid_pm_resume_powers_on_with_settle_delay() -> TestResult {
        // `set_power(POWER_ON)` sleeps POWER_ON_SETTLE_MS (60 ms,
        // Linux `i2c_hid_set_power`): a plain resume must take at
        // least that long and emit the SET_POWER(ON) — the only
        // wire frame for a device without RESET_ON_RESUME.
        let Some(bus) = record_mock_device(None) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        let devices = __devices_for_test();
        let start = narf_time::Instant::now();
        if run(__resume_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("resume_one errored on a healthy mock bus");
        }
        if elapsed_ns_since(start) < 50_000_000 {
            return TestResult::Fail("resume did not wait out the 60 ms PWR_ON settle");
        }
        let writes = bus.writes();
        if writes.len() != 2 || writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
            return TestResult::Fail("resume wire sequence wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_resume_powers_on_with_settle_delay
    );

    fn smoke_i2c_hid_pm_resume_goodix_0d42_delays_wakeup() -> TestResult {
        // Goodix 27c6:0d42 (Linux
        // `I2C_HID_QUIRK_DELAY_WAKEUP_AFTER_RESUME`): resume waits
        // 1500 ms BEFORE the wakeup, and the whole resume takes at
        // least the quirk delay (plus the 60 ms PWR_ON settle
        // inside `set_power`). 0d42 carries no RESET_ON_RESUME, so
        // Linux never RESETs it on resume (issue #2816): the
        // SET_POWER(ON) wakeup is the only wire frame after the
        // wait.
        let Some(bus) = record_mock_device_for(
            None,
            crate::hid_goodix::GOODIX_VENDOR_ID,
            crate::hid_goodix::GOODIX_0D42,
        ) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        let devices = __devices_for_test();
        let start = narf_time::Instant::now();
        if run(__resume_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("resume_one errored on a healthy mock bus");
        }
        if elapsed_ns_since(start) < 1_400_000_000 {
            return TestResult::Fail("0d42 resume did not wait out the 1500 ms wakeup delay");
        }
        let writes = bus.writes();
        if writes.iter().any(|w| is_reset_frame(w.as_slice())) {
            return TestResult::Fail("0d42 resume must not RESET");
        }
        if writes.len() != 2 {
            return TestResult::Fail("0d42 resume must emit only SET_POWER(ON)");
        }
        if writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
            return TestResult::Fail("SET_POWER(ON) frame bytes wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_resume_goodix_0d42_delays_wakeup
    );

    fn smoke_i2c_hid_pm_record_is_idempotent_per_bus_addr() -> TestResult {
        let Some(bus) = record_mock_device(None) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        if __device_count_for_test() != 1 {
            return TestResult::Fail("first record did not yield one device");
        }
        // Record the same device again: still one entry, and a
        // suspend still emits exactly one SET_POWER(SLEEP).
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let driver = I2cHidDriver::from_descriptor(
            bus_dyn,
            0x2c,
            0x0001,
            HidDescriptor::parse(&make_descriptor_bytes()).unwrap(),
        );
        record_device(&driver, None, VendorMode::None, I2cHidWakeup::default());
        if __device_count_for_test() != 1 {
            return TestResult::Fail("re-record duplicated the device entry");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_record_is_idempotent_per_bus_addr
    );

    fn smoke_i2c_hid_pm_suspend_arms_wake_irq_and_resume_disarms() -> TestResult {
        // A wakeup-capable device (GpioInt wake bit, vector 48 — a
        // valid interrupt vector on both arches) arms its vector on
        // suspend and disarms it on resume; the wire still sees
        // SET_POWER(SLEEP) first.
        let gpio = fake_gpio(Some(48));
        let wakeup = I2cHidWakeup {
            may_wakeup: true,
            line: gpio_line(gpio.clone()),
        };
        let Some(bus) = record_mock_device_wakeup(None, 0x04F3, 0x3045, 0x2c, wakeup) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        if narf_interrupts::wake::wake_armed(48) {
            return TestResult::Fail("wake vector armed before suspend");
        }
        let devices = __devices_for_test();
        if run(__suspend_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("suspend_one errored on a healthy mock bus");
        }
        if !narf_interrupts::wake::wake_armed(48) {
            return TestResult::Fail("suspend did not arm the wake vector");
        }
        let writes = bus.writes();
        if writes.len() != 2 || writes[1] != alloc::vec![0x05, 0x00, 0x01, 0x08] {
            return TestResult::Fail("suspend did not emit SET_POWER(SLEEP)");
        }
        if run(__resume_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("resume_one errored on a healthy mock bus");
        }
        if narf_interrupts::wake::wake_armed(48) {
            return TestResult::Fail("resume did not disarm the wake vector");
        }
        if *gpio.wake.lock() != [(WAKE_PIN, true), (WAKE_PIN, false)] {
            return TestResult::Fail("the pin's own wake setting did not follow");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_suspend_arms_wake_irq_and_resume_disarms
    );

    fn smoke_i2c_hid_pm_forget_device_drops_snapshot_and_disarms() -> TestResult {
        // Issue #2821: a pump that gives up must leave no PM state
        // behind (Linux `i2c_hid_remove` frees the driver data).
        // Record a wakeup-capable device, count one input wakeup
        // event, suspend it so its vector is armed (the pump died
        // inside the suspend window), then forget it: the snapshot,
        // the event count and the armed wake are all gone, so the
        // suspend hook no longer drives the dead device and a
        // re-probe starts from nothing.
        let wakeup = I2cHidWakeup {
            may_wakeup: true,
            line: gpio_line(fake_gpio(Some(48))),
        };
        let Some(bus) = record_mock_device_wakeup(None, 0x04F3, 0x3045, 0x2c, wakeup) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let driver = I2cHidDriver::from_descriptor(
            bus_dyn.clone(),
            0x2c,
            0x0001,
            HidDescriptor::parse(&make_descriptor_bytes()).unwrap(),
        );
        note_input_wakeup_event(&driver);
        if __wakeup_event_count_for_test(&driver) != 1 {
            return TestResult::Fail("input report did not count a wakeup event");
        }
        let devices = __devices_for_test();
        if run(__suspend_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("suspend_one errored on a healthy mock bus");
        }
        if !narf_interrupts::wake::wake_armed(48) {
            return TestResult::Fail("suspend did not arm the wake vector");
        }
        // Another slave address on the same bus is another device:
        // forgetting it must not touch this one.
        forget_device(&bus_dyn, 0x2d);
        if __device_count_for_test() != 1 || !narf_interrupts::wake::wake_armed(48) {
            return TestResult::Fail("forgetting another address dropped this device");
        }
        forget_device(&bus_dyn, 0x2c);
        if __device_count_for_test() != 0 {
            return TestResult::Fail("PM snapshot survived forget_device");
        }
        if narf_interrupts::wake::wake_armed(48) {
            return TestResult::Fail("forget_device left the wake vector armed");
        }
        if __wakeup_event_count_for_test(&driver) != 0 {
            return TestResult::Fail("forget_device left the wakeup event count");
        }
        // Idempotent, and a re-probe records a fresh snapshot.
        forget_device(&bus_dyn, 0x2c);
        record_device(&driver, None, VendorMode::None, I2cHidWakeup::default());
        if __device_count_for_test() != 1 {
            return TestResult::Fail("re-probe after forget did not record the device");
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_forget_device_drops_snapshot_and_disarms
    );

    fn smoke_i2c_hid_pm_suspend_does_not_arm_without_wakeup_source() -> TestResult {
        // No wakeup source — `may_wakeup` false (polled device /
        // GpioInt without the wake bit), or no routable vector:
        // suspend still SLEEPs, but nothing is armed. Other drivers
        // legitimately hold wake vectors armed from probe (the
        // PL031 RTC arms its SPI), so snapshot the armed set and
        // assert suspend adds nothing to it, rather than asserting
        // the global set is empty.
        let armed_before = narf_interrupts::wake::armed_vectors();
        let no_source = I2cHidWakeup {
            may_wakeup: false,
            line: gpio_line(fake_gpio(Some(48))),
        };
        let Some(bus) = record_mock_device_wakeup(None, 0x04F3, 0x3045, 0x2c, no_source) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        let devices = __devices_for_test();
        if run(__suspend_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("suspend_one errored on a healthy mock bus");
        }
        if narf_interrupts::wake::wake_armed(48) {
            return TestResult::Fail("suspend armed a wake vector for a non-wake device");
        }
        let _ = bus;
        let no_vector = I2cHidWakeup {
            may_wakeup: true,
            line: gpio_line(fake_gpio(None)),
        };
        let Some(_) = record_mock_device_wakeup(None, 0x04F3, 0x3045, 0x2c, no_vector) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        let devices = __devices_for_test();
        if run(__suspend_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("suspend_one errored on a healthy mock bus");
        }
        if narf_interrupts::wake::armed_vectors() != armed_before {
            return TestResult::Fail("suspend armed a vector with none configured");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_suspend_does_not_arm_without_wakeup_source
    );

    fn smoke_i2c_hid_pm_suspend_arm_is_idempotent() -> TestResult {
        // Two suspends without a resume in between arm once: one
        // resume disarms fully, so the shared vector's depth cannot
        // leak (and a second device on the same vector is not
        // disarmed early).
        let wakeup = I2cHidWakeup {
            may_wakeup: true,
            line: gpio_line(fake_gpio(Some(48))),
        };
        let Some(_) = record_mock_device_wakeup(None, 0x04F3, 0x3045, 0x2c, wakeup) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        let devices = __devices_for_test();
        if run(__suspend_one_for_test(&devices[0])).is_err()
            || run(__suspend_one_for_test(&devices[0])).is_err()
        {
            return TestResult::Fail("suspend_one errored on a healthy mock bus");
        }
        if !narf_interrupts::wake::wake_armed(48) {
            return TestResult::Fail("double suspend did not leave the wake vector armed");
        }
        if run(__resume_one_for_test(&devices[0])).is_err() {
            return TestResult::Fail("resume_one errored on a healthy mock bus");
        }
        if narf_interrupts::wake::wake_armed(48) {
            return TestResult::Fail("one resume did not fully disarm a doubly-suspended device");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_suspend_arm_is_idempotent
    );

    fn smoke_i2c_hid_pm_input_wakeup_event_counts_only_with_source() -> TestResult {
        // A recorded wakeup-capable device counts input events
        // (Linux `pm_wakeup_event`); an unrecorded device and a
        // recorded device without a source count nothing.
        let wakeup = I2cHidWakeup {
            may_wakeup: true,
            line: gpio_line(fake_gpio(Some(48))),
        };
        let Some(bus) = record_mock_device_wakeup(None, 0x04F3, 0x3045, 0x2c, wakeup) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let driver = I2cHidDriver::from_descriptor(
            bus_dyn,
            0x2c,
            0x0001,
            HidDescriptor::parse(&make_descriptor_bytes()).unwrap(),
        );
        note_input_wakeup_event(&driver);
        note_input_wakeup_event(&driver);
        if __wakeup_event_count_for_test(&driver) != 2 {
            return TestResult::Fail("wakeup-capable device did not count two input events");
        }
        let bus_dyn2: Arc<dyn I2cBus> = bus.clone();
        let unrecorded = I2cHidDriver::from_descriptor(
            bus_dyn2,
            0x2d,
            0x0001,
            HidDescriptor::parse(&make_descriptor_bytes()).unwrap(),
        );
        note_input_wakeup_event(&unrecorded);
        if __wakeup_event_count_for_test(&unrecorded) != 0 {
            return TestResult::Fail("unrecorded device counted a wakeup event");
        }
        let Some(_) =
            record_mock_device_wakeup(None, 0x04F3, 0x3045, 0x2c, I2cHidWakeup::default())
        else {
            return TestResult::Fail("setup descriptor read failed");
        };
        // The re-record replaces the snapshot with one that has no
        // wakeup source; the key (bus name, address) is unchanged.
        let bus_dyn3: Arc<dyn I2cBus> = bus.clone();
        let no_source = I2cHidDriver::from_descriptor(
            bus_dyn3,
            0x2c,
            0x0001,
            HidDescriptor::parse(&make_descriptor_bytes()).unwrap(),
        );
        note_input_wakeup_event(&no_source);
        if __wakeup_event_count_for_test(&no_source) != 0 {
            return TestResult::Fail("device without a wakeup source counted an input event");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_input_wakeup_event_counts_only_with_source
    );

    fn smoke_i2c_hid_pm_hook_prepare_resume_round_trip() -> TestResult {
        // End-to-end through the real registries: reset the
        // system-PM registry, register our hook, prepare via the
        // transition API, then resume — asserting the wire sees
        // SLEEP then ON (no RESET: the fixture has no
        // RESET_ON_RESUME quirk, issue #2816), and the transition
        // reports success. Proves the hook is actually reachable
        // from the suspend coordinator, not just callable directly.
        narf_power::system_pm::__reset_for_test();
        let Some(bus) = record_mock_device(None) else {
            return TestResult::Fail("setup descriptor read failed");
        };
        register_pm();
        if narf_power::system_pm::async_system_pm_count() != 1 {
            return TestResult::Fail("hook was not the only registered async hook");
        }
        let transition = run(narf_power::system_pm::prepare_async_system_pm());
        if !transition.succeeded() {
            return TestResult::Fail("prepare transition failed on a healthy mock bus");
        }
        let writes = bus.writes();
        if writes.len() != 2 || writes[1] != alloc::vec![0x05, 0x00, 0x01, 0x08] {
            return TestResult::Fail("prepare did not emit SET_POWER(SLEEP)");
        }
        let failures = run(transition.resume());
        if !failures.is_empty() {
            return TestResult::Fail("resume transition reported failures");
        }
        let writes = bus.writes();
        if writes.len() != 3 {
            return TestResult::Fail("resume did not emit exactly SET_POWER(ON) after prepare");
        }
        if writes[2] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
            return TestResult::Fail("resume wire sequence wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_hook_prepare_resume_round_trip
    );

    fn smoke_i2c_hid_pm_empty_prepare_is_noop_success() -> TestResult {
        narf_power::system_pm::__reset_for_test();
        __reset_for_test();
        register_pm();
        let transition = run(narf_power::system_pm::prepare_async_system_pm());
        if !transition.succeeded() {
            return TestResult::Fail("prepare with no devices must succeed");
        }
        if !run(transition.resume()).is_empty() {
            return TestResult::Fail("resume with no devices must report no failures");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_empty_prepare_is_noop_success
    );

    fn smoke_i2c_hid_pm_pump_drain_counter() -> TestResult {
        // Issue #2817: in-flight drain accounting.
        __reset_for_test();
        if !pump_drained() || !pump_read_begin() || pump_drained() {
            return TestResult::Fail("begin must count the read in flight");
        }
        if !pump_read_begin() {
            return TestResult::Fail("second concurrent read must begin");
        }
        pump_read_end();
        if pump_drained() {
            return TestResult::Fail("one read still in flight must not drain");
        }
        pump_read_end();
        if !pump_drained() {
            return TestResult::Fail("all reads ended must drain");
        }
        pump_read_end();
        if !pump_drained() {
            return TestResult::Fail("unmatched end must saturate, not wrap");
        }
        PUMP_SUSPENDED.store(true, core::sync::atomic::Ordering::Release);
        if pump_read_begin() || !pump_drained() {
            PUMP_SUSPENDED.store(false, core::sync::atomic::Ordering::Release);
            return TestResult::Fail("suspended pump must refuse new reads");
        }
        PUMP_SUSPENDED.store(false, core::sync::atomic::Ordering::Release);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-pm",
        smoke_i2c_hid_pm_pump_drain_counter
    );
}

/// Resume step ordering (issue #2817): Linux
/// `i2c_hid_resume` restores power, re-applies the vendor
/// mode, and only then re-enables the IRQ; the pump
/// unpauses last so it never reads a device whose mode is
/// not yet restored. This names the next step from the
/// four completion flags, in that order and no other.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum I2cHidResumeStep {
    RestorePower,
    ReapplyMode,
    EnableIrq,
    UnpausePump,
    Done,
}

/// Next resume step; a later flag set early never skips an
/// earlier incomplete step.
pub fn i2c_hid_resume_next(
    power_restored: bool,
    mode_reapplied: bool,
    irq_enabled: bool,
    pump_unpaused: bool,
) -> I2cHidResumeStep {
    if !power_restored {
        I2cHidResumeStep::RestorePower
    } else if !mode_reapplied {
        I2cHidResumeStep::ReapplyMode
    } else if !irq_enabled {
        I2cHidResumeStep::EnableIrq
    } else if !pump_unpaused {
        I2cHidResumeStep::UnpausePump
    } else {
        I2cHidResumeStep::Done
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_2817_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_i2c_hid_resume_order() -> TestResult {
        if i2c_hid_resume_next(false, true, true, true) != I2cHidResumeStep::RestorePower
            || i2c_hid_resume_next(true, false, true, true) != I2cHidResumeStep::ReapplyMode
            || i2c_hid_resume_next(true, true, false, true) != I2cHidResumeStep::EnableIrq
            || i2c_hid_resume_next(true, true, true, false) != I2cHidResumeStep::UnpausePump
            || i2c_hid_resume_next(true, true, true, true) != I2cHidResumeStep::Done
        {
            return TestResult::Fail("power -> mode -> IRQ -> pump, no skipping");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/i2c-hid", smoke_i2c_hid_resume_order);
}
