// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001, 2002 Andy Grover <andrew.grover@intel.com>
// Copyright (C) 2001, 2002 Paul Diefenbaugh <paul.s.diefenbaugh@intel.com>
// Linux sources for portions of this file:
// - drivers/acpi/ac.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/acpi/ac.c
//   Original authors: Andy Grover, Paul Diefenbaugh
// Modified for NARF. Attribution updated 2026-12-04.

//! ACPI AC Adapter (`ACPI0003`) — `_PSR` presence + notification stream.
//!
//! Spec: ACPI 6.5 §10.3 AC Adapters and Power Source Objects.
//!   <https://uefi.org/specs/ACPI/>
//!
//! Adapted from `drivers/acpi/ac.c` (Linux, GPL-2.0-or-later). NARF
//! is GPL-2.0-or-later since 2026-05-20.
//!
//! The AC adapter is the simplest of the §10 power-source family:
//! a `Device` with `_HID = "ACPI0003"` and a single `_PSR` method
//! returning `Integer(0)` (off-line / battery) or `Integer(1)`
//! (on-line / mains attached).
//!
//! # Notification-driven event stream
//!
//! ACPI fires `Notify(adapter, 0x80)` when the AC line state
//! transitions (cable plug / unplug). Userspace's "Plugged in →
//! Suspend?" prompt needs this signal in real time, not via a poll
//! loop. This module exposes a `subscribe` API that registers a
//! `Fn(&AcEvent)` callback; the platform/EC IRQ path drives
//! `notify(0x80)` which fans out to all subscribers. Polling
//! consumers (e.g. UI status bar) call `present()` instead.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/ac.c::{acpi_ac_get_state,get_ac_property,acpi_ac_notify}
//! for real _PSR results, error propagation and notifications. Existing Linux
//! adaptation attribution above is retained.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;

use narf_aml::eval::evaluate_method_value;
use narf_aml::{find_all_devices_by_hid, Value};
use narf_lib::sync::{shared_arc, IrqSafeSpinLock};
use narf_lib::tcb_arena::TcbVec;

/// One AC adapter device.
#[derive(Clone, Debug)]
pub struct AcAdapter {
    /// Fully-qualified namespace path, e.g. `"\\_SB.AC"` or
    /// `"\\_SB.PCI0.LPCB.ACAD"`. `_PSR` is evaluated against
    /// `<path>._PSR`.
    pub path: String,
}

/// Errors from `_PSR` evaluation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AcError {
    /// `_PSR` missing or method-not-found. ACPI 6.5 §10.3.2 makes
    /// `_PSR` mandatory for an `ACPI0003` device; firmware that
    /// omits it is broken.
    MethodMissing,
    /// The firmware method exists but could not be evaluated.
    EvalFailed,
    /// `_PSR` must return an integer, never a fabricated zero.
    InvalidValue,
    /// `_PSR`'s EC read timed out (ACPICA `AE_TIME`), or its attempt to
    /// enter the interpreter timed out behind another evaluation:
    /// transient, unlike the errors above — the adapter is fine and the
    /// next read may succeed. Callers report the state as unknown and keep
    /// their cached line state, as Linux's `acpi_ac_get_state` does
    /// (Refs #2745).
    Timeout,
}

impl AcError {
    /// Classify a failed `_PSR` evaluation: missing method, EC timeout,
    /// or a present method that failed for another reason.
    pub fn from_aml(error: narf_aml::AmlError) -> Self {
        match error {
            narf_aml::AmlError::MethodNotFound => Self::MethodMissing,
            narf_aml::AmlError::Timeout | narf_aml::AmlError::InterpreterTimeout => Self::Timeout,
            _ => Self::EvalFailed,
        }
    }
}

/// AC line transition event. Carried to subscribers via [`notify`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AcEvent {
    /// Cable was plugged in. `present == true` after this event.
    Plugged,
    /// Cable was unplugged. `present == false` after this event.
    Unplugged,
    /// State changed but we couldn't determine direction — `_PSR`
    /// query failed during the transition. The platform driver
    /// should resync by polling [`present`] a few ms later.
    Unknown,
}

impl AcAdapter {
    /// The adapter's line state, as Linux's `acpi_ac_get_state`: on a
    /// machine with the `ac_only` DMI quirk (see [`quirks`]) on-line
    /// without evaluating `_PSR`, else [`Self::read_psr`].
    pub fn present(&self) -> Result<bool, AcError> {
        present_with(quirks(), || self.read_psr())
    }

    /// Evaluate `<path>._PSR`. ACPI returns `Integer(0)` (off-line)
    /// or `Integer(1)` (on-line). Any non-zero value is on-line,
    /// matching Linux (drivers/acpi/ac.c reports the raw integer as
    /// `ONLINE`) and the other `_PSR` decoders in the tree.
    pub fn read_psr(&self) -> Result<bool, AcError> {
        let mut method = self.path.clone();
        method.push_str("._PSR");
        // `_PSR` must return an Integer: a void method fails closed
        // with `NoReturnValue` instead of reading as a fabricated
        // 0 (off-line).
        let value = evaluate_method_value(&method, &[]).map_err(AcError::from_aml)?;
        match value {
            Value::Integer(value) => Ok(value != 0),
            _ => Err(AcError::InvalidValue),
        }
    }
}

/// Core of [`AcAdapter::present`]: `acpi_ac_get_state` reports on-line
/// under `ac_only` before it would evaluate `_PSR`, so a missing or
/// failing `_PSR` neither fails the probe nor reads as unknown there.
fn present_with(
    quirks: AcQuirks,
    read: impl FnOnce() -> Result<bool, AcError>,
) -> Result<bool, AcError> {
    if quirks.ac_only {
        return Ok(true);
    }
    read()
}

// ── DMI quirks ──────────────────────────────────────────────────────
//
// Linux `acpi_ac_init` runs `dmi_check_system(ac_dmi_table)` before it
// registers the driver (drivers/acpi/ac.c, v7.4-rc5); each matching
// row's callback sets one of two module-wide knobs. (Refs #2741.)

/// The per-model AC quirks Linux's `ac_dmi_table` sets.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AcQuirks {
    /// `ac_sleep_before_get_state_ms`: how long a `Notify` on the
    /// adapter waits before `_PSR` is re-read. Firmware that notifies
    /// first and then sleeps in its EC `_Qxx` handler before updating
    /// the AC state would otherwise be read stale. 0: read at once.
    pub sleep_before_get_state_ms: u32,
    /// `ac_only`: the machine has no battery and its `_PSR` lies, so
    /// the adapter is always on-line and `_PSR` is never evaluated.
    pub ac_only: bool,
}

/// What a matching `ac_dmi_table` row's callback sets.
#[derive(Copy, Clone, Debug)]
enum AcDmiQuirk {
    /// `ac_only_quirk`.
    AcOnly,
    /// `thinkpad_e530_quirk`: `ac_sleep_before_get_state_ms = n`.
    SleepBeforeGetStateMs(u32),
}

/// One `dmi_system_id` row: `DMI_MATCH` (substring) on the system
/// vendor, when given, and on the product name.
#[derive(Debug)]
struct AcDmiRow {
    sys_vendor: Option<&'static str>,
    product_name: &'static str,
    quirk: AcDmiQuirk,
}

/// Linux `ac_dmi_table`, in its order.
const AC_DMI_TABLE: &[AcDmiRow] = &[
    // Kodlix GK45 returning incorrect state.
    AcDmiRow {
        sys_vendor: None,
        product_name: "GK45",
        quirk: AcDmiQuirk::AcOnly,
    },
    // Lenovo ThinkPad e530: its `_Qxx` notifies AC, then sleeps
    // before updating the state `_PSR` reads.
    AcDmiRow {
        sys_vendor: Some("LENOVO"),
        product_name: "32597CG",
        quirk: AcDmiQuirk::SleepBeforeGetStateMs(1000),
    },
];

/// `DMI_MATCH` in `dmi_matches`: the field exists and contains `substr`
/// (`strstr`). A field the table lacks never matches.
fn dmi_field_matches(field: Option<&[u8]>, substr: &str) -> bool {
    let needle = substr.as_bytes();
    field.is_some_and(|value| {
        needle.is_empty() || value.windows(needle.len()).any(|window| window == needle)
    })
}

/// `dmi_check_system(ac_dmi_table)` over the system vendor and product
/// name: every matching row applies its quirk.
fn quirks_for(sys_vendor: Option<&[u8]>, product_name: Option<&[u8]>) -> AcQuirks {
    let mut quirks = AcQuirks::default();
    for row in AC_DMI_TABLE {
        let vendor_matches = row
            .sys_vendor
            .is_none_or(|vendor| dmi_field_matches(sys_vendor, vendor));
        if !vendor_matches || !dmi_field_matches(product_name, row.product_name) {
            continue;
        }
        match row.quirk {
            AcDmiQuirk::AcOnly => quirks.ac_only = true,
            AcDmiQuirk::SleepBeforeGetStateMs(ms) => quirks.sleep_before_get_state_ms = ms,
        }
    }
    quirks
}

/// The quirks decided from the boot SMBIOS table, once it exists.
static QUIRKS: IrqSafeSpinLock<Option<AcQuirks>> = IrqSafeSpinLock::new(None);

/// This machine's AC quirks, from the SMBIOS system vendor and product
/// name. Decided once the boot DMI scan has a table; with none (no
/// SMBIOS, or asked before the scan) there are no quirks.
pub fn quirks() -> AcQuirks {
    if let Some(quirks) = *QUIRKS.lock() {
        return quirks;
    }
    let Some(table) = narf_firmware_smbios::boot_table() else {
        return AcQuirks::default();
    };
    // Decode with the lock dropped: it allocates, and the lock masks
    // interrupts.
    let ident = narf_firmware_smbios::DmiIdent::decode(table);
    let quirks = quirks_for(
        ident.get(narf_firmware_smbios::DmiField::SysVendor),
        ident.get(narf_firmware_smbios::DmiField::ProductName),
    );
    *QUIRKS.lock().get_or_insert(quirks)
}

// ── Discovery ───────────────────────────────────────────────────────

/// Enumerate every `ACPI0003` device in the namespace, whether or not
/// it probes. Drivers that register or read adapters use [`adapters`].
pub fn enumerate() -> Vec<AcAdapter> {
    find_all_devices_by_hid("ACPI0003")
        .into_iter()
        .map(|n| AcAdapter {
            path: n.path.to_string(),
        })
        .collect()
}

/// The adapters that probed, as Linux binds them once. `None` until the
/// first probe that found an `ACPI0003` device.
static PROBED: IrqSafeSpinLock<Option<TcbVec<AcAdapter>>> = IrqSafeSpinLock::new(None);

/// `acpi_ac_probe`: an adapter is bound only if its first `_PSR` read
/// succeeds. `acpi_ac_get_state` fails with `-ENODEV` when `_PSR` is
/// missing or fails to evaluate, and the probe returns that error, so
/// Linux registers no `power_supply` and installs no notify handler for
/// it. `read` is the `_PSR` read, injectable for tests.
fn probe_with(
    adapters: Vec<AcAdapter>,
    read: impl Fn(&AcAdapter) -> Result<bool, AcError>,
) -> Vec<AcAdapter> {
    adapters
        .into_iter()
        .filter(|adapter| read(adapter).is_ok())
        .collect()
}

/// The AC adapters that probed: every `ACPI0003` device whose `_PSR`
/// read succeeded the first time adapters were probed. Later reads
/// that fail are reported as unknown or as errors, but the adapter
/// stays registered, as a bound Linux driver does.
///
/// The list is kept once a probe has found an `ACPI0003` device; a call
/// that finds none (no namespace yet, or a desktop) probes again next
/// time.
pub fn adapters() -> Vec<AcAdapter> {
    if let Some(list) = PROBED.lock().as_ref() {
        return list.iter().cloned().collect();
    }
    let found = enumerate();
    if found.is_empty() {
        return found;
    }
    // Evaluate `_PSR` with the lock dropped: it runs AML, and the lock
    // masks interrupts.
    let probed = probe_with(found, AcAdapter::present);
    PROBED
        .lock()
        .get_or_insert(probed.into_iter().collect())
        .iter()
        .cloned()
        .collect()
}

/// True if **any** probed AC adapter reports on-line. Convenience for
/// the common laptop case (single AC) — multi-adapter machines (server
/// PSU rigs) should iterate [`adapters`] and inspect each.
///
/// Returns `false` with no adapters, or when none reads as on-line. An
/// adapter whose `_PSR` read fails is skipped, as
/// `__power_supply_is_system_supplied` skips a supply whose `ONLINE`
/// read fails; its own sysfs `online` reports the error.
pub fn present() -> bool {
    adapters()
        .iter()
        .any(|adapter| matches!(adapter.present(), Ok(true)))
}

/// Fallible AC state for callers that must tell "on battery" from
/// "cannot tell": `Some(true)` if any probed adapter reports on-line,
/// `Some(false)` if adapters exist and all report off-line, `None`
/// when there is no adapter to read (desktop / VM) or any `_PSR`
/// fails to evaluate. Unlike [`present`], doubt does not resolve to
/// off here.
pub fn online_state() -> Option<bool> {
    read_present_from(&adapters())
}

// ── Notification fan-out ────────────────────────────────────────────

type Subscriber = Arc<dyn Fn(&AcEvent) + Send + Sync + 'static>;

/// Subscribers + cached last-known-state. The cache lets `notify`
/// fire the right event variant (Plugged vs Unplugged) without an
/// AML round-trip in the IRQ path, which can be measured in ms on
/// real silicon (slow EC reads via the AML interpreter).
struct State {
    subscribers: TcbVec<Subscriber>,
    /// `None` until the first notify or first explicit
    /// `set_present()`.
    last_present: Option<bool>,
}

static STATE: IrqSafeSpinLock<State> = IrqSafeSpinLock::new(State {
    subscribers: TcbVec::new(),
    last_present: None,
});

impl core::fmt::Debug for State {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("State")
            .field("subscribers", &self.subscribers.len())
            .field("last_present", &self.last_present)
            .finish()
    }
}

/// Register a callback for AC plug/unplug events. The callback runs
/// inline from whichever context calls [`notify`] (typically an IRQ
/// dispatch). Keep it short.
pub fn subscribe<F>(cb: F)
where
    F: Fn(&AcEvent) + Send + Sync + 'static,
{
    STATE.lock().subscribers.push(shared_arc(cb));
}

/// Number of registered subscribers. Mostly for tests.
pub fn subscriber_count() -> usize {
    STATE.lock().subscribers.len()
}

/// Force the cached "last present" state. Used by tests to drive a
/// known transition without depending on a live `_PSR`.
pub fn set_present_for_test(present: bool) {
    STATE.lock().last_present = Some(present);
}

/// Reset state for tests. Drops all subscribers and clears the cache.
#[doc(hidden)]
pub fn __reset_for_test() {
    let mut g = STATE.lock();
    g.subscribers.clear();
    g.last_present = None;
}

/// Handle a Notify(adapter, 0x80) event. Re-reads `_PSR` (best
/// effort), determines the direction (plug vs unplug) by comparing
/// against the cached previous state, and fans out to subscribers.
///
/// If `_PSR` is unreadable for any reason, emits [`AcEvent::Unknown`]
/// so subscribers know to resync, and leaves the cache untouched.
pub fn notify() {
    notify_from_read(read_present_from(&adapters()));
}

/// Core of [`notify`], split out so tests can inject the `_PSR` read.
///
/// `None` (no adapters, or any `_PSR` failed to evaluate) fans out
/// [`AcEvent::Unknown`] and leaves the cache untouched, as Linux's
/// `acpi_ac_get_state` does (`ACPI_AC_STATUS_UNKNOWN` + `-ENODEV`,
/// drivers/acpi/ac.c) — a transient EC timeout while plugged in must
/// not be reported as an unplug. `Some(now)` always delivers the
/// direction, even when unchanged: ACPI 6.5 §5.6.6.1 lets firmware
/// re-issue 0x80 to mean "resync".
fn notify_from_read(read: Option<bool>) -> AcEvent {
    let event = match read {
        None => AcEvent::Unknown,
        Some(now) => {
            STATE.lock().last_present = Some(now);
            if now {
                AcEvent::Plugged
            } else {
                AcEvent::Unplugged
            }
        }
    };
    fanout(&event);
    event
}

/// Read `_PSR` once and seed the cached state, silently. Linux reads
/// the state at probe, before the notify handler is installed
/// (drivers/acpi/ac.c `acpi_ac_probe`), so the first real Notify is a
/// genuine edge rather than a spurious change. An unreadable `_PSR`
/// leaves the cache unprimed.
fn prime(adapters: &[AcAdapter]) {
    if let Some(now) = read_present_from(adapters) {
        STATE.lock().last_present = Some(now);
    }
}

/// Test helper / IRQ-handler entry: explicitly drive a known event.
/// Useful when the cache mis-tracks (e.g. boot-time first notify
/// arrives before `_PSR` has been polled).
pub fn notify_with(event: AcEvent) {
    {
        let mut g = STATE.lock();
        g.last_present = Some(matches!(event, AcEvent::Plugged));
    }
    fanout(&event);
}

// ── Resume-time re-read ─────────────────────────────────────────────
//
// Linux `acpi_ac_resume` (`drivers/acpi/ac.c:243-256`) re-reads
// `_PSR` on `PM_POST_SUSPEND`, compares against the cached state,
// and notifies only on a genuine change — a cable plugged or
// unplugged while the machine slept must not wait for the next
// Notify or poll to be observed, and an unchanged line must not
// re-fire the subscribers. (Refs #2737.)
//
// The read is fallible on purpose, unlike [`present`]: a `_PSR`
// evaluation failure is "unknown", not "offline" (the module docs
// above promise `Unknown` + untouched cache, and Linux reports
// `ACPI_AC_STATUS_UNKNOWN` + `-ENODEV`). Collapsing the error to
// offline here would fan out a bogus `Unplugged` on every resume
// whose EC is slow to answer. The missing-`_PSR`-degrades-to-
// offline shape is audit item B-16, not this lane — this function
// only refuses to fabricate a direction.

/// Fallible `_PSR` read across all enumerated adapters: `Some(true)`
/// if any adapter reports on-line, `Some(false)` if adapters exist
/// and all report off-line, `None` when there is nothing to read
/// (no adapters) or any adapter's `_PSR` fails to evaluate.
fn read_present_from(adapters: &[AcAdapter]) -> Option<bool> {
    if adapters.is_empty() {
        return None;
    }
    let mut online = false;
    for adapter in adapters {
        match adapter.present() {
            Ok(true) => online = true,
            Ok(false) => {}
            Err(_) => return None,
        }
    }
    Some(online)
}

/// Core of [`resume`]: reconcile one (possibly failed) `_PSR` read
/// against the cached `last_present`, fanning out only on a genuine
/// transition. Returns the event fanned out, if any.
///
/// - `None` (adapters present but `_PSR` unreadable): leave the
///   cache untouched and fan out `Unknown`, so subscribers know to
///   resync by polling [`present`] a few ms later.
/// - Cache `None` (never primed): prime silently — a first
///   observation is not a transition.
/// - Same state: no fan-out (Linux notifies only on change).
fn resume_from_read(read: Option<bool>) -> Option<AcEvent> {
    let event = match read {
        None => AcEvent::Unknown,
        Some(now) => {
            let mut g = STATE.lock();
            match g.last_present {
                // First observation primes the cache, silently.
                None => {
                    g.last_present = Some(now);
                    return None;
                }
                Some(prev) if prev == now => return None,
                Some(_) => {
                    g.last_present = Some(now);
                    if now {
                        AcEvent::Plugged
                    } else {
                        AcEvent::Unplugged
                    }
                }
            }
        }
    };
    fanout(&event);
    Some(event)
}

/// Re-read `_PSR` for every enumerated adapter and reconcile it
/// with the cached state, fanning out only on a genuine plug /
/// unplug across suspend. Called from the resume hook
/// ([`crate::monitor::resume_refresh`]); returns the event fanned
/// out, if any.
///
/// No adapters enumerated (desktop / VM): `None`, no fan-out —
/// there is no AC device to resume, matching Linux (no
/// `acpi_device`, no resume handler).
pub fn resume() -> Option<AcEvent> {
    let adapters = adapters();
    if adapters.is_empty() {
        return None;
    }
    resume_from_read(read_present_from(&adapters))
}

fn fanout(event: &AcEvent) {
    // Snapshot the subscribers and call them with the lock dropped: the
    // lock masks interrupts, and a subscriber may evaluate AML or talk
    // to firmware (amd_pmf re-pushes power limits). A callback that
    // subscribes again during delivery lands in the next event.
    let subscribers: Vec<Subscriber> = STATE.lock().subscribers.clone().into();
    for cb in &subscribers {
        cb(event);
    }
}

/// `acpi_ac_notify`: every Notify on an AC adapter (status change 0x80,
/// bus check, device check, or anything else — Linux falls through to the
/// same refresh) re-reads `_PSR` and fans the result out. With the
/// ThinkPad e530 quirk the read waits `ac_sleep_before_get_state_ms`
/// for the EC to settle.
fn ac_notify(_target: &str, _value: u64) {
    notify_after_settle(quirks(), notify, schedule_settled_notify);
}

/// Core of [`ac_notify`]: read now, or hand the settle delay to `defer`.
///
/// Linux runs the notify handler from the `kacpi_notify` workqueue and
/// `msleep`s there while the firmware's `_Qxx` — which issued the
/// `Notify` — carries on and updates the AC state. NARF dispatches a
/// `Notify` synchronously from inside that `_Qxx` evaluation, so
/// sleeping here would hold the `_Qxx` back too and still read the
/// stale state: the read is deferred to a work instead.
fn notify_after_settle(quirks: AcQuirks, read_now: impl FnOnce(), defer: impl FnOnce(u32)) {
    match quirks.sleep_before_get_state_ms {
        0 => read_now(),
        ms => defer(ms),
    }
}

/// The deferred [`notify`] of an adapter `Notify` whose EC needs time to
/// settle. Not deferrable: the read is due even on an idle CPU.
static SETTLE_WORK: narf_scheduler::workqueue::DelayedWork =
    narf_scheduler::workqueue::DelayedWork::new(
        narf_scheduler::workqueue::WorkFn::Sync(settle_work_fn),
        false,
    );

/// Latest jiffy at which a deferred notify's settle delay ends. A
/// `Notify` that arrives while [`SETTLE_WORK`] is already queued cannot
/// queue it again; the work reads it from here and re-reads once that
/// `Notify` has settled too.
static SETTLE_DUE: AtomicU64 = AtomicU64::new(0);

fn schedule_settled_notify(ms: u32) {
    let delay = narf_time::timer::msecs_to_jiffies(u64::from(ms));
    SETTLE_DUE.fetch_max(
        narf_time::timer::jiffies().saturating_add(delay),
        core::sync::atomic::Ordering::AcqRel,
    );
    queue_settle_work(delay);
}

fn queue_settle_work(delay_jiffies: u64) {
    // SAFETY: the delayed work is a static. Already queued: its pending
    // run picks this delay up from `SETTLE_DUE`.
    unsafe {
        narf_scheduler::workqueue::queue_delayed_work(
            narf_scheduler::workqueue::system_wq(),
            &SETTLE_WORK,
            delay_jiffies,
        )
    };
}

/// How long after `now` the settle work must run again so the `Notify`
/// whose delay ends at `due` is read settled; `None` when it already is.
fn settle_requeue_delay(due: u64, now: u64) -> Option<u64> {
    due.checked_sub(now).filter(|&delay| delay > 0)
}

fn settle_work_fn(_: narf_scheduler::workqueue::WorkRef) {
    // Load the deadline before reading: a `Notify` after this point
    // queues the (no longer pending) work itself.
    let due = SETTLE_DUE.load(core::sync::atomic::Ordering::Acquire);
    let now = narf_time::timer::jiffies();
    notify();
    if let Some(delay) = settle_requeue_delay(due, now) {
        queue_settle_work(delay);
    }
}

/// A battery status `Notify` (0x80) arrived: re-read the adapters and fan
/// out only if the plug state genuinely changed. Adapted from Linux
/// `acpi_ac_battery_notify` (drivers/acpi/ac.c, v7.4-rc5; Copyright
/// Andy Grover, Paul Diefenbaugh) — recovers a lost AC notify, e.g. on
/// the HP Pavilion dv6-6179er quirk described there. No adapters,
/// or an unreadable `_PSR`, never fabricates a plug/unplug here.
pub fn battery_notified() {
    let adapters = adapters();
    if adapters.is_empty() {
        return;
    }
    if let Some(now) = read_present_from(&adapters) {
        let _ = resume_from_read(Some(now));
    }
}

/// Route ACPI `Notify` on every probed `ACPI0003` adapter to [`notify`],
/// as Linux's AC driver does. An adapter whose `_PSR` failed at probe
/// gets no handler, as `acpi_ac_probe` fails before installing one.
/// Returns how many adapters were wired. Call once, after the namespace
/// is loaded.
pub fn install_notify_handlers() -> usize {
    let adapters = adapters();
    prime(&adapters);
    for adapter in &adapters {
        narf_aml::sync::register_notify_handler(&adapter.path, ac_notify);
    }
    adapters.len()
}

// ── Tests ───────────────────────────────────────────────────────────

mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// #2745: a timed-out `_PSR` is its own error, not a missing method
    /// or a generic failure.
    fn smoke_ac_psr_error_taxonomy() -> TestResult {
        use narf_aml::AmlError;
        if AcError::from_aml(AmlError::MethodNotFound) != AcError::MethodMissing
            || AcError::from_aml(AmlError::Timeout) != AcError::Timeout
            || AcError::from_aml(AmlError::InterpreterTimeout) != AcError::Timeout
            || AcError::from_aml(AmlError::ExecutionLimit) != AcError::EvalFailed
            || AcError::from_aml(AmlError::FieldAccess) != AcError::EvalFailed
            || AcError::from_aml(AmlError::NoReturnValue) != AcError::EvalFailed
        {
            return TestResult::Fail("_PSR AML error collapsed into the wrong AcError");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/ac", smoke_ac_psr_error_taxonomy);

    fn smoke_ac_psr_presence_decode() -> TestResult {
        // Drive notify_with directly — bypasses _PSR by definition.
        __reset_for_test();
        let plugged_count = alloc::sync::Arc::new(AtomicU32::new(0));
        let unplugged_count = alloc::sync::Arc::new(AtomicU32::new(0));
        let unknown_count = alloc::sync::Arc::new(AtomicU32::new(0));

        let p = plugged_count.clone();
        let u = unplugged_count.clone();
        let k = unknown_count.clone();
        subscribe(move |e| match e {
            AcEvent::Plugged => {
                p.fetch_add(1, Ordering::SeqCst);
            }
            AcEvent::Unplugged => {
                u.fetch_add(1, Ordering::SeqCst);
            }
            AcEvent::Unknown => {
                k.fetch_add(1, Ordering::SeqCst);
            }
        });

        if subscriber_count() != 1 {
            return TestResult::Fail("subscribe did not append to the list");
        }

        notify_with(AcEvent::Plugged);
        if plugged_count.load(Ordering::SeqCst) != 1 {
            return TestResult::Fail("Plugged event was not delivered");
        }

        notify_with(AcEvent::Unplugged);
        if unplugged_count.load(Ordering::SeqCst) != 1 {
            return TestResult::Fail("Unplugged event was not delivered");
        }

        // Multiple subscribers all receive the event.
        let p2 = plugged_count.clone();
        subscribe(move |e| {
            if matches!(e, AcEvent::Plugged) {
                p2.fetch_add(10, Ordering::SeqCst);
            }
        });
        notify_with(AcEvent::Plugged);
        // First subscriber: +1; second: +10. Plus the prior +1 = 12.
        if plugged_count.load(Ordering::SeqCst) != 12 {
            return TestResult::Fail("fanout did not deliver to all subscribers");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/ac", smoke_ac_psr_presence_decode);

    fn smoke_ac_notify_tracks_cached_state() -> TestResult {
        __reset_for_test();
        // Force the cache so notify() doesn't try to evaluate _PSR
        // (no AML namespace in unit tests).
        set_present_for_test(false);

        let last_event = alloc::sync::Arc::new(IrqSafeSpinLock::new(AcEvent::Unknown));
        let le_cb = last_event.clone();
        subscribe(move |e| {
            *le_cb.lock() = *e;
        });

        // Drive an explicit Plugged event. Cache should update.
        notify_with(AcEvent::Plugged);
        if *last_event.lock() != AcEvent::Plugged {
            return TestResult::Fail("subscriber didn't receive Plugged");
        }
        // Verify cache via observation: a second notify_with(Plugged)
        // should still deliver Plugged (no dedup at this layer).
        notify_with(AcEvent::Plugged);
        if *last_event.lock() != AcEvent::Plugged {
            return TestResult::Fail("repeat Plugged was dropped");
        }
        notify_with(AcEvent::Unplugged);
        if *last_event.lock() != AcEvent::Unplugged {
            return TestResult::Fail("Unplugged after Plugged lost in fanout");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/ac", smoke_ac_notify_tracks_cached_state);

    fn smoke_ac_resume_change_only_fanout() -> TestResult {
        // Drives the resume core with injected _PSR reads — no live
        // AML namespace in unit tests. Mirrors Linux's
        // `acpi_ac_resume` (drivers/acpi/ac.c:243-256): re-read,
        // compare, notify only on change. (Refs #2737.)
        __reset_for_test();
        let events: alloc::sync::Arc<IrqSafeSpinLock<Vec<AcEvent>>> =
            alloc::sync::Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let ev = events.clone();
        subscribe(move |e| {
            ev.lock().push(*e);
        });

        // Cache unprimed: the first read primes silently — a first
        // observation is not a transition.
        if resume_from_read(Some(true)).is_some() {
            return TestResult::Fail("resume must prime the cache silently, not fan out");
        }
        if !events.lock().is_empty() {
            return TestResult::Fail("priming resume fanned out an event");
        }
        // Same state across resume: no fan-out.
        if resume_from_read(Some(true)).is_some() {
            return TestResult::Fail("unchanged resume must not fan out");
        }
        // Genuine transition: fan out once, cache updated.
        if resume_from_read(Some(false)) != Some(AcEvent::Unplugged) {
            return TestResult::Fail("unplug transition must fan out Unplugged");
        }
        if events.lock().len() != 1 {
            return TestResult::Fail("exactly one event must be fanned out");
        }
        // Unreadable _PSR: Unknown, and the cache stays untouched
        // — the next good read still compares against the
        // pre-failure state.
        if resume_from_read(None) != Some(AcEvent::Unknown) {
            return TestResult::Fail("failed _PSR read must fan out Unknown");
        }
        if resume_from_read(Some(false)).is_some() {
            return TestResult::Fail("cache must be untouched by a failed _PSR read");
        }
        // Back on-line: Plugged.
        if resume_from_read(Some(true)) != Some(AcEvent::Plugged) {
            return TestResult::Fail("re-plug transition must fan out Plugged");
        }
        if events.lock().len() != 3 {
            return TestResult::Fail("expected exactly three fanned-out events");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/ac", smoke_ac_resume_change_only_fanout);

    fn smoke_ac_notify_unreadable_psr_is_unknown() -> TestResult {
        // A failed `_PSR` read must fan out Unknown and leave the
        // cache alone — never fabricate an unplug. (Refs #2739.)
        __reset_for_test();
        set_present_for_test(true);
        let events: alloc::sync::Arc<IrqSafeSpinLock<Vec<AcEvent>>> =
            alloc::sync::Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let ev = events.clone();
        subscribe(move |e| {
            ev.lock().push(*e);
        });
        if notify_from_read(None) != AcEvent::Unknown {
            return TestResult::Fail("unreadable _PSR must fan out Unknown");
        }
        if STATE.lock().last_present != Some(true) {
            return TestResult::Fail("unreadable _PSR must not touch the cache");
        }
        if notify_from_read(Some(false)) != AcEvent::Unplugged {
            return TestResult::Fail("readable offline _PSR must fan out Unplugged");
        }
        if STATE.lock().last_present != Some(false) {
            return TestResult::Fail("readable _PSR must update the cache");
        }
        if read_present_from(&[]).is_some() {
            return TestResult::Fail("no adapters must read as None, not offline");
        }
        if events.lock().len() != 2 {
            return TestResult::Fail("expected exactly two fanned-out events");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/ac", smoke_ac_notify_unreadable_psr_is_unknown);

    /// `acpi_ac_probe` (#2739): an adapter whose first `_PSR` read fails
    /// (missing, failed, or not an integer) is not bound, so it gets no
    /// sysfs supply or notify handler and its errors don't turn every
    /// later read of the good adapters into "unknown".
    fn smoke_ac_probe_drops_adapters_whose_psr_fails() -> TestResult {
        let adapter = |path: &str| AcAdapter {
            path: String::from(path),
        };
        let found = alloc::vec![
            adapter("\\_SB.AC"),
            adapter("\\_SB.NOPS"),
            adapter("\\_SB.FAIL"),
            adapter("\\_SB.BADV"),
            adapter("\\_SB.OFF"),
        ];
        let read = |a: &AcAdapter| match a.path.as_str() {
            "\\_SB.AC" => Ok(true),
            "\\_SB.OFF" => Ok(false),
            "\\_SB.NOPS" => Err(AcError::MethodMissing),
            "\\_SB.FAIL" => Err(AcError::EvalFailed),
            _ => Err(AcError::InvalidValue),
        };
        let probed = probe_with(found, read);
        let paths: Vec<&str> = probed.iter().map(|a| a.path.as_str()).collect();
        if paths != ["\\_SB.AC", "\\_SB.OFF"] {
            return TestResult::Fail("only adapters whose _PSR reads may probe");
        }
        if !probe_with(alloc::vec![adapter("\\_SB.NOPS")], read).is_empty() {
            return TestResult::Fail("an adapter without _PSR must fail its probe");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/ac", smoke_ac_probe_drops_adapters_whose_psr_fails);

    /// #2741: Linux `ac_dmi_table` — `DMI_MATCH` substrings, every
    /// field the row names must match, and a missing field never does.
    fn smoke_ac_dmi_quirk_table() -> TestResult {
        let e530 = AcQuirks {
            sleep_before_get_state_ms: 1000,
            ac_only: false,
        };
        let gk45 = AcQuirks {
            sleep_before_get_state_ms: 0,
            ac_only: true,
        };
        if quirks_for(Some(b"LENOVO"), Some(b"32597CG")) != e530 {
            return TestResult::Fail("ThinkPad e530 must wait 1 s before re-reading _PSR");
        }
        if quirks_for(Some(b"Kodlix"), Some(b"Kodlix GK45")) != gk45
            || quirks_for(None, Some(b"GK45")) != gk45
        {
            return TestResult::Fail("Kodlix GK45 must be forced on-line");
        }
        let none = AcQuirks::default();
        if quirks_for(Some(b"Dell Inc."), Some(b"32597CG")) != none
            || quirks_for(Some(b"LENOVO"), None) != none
            || quirks_for(None, None) != none
            || quirks_for(Some(b"QEMU"), Some(b"Standard PC (Q35 + ICH9, 2009)")) != none
        {
            return TestResult::Fail("a machine outside ac_dmi_table must get no AC quirk");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/ac", smoke_ac_dmi_quirk_table);

    /// #2741: `ac_only` reports on-line without evaluating `_PSR`, so the
    /// adapter probes and reads on-line even when its `_PSR` fails.
    fn smoke_ac_only_quirk_forces_online() -> TestResult {
        let ac_only = AcQuirks {
            sleep_before_get_state_ms: 0,
            ac_only: true,
        };
        let evaluated = core::cell::Cell::new(false);
        let lying = || -> Result<bool, AcError> {
            evaluated.set(true);
            Ok(false)
        };
        if present_with(ac_only, lying) != Ok(true) || evaluated.get() {
            return TestResult::Fail("ac_only must report on-line without evaluating _PSR");
        }
        if present_with(AcQuirks::default(), || Ok(false)) != Ok(false)
            || present_with(AcQuirks::default(), || Err(AcError::Timeout)) != Err(AcError::Timeout)
        {
            return TestResult::Fail("without a quirk _PSR must be read as is");
        }
        let found = alloc::vec![AcAdapter {
            path: String::from("\\_SB.AC"),
        }];
        let probed = probe_with(found, |_| {
            present_with(ac_only, || Err(AcError::MethodMissing))
        });
        if probed.len() != 1 {
            return TestResult::Fail("ac_only adapter must probe even without _PSR");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/ac", smoke_ac_only_quirk_forces_online);

    /// #2741: with `ac_sleep_before_get_state_ms` set, a `Notify` does
    /// not read `_PSR` inline (inside the `_Qxx` that is still updating
    /// it) but defers the read by the quirk's delay; without it the read
    /// is immediate. A `Notify` that lands while the deferred read is
    /// queued gets a second read once its own delay has passed.
    fn smoke_ac_notify_waits_for_ec_settle() -> TestResult {
        let e530 = AcQuirks {
            sleep_before_get_state_ms: 1000,
            ac_only: false,
        };
        let read = core::cell::Cell::new(false);
        let deferred = core::cell::Cell::new(None);
        notify_after_settle(e530, || read.set(true), |ms| deferred.set(Some(ms)));
        if read.get() || deferred.get() != Some(1000) {
            return TestResult::Fail("e530 Notify must defer the _PSR read by 1000 ms");
        }
        deferred.set(None);
        notify_after_settle(
            AcQuirks::default(),
            || read.set(true),
            |ms| deferred.set(Some(ms)),
        );
        if !read.get() || deferred.get().is_some() {
            return TestResult::Fail("without the quirk a Notify must read _PSR at once");
        }
        if settle_requeue_delay(250, 100) != Some(150)
            || settle_requeue_delay(100, 100).is_some()
            || settle_requeue_delay(0, 100).is_some()
        {
            return TestResult::Fail("settle work must re-read only for a Notify not yet settled");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/ac", smoke_ac_notify_waits_for_ec_settle);
}
