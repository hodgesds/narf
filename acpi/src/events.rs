// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/acpi/sysfs.c (gpe_count, fixed_event_count,
// acpi_irq_stats_init), drivers/acpi/osl.c::acpi_irq (acpi_irq_handled,
// acpi_irq_not_handled), drivers/acpi/acpica/evevent.c
// (acpi_ev_fixed_event_detect, acpi_ev_fixed_event_dispatch),
// drivers/acpi/acpica/evxfevnt.c (acpi_enable_event, acpi_disable_event,
// acpi_clear_event, acpi_get_event_status) and evgpeinit.c
// (acpi_ev_gpe_initialize). Linux kernel credits: see LICENSES.md.

//! ACPI event accounting and fixed-event control.
//!
//! The counters behind `/sys/firmware/acpi/interrupts/`: one per GPE the
//! SCI dispatched, one per fixed event, every GPE (`gpe_all`), SCIs that
//! found work (`sci`) or none (`sci_not`), and events outside the counted
//! range (`error`). All are `u32` atomics bumped from the SCI handler.
//! Fixed events are ACPICA's five PM1 events, with the status flags of
//! `acpi_get_event_status` and the enable / disable / clear operations of
//! `evxfevnt.c`.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use narf_lib::sync::SharedRegistryLock;

use super::{
    GpeBlockInfo, PM1_EN_GBL, PM1_EN_PWRBTN, PM1_EN_RTC, PM1_EN_SLPBTN, PM1_EN_TMR, PM1_STS_GBL,
    PM1_STS_PWRBTN, PM1_STS_RTC, PM1_STS_SLPBTN, PM1_STS_TMR,
};

/// `ACPI_EVENT_PMTIMER` .. `ACPI_EVENT_RTC`.
pub const ACPI_EVENT_PMTIMER: u8 = 0;
pub const ACPI_EVENT_GLOBAL: u8 = 1;
pub const ACPI_EVENT_POWER_BUTTON: u8 = 2;
pub const ACPI_EVENT_SLEEP_BUTTON: u8 = 3;
pub const ACPI_EVENT_RTC: u8 = 4;
/// `ACPI_NUM_FIXED_EVENTS`.
pub const ACPI_NUM_FIXED_EVENTS: u8 = 5;

/// `ACPI_EVENT_FLAG_*` (`acpi_event_status`).
pub const ACPI_EVENT_FLAG_ENABLED: u32 = 0x01;
pub const ACPI_EVENT_FLAG_WAKE_ENABLED: u32 = 0x02;
pub const ACPI_EVENT_FLAG_STATUS_SET: u32 = 0x04;
pub const ACPI_EVENT_FLAG_ENABLE_SET: u32 = 0x08;
pub const ACPI_EVENT_FLAG_HAS_HANDLER: u32 = 0x10;
pub const ACPI_EVENT_FLAG_MASKED: u32 = 0x20;

/// `acpi_gbl_fixed_event_info`: PM1 status and enable bit per event.
const FIXED_EVENT_BITS: [(u16, u16); ACPI_NUM_FIXED_EVENTS as usize] = [
    (PM1_STS_TMR, PM1_EN_TMR),
    (PM1_STS_GBL, PM1_EN_GBL),
    (PM1_STS_PWRBTN, PM1_EN_PWRBTN),
    (PM1_STS_SLPBTN, PM1_EN_SLPBTN),
    (PM1_STS_RTC, PM1_EN_RTC),
];

/// The PM1 `(status, enable)` bits of fixed event `event`.
pub fn fixed_event_bits(event: u8) -> Option<(u16, u16)> {
    FIXED_EVENT_BITS.get(usize::from(event)).copied()
}

// ── Counters ──────────────────────────────────────────────────────────

/// Per-GPE counters kept (FADT GPE numbers are 8-bit).
const MAX_COUNTED_GPES: usize = 256;

static GPE_COUNTS: [AtomicU32; MAX_COUNTED_GPES] = [const { AtomicU32::new(0) }; MAX_COUNTED_GPES];
static FIXED_COUNTS: [AtomicU32; ACPI_NUM_FIXED_EVENTS as usize] =
    [const { AtomicU32::new(0) }; ACPI_NUM_FIXED_EVENTS as usize];
/// `acpi_gpe_count`.
static GPE_ALL: AtomicU32 = AtomicU32::new(0);
/// `acpi_irq_handled` / `acpi_irq_not_handled`.
static SCI_HANDLED: AtomicU32 = AtomicU32::new(0);
static SCI_NOT_HANDLED: AtomicU32 = AtomicU32::new(0);
/// `COUNT_ERROR`.
static ERRORS: AtomicU32 = AtomicU32::new(0);
/// `num_gpes`, fixed when the SCI handler is installed.
static NUM_GPES: AtomicU32 = AtomicU32::new(0);

/// One of the counters of `/sys/firmware/acpi/interrupts/`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Counter {
    /// `gpeXX`.
    Gpe(u32),
    /// `ff_pmtimer` .. `ff_rt_clk`, by `ACPI_EVENT_*`.
    Fixed(u8),
    /// `gpe_all`.
    GpeAll,
    /// `sci`.
    Sci,
    /// `sci_not`.
    SciNot,
    /// `error`.
    Error,
}

/// `acpi_current_gpe_count` for the FADT blocks: GPE0's and GPE1's
/// `length / 2 * 8` GPEs, GPE1 ignored when it overlaps GPE0
/// (`acpi_ev_gpe_initialize`).
pub fn fadt_gpe_count(gpe0: Option<GpeBlockInfo>, gpe1: Option<GpeBlockInfo>) -> u32 {
    let count = |b: GpeBlockInfo| u32::from(b.byte_count / 2) * 8;
    let n0 = gpe0.map_or(0, count);
    let n1 = gpe1.map_or(0, |b| if n0 > b.base_gsi { 0 } else { count(b) });
    n0 + n1
}

/// `acpi_irq_stats_init`: fix the GPE count the per-GPE counters cover.
/// Called when the SCI handler is installed.
pub fn irq_stats_init() {
    NUM_GPES.store(
        fadt_gpe_count(super::gpe0_block(), super::gpe1_block()),
        Ordering::Release,
    );
}

/// `num_gpes`: the GPEs `gpe00` .. `gpeNN` cover.
pub fn num_gpes() -> u32 {
    NUM_GPES.load(Ordering::Acquire)
}

/// `gpe_count`: the SCI dispatched GPE `gpe`. Hard-IRQ safe.
pub fn gpe_count(gpe: u32) {
    GPE_ALL.fetch_add(1, Ordering::Relaxed);
    match GPE_COUNTS.get(gpe as usize) {
        Some(c) if gpe < num_gpes() => c.fetch_add(1, Ordering::Relaxed),
        _ => ERRORS.fetch_add(1, Ordering::Relaxed),
    };
}

/// `fixed_event_count`. Hard-IRQ safe.
pub fn fixed_event_count(event: u8) {
    match FIXED_COUNTS.get(usize::from(event)) {
        Some(c) => c.fetch_add(1, Ordering::Relaxed),
        None => ERRORS.fetch_add(1, Ordering::Relaxed),
    };
}

/// `acpi_irq`: one SCI, which found work to do or not. Hard-IRQ safe.
pub fn sci_count(handled: bool) {
    if handled {
        SCI_HANDLED.fetch_add(1, Ordering::Relaxed);
    } else {
        SCI_NOT_HANDLED.fetch_add(1, Ordering::Relaxed);
    }
}

fn slot(c: Counter) -> Option<&'static AtomicU32> {
    match c {
        Counter::Gpe(n) if n < num_gpes() => GPE_COUNTS.get(n as usize),
        Counter::Gpe(_) => None,
        Counter::Fixed(e) => FIXED_COUNTS.get(usize::from(e)),
        Counter::GpeAll => Some(&GPE_ALL),
        Counter::Sci => Some(&SCI_HANDLED),
        Counter::SciNot => Some(&SCI_NOT_HANDLED),
        Counter::Error => Some(&ERRORS),
    }
}

/// The counter's value (0 for a GPE beyond `num_gpes`).
pub fn count(c: Counter) -> u32 {
    slot(c).map_or(0, |s| s.load(Ordering::Relaxed))
}

/// Set a GPE or fixed-event counter (`all_counters[index].count = tmp`).
pub fn set_count(c: Counter, value: u32) {
    if let (Counter::Gpe(_) | Counter::Fixed(_), Some(s)) = (c, slot(c)) {
        s.store(value, Ordering::Relaxed);
    }
}

/// Writing `sci`: every counter cleared.
pub fn clear_counts() {
    for c in GPE_COUNTS.iter().chain(FIXED_COUNTS.iter()) {
        c.store(0, Ordering::Relaxed);
    }
    for c in [&GPE_ALL, &SCI_HANDLED, &SCI_NOT_HANDLED, &ERRORS] {
        c.store(0, Ordering::Relaxed);
    }
}

// ── Fixed-event handlers ──────────────────────────────────────────────

/// `acpi_gbl_fixed_event_handlers[event].handler != NULL`, one bit each.
static FIXED_HANDLERS: AtomicU8 = AtomicU8::new(0);

/// Record that fixed event `event` has a handler: the platform SCI path
/// for the power / sleep buttons and the RTC, the global lock for
/// `ACPI_EVENT_GLOBAL` (`acpi_install_fixed_event_handler`).
pub fn install_fixed_event_handler(event: u8) {
    if event < ACPI_NUM_FIXED_EVENTS {
        FIXED_HANDLERS.fetch_or(1 << event, Ordering::AcqRel);
    }
}

/// `acpi_remove_fixed_event_handler`.
pub fn remove_fixed_event_handler(event: u8) {
    if event < ACPI_NUM_FIXED_EVENTS {
        FIXED_HANDLERS.fetch_and(!(1 << event), Ordering::AcqRel);
    }
}

/// Whether fixed event `event` has a handler.
pub fn fixed_event_has_handler(event: u8) -> bool {
    event < ACPI_NUM_FIXED_EVENTS && FIXED_HANDLERS.load(Ordering::Acquire) & (1 << event) != 0
}

// ── Fixed-event subscribers ───────────────────────────────────────────
//
// Task-context subscribers for the button fixed events
// (`ACPI_EVENT_POWER_BUTTON` / `ACPI_EVENT_SLEEP_BUTTON`), the
// `acpi_install_fixed_event_handler` consumer shape (Linux
// drivers/acpi/acpica/evxfevnt.c) for drivers that are not the SCI
// dispatcher itself: a loadable module's ACPI button leaf subscribes
// through the KABI (`narf_acpi_fixed_event_subscribe`) and the
// platform SCI drain forwards each drained PWRBTN/SLPBTN bit here.
// Only the two button events are subscribable — the timer, global
// lock and RTC events have kernel owners (global lock, RTC alarm)
// and are refused, never silently widened.
//
// Identity is a kernel-minted, never-reused subscription id: a
// subscriber that unsubscribes (or whose module unloads) cannot be
// aliased by a later subscription, and dispatch snapshots the
// matching handlers under the lock, then calls them unlocked, so a
// handler may unsubscribe itself.

/// A fixed-event handler plus its opaque cookie, snapshotted under
/// the registry lock for unlocked dispatch.
type FixedEventHandler = (fn(u64, u8), u64);

/// One fixed-event subscription: event mask, handler, opaque cookie.
#[derive(Copy, Clone, Debug)]
struct FixedEventSubscriber {
    id: u64,
    mask: u8,
    handler: fn(u64, u8),
    cookie: u64,
}

/// Live subscriptions in fixed storage (the cap below is the
/// bound). Never a heap buffer: the first subscriber is a loadable
/// module's button leaf subscribing through the KABI inside its
/// protection domain, and a registry buffer grown there would sit
/// in that domain's keyed slab for the FRAME SCI drain to fault
/// on (the shared-allocation sweep).
static FIXED_SUBSCRIBERS: SharedRegistryLock<
    [Option<FixedEventSubscriber>; ACPI_FIXED_EVENT_MAX_SUBSCRIBERS],
> = SharedRegistryLock::new([None; ACPI_FIXED_EVENT_MAX_SUBSCRIBERS]);

/// Next subscription id. Monotonic, never reused; 0 is never minted
/// (it is the KABI's "no subscription" value).
static NEXT_SUBSCRIBER_ID: AtomicU64 = AtomicU64::new(1);

/// The subscribable fixed events: power and sleep buttons only.
pub const ACPI_FIXED_EVENT_SUBSCRIBABLE: u8 =
    (1 << ACPI_EVENT_POWER_BUTTON) | (1 << ACPI_EVENT_SLEEP_BUTTON);

/// Cap on live subscriptions (one button leaf per machine is the
/// expected shape; the cap bounds dispatch fan-out).
pub const ACPI_FIXED_EVENT_MAX_SUBSCRIBERS: usize = 16;

/// Subscribe `handler(cookie, event)` to the button fixed events in
/// `mask` (bits `1 << ACPI_EVENT_*`). Returns the subscription id,
/// or `None` for an empty/out-of-scope mask or a full registry.
/// The handler runs in task context (the SCI drain), never IRQ.
pub fn subscribe_fixed_events(mask: u8, handler: fn(u64, u8), cookie: u64) -> Option<u64> {
    if mask == 0 || mask & !ACPI_FIXED_EVENT_SUBSCRIBABLE != 0 {
        return None;
    }
    let mut g = FIXED_SUBSCRIBERS.lock();
    let slot = g.iter_mut().find(|slot| slot.is_none())?;
    let id = NEXT_SUBSCRIBER_ID.fetch_add(1, Ordering::AcqRel);
    *slot = Some(FixedEventSubscriber {
        id,
        mask,
        handler,
        cookie,
    });
    Some(id)
}

/// Drop subscription `id`. `false` when no such subscription exists
/// (already dropped, or minted by a previous load).
pub fn unsubscribe_fixed_events(id: u64) -> bool {
    let mut g = FIXED_SUBSCRIBERS.lock();
    match g.iter_mut().find(|slot| slot.is_some_and(|s| s.id == id)) {
        Some(slot) => {
            *slot = None;
            true
        }
        None => false,
    }
}

/// Deliver one drained button fixed event to its subscribers.
/// Called by the platform SCI drain (task context) for every
/// PWRBTN/SLPBTN bit it forwards; a no-op for other events and
/// while nobody is subscribed.
pub fn dispatch_fixed_event(event: u8) {
    if event >= ACPI_NUM_FIXED_EVENTS || ACPI_FIXED_EVENT_SUBSCRIBABLE & (1 << event) == 0 {
        return;
    }
    // Snapshot under the lock (bounded by the subscriber cap),
    // call unlocked: a handler may unsubscribe itself or register
    // further work without deadlocking the registry.
    let mut handlers: [Option<FixedEventHandler>; ACPI_FIXED_EVENT_MAX_SUBSCRIBERS] =
        [None; ACPI_FIXED_EVENT_MAX_SUBSCRIBERS];
    {
        let g = FIXED_SUBSCRIBERS.lock();
        for (slot, subscriber) in handlers.iter_mut().zip(g.iter().flatten()) {
            if subscriber.mask & (1 << event) != 0 {
                *slot = Some((subscriber.handler, subscriber.cookie));
            }
        }
    }
    for (handler, cookie) in handlers.into_iter().flatten() {
        handler(cookie, event);
    }
}

/// Live subscription count (diagnostics + fixtures).
pub fn fixed_event_subscriber_count() -> usize {
    FIXED_SUBSCRIBERS.lock().iter().flatten().count()
}

// ── PM1 enable register ───────────────────────────────────────────────

/// The PM1a/PM1b enable ports (upper half of each event block).
#[cfg(target_arch = "x86_64")]
fn pm1_enable_ports() -> [Option<u16>; 2] {
    let Some(pm) = super::fadt_pm() else {
        return [None, None];
    };
    if pm.pm1_evt_len < 2 {
        return [None, None];
    }
    let half = u64::from(pm.pm1_evt_len / 2);
    [pm.pm1a_evt, pm.pm1b_evt].map(|evt| (evt != 0).then(|| (evt + half) as u16))
}

/// `acpi_hw_register_read(ACPI_REGISTER_PM1_ENABLE)`: PM1a | PM1b.
#[cfg(target_arch = "x86_64")]
pub fn pm1_enable_read() -> u16 {
    pm1_enable_ports()
        .into_iter()
        .flatten()
        // SAFETY: PM1 enable port from a checksummed FADT.
        .map(|port| unsafe { narf_arch::x86_64::io_port::inw(port) })
        .fold(0, |a, b| a | b)
}

/// `acpi_write_bit_register(enable_register_id, value)`: read PM1 enable,
/// set or clear `bit`, write the result to PM1a and PM1b.
#[cfg(target_arch = "x86_64")]
fn pm1_enable_write_bit(bit: u16, set: bool) {
    /// `acpi_gbl_hardware_lock`: the SCI handler writes the register too.
    static HARDWARE_LOCK: narf_lib::sync::SharedRegistryLock<()> =
        narf_lib::sync::SharedRegistryLock::new(());
    let _guard = HARDWARE_LOCK.lock();
    let cur = pm1_enable_read();
    let value = if set { cur | bit } else { cur & !bit };
    for port in pm1_enable_ports().into_iter().flatten() {
        // SAFETY: PM1 enable port from a checksummed FADT.
        unsafe { narf_arch::x86_64::io_port::outw(port, value) };
    }
}

/// `acpi_get_event_status`: `ENABLED | ENABLE_SET` with the enable bit,
/// `STATUS_SET` with the status bit, `HAS_HANDLER` with a handler.
#[cfg(target_arch = "x86_64")]
pub fn fixed_event_status(event: u8) -> Option<u32> {
    let (sts, en) = fixed_event_bits(event)?;
    super::fadt_pm()?;
    let mut flags = 0;
    if fixed_event_has_handler(event) {
        flags |= ACPI_EVENT_FLAG_HAS_HANDLER;
    }
    if pm1_enable_read() & en != 0 {
        flags |= ACPI_EVENT_FLAG_ENABLED | ACPI_EVENT_FLAG_ENABLE_SET;
    }
    if super::pm1_status_read() & sts != 0 {
        flags |= ACPI_EVENT_FLAG_STATUS_SET;
    }
    Some(flags)
}

#[cfg(not(target_arch = "x86_64"))]
pub fn fixed_event_status(_event: u8) -> Option<u32> {
    None
}

/// `acpi_enable_event` / `acpi_disable_event`: write the enable bit and
/// read it back; `false` is `AE_NO_HARDWARE_RESPONSE` (or no such event).
#[cfg(target_arch = "x86_64")]
pub fn set_fixed_event_enabled(event: u8, enable: bool) -> bool {
    let Some((_, en)) = fixed_event_bits(event) else {
        return false;
    };
    pm1_enable_write_bit(en, enable);
    (pm1_enable_read() & en != 0) == enable
}

#[cfg(not(target_arch = "x86_64"))]
pub fn set_fixed_event_enabled(_event: u8, _enable: bool) -> bool {
    false
}

/// `acpi_clear_event`: write 1 to the event's PM1 status bit.
#[cfg(target_arch = "x86_64")]
pub fn clear_fixed_event(event: u8) {
    if let Some((sts, _)) = fixed_event_bits(event) {
        super::pm1_status_clear(sts);
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn clear_fixed_event(_event: u8) {}

/// Which fixed events the SCI dispatches, from PM1 status and enable:
/// ACPICA requires both bits (`acpi_ev_fixed_event_detect`). A status
/// bit latched while its enable was clear — firmware leftovers from
/// before the SCI was wired, a press in legacy mode — is stale, not
/// a press: dispatching it manufactures a power-button event (and
/// the power-off that follows) out of nothing.
pub fn fixed_events_fired(status: u16, enable: u16) -> u8 {
    let mut fired = 0;
    for (event, (sts, en)) in (0u8..).zip(FIXED_EVENT_BITS) {
        if status & sts != 0 && enable & en != 0 {
            fired |= 1 << event;
        }
    }
    fired
}

/// Whether any fixed event has both its status and its enable bit set.
fn any_fixed_event_active(status: u16, enable: u16) -> bool {
    FIXED_EVENT_BITS
        .iter()
        .any(|&(sts, en)| status & sts != 0 && enable & en != 0)
}

/// ACPICA `acpi_any_fixed_event_status_set`: a fixed event is latched and on,
/// and so can have raised the SCI.
#[cfg(target_arch = "x86_64")]
pub fn any_fixed_event_status_set() -> bool {
    any_fixed_event_active(super::pm1_status_read(), pm1_enable_read())
}

/// What one SCI's fixed-event pass found.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FixedEventPass {
    /// PM1 status bits of the power / sleep button and RTC events, for the
    /// platform's deferred notify.
    pub notify: u16,
    /// `ACPI_EVENT_GLOBAL` fired and has a handler.
    pub global_lock: bool,
    /// Any event with a handler fired (`ACPI_INTERRUPT_HANDLED`).
    pub handled: bool,
}

/// The SCI's fixed-event pass (`acpi_ev_fixed_event_detect` and
/// `acpi_ev_fixed_event_dispatch`): count each event that fired and clear
/// its status; an event without a handler is disabled. Hard-IRQ safe:
/// port I/O and atomics only.
#[cfg(target_arch = "x86_64")]
pub fn fixed_event_detect_irq() -> FixedEventPass {
    let status = super::pm1_status_read();
    if status == 0 {
        return FixedEventPass::default();
    }
    let enable = pm1_enable_read();
    let fired = fixed_events_fired(status, enable);
    let mut pass = FixedEventPass::default();
    for (event, (sts, en)) in (0u8..).zip(FIXED_EVENT_BITS) {
        if status & sts != 0 && enable & en == 0 {
            // Stale latch: clear it so arming the enable later cannot
            // replay it as a fresh event (ACPICA clears fixed status
            // on initialize and on enable for the same reason).
            super::pm1_status_clear(sts);
        }
        if fired & (1 << event) == 0 {
            continue;
        }
        fixed_event_count(event);
        super::pm1_status_clear(sts);
        match event {
            // The platform's SCI handler has theirs.
            ACPI_EVENT_POWER_BUTTON | ACPI_EVENT_SLEEP_BUTTON | ACPI_EVENT_RTC => {
                pass.notify |= sts;
                pass.handled = true;
            }
            _ if !fixed_event_has_handler(event) => pm1_enable_write_bit(en, false),
            ACPI_EVENT_GLOBAL => {
                pass.global_lock = true;
                pass.handled = true;
            }
            _ => pass.handled = true,
        }
    }
    pass
}

// ── Smoke tests ───────────────────────────────────────────────────────

fn smoke_acpi_event_counters() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let block = |base_gsi, byte_count| GpeBlockInfo {
        address: 0x700,
        byte_count,
        base_gsi,
        address_space: 1,
        bit_offset: 0,
        access_size: 1,
    };
    // GPE0 of 8 bytes is 32 GPEs; a GPE1 based at 32 adds its own, one
    // based inside GPE0 is ignored.
    if fadt_gpe_count(Some(block(0, 8)), None) != 32
        || fadt_gpe_count(Some(block(0, 8)), Some(block(32, 4))) != 48
        || fadt_gpe_count(Some(block(0, 8)), Some(block(31, 4))) != 32
        || fadt_gpe_count(None, Some(block(16, 4))) != 16
    {
        return TestResult::Fail("GPE count differs from acpi_ev_gpe_initialize");
    }
    // No event fires on status alone: a stale PWRBTN latch with its
    // enable clear must not manufacture a press.
    let all = FIXED_EVENT_BITS.iter().fold(0, |a, (s, _)| a | s);
    let all_en = FIXED_EVENT_BITS.iter().fold(0, |a, (_, e)| a | e);
    if fixed_events_fired(all, 0) != 0
        || fixed_events_fired(all, all_en) != 0b11111
        || fixed_events_fired(PM1_STS_PWRBTN, 0) != 0
        || fixed_events_fired(PM1_STS_PWRBTN, PM1_EN_PWRBTN) != 1 << ACPI_EVENT_POWER_BUTTON
    {
        return TestResult::Fail("fixed-event detection rules");
    }
    // acpi_any_fixed_event_status_set needs both bits for every event: an RTC
    // alarm nobody armed does not wake the system.
    if any_fixed_event_active(all, 0)
        || any_fixed_event_active(PM1_STS_RTC, PM1_EN_PWRBTN)
        || !any_fixed_event_active(PM1_STS_PWRBTN, PM1_EN_PWRBTN)
    {
        return TestResult::Fail("a fixed event wakes only when it is latched and on");
    }
    let saved = num_gpes();
    let before = (
        count(Counter::Gpe(3)),
        count(Counter::GpeAll),
        count(Counter::Error),
    );
    NUM_GPES.store(8, Ordering::Release);
    gpe_count(3);
    gpe_count(9);
    let after = (
        count(Counter::Gpe(3)),
        count(Counter::GpeAll),
        count(Counter::Error),
    );
    let fixed = count(Counter::Fixed(ACPI_EVENT_RTC));
    fixed_event_count(ACPI_EVENT_RTC);
    fixed_event_count(ACPI_NUM_FIXED_EVENTS);
    let result = if after != (before.0 + 1, before.1 + 2, before.2 + 1)
        || count(Counter::Fixed(ACPI_EVENT_RTC)) != fixed + 1
        || count(Counter::Error) != before.2 + 2
        || count(Counter::Gpe(9)) != 0
    {
        TestResult::Fail("gpe_count / fixed_event_count differ from Linux")
    } else {
        TestResult::Pass
    };
    // Leave the live counters as they were.
    GPE_COUNTS[3].store(before.0, Ordering::Relaxed);
    GPE_ALL.store(before.1, Ordering::Relaxed);
    ERRORS.store(before.2, Ordering::Relaxed);
    FIXED_COUNTS[usize::from(ACPI_EVENT_RTC)].store(fixed, Ordering::Relaxed);
    NUM_GPES.store(saved, Ordering::Release);
    result
}
narf_kernel_test::kernel_test_in!("acpi/events", smoke_acpi_event_counters);

fn smoke_acpi_fixed_event_subscribers() -> narf_kernel_test::TestResult {
    use core::sync::atomic::AtomicU32;
    use narf_kernel_test::TestResult;
    static SEEN: AtomicU32 = AtomicU32::new(0);
    fn record(cookie: u64, event: u8) {
        SEEN.fetch_add((cookie as u32) << 8 | u32::from(event), Ordering::AcqRel);
    }
    let before = fixed_event_subscriber_count();
    // Out-of-scope masks are refused: empty, timer, RTC, unknown bit.
    for mask in [0u8, 1 << ACPI_EVENT_PMTIMER, 1 << ACPI_EVENT_RTC, 1 << 7] {
        if subscribe_fixed_events(mask, record, 1).is_some() {
            return TestResult::Fail("out-of-scope fixed-event mask must be refused");
        }
    }
    let power = match subscribe_fixed_events(1 << ACPI_EVENT_POWER_BUTTON, record, 1) {
        Some(id) if id != 0 => id,
        _ => return TestResult::Fail("power-button subscription must succeed"),
    };
    let both = match subscribe_fixed_events(ACPI_FIXED_EVENT_SUBSCRIBABLE, record, 2) {
        Some(id) if id != power => id,
        _ => return TestResult::Fail("second subscription must mint a fresh id"),
    };
    SEEN.store(0, Ordering::Release);
    dispatch_fixed_event(ACPI_EVENT_POWER_BUTTON);
    // Both subscribers saw it: (1<<8|2) + (2<<8|2).
    if SEEN.load(Ordering::Acquire) != (1 << 8 | 2) + (2 << 8 | 2) {
        return TestResult::Fail("power dispatch must reach both subscribers");
    }
    dispatch_fixed_event(ACPI_EVENT_SLEEP_BUTTON);
    // Only the both-mask subscriber: +(2<<8|3). Non-button events
    // dispatch to nobody.
    dispatch_fixed_event(ACPI_EVENT_RTC);
    if SEEN.load(Ordering::Acquire) != (1 << 8 | 2) + (2 << 8 | 2) + (2 << 8 | 3) {
        return TestResult::Fail("sleep dispatch must respect the mask");
    }
    if !unsubscribe_fixed_events(power) || unsubscribe_fixed_events(power) {
        return TestResult::Fail("unsubscribe must succeed once, then refuse");
    }
    if !unsubscribe_fixed_events(both) || fixed_event_subscriber_count() != before {
        return TestResult::Fail("registry must return to its prior size");
    }
    // A later subscription never reuses a dropped id.
    match subscribe_fixed_events(1 << ACPI_EVENT_SLEEP_BUTTON, record, 3) {
        Some(id) if id != power && id != both => {
            let _ = unsubscribe_fixed_events(id);
        }
        _ => return TestResult::Fail("subscription ids must never be reused"),
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("acpi/events", smoke_acpi_fixed_event_subscribers);
