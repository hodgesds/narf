// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for the interface modelled here:
// - drivers/clk/clk.c, include/linux/clk.h (GPL-2.0)
//   Provider/consumer split, prepare/enable refcounting and
//   clk_prepare_enable / clk_disable_unprepare pairing.
// - drivers/clk/clk-fixed-rate.c, drivers/clk/clk-fixed-factor.c
//   (GPL-2.0-or-later) Fixed-rate and fixed-factor providers.
// - Documentation/devicetree/bindings/clock/clock-bindings.txt
//   and fixed-clock.txt (GPL-2.0) `clocks`, `clock-names`,
//   `#clock-cells`, `clock-frequency`, `clock-mult`/`clock-div`.
// Modified for NARF. Attribution updated 2026-12-13.

//! Clock framework (issue #1052): the provider/consumer clock
//! model Linux drivers program against, in the shape the `pwm`
//! crate established for its subsystem (trait + capability kind +
//! phandle registry + `register_initcalls` force-link hook).
//!
//! A *provider* owns silicon (or firmware) that can state a rate
//! and gate a clock: it implements [`ClockProvider`] and registers
//! under its devicetree phandle with [`register_provider`]. A
//! *consumer* resolves the clock its node describes —
//! [`parse_dt_clocks`] decodes the `clocks`/`clock-names`
//! properties, [`resolve_dt_clock_by_name`] turns one entry into a
//! [`Clock`] handle — then holds it prepared/enabled for as long
//! as the hardware block runs ([`Clock::prepare_enable`]) and
//! reads the rate its dividers derive from ([`Clock::rate`]).
//!
//! Semantics mirror Linux's common clock framework where they
//! matter to consumers:
//! - Prepare and enable are separately refcounted. The provider's
//!   `prepare` runs on the 0→1 transition and its `unprepare` on
//!   1→0; same for enable. Enabling an unprepared clock is an
//!   error, as it is in Linux.
//! - A consumer whose provider has not registered yet gets
//!   [`ClockError::Deferred`] (Linux `-EPROBE_DEFER`): a retryable
//!   miss, not a hard failure. Consumers that can run on
//!   firmware-programmed settings keep them and say so; consumers
//!   that cannot must defer their probe.
//! - Rates are never invented. A provider that cannot state a
//!   rate returns [`ClockError::RateUnknown`]; the fixed providers
//!   here only ever report what the devicetree stated. On the
//!   Raspberry Pi 4 the UART clock is whatever the CPRMAN /
//!   firmware says it is (the 48 vs 54 MHz question stays open
//!   until a provider for that silicon registers) — no consumer
//!   hardcodes either value.
//!
//! First providers: [`FixedClock`] and [`FixedFactorClock`],
//! registered from the tree by [`register_dt_fixed_clocks`]. The
//! BCM2835 mailbox firmware-clock provider seam lives with the
//! mailbox driver (`drivers/platform`); the SCMI clock backend
//! (`drivers/platform/src/scmi.rs`, #1051) plugs in behind the
//! same trait, gated on base-protocol discovery. A trivial firmware-set provider (rate stated by
//! ACPI, enable a no-op) is just [`FixedClock`] under another
//! registration path, so x86 consumers get the same API.

#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_capabilities::{CapKind, CapType};
use narf_firmware_fdt as fdt;
use narf_lib::sync::{shared_arc, with_shared_alloc, IrqSafeSpinLock, SharedRegistryLock};
use narf_scheduler::device_lock::SleepingLock;

/// Why a clock operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockError {
    /// The provider has not registered yet (Linux
    /// `-EPROBE_DEFER`). Retryable: probe again once providers
    /// have bound.
    Deferred,
    /// No clock by that name/index in the consumer's `clocks`
    /// list. Not retryable — the board description does not
    /// declare it.
    NotFound,
    /// The `clocks` property is malformed (truncated specifier,
    /// provider without `#clock-cells`, empty list).
    InvalidSpecifier,
    /// The provider cannot do this (set the rate of a fixed
    /// clock, gate a clock with no gate).
    Unsupported,
    /// `enable` without a matching `prepare`.
    NotPrepared,
    /// The provider cannot state a rate. Consumers must not
    /// substitute a guessed one.
    RateUnknown,
    /// The provider's hardware/firmware transaction failed.
    Hardware,
}

/// Cap-type marker for `Cap<ClockCapType, R>`.
#[derive(Debug)]
pub struct ClockCapType;

impl CapType for ClockCapType {
    const KIND: CapKind = CapKind::Clock;
}

/// One clock provider: a clock controller (or firmware clock
/// service) that owns every clock its `#clock-cells` specifier
/// can name. `specifier` is the cell list after the phandle in a
/// consumer's `clocks` entry — empty for a `#clock-cells = 0`
/// provider such as a fixed clock, one cell (the clock id) for
/// controllers like the BCM2835 CPRMAN.
///
/// The framework refcounts prepare/enable per resolved clock, so
/// `prepare`/`enable` here run only on the 0→1 transition and
/// `unprepare`/`disable` only on 1→0. As in Linux, `prepare`,
/// `unprepare` and the rate calls may sleep, and `enable` and
/// `disable` may not: a consumer may call them from an interrupt
/// handler, and they run with interrupts masked. A provider that
/// has to wait for its gate, as one behind a firmware mailbox
/// does, moves it in `prepare` (Linux `scmi_clk_ops_select`).
/// None may re-enter the same [`Clock`] handle; the same call on
/// a *parent* clock, as in [`FixedFactorClock`], is fine.
pub trait ClockProvider: Send + Sync {
    /// Current rate in Hz, or [`ClockError::RateUnknown`] when
    /// the provider cannot state one.
    fn rate(&self, specifier: &[u32]) -> Result<u64, ClockError>;

    /// Set the rate; returns the rate actually achieved. The
    /// default refuses: most first providers are fixed.
    fn set_rate(&self, _specifier: &[u32], _rate_hz: u64) -> Result<u64, ClockError> {
        Err(ClockError::Unsupported)
    }

    /// The rate closest to `rate_hz` this clock can achieve
    /// (Linux `clk_round_rate`). Defaults to the current rate:
    /// a clock that cannot move rounds everything to itself.
    fn round_rate(&self, specifier: &[u32], _rate_hz: u64) -> Result<u64, ClockError> {
        self.rate(specifier)
    }

    /// Prepare (Linux `clk_prepare`): may sleep. Default: nothing
    /// to prepare.
    fn prepare(&self, _specifier: &[u32]) -> Result<(), ClockError> {
        Ok(())
    }

    /// Undo [`ClockProvider::prepare`]. Infallible, as Linux's
    /// `clk_unprepare` is.
    fn unprepare(&self, _specifier: &[u32]) {}

    /// Enable the gate (Linux `clk_enable`), without a wait: an
    /// interrupt handler may be the caller. Default: the clock has
    /// no gate, or `prepare` moved it.
    fn enable(&self, _specifier: &[u32]) -> Result<(), ClockError> {
        Ok(())
    }

    /// Undo [`ClockProvider::enable`], without a wait too.
    /// Infallible, as Linux's `clk_disable` is.
    fn disable(&self, _specifier: &[u32]) {}

    /// Whether the hardware runs the clock, for whoever turned it on (Linux
    /// `clk_ops::is_enabled`). By default the provider cannot tell.
    fn is_running(&self, _specifier: &[u32]) -> bool {
        false
    }
}

struct Inner {
    phandle: Option<u32>,
    specifier: Vec<u32>,
    provider: Arc<dyn ClockProvider>,
    /// Held while `prepares` changes and the provider prepares or
    /// unprepares, which may sleep (Linux `prepare_lock`).
    preparing: SleepingLock<()>,
    prepares: AtomicU32,
    /// How often the clock is enabled. Held, with interrupts masked,
    /// while the provider moves the gate (Linux `enable_lock`).
    enables: IrqSafeSpinLock<u32>,
}

impl Inner {
    fn new(phandle: Option<u32>, specifier: Vec<u32>, provider: Arc<dyn ClockProvider>) -> Self {
        Self {
            phandle,
            specifier,
            provider,
            preparing: SleepingLock::new(()),
            prepares: AtomicU32::new(0),
            enables: IrqSafeSpinLock::new(0),
        }
    }
}

/// A consumer's handle to one resolved clock. Clones share the
/// prepare/enable refcounts: two consumers of the same
/// (phandle, specifier) resolved through the registry hold the
/// same underlying clock, and the gate drops only when the last
/// enable goes away.
#[derive(Clone)]
pub struct Clock {
    inner: Arc<Inner>,
}

impl core::fmt::Debug for Clock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Clock")
            .field("phandle", &self.inner.phandle)
            .field("specifier", &self.inner.specifier)
            .finish_non_exhaustive()
    }
}

impl Clock {
    /// A handle directly over a provider, for clocks with no DT
    /// phandle (an ACPI-described firmware clock, a test mock).
    pub fn from_provider(provider: Arc<dyn ClockProvider>, specifier: Vec<u32>) -> Self {
        Self {
            inner: shared_arc(Inner::new(None, specifier, provider)),
        }
    }

    /// The provider phandle this clock resolved through, when it
    /// came from the registry.
    pub fn phandle(&self) -> Option<u32> {
        self.inner.phandle
    }

    /// The specifier cells naming this clock at its provider.
    pub fn specifier(&self) -> &[u32] {
        &self.inner.specifier
    }

    /// Current rate in Hz (Linux `clk_get_rate`).
    pub fn rate(&self) -> Result<u64, ClockError> {
        self.inner.provider.rate(&self.inner.specifier)
    }

    /// Set the rate (Linux `clk_set_rate`); returns the rate
    /// actually achieved.
    pub fn set_rate(&self, rate_hz: u64) -> Result<u64, ClockError> {
        self.inner.provider.set_rate(&self.inner.specifier, rate_hz)
    }

    /// Closest achievable rate to `rate_hz` (Linux
    /// `clk_round_rate`).
    pub fn round_rate(&self, rate_hz: u64) -> Result<u64, ClockError> {
        self.inner
            .provider
            .round_rate(&self.inner.specifier, rate_hz)
    }

    /// Prepare this clock (Linux `clk_prepare`), refcounted. May
    /// sleep.
    pub fn prepare(&self) -> Result<(), ClockError> {
        let inner = &*self.inner;
        // A parent's lock is taken with its child's held.
        let _preparing = inner.preparing.lock_chained();
        if inner.prepares.load(Ordering::Relaxed) == 0 {
            inner.provider.prepare(&inner.specifier)?;
        }
        // Read by `enable`, which does not take `preparing`.
        inner.prepares.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Drop one prepare reference (Linux `clk_unprepare`). An
    /// unmatched unprepare is a no-op rather than an underflow:
    /// teardown paths stay total. May sleep.
    pub fn unprepare(&self) {
        let inner = &*self.inner;
        let _preparing = inner.preparing.lock_chained();
        match inner.prepares.load(Ordering::Relaxed) {
            0 => return,
            held => inner.prepares.store(held - 1, Ordering::Release),
        }
        if inner.prepares.load(Ordering::Relaxed) == 0 {
            inner.provider.unprepare(&inner.specifier);
        }
    }

    /// Enable this clock's gate (Linux `clk_enable`),
    /// refcounted. Requires a held prepare, as in Linux. Does not
    /// sleep: an interrupt handler may call it.
    pub fn enable(&self) -> Result<(), ClockError> {
        let inner = &*self.inner;
        let mut enables = inner.enables.lock_chained();
        if inner.prepares.load(Ordering::Acquire) == 0 {
            return Err(ClockError::NotPrepared);
        }
        if *enables == 0 {
            inner.provider.enable(&inner.specifier)?;
        }
        *enables += 1;
        Ok(())
    }

    /// Drop one enable reference (Linux `clk_disable`). As
    /// [`Self::enable`], it may be called in an interrupt handler.
    pub fn disable(&self) {
        let inner = &*self.inner;
        let mut enables = inner.enables.lock_chained();
        if *enables == 0 {
            return;
        }
        *enables -= 1;
        if *enables == 0 {
            inner.provider.disable(&inner.specifier);
        }
    }

    /// Prepare and enable in one call (Linux
    /// `clk_prepare_enable`), the consumer probe idiom. On an
    /// enable failure the prepare is dropped again, so a failed
    /// call leaves no reference behind.
    pub fn prepare_enable(&self) -> Result<(), ClockError> {
        self.prepare()?;
        if let Err(e) = self.enable() {
            self.unprepare();
            return Err(e);
        }
        Ok(())
    }

    /// Drop one enable and one prepare reference (Linux
    /// `clk_disable_unprepare`), the consumer teardown idiom.
    pub fn disable_unprepare(&self) {
        self.disable();
        self.unprepare();
    }

    /// Whether any consumer currently holds this clock prepared.
    pub fn is_prepared(&self) -> bool {
        self.inner.prepares.load(Ordering::Acquire) > 0
    }

    /// Whether any consumer currently holds this clock enabled.
    pub fn is_enabled(&self) -> bool {
        *self.inner.enables.lock() > 0
    }

    /// Stop the clock if the firmware left it on and no consumer holds it.
    pub fn disable_unused(&self) {
        let enables = self.inner.enables.lock_chained();
        let (provider, specifier) = (&self.inner.provider, &self.inner.specifier);
        if *enables == 0 && provider.is_running(specifier) {
            provider.disable(specifier);
        }
    }
}

// ── Clocks by name ────────────────────────────────────────────────
//
// `drivers/clk/clkdev.c`: on a machine without a devicetree the
// driver of a clock gives it a connection name, and a consumer asks
// for that name.

static NAMED: SharedRegistryLock<Vec<(&'static str, Clock)>> = SharedRegistryLock::new(Vec::new());

/// Linux `clkdev_hw_create(hw, con_id, NULL)`. A second clock of the
/// same name replaces the first.
pub fn register_named(name: &'static str, clock: Clock) {
    let mut named = NAMED.lock();
    match named.iter_mut().find(|(known, _)| *known == name) {
        Some(entry) => entry.1 = clock,
        None => named.push((name, clock)),
    }
}

/// Linux `clk_get(dev, con_id)` without a devicetree node, for a clock
/// that every device may ask for.
pub fn lookup_named(name: &str) -> Result<Clock, ClockError> {
    NAMED
        .lock()
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, clock)| clock.clone())
        .ok_or(ClockError::NotFound)
}

/// Drop the clock called `name`. Consumers keep their handles.
pub fn unregister_named(name: &str) {
    NAMED.lock().retain(|(known, _)| *known != name);
}

/// Linux `clk_disable_unused`, for the clocks that have a name: stop
/// those that the firmware left on and no driver holds.
pub fn disable_unused_named() {
    let clocks: Vec<Clock> = NAMED.lock().iter().map(|(_, c)| c.clone()).collect();
    for clock in clocks {
        clock.disable_unused();
    }
}

// ── Provider registry ─────────────────────────────────────────────
//
// Providers register under their DT phandle, exactly as PWM
// controllers do. Resolved handles are cached per
// (phandle, specifier) so every consumer of one clock shares its
// refcounts. Re-registering a phandle replaces the provider and
// drops its cached handles; handles already handed out keep the
// provider they resolved through (they are live consumers of it),
// and new resolutions see the new provider.
//
// Providers and consumers are drivers of any protection domain, so
// the tables, the handles and the providers made here are shared
// memory.

static PROVIDERS: SharedRegistryLock<Vec<(u32, Arc<dyn ClockProvider>)>> =
    SharedRegistryLock::new(Vec::new());
static HANDLES: SharedRegistryLock<Vec<(u32, Vec<u32>, Clock)>> =
    SharedRegistryLock::new(Vec::new());

/// Register `provider` as the clock provider at DT phandle
/// `phandle`, replacing any previous provider there.
///
/// Every consumer calls through it, in its own domain: `provider` is shared
/// memory (`narf_lib::sync::shared_arc`).
pub fn register_provider(phandle: u32, provider: Arc<dyn ClockProvider>) {
    narf_memory::debug_assert_shared(&*provider);
    {
        let mut providers = PROVIDERS.lock();
        if let Some(slot) = providers.iter_mut().find(|(ph, _)| *ph == phandle) {
            slot.1 = provider;
        } else {
            providers.push((phandle, provider));
        }
    }
    HANDLES.lock().retain(|(ph, _, _)| *ph != phandle);
}

/// Drop the provider registered under `phandle`, if any, and its
/// cached handles. Handles already handed out stay usable.
pub fn unregister_provider(phandle: u32) {
    PROVIDERS.lock().retain(|(ph, _)| *ph != phandle);
    HANDLES.lock().retain(|(ph, _, _)| *ph != phandle);
}

/// Whether a provider is registered under `phandle`.
pub fn provider_registered(phandle: u32) -> bool {
    PROVIDERS.lock().iter().any(|(ph, _)| *ph == phandle)
}

/// Resolve the clock `specifier` names at the provider registered
/// under `phandle`. [`ClockError::Deferred`] when no provider has
/// registered there yet.
pub fn lookup(phandle: u32, specifier: &[u32]) -> Result<Clock, ClockError> {
    {
        let handles = HANDLES.lock();
        if let Some((_, _, clock)) = handles
            .iter()
            .find(|(ph, spec, _)| *ph == phandle && spec.as_slice() == specifier)
        {
            return Ok(clock.clone());
        }
    }
    let provider = PROVIDERS
        .lock()
        .iter()
        .find(|(ph, _)| *ph == phandle)
        .map(|(_, provider)| provider.clone())
        .ok_or(ClockError::Deferred)?;
    // The handle is cached for the consumers that come after this one.
    let clock = with_shared_alloc(|| Clock {
        inner: Arc::new(Inner::new(Some(phandle), Vec::from(specifier), provider)),
    });
    let mut handles = HANDLES.lock();
    // A racing resolution may have cached the same clock while
    // the provider lock was dropped; share that handle so the
    // refcounts stay unified.
    if let Some((_, _, existing)) = handles
        .iter()
        .find(|(ph, spec, _)| *ph == phandle && spec.as_slice() == specifier)
    {
        return Ok(existing.clone());
    }
    handles.push((phandle, Vec::from(specifier), clock.clone()));
    Ok(clock)
}

/// Resolve a clock recorded as a (phandle, first-specifier-cell)
/// pair — the shape the BCM2835 consumer probes parsed before
/// this framework existed. A `#clock-cells = 0` provider's
/// recorded cell is the placeholder those probes stored, so it
/// resolves as the empty specifier; that case is detected by the
/// provider being a fixed clock only through its rate answer, so
/// callers with the blob in hand should prefer
/// [`parse_dt_clocks`] + [`resolve_dt_clock`], which carry the
/// exact cells. This helper exists so a recorded pair still
/// resolves (and defers) honestly instead of being dropped.
pub fn lookup_recorded(phandle: u32, specifier: u32) -> Result<Clock, ClockError> {
    lookup(phandle, &[specifier])
}

// ── Fixed providers ───────────────────────────────────────────────

/// A fixed-rate clock (Linux `fixed-clock`): the rate the tree
/// stated in `clock-frequency`, always running, never settable
/// to anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedClock {
    rate_hz: u64,
}

impl FixedClock {
    pub fn new(rate_hz: u64) -> Self {
        Self { rate_hz }
    }

    pub fn rate_hz(&self) -> u64 {
        self.rate_hz
    }
}

impl ClockProvider for FixedClock {
    fn rate(&self, _specifier: &[u32]) -> Result<u64, ClockError> {
        if self.rate_hz == 0 {
            return Err(ClockError::RateUnknown);
        }
        Ok(self.rate_hz)
    }

    fn set_rate(&self, _specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        if rate_hz == self.rate_hz && rate_hz != 0 {
            Ok(rate_hz)
        } else {
            Err(ClockError::Unsupported)
        }
    }
}

/// A fixed-factor clock (Linux `fixed-factor-clock`): the parent
/// rate scaled by `mult / div`. Prepare/enable propagate to the
/// parent, as the Linux framework's parent chain does.
#[derive(Debug, Clone)]
pub struct FixedFactorClock {
    parent: Clock,
    mult: u32,
    div: u32,
}

impl FixedFactorClock {
    /// `None` when `mult` or `div` is zero — the binding requires
    /// both positive.
    pub fn new(parent: Clock, mult: u32, div: u32) -> Option<Self> {
        if mult == 0 || div == 0 {
            return None;
        }
        Some(Self { parent, mult, div })
    }
}

impl ClockProvider for FixedFactorClock {
    fn rate(&self, _specifier: &[u32]) -> Result<u64, ClockError> {
        let parent_hz = self.parent.rate()?;
        parent_hz
            .checked_mul(u64::from(self.mult))
            .map(|scaled| scaled / u64::from(self.div))
            .ok_or(ClockError::Hardware)
    }

    fn prepare(&self, _specifier: &[u32]) -> Result<(), ClockError> {
        self.parent.prepare()
    }

    fn unprepare(&self, _specifier: &[u32]) {
        self.parent.unprepare();
    }

    fn enable(&self, _specifier: &[u32]) -> Result<(), ClockError> {
        self.parent.enable()
    }

    fn disable(&self, _specifier: &[u32]) {
        self.parent.disable();
    }
}

// ── Devicetree binding ────────────────────────────────────────────

/// One entry of a consumer's `clocks` property: the provider
/// phandle, the specifier cells that follow it (as many as the
/// provider's `#clock-cells` declares), and the `clock-names`
/// entry at the same index when the node carries one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtClockSpecifier {
    pub name: Option<String>,
    pub phandle: u32,
    pub cells: Vec<u32>,
}

fn cells_of(value: &[u8]) -> impl Iterator<Item = u32> + '_ {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

/// Decode a `clocks` property (with its optional `clock-names`)
/// into specifiers. `provider_cells` answers each provider
/// phandle's `#clock-cells` from the tree; a provider it cannot
/// answer for makes the property malformed
/// ([`ClockError::InvalidSpecifier`]), because the entry lengths
/// cannot be known — the same refusal the SDHCI DT probe makes.
/// Trailing partial cells and an empty list are likewise
/// malformed.
pub fn parse_dt_clocks(
    clocks: &[u8],
    clock_names: Option<&[u8]>,
    provider_cells: impl Fn(u32) -> Option<u32>,
) -> Result<Vec<DtClockSpecifier>, ClockError> {
    if clocks.is_empty() || clocks.len() % 4 != 0 {
        return Err(ClockError::InvalidSpecifier);
    }
    let names: Vec<String> = match clock_names {
        Some(raw) => raw
            .split(|&b| b == 0)
            .filter(|name| !name.is_empty())
            .map(|name| String::from(core::str::from_utf8(name).unwrap_or("")))
            .collect(),
        None => Vec::new(),
    };
    let cells: Vec<u32> = cells_of(clocks).collect();
    let mut specs = Vec::new();
    let mut offset = 0usize;
    while offset < cells.len() {
        let phandle = cells[offset];
        let count = provider_cells(phandle).ok_or(ClockError::InvalidSpecifier)? as usize;
        let end = offset + 1 + count;
        if end > cells.len() {
            return Err(ClockError::InvalidSpecifier);
        }
        specs.push(DtClockSpecifier {
            name: names.get(specs.len()).cloned(),
            phandle,
            cells: Vec::from(&cells[offset + 1..end]),
        });
        offset = end;
    }
    Ok(specs)
}

/// A provider's `#clock-cells` as the tree states it, for
/// [`parse_dt_clocks`]'s `provider_cells` argument.
pub fn dt_provider_cells(blob: &[u8], phandle: u32) -> Option<u32> {
    let mut out = None;
    fdt::for_phandle(blob, phandle, |_, props, _| {
        out = fdt::prop_u32(props, "#clock-cells");
    });
    out
}

/// Resolve one parsed specifier through the registry.
pub fn resolve_dt_clock(spec: &DtClockSpecifier) -> Result<Clock, ClockError> {
    lookup(spec.phandle, &spec.cells)
}

/// Resolve the specifier `clock-names` calls `name` (Linux
/// `of_clk_get_by_name`). [`ClockError::NotFound`] when the node
/// declares no such name; [`ClockError::Deferred`] when it does
/// but the provider has not registered.
pub fn resolve_dt_clock_by_name(
    specs: &[DtClockSpecifier],
    name: &str,
) -> Result<Clock, ClockError> {
    let spec = specs
        .iter()
        .find(|spec| spec.name.as_deref() == Some(name))
        .ok_or(ClockError::NotFound)?;
    resolve_dt_clock(spec)
}

/// Resolve the specifier at `index` (Linux `of_clk_get`).
pub fn resolve_dt_clock_index(
    specs: &[DtClockSpecifier],
    index: usize,
) -> Result<Clock, ClockError> {
    let spec = specs.get(index).ok_or(ClockError::NotFound)?;
    resolve_dt_clock(spec)
}

/// Register every `fixed-clock` and `fixed-factor-clock` node in
/// the tree as a provider under its phandle; returns how many
/// registered. Idempotent for these providers (prepare/enable
/// are no-ops or parent-propagating), so a consumer probe may
/// call it before resolving its own clock — that is how the
/// BCM2835 consumers wire in without a boot-stage ordering
/// dependency. A fixed-factor node whose parent provider has not
/// registered is skipped, not guessed at; a later call, once the
/// parent exists, registers it. Disabled nodes and nodes without
/// a phandle or a stated rate are skipped.
pub fn register_dt_fixed_clocks(blob: &[u8]) -> usize {
    let mut registered = 0usize;
    // Pass 1: fixed clocks, so fixed-factor parents that are
    // fixed clocks resolve in pass 2 regardless of tree order.
    fdt::walk_nodes(blob, |_, props| {
        if fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut fixed = false;
        let mut rate_hz = None;
        let mut clock_cells = None;
        for (name, value) in props {
            match name {
                "compatible" => fixed = fdt::compatible_matches(value, "fixed-clock"),
                "clock-frequency" => {
                    rate_hz = value
                        .get(..4)
                        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                }
                "#clock-cells" => {
                    clock_cells = value
                        .get(..4)
                        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                }
                _ => {}
            }
        }
        if !fixed || !matches!(clock_cells, None | Some(0)) {
            return;
        }
        let (Some(phandle), Some(rate_hz)) = (fdt::prop_phandle(props), rate_hz) else {
            return;
        };
        if rate_hz == 0 {
            return;
        }
        register_provider(phandle, shared_arc(FixedClock::new(u64::from(rate_hz))));
        registered += 1;
    });
    // Pass 2: fixed-factor clocks over an already-registered
    // parent.
    let mut factors: Vec<(u32, u32, u32, Vec<u8>)> = Vec::new();
    fdt::walk_nodes(blob, |_, props| {
        if fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut factor = false;
        let mut mult = 1u32;
        let mut div = 1u32;
        let mut clocks = None;
        for (name, value) in props {
            match name {
                "compatible" => {
                    factor = fdt::compatible_matches(value, "fixed-factor-clock");
                }
                "clock-mult" => {
                    if let Some(b) = value.get(..4) {
                        mult = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                    }
                }
                "clock-div" => {
                    if let Some(b) = value.get(..4) {
                        div = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                    }
                }
                "clocks" => clocks = Some(Vec::from(value)),
                _ => {}
            }
        }
        if !factor {
            return;
        }
        let (Some(phandle), Some(clocks)) = (fdt::prop_phandle(props), clocks) else {
            return;
        };
        factors.push((phandle, mult, div, clocks));
    });
    for (phandle, mult, div, clocks) in factors {
        let Ok(specs) = parse_dt_clocks(&clocks, None, |parent| {
            dt_provider_cells(blob, parent).or(Some(0))
        }) else {
            continue;
        };
        let Ok(parent) = resolve_dt_clock_index(&specs, 0) else {
            continue;
        };
        let Some(provider) = FixedFactorClock::new(parent, mult, div) else {
            continue;
        };
        register_provider(phandle, shared_arc(provider));
        registered += 1;
    }
    registered
}

/// Force-link hook, as in the `pwm` crate: the framework has no
/// boot-stage work of its own (providers register from their
/// drivers; fixed clocks register from consumer probes via
/// [`register_dt_fixed_clocks`]).
pub fn register_initcalls() {}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "tests.rs"]
mod tests;
