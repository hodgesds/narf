// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for the interface modelled here:
// - drivers/regulator/core.c, include/linux/regulator/consumer.h
//   (GPL-2.0) Provider/consumer split, refcounted enable,
//   voltage-window intersection with board constraints.
// - drivers/regulator/fixed.c (GPL-2.0-or-later) regulator-fixed.
// - Documentation/devicetree/bindings/regulator/
//   fixed-regulator.yaml and regulator.yaml (GPL-2.0)
//   `*-supply`, `regulator-name`, `regulator-min/max-microvolt`,
//   `regulator-always-on`, `regulator-boot-on`.
// Modified for NARF. Attribution updated 2026-12-19.

//! Regulator framework (issue #1053): the provider/consumer
//! power-rail model Linux drivers program against, sibling to
//! the clock framework (`clk`) in shape — provider trait,
//! capability kind, devicetree-phandle registry,
//! `register_initcalls` force-link hook.
//!
//! A *provider* owns a rail: it implements [`RegulatorProvider`]
//! and registers under its devicetree phandle (and supply name)
//! with [`register_provider`]. A *consumer* resolves the rail
//! its node declares — [`resolve_dt_supply`] turns a
//! `vmmc-supply = <&rail>` property into a [`Regulator`] handle
//! — then enables it refcounted for as long as its hardware
//! block runs and asks for voltages inside a window the board
//! constraints clip before the provider sees it.
//!
//! Semantics mirror Linux where they matter to consumers:
//! - Enable is refcounted per rail; the provider transition
//!   runs only on 0→1 / 1→0, so two consumers sharing a rail
//!   cannot turn it off under each other. `always_on` rails are
//!   enabled at registration and never disabled.
//! - A consumer whose provider has not registered yet gets
//!   [`RegulatorError::Deferred`] (Linux `-EPROBE_DEFER`): a
//!   retryable miss, not a hard failure. A node that declares
//!   no such supply gets [`RegulatorError::NotFound`] — the
//!   board description does not declare it, so the consumer
//!   keeps whatever firmware left, and says so.
//! - Voltage requests are intersected with the board
//!   constraints; an empty intersection is refused before the
//!   provider is touched, so a consumer can never ask a rail
//!   outside what the board allows.
//!
//! First providers: [`FixedRegulator`] (always-on, boot-on, or
//! switched through a GPIO callback), registered from the tree
//! by [`register_dt_fixed_regulators`], and [`PmicRegulator`]
//! over a [`RegBus`] — the register-bus seam I2C and SPMI PMIC
//! drivers adapt (the I2C adapter lives in `drivers/platform`).
//! The SCMI voltage-domain provider (`drivers/platform/src/
//! scmi.rs`, #1051) plugs in behind the same trait, one rail
//! per DT regulator child, gated on base-protocol discovery.
//!
//! First consumers, wired at their probe/power paths: SDHCI
//! `vmmc`/`vqmmc-supply` (I/O voltage follows the 1.8 V
//! signalling switch), GENET `phy-supply`, DWC2 `vbus-supply`,
//! and the PWM backlight `power-supply`.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_capabilities::{CapKind, CapType};
use narf_firmware_fdt as fdt;
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{shared_arc, IrqSafeSpinLock, SharedRegistryLock};

/// Why a regulator operation failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegulatorError {
    /// The provider has not registered yet (Linux
    /// `-EPROBE_DEFER`). Retryable: probe again once providers
    /// have bound.
    Deferred,
    /// No rail by that name, or the consumer node declares no
    /// such `*-supply`. Not retryable.
    NotFound,
    /// A rail with that phandle/name is already registered.
    Duplicate,
    /// Constraints or request are empty/inverted.
    InvalidRange,
    /// Requested voltage lies outside the board constraints.
    OutOfRange,
    /// Disable without a matching enable.
    UnbalancedDisable,
    /// Provider refused (bus error, unsupported operation).
    Provider,
    /// The rail is bootloader-owned: firmware left it on and
    /// policy forbids disabling or re-voltagging it until its
    /// consumer and safe operating point are evidenced (GS201
    /// design #5679 D1). Distinct from success and from a bus
    /// failure, so a consumer can tell "must not touch" apart
    /// from "tried and failed".
    BootloaderOwned,
    /// The transport that would carry the request does not
    /// exist yet (e.g. no ACPM IPC for an ACPM-mediated PMIC).
    /// Fail-closed: the request was not attempted on hardware.
    Unavailable,
}

/// Cap-type marker for `Cap<RegulatorCapType, R>`.
#[derive(Debug)]
pub struct RegulatorCapType;

impl CapType for RegulatorCapType {
    const KIND: CapKind = CapKind::Regulator;
}

/// Board constraints for one rail (Linux `regulator_init_data`
/// constraints): the voltage window consumers may ask for, and
/// whether the rail must never turn off.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Constraints {
    pub min_uv: u32,
    pub max_uv: u32,
    /// Never disable the provider, whatever consumers do.
    pub always_on: bool,
    /// Enable at registration (firmware left it on / boot
    /// needs it).
    pub boot_on: bool,
}

impl Constraints {
    pub const fn fixed(uv: u32) -> Self {
        Self {
            min_uv: uv,
            max_uv: uv,
            always_on: false,
            boot_on: false,
        }
    }

    fn validate(&self) -> Result<(), RegulatorError> {
        if self.min_uv == 0 || self.min_uv > self.max_uv {
            return Err(RegulatorError::InvalidRange);
        }
        Ok(())
    }
}

/// A rail provider: fixed, PMIC, SCMI voltage domain,
/// GPIO-switched. Methods take `&self`; providers with bus
/// state serialise internally (the framework refcounts enable,
/// so transitions arrive only on 0→1 / 1→0).
pub trait RegulatorProvider: Send + Sync + core::fmt::Debug {
    fn enable(&self) -> Result<(), RegulatorError>;
    fn disable(&self) -> Result<(), RegulatorError>;
    /// Set output within `[min_uv, max_uv]` (already clipped
    /// to the board constraints), returning the actual voltage
    /// chosen. Providers with discrete steps pick the lowest
    /// step inside the window.
    fn set_voltage_uv(&self, min_uv: u32, max_uv: u32) -> Result<u32, RegulatorError>;
    fn voltage_uv(&self) -> u32;
    fn is_enabled(&self) -> bool;
}

// ── Consumer handle ───────────────────────────────────────────────

struct Inner {
    name: String,
    phandle: Option<u32>,
    provider: Arc<dyn RegulatorProvider>,
    constraints: Constraints,
    state: IrqSafeSpinLock<RailState>,
}

/// Enable bookkeeping. Provider transitions run *outside*
/// this lock — a PMIC provider bridges to an async I2C bus,
/// and holding an IRQ-masking spinlock across that wait
/// deadlocks — so one caller claims the transition
/// (`transitioning`) and reconciles the provider against the
/// count when it finishes; concurrent enable/disable only
/// adjust the count.
#[derive(Copy, Clone, Debug, Default)]
struct RailState {
    enable_count: u32,
    provider_on: bool,
    transitioning: bool,
}

/// A consumer's handle to one resolved rail. Clones share the
/// enable refcount: every consumer of one rail resolved
/// through the registry holds the same underlying rail, and
/// the provider drops only when the last enable goes away.
#[derive(Clone)]
pub struct Regulator {
    inner: Arc<Inner>,
}

impl core::fmt::Debug for Regulator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Regulator")
            .field("name", &self.inner.name)
            .field("phandle", &self.inner.phandle)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Regulator {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl Eq for Regulator {}

impl Regulator {
    /// A handle directly over a provider, for rails with no DT
    /// phandle (an ACPI-described rail, a test mock).
    /// `boot_on`/`always_on` rails are enabled here; a provider
    /// that refuses fails construction rather than yielding a
    /// handle to a rail that is silently off.
    pub fn from_provider(
        name: &str,
        provider: Arc<dyn RegulatorProvider>,
        constraints: Constraints,
    ) -> Result<Self, RegulatorError> {
        constraints.validate()?;
        let provider_on = constraints.boot_on || constraints.always_on;
        if provider_on {
            provider.enable()?;
        }
        Ok(Self {
            inner: Arc::new(Inner {
                name: String::from(name),
                phandle: None,
                provider,
                constraints,
                state: IrqSafeSpinLock::new(RailState {
                    enable_count: 0,
                    provider_on,
                    transitioning: false,
                }),
            }),
        })
    }

    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// The provider phandle this rail resolved through, when
    /// it came from the registry.
    pub fn phandle(&self) -> Option<u32> {
        self.inner.phandle
    }

    pub fn constraints(&self) -> Constraints {
        self.inner.constraints
    }

    /// Refcounted enable (Linux `regulator_enable`): the
    /// provider transition runs on the 0→1 edge only, outside
    /// the state lock (see [`RailState`]).
    pub fn enable(&self) -> Result<(), RegulatorError> {
        {
            let mut state = self.inner.state.lock();
            state.enable_count += 1;
            if state.transitioning || state.provider_on {
                return Ok(());
            }
            state.transitioning = true;
        }
        self.reconcile(true)
    }

    /// Drop one enable reference (Linux `regulator_disable`).
    /// The provider transition runs on the 1→0 edge, unless
    /// the rail is `always_on`. An unmatched disable is an
    /// error, never a silent underflow.
    pub fn disable(&self) -> Result<(), RegulatorError> {
        {
            let mut state = self.inner.state.lock();
            if state.enable_count == 0 {
                return Err(RegulatorError::UnbalancedDisable);
            }
            state.enable_count -= 1;
            if state.transitioning
                || state.enable_count > 0
                || self.inner.constraints.always_on
                || !state.provider_on
            {
                return Ok(());
            }
            state.transitioning = true;
        }
        self.reconcile(false)
    }

    /// Drive the provider to the state the count demands,
    /// looping while concurrent enable/disable moves the
    /// target. The caller claimed `transitioning`; it is
    /// cleared on every exit. `enabling` says which edge the
    /// caller owns, for error accounting: a failed enable
    /// drops the caller's own reference again.
    fn reconcile(&self, enabling: bool) -> Result<(), RegulatorError> {
        loop {
            let want_on = {
                let state = self.inner.state.lock();
                state.enable_count > 0 || self.inner.constraints.always_on
            };
            let result = if want_on {
                self.inner.provider.enable()
            } else {
                self.inner.provider.disable()
            };
            let mut state = self.inner.state.lock();
            match result {
                Ok(()) => state.provider_on = want_on,
                Err(e) => {
                    state.transitioning = false;
                    if enabling {
                        state.enable_count = state.enable_count.saturating_sub(1);
                    }
                    return Err(e);
                }
            }
            let still_want_on = state.enable_count > 0 || self.inner.constraints.always_on;
            if still_want_on == state.provider_on {
                state.transitioning = false;
                return Ok(());
            }
            // The count moved under the transition; loop and
            // drive the provider to the new target.
        }
    }

    pub fn is_enabled(&self) -> bool {
        let state = *self.inner.state.lock();
        state.enable_count > 0
            || self.inner.constraints.always_on
            || state.provider_on
            || self.inner.provider.is_enabled()
    }

    pub fn enable_count(&self) -> u32 {
        self.inner.state.lock().enable_count
    }

    /// Request a voltage window (Linux
    /// `regulator_set_voltage`): intersected with the board
    /// constraints first; an empty intersection is refused
    /// before the provider is touched.
    pub fn set_voltage_uv(&self, min_uv: u32, max_uv: u32) -> Result<u32, RegulatorError> {
        if min_uv == 0 || min_uv > max_uv {
            return Err(RegulatorError::InvalidRange);
        }
        let lo = min_uv.max(self.inner.constraints.min_uv);
        let hi = max_uv.min(self.inner.constraints.max_uv);
        if lo > hi {
            return Err(RegulatorError::OutOfRange);
        }
        self.inner.provider.set_voltage_uv(lo, hi)
    }

    /// Set an exact voltage (a one-point window).
    pub fn set_voltage_exact_uv(&self, uv: u32) -> Result<u32, RegulatorError> {
        self.set_voltage_uv(uv, uv)
    }

    pub fn voltage_uv(&self) -> u32 {
        self.inner.provider.voltage_uv()
    }
}

// ── Provider registry ─────────────────────────────────────────────
//
// Providers register under their DT phandle and supply name,
// exactly as clock providers register under their phandle.
// Resolved handles are the registered rails themselves, so
// every consumer shares one refcount. Re-registering a
// phandle or name is refused: replacing a live rail would
// reset its enable count under its consumers.

static RAILS: SharedRegistryLock<Vec<Regulator>> = SharedRegistryLock::new(Vec::new());

/// Register `provider` as the rail at DT phandle `phandle`
/// under supply name `name`. `boot_on`/`always_on` rails are
/// enabled at registration.
///
/// Consumers of every domain hold the rail and call through it: `provider` is
/// shared memory (`narf_lib::sync::shared_arc`).
pub fn register_provider(
    phandle: u32,
    name: &str,
    provider: Arc<dyn RegulatorProvider>,
    constraints: Constraints,
) -> Result<Regulator, RegulatorError> {
    narf_memory::debug_assert_shared(&*provider);
    constraints.validate()?;
    {
        let rails = RAILS.lock();
        if rails
            .iter()
            .any(|r| r.inner.phandle == Some(phandle) || r.inner.name == name)
        {
            return Err(RegulatorError::Duplicate);
        }
    }
    let provider_on = constraints.boot_on || constraints.always_on;
    if provider_on {
        provider.enable()?;
    }
    let _shared = SharedAllocScope::enter();
    let rail = Regulator {
        inner: Arc::new(Inner {
            name: String::from(name),
            phandle: Some(phandle),
            provider,
            constraints,
            state: IrqSafeSpinLock::new(RailState {
                enable_count: 0,
                provider_on,
                transitioning: false,
            }),
        }),
    };
    let mut rails = RAILS.lock();
    // A racing registration of the same rail wins; report the
    // duplicate rather than publishing a second refcount.
    if rails
        .iter()
        .any(|r| r.inner.phandle == Some(phandle) || r.inner.name == name)
    {
        return Err(RegulatorError::Duplicate);
    }
    rails.push(rail.clone());
    Ok(rail)
}

/// Resolve the rail registered under `phandle`.
/// [`RegulatorError::Deferred`] when no provider has
/// registered there yet.
pub fn lookup(phandle: u32) -> Result<Regulator, RegulatorError> {
    RAILS
        .lock()
        .iter()
        .find(|r| r.inner.phandle == Some(phandle))
        .cloned()
        .ok_or(RegulatorError::Deferred)
}

/// Resolve a rail by supply name (Linux `regulator_get` by
/// consumer name where the board mapping is name-based).
pub fn lookup_by_name(name: &str) -> Result<Regulator, RegulatorError> {
    RAILS
        .lock()
        .iter()
        .find(|r| r.inner.name == name)
        .cloned()
        .ok_or(RegulatorError::Deferred)
}

/// Whether a provider is registered under `phandle`.
pub fn provider_registered(phandle: u32) -> bool {
    RAILS
        .lock()
        .iter()
        .any(|r| r.inner.phandle == Some(phandle))
}

// ── Fixed provider ────────────────────────────────────────────────

/// Switch callback for a GPIO-switched fixed rail: drives the
/// enable GPIO to the requested logical state. The GPIO
/// framework consumer that owns the pin supplies this; the
/// regulator framework never invents a pin.
pub type SwitchFn = Arc<dyn Fn(bool) -> Result<(), RegulatorError> + Send + Sync>;

/// `regulator-fixed`: a rail at one voltage, optionally
/// switched. The first provider on most boards.
pub struct FixedRegulator {
    uv: u32,
    enabled: AtomicBool,
    switch: Option<SwitchFn>,
    transitions: AtomicU32,
}

impl core::fmt::Debug for FixedRegulator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FixedRegulator")
            .field("uv", &self.uv)
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .field("switched", &self.switch.is_some())
            .finish_non_exhaustive()
    }
}

impl FixedRegulator {
    pub fn new(uv: u32, boot_enabled: bool) -> Self {
        Self {
            uv,
            enabled: AtomicBool::new(boot_enabled),
            switch: None,
            transitions: AtomicU32::new(0),
        }
    }

    /// A fixed rail switched by an enable GPIO (Linux
    /// `regulator-fixed` with `gpio`): every transition drives
    /// the pin through `switch`; a refused drive leaves the
    /// recorded state unchanged.
    pub fn with_switch(uv: u32, boot_enabled: bool, switch: SwitchFn) -> Self {
        Self {
            uv,
            enabled: AtomicBool::new(boot_enabled),
            switch: Some(switch),
            transitions: AtomicU32::new(0),
        }
    }

    /// Provider transitions so far (fixture observability).
    pub fn transitions(&self) -> u32 {
        self.transitions.load(Ordering::Relaxed)
    }

    fn set_enabled(&self, on: bool) -> Result<(), RegulatorError> {
        if self.enabled.load(Ordering::Acquire) == on {
            return Ok(());
        }
        if let Some(switch) = &self.switch {
            switch(on)?;
        }
        self.enabled.store(on, Ordering::Release);
        self.transitions.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl RegulatorProvider for FixedRegulator {
    fn enable(&self) -> Result<(), RegulatorError> {
        self.set_enabled(true)
    }

    fn disable(&self) -> Result<(), RegulatorError> {
        self.set_enabled(false)
    }

    fn set_voltage_uv(&self, min_uv: u32, max_uv: u32) -> Result<u32, RegulatorError> {
        if (min_uv..=max_uv).contains(&self.uv) {
            Ok(self.uv)
        } else {
            Err(RegulatorError::OutOfRange)
        }
    }

    fn voltage_uv(&self) -> u32 {
        self.uv
    }

    fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }
}

// ── PMIC provider ─────────────────────────────────────────────────

/// One-byte register bus a PMIC sits on: I2C (7-bit target +
/// register offset) and SPMI (slave + 16-bit address, low byte
/// here) both reduce to this for the rail registers. Adapters
/// live with the bus drivers; the provider owns only the rail
/// semantics.
pub trait RegBus: Send + Sync + core::fmt::Debug {
    fn read_reg(&self, reg: u8) -> Result<u8, RegulatorError>;
    fn write_reg(&self, reg: u8, value: u8) -> Result<(), RegulatorError>;

    /// Read-modify-write the bits in `mask`.
    fn update_reg(&self, reg: u8, mask: u8, value: u8) -> Result<(), RegulatorError> {
        let old = self.read_reg(reg)?;
        self.write_reg(reg, (old & !mask) | (value & mask))
    }
}

/// One PMIC rail as the provider table describes it. Bad data
/// (inverted range, a step that does not divide the range, a
/// selector field too narrow for the step count) is refused
/// at construction, not at first consumer enable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PmicRailDesc {
    pub min_uv: u32,
    pub max_uv: u32,
    /// Voltage step; 0 for a fixed rail (no selector).
    pub step_uv: u32,
    /// Enable register and bit within it.
    pub enable_reg: u8,
    pub enable_bit: u8,
    /// Voltage-selector register, field mask and shift.
    /// Ignored when `step_uv` is 0.
    pub vsel_reg: u8,
    pub vsel_mask: u8,
    pub vsel_shift: u8,
}

impl PmicRailDesc {
    fn validate(&self) -> Result<(), RegulatorError> {
        if self.min_uv == 0 || self.min_uv > self.max_uv || self.enable_bit >= 8 {
            return Err(RegulatorError::InvalidRange);
        }
        if self.step_uv > 0 {
            if (self.max_uv - self.min_uv) % self.step_uv != 0 {
                return Err(RegulatorError::InvalidRange);
            }
            let steps = (self.max_uv - self.min_uv) / self.step_uv;
            let field = u32::from(self.vsel_mask >> self.vsel_shift);
            if self.vsel_mask == 0 || steps > field {
                return Err(RegulatorError::InvalidRange);
            }
        }
        Ok(())
    }

    fn constraints(&self, always_on: bool, boot_on: bool) -> Constraints {
        Constraints {
            min_uv: self.min_uv,
            max_uv: self.max_uv,
            always_on,
            boot_on,
        }
    }
}

/// A PMIC rail over a [`RegBus`]: enable is a register bit,
/// voltage a selector field stepped from `min_uv`.
#[derive(Debug)]
pub struct PmicRegulator<B: RegBus> {
    bus: Arc<B>,
    desc: PmicRailDesc,
    /// Last voltage this provider programmed (or `min_uv`
    /// before the first set: the selector-0 voltage).
    voltage_uv: AtomicU32,
    enabled: AtomicBool,
}

impl<B: RegBus> PmicRegulator<B> {
    pub fn new(bus: Arc<B>, desc: PmicRailDesc) -> Result<Self, RegulatorError> {
        desc.validate()?;
        Ok(Self {
            bus,
            desc,
            voltage_uv: AtomicU32::new(desc.min_uv),
            enabled: AtomicBool::new(false),
        })
    }

    pub fn desc(&self) -> PmicRailDesc {
        self.desc
    }

    /// Board constraints this rail registers under.
    pub fn constraints(&self, always_on: bool, boot_on: bool) -> Constraints {
        self.desc.constraints(always_on, boot_on)
    }
}

impl<B: RegBus> RegulatorProvider for PmicRegulator<B> {
    fn enable(&self) -> Result<(), RegulatorError> {
        self.bus
            .update_reg(self.desc.enable_reg, 1 << self.desc.enable_bit, 0xff)?;
        self.enabled.store(true, Ordering::Release);
        Ok(())
    }

    fn disable(&self) -> Result<(), RegulatorError> {
        self.bus
            .update_reg(self.desc.enable_reg, 1 << self.desc.enable_bit, 0)?;
        self.enabled.store(false, Ordering::Release);
        Ok(())
    }

    fn set_voltage_uv(&self, min_uv: u32, max_uv: u32) -> Result<u32, RegulatorError> {
        if self.desc.step_uv == 0 {
            return if (min_uv..=max_uv).contains(&self.desc.min_uv) {
                Ok(self.desc.min_uv)
            } else {
                Err(RegulatorError::OutOfRange)
            };
        }
        let chosen = select_step_voltage(
            self.desc.constraints(false, false),
            self.desc.step_uv,
            min_uv,
            max_uv,
        )
        .ok_or(RegulatorError::OutOfRange)?;
        let selector = ((chosen - self.desc.min_uv) / self.desc.step_uv) as u8;
        self.bus.update_reg(
            self.desc.vsel_reg,
            self.desc.vsel_mask,
            selector << self.desc.vsel_shift,
        )?;
        self.voltage_uv.store(chosen, Ordering::Release);
        Ok(chosen)
    }

    fn voltage_uv(&self) -> u32 {
        self.voltage_uv.load(Ordering::Acquire)
    }

    fn is_enabled(&self) -> bool {
        // The register is authoritative when it can be read;
        // the cached state stands when the bus refuses.
        match self.bus.read_reg(self.desc.enable_reg) {
            Ok(v) => v & (1 << self.desc.enable_bit) != 0,
            Err(_) => self.enabled.load(Ordering::Acquire),
        }
    }
}

/// A provider with discrete voltage steps (PMIC buck/LDO):
/// pick the lowest step inside the requested window, the
/// Linux `regulator_list_voltage`/`set_voltage` selection
/// rule. Steps are `min_uv + n * step_uv` up to `max_uv`.
/// `None` when no step lands in the window intersected with
/// the board constraints — never round outside the window.
pub fn select_step_voltage(
    constraints: Constraints,
    step_uv: u32,
    want_min_uv: u32,
    want_max_uv: u32,
) -> Option<u32> {
    if step_uv == 0 || constraints.validate().is_err() {
        return None;
    }
    let lo = constraints.min_uv.max(want_min_uv);
    let hi = constraints.max_uv.min(want_max_uv);
    if lo > hi {
        return None;
    }
    let offset = lo - constraints.min_uv;
    let steps = offset.div_ceil(step_uv);
    let chosen = constraints
        .min_uv
        .checked_add(steps.checked_mul(step_uv)?)?;
    (chosen <= hi).then_some(chosen)
}

// ── Devicetree binding ────────────────────────────────────────────

/// Extract the consumer supply name from a DT property name:
/// `vmmc-supply` → `vmmc`, `phy-supply` → `phy` (Linux
/// regulator binding convention). Rejects non-supply
/// properties, an empty supply name, and names with
/// characters a DT property cannot carry in this position.
pub fn supply_name_from_property(property: &str) -> Option<&str> {
    let name = property.strip_suffix("-supply")?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(name)
}

/// The phandle a consumer node's `<supply>-supply` property
/// names, from its raw properties. `None` when the node
/// declares no such supply (or declares it malformed: a
/// supply phandle is exactly one cell).
pub fn dt_supply_phandle<'a>(
    props: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    supply: &str,
) -> Option<u32> {
    for (name, value) in props {
        if supply_name_from_property(name) == Some(supply) {
            if value.len() != 4 {
                return None;
            }
            return Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
        }
    }
    None
}

/// Resolve consumer `supply` for the node at `path` in
/// `blob`: [`RegulatorError::NotFound`] when the node
/// declares no `<supply>-supply`, [`RegulatorError::Deferred`]
/// when it does but the provider has not registered. Fixed
/// rails in the tree are registered first, so a consumer
/// probe needs no boot-stage ordering against them (the
/// clock framework's `register_dt_fixed_clocks` idiom).
pub fn resolve_dt_supply(
    blob: &[u8],
    path: &str,
    supply: &str,
) -> Result<Regulator, RegulatorError> {
    register_dt_fixed_regulators(blob);
    let mut phandle = None;
    let mut declared = false;
    fdt::walk_nodes(blob, |node_path, props| {
        if declared {
            return;
        }
        let mut full = String::new();
        for i in 0..node_path.depth() as usize {
            full.push('/');
            full.push_str(node_path.segment(i).unwrap_or(""));
        }
        if full != path {
            return;
        }
        declared = true;
        phandle = dt_supply_phandle(props, supply);
    });
    match phandle {
        Some(ph) => lookup(ph),
        None => Err(RegulatorError::NotFound),
    }
}

/// Resolve and enable consumer `supply` for the node at
/// `path`, returning the held handle. The probe idiom for
/// rails a block needs for its whole life (PHY power, VBUS):
/// `NotFound` means the board declares no rail and firmware
/// state stands; anything else is a probe failure the caller
/// must not paper over by running unpowered.
pub fn enable_dt_supply(
    blob: &[u8],
    path: &str,
    supply: &str,
) -> Result<Regulator, RegulatorError> {
    let rail = resolve_dt_supply(blob, path, supply)?;
    rail.enable()?;
    Ok(rail)
}

/// Register every enabled `regulator-fixed` node in the tree
/// under its phandle; returns how many newly registered.
/// Idempotent: a phandle already registered is left alone
/// (replacing it would reset its enable count under live
/// consumers), so consumer probes may call this before
/// resolving their own supply.
///
/// A node with a `gpio` property is a GPIO-switched rail:
/// without a GPIO consumer to drive the pin it is *not*
/// registered — registering it as an unswitched fixed rail
/// would report enables that never reach the hardware, and
/// its consumers defer instead, honestly. `regulator-always-on`
/// nodes register regardless: the rail is on by board design
/// and disable is already a no-op under the constraints.
pub fn register_dt_fixed_regulators(blob: &[u8]) -> usize {
    let mut registered = 0usize;
    fdt::walk_nodes(blob, |_, props| {
        if fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut fixed = false;
        let mut name: Option<String> = None;
        let mut min_uv = None;
        let mut max_uv = None;
        let mut always_on = false;
        let mut boot_on = false;
        let mut has_gpio = false;
        for (prop, value) in props {
            match prop {
                "compatible" => fixed = fdt::compatible_matches(value, "regulator-fixed"),
                "regulator-name" => {
                    name = core::str::from_utf8(value)
                        .ok()
                        .map(|s| String::from(s.trim_end_matches('\0')));
                }
                "regulator-min-microvolt" => {
                    min_uv = value
                        .get(..4)
                        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                }
                "regulator-max-microvolt" => {
                    max_uv = value
                        .get(..4)
                        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                }
                "regulator-always-on" => always_on = true,
                "regulator-boot-on" => boot_on = true,
                "gpio" | "gpios" => has_gpio = true,
                _ => {}
            }
        }
        if !fixed || (has_gpio && !always_on) {
            return;
        }
        let Some(phandle) = fdt::prop_phandle(props) else {
            return;
        };
        if provider_registered(phandle) {
            return;
        }
        // The binding states one voltage; min/max may both be
        // present and equal, or only one of them.
        let (Some(lo), Some(hi)) = (min_uv.or(max_uv), max_uv.or(min_uv)) else {
            return;
        };
        if lo == 0 || lo > hi {
            return;
        }
        let name = name.unwrap_or_else(|| alloc::format!("regulator-{phandle:#x}"));
        let provider = shared_arc(FixedRegulator::new(lo, boot_on || always_on));
        let constraints = Constraints {
            min_uv: lo,
            max_uv: hi,
            always_on,
            boot_on,
        };
        if register_provider(phandle, &name, provider, constraints).is_ok() {
            registered += 1;
        }
    });
    registered
}

/// Force-link hook, as in the `clk` crate: the framework has
/// no boot-stage work of its own (providers register from
/// their drivers; fixed rails register from consumer probes
/// via [`register_dt_fixed_regulators`]).
pub fn register_initcalls() {}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "tests.rs"]
mod tests;
