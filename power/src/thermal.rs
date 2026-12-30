// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Thermal zones + throttling.
//!
//! Spec: `power/specification/spec.md` (Stage-4 deliverable per
//! ROADMAP). A `ThermalZone` groups a sensor + its critical
//! temperature + an optional hysteresis band, and emits
//! `ThermalEvent`s when the sensor crosses those thresholds.
//! `subscribe()` is the observer surface for async consumers
//! (logging, userspace notification); it is not the actuation path
//! (#914).
//!
//! What a zone does to the `CoolingDevice`s depends on how it was
//! registered:
//! - [`register_zone`]: on a band crossing `record_temp` runs the
//!   installed `CoolingPolicy` (default `StepPolicy`) and drives every
//!   device to that level. LINUX-GAP: this is for zones whose firmware
//!   names no cooling devices or whose `cooling-maps` are not read yet;
//!   Linux drives nothing for them.
//! - [`register_bound_zone`]: crossings only publish the event. The zone's
//!   owner says which devices each trip point is bound to and
//!   [`manage_zone`] steps those, as Linux's `step_wise` governor does.
//!   The ACPI zones are of this kind.
//!
//! A device gets the highest level anyone asks for (`thermal_cdev_update`),
//! from one caller at a time ([`drive_cooling`]). It is driven with the
//! registry lock released and interrupts as the caller has them: an ACPI fan
//! evaluates AML, which sleeps (Linux calls `set_cur_state` from its thermal
//! workqueue).
//!
//! Processors are not among those devices. Passive (ACPI 6.5 §11.3)
//! cooling throttles the processors a zone's `_PSL` lists, so it is
//! driven per zone by the ACPI bridge
//! ([`crate::acpi_thermal::sample_all`]) with this registry's policy
//! level for the zone ([`policy_level`]).
//!
//! Stage-4 scope here:
//! - Data types + registry. No real sensor plumbing — `arch/`
//!   exposes per-platform thermal MSRs / `tz` DT nodes in later
//!   work.
//! - Synchronous `read_temp(zone)` / `record_temp(zone, milli_c)`
//!   surface so drivers can poke sensed temperatures in.
//! - Event subscribers are a fixed-size array; each installs an
//!   `on_event` callback. `u32` id is monotonic.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant, NoopOp, Read, Write};
use narf_event_bus::{
    create_topic, lookup_topic, PublishError, Publisher as BusPublisher,
    Subscriber as BusSubscriber, TopicRegistry,
};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// Cap-type marker for the thermal control surface.
/// `Cap<Thermal, Grant>` authorises zone registration + subscriber
/// install; revocation stops further mutations without tearing down
/// the registry.
#[derive(Copy, Clone, Debug)]
pub struct Thermal;

impl CapType for Thermal {
    const KIND: CapKind = CapKind::Governor; // Re-use until a dedicated CapKind lands.
}

/// Thermal threshold crossing event.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThermalEvent {
    /// Zone crossed into the warning band.
    Warm { zone: u32, milli_c: i32 },
    /// Zone crossed into the critical band — callers should throttle
    /// or park the affected device.
    Critical { zone: u32, milli_c: i32 },
    /// Zone returned under the warning band.
    Normal { zone: u32, milli_c: i32 },
}

/// One registered thermal zone. Temperatures are in millidegrees C.
#[derive(Debug)]
pub struct ThermalZone {
    pub id: u32,
    pub name: String,
    pub warn_milli: i32,
    pub crit_milli: i32,
    temp_milli: AtomicI32,
    /// The state the last reading left the zone in. The next one is compared
    /// with it, not with the limits as they are then: a trip point that moved
    /// across the temperature is crossed too.
    band: ThermalState,
    /// [`register_bound_zone`]: only the devices bound to it are driven.
    bound: bool,
}

impl ThermalZone {
    #[inline]
    pub fn temp(&self) -> i32 {
        self.temp_milli.load(Ordering::Relaxed)
    }

    /// Classify the current temperature against `warn_milli` and
    /// `crit_milli`. `Normal` is below `warn_milli`.
    #[inline]
    pub fn state(&self) -> ThermalState {
        let t = self.temp();
        if t >= self.crit_milli {
            ThermalState::Critical
        } else if t >= self.warn_milli {
            ThermalState::Warm
        } else {
            ThermalState::Normal
        }
    }
}

/// Hysteresis band classifier.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThermalState {
    Normal,
    Warm,
    Critical,
}

/// A device that can reduce system temperature (Fan, Throttle, etc.).
pub trait CoolingDevice: Send + Sync + core::fmt::Debug {
    fn name(&self) -> &'static str;
    /// Set the cooling level (0 = off, 255 = max).
    fn set_level(&self, level: u8);
    /// `max_state`: how many steps [`manage_zone`] has from off to full. Called
    /// with the registry locked: it only returns a value.
    fn max_state(&self) -> u8 {
        1
    }
    /// The namespace path of the ACPI device this is, if it is one. ACPI
    /// zones bind to devices by it. Called as [`CoolingDevice::max_state`].
    fn acpi_path(&self) -> Option<&str> {
        None
    }
    /// Reset any cached power state the device holds about
    /// firmware (e.g. an ACPI fan's cached on/off flag). The
    /// resume path calls this before re-asserting the level, so
    /// a device firmware powered off across S3 is driven back on
    /// by the next `set_level` instead of being skipped as
    /// already-on (#1223). Default: no-op; devices without
    /// cached power state need no override.
    fn reset_cached_power(&self) {}
    /// Domain `set_level`/`reset_cached_power` run nested in at
    /// dispatch (#4011 S4): the ACPI/platform family by default
    /// (ACPI fans, PWM fans, devfreq); a device owned by another
    /// family overrides (hwmon DRIVER_3, iwlwifi DRIVER_0). The
    /// callback's domain-tagged allocations must not escape to
    /// the thermal caller; levels cross by value.
    fn domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::ACPI
    }
}

/// Topic name for thermal events. Reserved-root `power.` namespace
/// — only kernel can mint. Phase 1 ships a single per-system topic;
/// per-zone topics (`power.thermal.<zone>`) land when wildcards
/// arrive in Phase 2.
pub const TOPIC: &str = "power.thermal";

/// Ring capacity. Thermal crossings are rare (human-perceptible
/// scale); 64 slots covers any reasonable burst at boot.
pub const CAPACITY: usize = 64;

/// Which way the temperature goes, seen from one trip point
/// (`enum thermal_trend`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Trend {
    Stable,
    Raising,
    Dropping,
}

/// One trip point of a bound zone at the last reading ([`manage_zone`]).
#[derive(Copy, Clone, Debug)]
pub struct TripReading<'a> {
    /// Tells the zone's trip points apart.
    pub trip: u8,
    /// The ACPI paths of the devices the trip point is bound to.
    pub devices: &'a [narf_aml::SharedString],
    /// The temperature is at or above the trip point.
    pub throttle: bool,
    pub trend: Trend,
}

/// `struct thermal_instance`: what one trip point asks of one device.
#[derive(Copy, Clone, Debug)]
struct Instance {
    zone: u32,
    trip: u8,
    /// A state up to `max_state`; `None` is `THERMAL_NO_TARGET`.
    target: Option<u8>,
}

/// `get_target_state` of the `step_wise` governor. `last` is the instance's
/// previous target, or `None` for one that is new; `current` the device's
/// state now.
fn next_target(
    last: Option<Option<u8>>,
    current: u8,
    max: u8,
    trip: &TripReading<'_>,
) -> Option<u8> {
    let up = Some(current.saturating_add(1).min(max));
    let Some(target) = last else {
        return if trip.throttle { up } else { None };
    };
    match (trip.throttle, trip.trend) {
        (true, Trend::Raising) => up,
        // Lower, but still on while above the trip point.
        (true, Trend::Dropping) => Some(current.saturating_sub(1).max(1)),
        (false, Trend::Dropping) => None,
        _ => target,
    }
}

/// A registered device and what is asked of it.
struct Cooling {
    dev: Arc<dyn CoolingDevice>,
    /// One for each trip point bound to it.
    instances: TcbVec<Instance>,
    /// The level it was last driven to; `None` before that, and after a
    /// resume.
    driven: Option<u8>,
}

impl Cooling {
    fn max_state(&self) -> u8 {
        self.dev.max_state().max(1)
    }

    /// The state [`Cooling::driven`] is.
    fn state(&self) -> u8 {
        let level = u32::from(self.driven.unwrap_or(0));
        (level * u32::from(self.max_state())).div_ceil(255) as u8
    }

    /// `thermal_cdev_update`: the deepest level asked for, by the bound trip
    /// points and by `last_level`. `None` if nobody ever asked: the device is
    /// left to its hardware then.
    fn wanted(&self, last_level: Option<u8>) -> Option<u8> {
        let max = u32::from(self.max_state());
        let state = self.instances.iter().map(|i| i.target.unwrap_or(0)).max();
        last_level.max(state.map(|state| (u32::from(state) * 255 / max) as u8))
    }
}

struct Registry {
    zones: TcbVec<ThermalZone>,
    /// Bus publisher; minted at `init()` time. Replaces the old
    /// `subscribers: Vec<Box<dyn Fn(&ThermalEvent)>>` callback list.
    publisher: Option<BusPublisher<ThermalEvent>>,
    cooling_devices: TcbVec<Cooling>,
    /// Somebody is in [`drive_cooling`].
    driving: bool,
    /// Active-cooling governor. When set, each crossing in a zone that is not
    /// bound computes a level via the policy, and [`drive_cooling`] brings
    /// every cooling device there once the registry lock is released.
    policy: Option<Box<dyn CoolingPolicy>>,
    /// The cooling level last asked of the devices, by either the
    /// governor (on a band crossing) or an explicit `set_cooling_level`
    /// call. `None` until the first one.
    last_level: Option<u8>,
}

impl core::fmt::Debug for Registry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Registry")
            .field("zones", &self.zones.len())
            .field("publisher", &self.publisher.is_some())
            .field("cooling_devices", &self.cooling_devices.len())
            .field("policy", &self.policy.is_some())
            .field("last_level", &self.last_level)
            .finish()
    }
}

static REG: IrqSafeSpinLock<Option<Registry>> = IrqSafeSpinLock::new(None);

/// Errors from the thermal surface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThermalError {
    AuthorityRevoked,
    NotInitialised,
    UnknownZone,
}

impl From<CapError> for ThermalError {
    fn from(_: CapError) -> Self {
        ThermalError::AuthorityRevoked
    }
}

/// Initialise the thermal registry. Safe to call more than once —
/// re-initialisation clears the zone tables, mints a fresh bus
/// publisher for `power.thermal`, and installs the default
/// `StepPolicy` active-cooling governor.
pub fn init() {
    narf_event_bus::init();
    let reg_cap: Cap<TopicRegistry, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let publisher = match create_topic::<ThermalEvent>(&reg_cap, TOPIC, CAPACITY) {
        Ok((_id, p)) => Some(p),
        // NameTaken happens on `init()` re-entry (the bus topic
        // remains live across resets); not a fatal failure.
        Err(_) => None,
    };
    *REG.lock() = Some(Registry {
        zones: TcbVec::new(),
        publisher,
        cooling_devices: TcbVec::new(),
        driving: false,
        policy: Some(Box::new(StepPolicy)),
        last_level: None,
    });
}

/// Register a new cooling device. It is driven to the level asked of all
/// devices, if there is one; the ACPI zones look whether one of their trip
/// points names it (`thermal_cooling_device_init_complete`). Task context: a
/// device may sleep.
pub fn register_cooling_device(
    cap: &Cap<Thermal, Grant>,
    dev: Arc<dyn CoolingDevice>,
) -> Result<(), ThermalError> {
    cap.invoke(NoopOp)?;
    narf_memory::debug_assert_shared(&*dev);
    let is_acpi = dev.acpi_path().is_some();
    REG.lock()
        .as_mut()
        .ok_or(ThermalError::NotInitialised)?
        .cooling_devices
        .push(Cooling {
            dev,
            instances: TcbVec::new(),
            driven: None,
        });
    drive_cooling();
    if is_acpi {
        crate::acpi_thermal::queue_check_all();
    }
    Ok(())
}

/// Linux `thermal_cooling_device_unregister`: drop `dev` (the same
/// `Arc` that was registered) from the cooling registry, so a device
/// whose driver went away is no longer driven. `Ok(false)` when it was
/// not registered. A drive in progress is waited for, so no call into
/// `dev` is left when this returns.
pub fn unregister_cooling_device(
    cap: &Cap<Thermal, Grant>,
    dev: &Arc<dyn CoolingDevice>,
) -> Result<bool, ThermalError> {
    cap.invoke(NoopOp)?;
    let removed = {
        let mut r = REG.lock();
        let reg = r.as_mut().ok_or(ThermalError::NotInitialised)?;
        let before = reg.cooling_devices.len();
        reg.cooling_devices.retain(|c| !Arc::ptr_eq(&c.dev, dev));
        reg.cooling_devices.len() != before
    };
    if removed {
        narf_scheduler::responsive_spin_until(
            || {
                let idle = !REG.lock().as_ref().is_some_and(|reg| reg.driving);
                if !idle && narf_arch::interrupts_enabled() && narf_scheduler::preempt_count() == 0
                {
                    // The drive may be a task of this CPU.
                    narf_scheduler::cooperative_yield();
                }
                idle
            },
            narf_time::Deadline::after_ms(DRIVE_WAIT_MS),
        );
    }
    Ok(removed)
}

/// Set cooling level for all registered devices. Task context: a device may
/// sleep.
pub fn set_cooling_level(level: u8) -> Result<(), ThermalError> {
    REG.lock()
        .as_mut()
        .ok_or(ThermalError::NotInitialised)?
        .last_level = Some(level);
    drive_cooling();
    Ok(())
}

/// Longest wait of [`unregister_cooling_device`] for a drive in progress.
const DRIVE_WAIT_MS: u64 = 5_000;

/// Bring every cooling device to the level it is wanted at
/// ([`Cooling::wanted`]), with the registry lock released around each device.
///
/// One caller does it at a time (`cdev->lock`): two that interleave on one
/// device would leave it at the older level. What another caller asks for in
/// the meantime is picked up by the one that is driving, which looks again
/// before it stops; the other returns at once.
fn drive_cooling() {
    let mut first = true;
    loop {
        let (dev, level) = {
            let mut r = REG.lock();
            let Some(reg) = r.as_mut() else { return };
            if core::mem::take(&mut first) && reg.driving {
                return;
            }
            let last_level = reg.last_level;
            let next = reg.cooling_devices.iter_mut().find_map(|cooling| {
                let level = cooling.wanted(last_level)?;
                if cooling.driven == Some(level) {
                    return None;
                }
                cooling.driven = Some(level);
                Some((cooling.dev.clone(), level))
            });
            reg.driving = next.is_some();
            match next {
                Some(next) => next,
                None => return,
            }
        };
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(dev.domain());
        dev.set_level(level);
    }
}

/// `step_wise_manage`: after a reading of the bound zone `zone`, step the
/// devices each of its trip points is bound to. `trips` holds every valid trip
/// point; one that is missing lets go of its devices. Task context: a device
/// may sleep.
pub fn manage_zone(zone: u32, trips: &[TripReading<'_>]) {
    {
        let mut r = REG.lock();
        let Some(reg) = r.as_mut() else { return };
        for cooling in &mut reg.cooling_devices {
            let Some(path) = cooling.dev.acpi_path() else {
                continue;
            };
            let (current, max) = (cooling.state(), cooling.max_state());
            let mut instances: TcbVec<Instance> = trips
                .iter()
                .filter(|trip| trip.devices.iter().any(|device| &**device == path))
                .map(|trip| {
                    let last = cooling
                        .instances
                        .iter()
                        .find(|i| i.zone == zone && i.trip == trip.trip);
                    Instance {
                        zone,
                        trip: trip.trip,
                        target: next_target(last.map(|i| i.target), current, max, trip),
                    }
                })
                .collect();
            let was_bound = !cooling.instances.is_empty();
            cooling.instances.retain(|i| i.zone != zone);
            cooling.instances.append(&mut instances);
            if was_bound && cooling.instances.is_empty() {
                // Its last trip point let go of it: off, then left alone.
                cooling.instances.push(Instance {
                    zone,
                    trip: u8::MAX,
                    target: None,
                });
            }
        }
    }
    drive_cooling();
}

/// Bring every cooling device back to its level after a resume (#916, #1223).
/// The firmware may have forgotten it and may have powered a device off that
/// its driver still believes on, so the drivers' cached state is dropped
/// first. A device nobody ever asked anything of is left alone.
pub fn resume_cooling() -> Result<(), ThermalError> {
    {
        let mut r = REG.lock();
        let reg = r.as_mut().ok_or(ThermalError::NotInitialised)?;
        for cooling in &mut reg.cooling_devices {
            let _scope =
                narf_scheduler::domain_scope::NestedDomainScope::enter(cooling.dev.domain());
            cooling.dev.reset_cached_power();
            cooling.driven = None;
        }
    }
    drive_cooling();
    Ok(())
}

/// Last cooling level asked of all devices, or `None` if the registry is
/// uninitialised or none has ever been. What a bound zone asks of its own
/// devices is not in it.
pub fn current_cooling_level() -> Option<u8> {
    REG.lock().as_ref().and_then(|reg| reg.last_level)
}

/// Register a new zone whose crossings drive every cooling device. Returns
/// its id.
pub fn register_zone(
    cap: &Cap<Thermal, Grant>,
    name: &str,
    warn_milli: i32,
    crit_milli: i32,
) -> Result<u32, ThermalError> {
    add_zone(cap, name, warn_milli, crit_milli, false)
}

/// Register a new zone that drives only the devices its owner binds to its
/// trip points ([`manage_zone`]). Returns its id.
pub fn register_bound_zone(
    cap: &Cap<Thermal, Grant>,
    name: &str,
    warn_milli: i32,
    crit_milli: i32,
) -> Result<u32, ThermalError> {
    add_zone(cap, name, warn_milli, crit_milli, true)
}

fn add_zone(
    cap: &Cap<Thermal, Grant>,
    name: &str,
    warn_milli: i32,
    crit_milli: i32,
    bound: bool,
) -> Result<u32, ThermalError> {
    cap.invoke(NoopOp)?;
    let mut r = REG.lock();
    let reg = r.as_mut().ok_or(ThermalError::NotInitialised)?;
    let id = reg.zones.len() as u32;
    reg.zones.push(ThermalZone {
        id,
        name: String::from(name),
        warn_milli,
        crit_milli,
        temp_milli: AtomicI32::new(0),
        band: ThermalState::Normal,
        bound,
    });
    Ok(id)
}

/// Mint a fresh `Subscriber<ThermalEvent>` for the `power.thermal`
/// topic. Replaces the old callback-list `subscribe(cap, cb)`. The
/// caller drains in its own async task via
/// `Subscriber::next().await`.
///
/// Observer surface only: cooling actuation is the inline governor
/// in `record_temp` (#914), so a subscriber must not drive
/// `set_cooling_level` — that would duplicate the governor.
pub fn subscribe(
    reg: &Cap<TopicRegistry, Read>,
) -> Result<BusSubscriber<ThermalEvent>, ThermalError> {
    lookup_topic::<ThermalEvent>(reg, TOPIC).map_err(|_| ThermalError::NotInitialised)
}

/// Change the temperature at which `zone` becomes [`ThermalState::Warm`]
/// (Linux `thermal_zone_set_trip_temp`): firmware moved a trip point. If that
/// puts the temperature on the other side of it, the next reading crosses it.
pub fn set_zone_warn(zone: u32, warn_milli: i32) -> Result<(), ThermalError> {
    let mut r = REG.lock();
    let reg = r.as_mut().ok_or(ThermalError::NotInitialised)?;
    reg.zones
        .get_mut(zone as usize)
        .ok_or(ThermalError::UnknownZone)?
        .warn_milli = warn_milli;
    Ok(())
}

/// Record a temperature reading on `zone`; synchronously emit any
/// state-crossing events to subscribers and drive the cooling devices.
/// Task context: cheap and non-blocking when the new reading stays in
/// the same band as the previous one, but on a crossing a cooling device
/// may sleep.
pub fn record_temp(zone: u32, milli_c: i32) -> Result<ThermalState, ThermalError> {
    let (state, drive) = classify_temp(zone, milli_c)?;
    if drive {
        drive_cooling();
    }
    Ok(state)
}

/// [`record_temp`]'s part under the registry lock: the zone's new state, and
/// whether a new level for all devices was recorded.
fn classify_temp(zone: u32, milli_c: i32) -> Result<(ThermalState, bool), ThermalError> {
    let mut drive = false;
    let mut r = REG.lock();
    let reg = r.as_mut().ok_or(ThermalError::NotInitialised)?;
    let z = reg
        .zones
        .get_mut(zone as usize)
        .ok_or(ThermalError::UnknownZone)?;

    z.temp_milli.store(milli_c, Ordering::Relaxed);
    let new_state = z.state();
    let prev_state = core::mem::replace(&mut z.band, new_state);

    if new_state != prev_state {
        let event = match new_state {
            ThermalState::Normal => ThermalEvent::Normal { zone, milli_c },
            ThermalState::Warm => ThermalEvent::Warm { zone, milli_c },
            ThermalState::Critical => ThermalEvent::Critical { zone, milli_c },
        };
        // Publish onto the bus topic. Wait-free; never blocks; a
        // slow subscriber sees a `Gapped` signal on its next
        // `recv()` rather than slowing the producer.
        if let Some(p) = reg.publisher.as_ref() {
            match p.publish(event) {
                Ok(_) | Err(PublishError::CapRevoked) | Err(PublishError::NoArena) => {}
            }
        }
        // The active-cooling governor.
        if let Some(policy) = reg.policy.as_ref().filter(|_| !z.bound) {
            reg.last_level = Some(policy.level_for(&event));
            drive = true;
        }
    }

    Ok((new_state, drive))
}

/// The cooling level the installed policy asks for while `zone` is in
/// `state` at `milli_c`: the level [`record_temp`] drives when a zone that is
/// not bound enters that state. `None` without a registry or a policy.
pub fn policy_level(zone: u32, state: ThermalState, milli_c: i32) -> Option<u8> {
    let event = match state {
        ThermalState::Normal => ThermalEvent::Normal { zone, milli_c },
        ThermalState::Warm => ThermalEvent::Warm { zone, milli_c },
        ThermalState::Critical => ThermalEvent::Critical { zone, milli_c },
    };
    let r = REG.lock();
    let policy = r.as_ref()?.policy.as_ref()?;
    Some(policy.level_for(&event))
}

/// Read a zone's current temperature.
pub fn read_temp(zone: u32) -> Result<i32, ThermalError> {
    let r = REG.lock();
    let reg = r.as_ref().ok_or(ThermalError::NotInitialised)?;
    let z = reg
        .zones
        .get(zone as usize)
        .ok_or(ThermalError::UnknownZone)?;
    Ok(z.temp())
}

/// Count of registered zones.
pub fn zone_count() -> usize {
    REG.lock().as_ref().map(|r| r.zones.len()).unwrap_or(0)
}

/// Snapshot every registered zone for diagnostic display. Returns
/// `(name, milli_c, state)` per zone — owned strings so the
/// caller doesn't have to hold the registry lock across rendering.
pub fn zones_snapshot() -> Vec<(String, i32, ThermalState)> {
    let r = REG.lock();
    match r.as_ref() {
        Some(reg) => reg
            .zones
            .iter()
            .map(|z| (z.name.clone(), z.temp(), z.state()))
            .collect(),
        None => Vec::new(),
    }
}

/// Test helper: whether the registry lock is held right now.
#[doc(hidden)]
pub fn __test_registry_locked() -> bool {
    REG.try_lock().is_none()
}

/// Test helper: reset registry to empty.
#[doc(hidden)]
pub fn __test_reset() {
    *REG.lock() = None;
    narf_event_bus::__registry_reset_for_test();
}

// ── Active-cooling governor ─────────────────────────────────────────
//
// A thermal-event subscriber that drives `set_cooling_level` based on
// the zone's hysteresis band. Spec §11.3 (passive cooling) leaves the
// mapping policy-defined; this is the conservative default we want for
// laptop bringup:
//
//   Normal   → 0   (fans off, save battery + audible noise)
//   Warm     → 128 (~50% — quiet but moving air)
//   Critical → 255 (max — preserve hardware)
//
// Drop-in replacements live behind `install_active_cooling`; once a
// per-zone or per-device policy lands the default is one variant of
// `CoolingPolicy`.

/// Cooling policy: maps a `ThermalEvent` to a 0..=255 cooling level.
pub trait CoolingPolicy: Send + Sync + 'static {
    fn level_for(&self, event: &ThermalEvent) -> u8;
}

/// Three-step policy used as the boot default.
#[derive(Copy, Clone, Debug, Default)]
pub struct StepPolicy;

impl CoolingPolicy for StepPolicy {
    fn level_for(&self, event: &ThermalEvent) -> u8 {
        match event {
            ThermalEvent::Normal { .. } => 0,
            ThermalEvent::Warm { .. } => 128,
            ThermalEvent::Critical { .. } => 255,
        }
    }
}

/// Install `policy` as the active-cooling governor. Every thermal
/// state-crossing event of a zone that is not bound runs the policy under the
/// registry lock and then drives every registered cooling device to the
/// resulting level.
/// Replaces any previously-installed policy.
pub fn install_active_cooling<P: CoolingPolicy>(
    cap: &Cap<Thermal, Grant>,
    policy: P,
) -> Result<(), ThermalError> {
    cap.invoke(NoopOp)?;
    let mut r = REG.lock();
    let reg = r.as_mut().ok_or(ThermalError::NotInitialised)?;
    reg.policy = Some(narf_lib::sync::shared_box(policy));
    Ok(())
}

/// Whether an active-cooling policy is installed.
pub fn has_active_cooling() -> bool {
    REG.lock()
        .as_ref()
        .map(|r| r.policy.is_some())
        .unwrap_or(false)
}
