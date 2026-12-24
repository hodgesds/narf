// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/events/core.c (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The registry of performance monitoring units
// (perf_pmu_register, pmu_idr, pmu_dev_groups) is adapted from that file.

//! The performance monitoring units that exist besides the CPUs' own: what
//! `perf_event_open` finds by `attr.type`, and what
//! `/sys/bus/event_source/devices/<name>` says of each.
//!
//! A PMU registers once, with a name, the attributes of its `format`, `events`
//! and `caps` directories, and the kind of context its events live in. It gets
//! a type number that no other PMU has. The perf core keeps what an event of
//! the PMU does ([`Pmu::type_id`] names it there), the filesystem publishes the
//! rest.
//!
//! Like Linux's, the type numbers of these PMUs are not an interface: user
//! space reads them from `type`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::cpumask::CpuMask;
use crate::perf_limits::HZ;
use crate::sync::IrqSafeSpinLock;

/// `PERF_TYPE_MAX`: the types below are fixed by the interface.
pub const PERF_TYPE_MAX: u32 = 6;

/// The dynamic types of `kprobe` and `uprobe`, which NARF hands out itself
/// because more than one crate names them.
pub const PROBE_TYPES: [u32; 2] = [6, 7];
/// The same, with that of the `cpu_atom` PMU of a hybrid part.
const TAKEN_TYPES: [u32; 3] = [PROBE_TYPES[0], PROBE_TYPES[1], 8];

/// `PERF_CPU_HRTIMER`, in ms: how long an oversubscribed PMU's events wait for
/// their turn.
pub const DEFAULT_MUX_INTERVAL_MS: u32 = {
    let ms = 1000 / HZ;
    if ms < 1 {
        1
    } else {
        ms as u32
    }
};

/// `pmu->hrtimer_interval_ms`, the `perf_event_mux_interval_ms` attribute.
#[derive(Debug)]
pub struct MuxInterval(AtomicU32);

impl MuxInterval {
    pub const fn new() -> Self {
        Self(AtomicU32::new(DEFAULT_MUX_INTERVAL_MS))
    }

    pub fn ms(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }

    pub fn ns(&self) -> u64 {
        u64::from(self.ms()) * 1_000_000
    }

    /// `perf_event_mux_interval_ms_store` after `kstrtoint`: false for a value
    /// it refuses (`EINVAL`).
    pub fn set_ms(&self, ms: i32) -> bool {
        match u32::try_from(ms) {
            Ok(ms) if ms >= 1 => {
                self.0.store(ms, Ordering::Relaxed);
                true
            }
            _ => false,
        }
    }
}

impl Default for MuxInterval {
    fn default() -> Self {
        Self::new()
    }
}

/// The interval of `cpu`, or of `cpu_core` on a hybrid part.
pub static CORE_MUX_INTERVAL: MuxInterval = MuxInterval::new();
/// The interval of `cpu_atom`.
pub static ATOM_MUX_INTERVAL: MuxInterval = MuxInterval::new();

/// `pmu->task_ctx_nr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmuContext {
    /// `perf_sw_context`: events always go on, and join any group.
    Software,
    /// `perf_hw_context`: events of a task or a CPU, which compete for
    /// counters.
    Hardware,
    /// `perf_invalid_context`: only events of a CPU, no task's and no
    /// cgroup's.
    Uncore,
}

/// `PERF_PMU_CAP_*` and what else the open checks for every PMU alike.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PmuCaps {
    /// `PERF_PMU_CAP_NO_INTERRUPT`: the events cannot sample.
    pub no_interrupt: bool,
    /// `PERF_PMU_CAP_NO_EXCLUDE`: the events take no `exclude_*`.
    pub no_exclude: bool,
}

/// One attribute file: its directory (`format`, `events` or `caps`), its name
/// and what it reads, without the newline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PmuAttr {
    pub group: &'static str,
    pub name: &'static str,
    pub text: &'static str,
}

impl PmuAttr {
    pub const fn format(name: &'static str, text: &'static str) -> Self {
        Self {
            group: "format",
            name,
            text,
        }
    }

    pub const fn event(name: &'static str, text: &'static str) -> Self {
        Self {
            group: "events",
            name,
            text,
        }
    }

    pub const fn cap(name: &'static str, text: &'static str) -> Self {
        Self {
            group: "caps",
            name,
            text,
        }
    }
}

/// Which CPUs count for the ones they share the PMU with; read each time.
pub type CpuMaskFn = Box<dyn Fn() -> CpuMask + Send + Sync>;

/// What a PMU registers with.
pub struct PmuDescription {
    pub name: String,
    pub context: PmuContext,
    pub caps: PmuCaps,
    pub attrs: Vec<PmuAttr>,
    /// The directories that exist even without an attribute in them.
    pub groups: &'static [&'static str],
    /// The `cpumask` attribute, for a PMU that several CPUs share.
    pub cpumask: Option<CpuMaskFn>,
}

impl core::fmt::Debug for PmuDescription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PmuDescription")
            .field("name", &self.name)
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

/// A registered PMU.
pub struct Pmu {
    type_id: u32,
    interval: MuxInterval,
    description: PmuDescription,
}

impl core::fmt::Debug for Pmu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pmu")
            .field("name", &self.description.name)
            .field("type_id", &self.type_id)
            .finish_non_exhaustive()
    }
}

impl Pmu {
    fn new(type_id: u32, description: PmuDescription) -> Self {
        Self {
            type_id,
            interval: MuxInterval::new(),
            description,
        }
    }

    /// A PMU for tests, which no event finds.
    #[doc(hidden)]
    pub fn unregistered_for_test(type_id: u32, description: PmuDescription) -> Arc<Self> {
        Arc::new(Self::new(type_id, description))
    }

    pub fn name(&self) -> &str {
        &self.description.name
    }

    /// `pmu->type`, the `attr.type` of its events.
    pub fn type_id(&self) -> u32 {
        self.type_id
    }

    pub fn context(&self) -> PmuContext {
        self.description.context
    }

    pub fn caps(&self) -> PmuCaps {
        self.description.caps
    }

    pub fn attrs(&self) -> &[PmuAttr] {
        &self.description.attrs
    }

    pub fn groups(&self) -> &'static [&'static str] {
        self.description.groups
    }

    pub fn mux_interval(&self) -> &MuxInterval {
        &self.interval
    }

    /// `None` for a PMU of each CPU for itself.
    pub fn cpumask(&self) -> Option<CpuMask> {
        (self.description.cpumask.as_ref()).map(|mask| mask())
    }
}

/// The registered PMUs, by type.
struct Registry {
    pmus: Vec<Arc<Pmu>>,
}

impl Registry {
    const fn new() -> Self {
        Self { pmus: Vec::new() }
    }

    /// `idr_alloc(&pmu_idr, .., PERF_TYPE_MAX, 0)`: the lowest free type.
    fn free_type(&self) -> u32 {
        (PERF_TYPE_MAX..)
            .find(|id| !TAKEN_TYPES.contains(id) && self.pmus.iter().all(|pmu| pmu.type_id != *id))
            .unwrap_or(u32::MAX)
    }

    /// `perf_pmu_register`. A PMU that is there already keeps its type.
    fn register(&mut self, description: PmuDescription) -> Arc<Pmu> {
        if let Some(pmu) = (self.pmus.iter()).find(|pmu| pmu.name() == description.name) {
            return Arc::clone(pmu);
        }
        let pmu = Arc::new(Pmu::new(self.free_type(), description));
        self.pmus.push(Arc::clone(&pmu));
        pmu
    }

    fn find(&self, type_id: u32) -> Option<Arc<Pmu>> {
        (self.pmus.iter())
            .find(|pmu| pmu.type_id == type_id)
            .cloned()
    }
}

static REGISTRY: IrqSafeSpinLock<Registry> = IrqSafeSpinLock::new(Registry::new());

/// Register a PMU for good and give it its type.
pub fn register(description: PmuDescription) -> Arc<Pmu> {
    REGISTRY.lock().register(description)
}

/// The PMU whose events have `attr.type == type_id` (`idr_find(&pmu_idr, ..)`).
pub fn find(type_id: u32) -> Option<Arc<Pmu>> {
    REGISTRY.lock().find(type_id)
}

/// Every PMU registered so far.
pub fn all() -> Vec<Arc<Pmu>> {
    REGISTRY.lock().pmus.clone()
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn description(name: &str) -> PmuDescription {
        PmuDescription {
            name: String::from(name),
            context: PmuContext::Uncore,
            caps: PmuCaps::default(),
            attrs: Vec::new(),
            groups: &["format"],
            cpumask: None,
        }
    }

    /// Each PMU has a type of its own above the fixed ones, and one that
    /// registers again keeps what it has.
    fn smoke_perf_pmu_types_are_unique() -> TestResult {
        let mut registry = Registry::new();
        let first = registry.register(description("a"));
        let second = registry.register(description("b"));
        let again = registry.register(description("a"));
        if first.type_id() == second.type_id() || again.type_id() != first.type_id() {
            return TestResult::Fail("two PMUs have one type, or one PMU has two");
        }
        for pmu in [&first, &second] {
            if pmu.type_id() < PERF_TYPE_MAX || TAKEN_TYPES.contains(&pmu.type_id()) {
                return TestResult::Fail("a registered PMU took a type that is spoken for");
            }
        }
        if registry
            .find(second.type_id())
            .is_none_or(|pmu| pmu.name() != "b")
            || registry.find(TAKEN_TYPES[0]).is_some()
            || registry.find(u32::MAX).is_some()
        {
            return TestResult::Fail("a PMU is not found by its type, or an unknown type is");
        }
        TestResult::Pass
    }
    kernel_test_in!("lib/perf_pmu", smoke_perf_pmu_types_are_unique);

    /// perf_event_mux_interval_ms_store: from 1 ms on.
    fn smoke_perf_pmu_mux_interval() -> TestResult {
        let interval = MuxInterval::new();
        if interval.ms() != DEFAULT_MUX_INTERVAL_MS
            || interval.set_ms(0)
            || interval.set_ms(-4)
            || interval.ms() != DEFAULT_MUX_INTERVAL_MS
            || !interval.set_ms(20)
            || interval.ns() != 20_000_000
        {
            return TestResult::Fail("the mux interval took a value below 1 ms or lost one");
        }
        TestResult::Pass
    }
    kernel_test_in!("lib/perf_pmu", smoke_perf_pmu_mux_interval);
}
