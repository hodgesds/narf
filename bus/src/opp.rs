// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Operating Performance Points: Linux `drivers/opp/core.c`.
//!
//! An [`OppTable`] lists the frequency (or performance level, or
//! interconnect bandwidth) points a device can run at, each with its
//! supply voltages and flags. The devfreq core (`narf_power::devfreq`)
//! builds its frequency table from one and clamps every request to it,
//! as Linux devfreq does through `dev_pm_opp_find_freq_{ceil,floor}`.
//!
//! A table is filled either by its driver ([`OppTable::add_dynamic`],
//! `dev_pm_opp_add_dynamic`) or from a Devicetree `operating-points-v2`
//! table or the legacy `operating-points` property ([`of`],
//! `drivers/opp/of.c`).
//!
//! Kept from Linux:
//! - the list is ordered by key (`_opp_is_duplicate`): rates first, then
//!   the peak bandwidth of each path, then the level; an equal key is a
//!   duplicate, silently dropped when the existing point is available with
//!   the same voltage (`-EBUSY`, which callers turn into success) and
//!   `-EEXIST` otherwise ([`OppError::Exists`]);
//! - lookups skip points whose `available` flag differs from the one asked
//!   for (`_opp_table_find_key`), `ceil` takes the first key at or above
//!   the target, `floor` the last at or below it (`_compare_ceil`,
//!   `_compare_floor`), a miss is `-ERANGE` and a frequency lookup on a
//!   multi-clock table is `-EINVAL` (`assert_single_clk`);
//! - `dev_pm_opp_enable` / `dev_pm_opp_disable` flip availability and tell
//!   the table's notifiers (`OPP_EVENT_ENABLE` / `OPP_EVENT_DISABLE`), as
//!   adding and removing a point do (`OPP_EVENT_ADD` / `OPP_EVENT_REMOVE`);
//! - the suspend point is the `opp-suspend` one with the highest key, and
//!   only counts while available (`dev_pm_opp_get_suspend_opp_freq`);
//! - `required-opps` links ([`OppTable::xlate_required`],
//!   `dev_pm_opp_xlate_required_opp`).
//!
//! Not modelled: the clock, regulator, genpd and interconnect programming
//! that `dev_pm_opp_set_rate` / `dev_pm_opp_set_opp` do. The clock and regulator
//! frameworks are in crates above this one, so a driver applies the point it
//! looked up itself, as a Linux driver with a custom `config_clks` does, and as
//! `cpufreq_dt` of `drivers/platform` does for CPUs. The regulator-support check
//! of `_opp_add` (`_opp_supported_by_regulators`) is up to that driver too. No
//! OPP debugfs.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Ordering as CmpOrdering;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

pub mod of;

/// `OPP_LEVEL_UNSET`: the point has no performance level.
pub const OPP_LEVEL_UNSET: u32 = u32::MAX;

/// What an OPP call can fail with (the Linux errno in each variant's doc).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OppError {
    /// `-EINVAL`: a malformed request or property.
    Invalid,
    /// `-ERANGE`: no point matches the lookup.
    Range,
    /// `-EEXIST`: a point with the same key but a different voltage, or an
    /// unavailable duplicate.
    Exists,
    /// `-ENODEV`: no table, or no point linked through `required-opps`.
    NoDevice,
    /// `-ENOENT`: a table with no supported point.
    NoEntry,
    /// `-ENODATA`: a property with no value.
    NoData,
    /// `-EBUSY`: `required-opps` links are not resolved yet.
    Busy,
}

impl OppError {
    /// The positive Linux errno.
    pub const fn errno(self) -> i32 {
        match self {
            OppError::Invalid => 22,
            OppError::Range => 34,
            OppError::Exists => 17,
            OppError::NoDevice => 19,
            OppError::NoEntry => 2,
            OppError::NoData => 61,
            OppError::Busy => 16,
        }
    }
}

/// `enum dev_pm_opp_event`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OppEvent {
    Add,
    Remove,
    Enable,
    Disable,
    AdjustVoltage,
}

/// `struct dev_pm_opp_supply`: one regulator's voltage window and load.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Supply {
    /// Target voltage, µV.
    pub u_volt: u64,
    pub u_volt_min: u64,
    pub u_volt_max: u64,
    /// Maximum current drawn at this point, µA.
    pub u_amp: u64,
    /// Power, µW (`opp-microwatt`).
    pub u_watt: u64,
}

/// `struct dev_pm_opp_icc_bw`: one interconnect path's bandwidth, kB/s.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Bandwidth {
    pub peak: u32,
    pub avg: u32,
}

/// Which table a `required-opps` link points into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TableRef {
    /// A Devicetree `operating-points-v2` table, by its node path.
    Node(String),
    /// A table built by a driver, by [`OppTable::id`].
    Id(u64),
}

/// One `required-opps` entry: the point `key` (its rate, or its level when
/// it has no rate) of `table`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredOpp {
    pub table: TableRef,
    pub key: u64,
}

/// `struct dev_pm_opp`, as a value: lookups return a copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opp {
    /// `rates[]`, Hz, one per clock of the table (`opp-hz`); `[0]` is the
    /// frequency every devfreq lookup uses. Zero for a level-only point.
    pub rates: Vec<u64>,
    /// `bandwidth[]`, one per interconnect path.
    pub bandwidth: Vec<Bandwidth>,
    /// `opp-level`, or [`OPP_LEVEL_UNSET`].
    pub level: u32,
    /// `supplies[]`, one per regulator.
    pub supplies: Vec<Supply>,
    /// `clock-latency-ns`.
    pub clock_latency_ns: u64,
    /// `turbo-mode`: only for short bursts.
    pub turbo: bool,
    /// `opp-suspend`: the point to run at across system suspend.
    pub suspend: bool,
    /// `dev_pm_opp_enable` / `dev_pm_opp_disable` state.
    pub available: bool,
    /// Added at run time (`dev_pm_opp_add_dynamic`), not from firmware.
    pub dynamic: bool,
    /// `required-opps`.
    pub required: Vec<RequiredOpp>,
}

impl Opp {
    /// `dev_pm_opp_get_freq`: `rates[0]`.
    pub fn freq(&self) -> u64 {
        self.rates.first().copied().unwrap_or(0)
    }

    /// The key a `required-opps` link names this point by: its rate, or its
    /// level when it has none.
    pub fn link_key(&self) -> u64 {
        match self.freq() {
            0 if self.level != OPP_LEVEL_UNSET => u64::from(self.level),
            f => f,
        }
    }

    fn blank() -> Self {
        Opp {
            rates: Vec::new(),
            bandwidth: Vec::new(),
            level: OPP_LEVEL_UNSET,
            // `_opp_allocate`: one supply even without regulators.
            supplies: alloc::vec![Supply::default()],
            clock_latency_ns: 0,
            turbo: false,
            suspend: false,
            available: true,
            dynamic: false,
            required: Vec::new(),
        }
    }
}

/// `struct dev_pm_opp_data`: what [`OppTable::add_dynamic`] takes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OppData {
    pub turbo: bool,
    /// [`OPP_LEVEL_UNSET`] when the point has no level.
    pub level: u32,
    /// Hz.
    pub freq: u64,
    /// µV.
    pub u_volt: u64,
}

impl OppData {
    /// A frequency-only point (`dev_pm_opp_add(dev, freq, u_volt)`).
    pub const fn freq(freq: u64, u_volt: u64) -> Self {
        OppData {
            turbo: false,
            level: OPP_LEVEL_UNSET,
            freq,
            u_volt,
        }
    }
}

/// A table notifier (`dev_pm_opp_register_notifier`).
pub type OppNotifier = Arc<dyn Fn(OppEvent, &Opp) + Send + Sync>;

struct Inner {
    /// Ordered by key, ascending.
    opps: narf_lib::tcb_arena::TcbVec<Opp>,
    /// `clk_count`: rates per point (default 1).
    clk_count: usize,
    /// `path_count`: interconnect paths per point (default 0).
    path_count: usize,
    /// `regulator_count`: -1 until the first point fixes it.
    regulator_count: i32,
    /// `voltage_tolerance_v1`, percent.
    voltage_tolerance_v1: u64,
    /// `supported_hw`, set by the platform before parsing.
    supported_hw: Option<narf_lib::tcb_arena::TcbVec<u32>>,
    /// `prop_name`: the `opp-<prop>-<name>` variant to prefer.
    prop_name: Option<narf_lib::tcb_arena::TcbString>,
    /// `clock_latency_ns_max`.
    clock_latency_ns_max: u64,
    /// `shared_opp`: `opp-shared` (several devices, one table).
    shared: bool,
    /// `required_opp_tables`: the tables the points' `required-opps` point
    /// into, in property order.
    required_tables: narf_lib::tcb_arena::TcbVec<TableRef>,
    /// `parsed_static_opps`.
    parsed_static: u32,
}

static NEXT_TABLE_ID: AtomicU64 = AtomicU64::new(1);

/// `struct opp_table`.
pub struct OppTable {
    id: u64,
    /// The `operating-points-v2` node path, for a firmware table.
    of_node: Option<narf_lib::tcb_arena::TcbString>,
    inner: IrqSafeSpinLock<Inner>,
    notifiers: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, OppNotifier)>>,
    next_notifier: AtomicU64,
}

impl core::fmt::Debug for OppTable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OppTable")
            .field("id", &self.id)
            .field("of_node", &self.of_node)
            .finish_non_exhaustive()
    }
}

impl OppTable {
    fn with_node(of_node: Option<String>) -> Arc<Self> {
        Arc::new(OppTable {
            id: NEXT_TABLE_ID.fetch_add(1, Ordering::Relaxed),
            of_node: of_node.map(|s| narf_lib::tcb_arena::TcbString::copy_from_str(&s)),
            inner: IrqSafeSpinLock::new(Inner {
                opps: narf_lib::tcb_arena::TcbVec::new(),
                clk_count: 1,
                path_count: 0,
                regulator_count: -1,
                voltage_tolerance_v1: 0,
                supported_hw: None,
                prop_name: None,
                clock_latency_ns_max: 0,
                shared: false,
                required_tables: narf_lib::tcb_arena::TcbVec::new(),
                parsed_static: 0,
            }),
            notifiers: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
            next_notifier: AtomicU64::new(1),
        })
    }

    /// An empty table for a driver to fill (`dev_pm_opp_get_opp_table` of a
    /// device without firmware points).
    pub fn new() -> Arc<Self> {
        Self::with_node(None)
    }

    /// A table of frequency-only points (`dev_pm_opp_add(dev, f, 0)` for
    /// each), the levels a driver reads from its hardware.
    pub fn from_freqs(freqs: &[u64]) -> Result<Arc<Self>, OppError> {
        let t = Self::new();
        for &f in freqs {
            t.add_dynamic(OppData::freq(f, 0))?;
        }
        Ok(t)
    }

    /// The table's id, which [`TableRef::Id`] names it by.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The `operating-points-v2` node path of a firmware table.
    pub fn of_node(&self) -> Option<&str> {
        self.of_node.as_deref()
    }

    /// How other tables' `required-opps` name this one.
    pub fn table_ref(&self) -> TableRef {
        match &self.of_node {
            Some(p) => TableRef::Node(String::from(p.as_str())),
            None => TableRef::Id(self.id),
        }
    }

    /// `dev_pm_opp_set_supported_hw`: the platform's hardware versions, one
    /// word per level, which `opp-supported-hw` is matched against. Only
    /// the first call counts (`_opp_set_supported_hw`).
    pub fn set_supported_hw(&self, versions: &[u32]) {
        let mut g = self.inner.lock();
        if g.supported_hw.is_none() {
            g.supported_hw = Some(versions.iter().copied().collect());
        }
    }

    /// `dev_pm_opp_set_prop_name`: prefer `opp-microvolt-<name>` (and the
    /// other named variants) over `opp-microvolt`.
    pub fn set_prop_name(&self, name: &str) {
        self.inner.lock().prop_name = Some(narf_lib::tcb_arena::TcbString::copy_from_str(name));
    }

    /// `dev_pm_opp_set_clkname` with several clocks: the rates per point.
    pub fn set_clk_count(&self, n: usize) {
        self.inner.lock().clk_count = n;
    }

    /// The interconnect path count (`dev_pm_opp_of_find_icc_paths`). NARF
    /// has no interconnect providers, so a driver states it.
    pub fn set_path_count(&self, n: usize) {
        self.inner.lock().path_count = n;
    }

    /// `opp-shared`.
    pub fn shared(&self) -> bool {
        self.inner.lock().shared
    }

    /// `clock_latency_ns_max` (`dev_pm_opp_get_max_clock_latency`).
    pub fn max_clock_latency_ns(&self) -> u64 {
        self.inner.lock().clock_latency_ns_max
    }

    /// A copy of every point, ascending.
    pub fn opps(&self) -> Vec<Opp> {
        self.inner.lock().opps.iter().cloned().collect()
    }

    /// `dev_pm_opp_get_opp_count`: the available points.
    pub fn count(&self) -> usize {
        self.inner
            .lock()
            .opps
            .iter()
            .filter(|o| o.available)
            .count()
    }

    /// `_opp_compare_key`.
    fn compare_key(clk_count: usize, path_count: usize, a: &Opp, b: &Opp) -> CmpOrdering {
        for i in 0..clk_count {
            let (x, y) = (a.rates.get(i).copied(), b.rates.get(i).copied());
            if x != y {
                return x.unwrap_or(0).cmp(&y.unwrap_or(0));
            }
        }
        for i in 0..path_count {
            let (x, y) = (
                a.bandwidth.get(i).map_or(0, |b| b.peak),
                b.bandwidth.get(i).map_or(0, |b| b.peak),
            );
            if x != y {
                return x.cmp(&y);
            }
        }
        a.level.cmp(&b.level)
    }

    /// `_opp_add`: insert in key order. `Err(Busy)` is the duplicate the
    /// callers ignore; the index on success.
    fn insert(g: &mut Inner, new: Opp) -> Result<usize, OppError> {
        let mut at = 0;
        for (i, o) in g.opps.iter().enumerate() {
            match Self::compare_key(g.clk_count, g.path_count, &new, o) {
                CmpOrdering::Greater => at = i + 1,
                CmpOrdering::Less => break,
                CmpOrdering::Equal => {
                    // `_opp_is_duplicate`.
                    let same_volt = o.supplies.first().map(|s| s.u_volt)
                        == new.supplies.first().map(|s| s.u_volt);
                    return Err(if o.available && same_volt {
                        OppError::Busy
                    } else {
                        OppError::Exists
                    });
                }
            }
        }
        g.opps.insert(at, new);
        Ok(at)
    }

    /// `blocking_notifier_call_chain(&opp_table->head, event, opp)`, with
    /// no table lock held.
    fn notify(&self, event: OppEvent, opp: &Opp) {
        let list: Vec<OppNotifier> = self
            .notifiers
            .lock()
            .iter()
            .map(|(_, f)| f.clone())
            .collect();
        for f in list {
            f(event, opp);
        }
    }

    /// `dev_pm_opp_add_dynamic`: `_opp_add_v1` with `dynamic`, the voltage
    /// window widened by the v1 `voltage-tolerance`. A duplicate available
    /// point with the same voltage is not an error.
    pub fn add_dynamic(&self, data: OppData) -> Result<(), OppError> {
        self.add_v1(data, true)
    }

    fn add_v1(&self, data: OppData, dynamic: bool) -> Result<(), OppError> {
        let opp = {
            let mut g = self.inner.lock();
            if g.clk_count > 1 {
                return Err(OppError::Invalid);
            }
            let tol = data.u_volt * g.voltage_tolerance_v1 / 100;
            let mut opp = Opp::blank();
            opp.rates = alloc::vec![data.freq];
            opp.level = data.level;
            opp.turbo = data.turbo;
            opp.supplies = alloc::vec![Supply {
                u_volt: data.u_volt,
                u_volt_min: data.u_volt.saturating_sub(tol),
                u_volt_max: data.u_volt.saturating_add(tol),
                u_amp: 0,
                u_watt: 0,
            }];
            opp.dynamic = dynamic;
            match Self::insert(&mut g, opp.clone()) {
                Ok(_) => opp,
                Err(OppError::Busy) => return Ok(()),
                Err(e) => return Err(e),
            }
        };
        self.notify(OppEvent::Add, &opp);
        Ok(())
    }

    /// `_opp_add_static_v2`'s insertion half: `opp-suspend` bookkeeping
    /// and the latency maximum. `Ok(false)` for an ignored duplicate.
    fn add_static(&self, opp: Opp) -> Result<bool, OppError> {
        let added = {
            let mut g = self.inner.lock();
            let suspend = opp.suspend;
            let latency = opp.clock_latency_ns;
            let at = match Self::insert(
                &mut g,
                Opp {
                    suspend: false,
                    ..opp
                },
            ) {
                Ok(at) => at,
                Err(OppError::Busy) => return Ok(false),
                Err(e) => return Err(e),
            };
            if suspend {
                // Pick the point with the higher key as the suspend point.
                let (clk, path) = (g.clk_count, g.path_count);
                let current = g.opps.iter().position(|o| o.suspend);
                let take = match current {
                    Some(c) => {
                        Self::compare_key(clk, path, &g.opps[at], &g.opps[c])
                            == CmpOrdering::Greater
                    }
                    None => true,
                };
                if take {
                    if let Some(c) = current {
                        g.opps[c].suspend = false;
                    }
                    g.opps[at].suspend = true;
                }
            }
            if latency > g.clock_latency_ns_max {
                g.clock_latency_ns_max = latency;
            }
            g.opps[at].clone()
        };
        self.notify(OppEvent::Add, &added);
        Ok(true)
    }

    /// `dev_pm_opp_remove`: drop the point at `freq`. `false` when there is
    /// none (Linux warns).
    pub fn remove(&self, freq: u64) -> bool {
        let removed = {
            let mut g = self.inner.lock();
            if g.clk_count > 1 {
                return false;
            }
            match g.opps.iter().position(|o| o.freq() == freq) {
                Some(i) => g.opps.remove(i),
                None => return false,
            }
        };
        self.notify(OppEvent::Remove, &removed);
        true
    }

    /// `_opp_set_availability`.
    fn set_availability(&self, freq: u64, available: bool) -> Result<(), OppError> {
        let opp = {
            let mut g = self.inner.lock();
            if g.clk_count > 1 {
                return Err(OppError::Invalid);
            }
            let Some(o) = g.opps.iter_mut().find(|o| o.freq() == freq) else {
                return Err(OppError::NoDevice);
            };
            if o.available == available {
                return Ok(());
            }
            o.available = available;
            o.clone()
        };
        self.notify(
            if available {
                OppEvent::Enable
            } else {
                OppEvent::Disable
            },
            &opp,
        );
        Ok(())
    }

    /// `dev_pm_opp_enable`.
    pub fn enable(&self, freq: u64) -> Result<(), OppError> {
        self.set_availability(freq, true)
    }

    /// `dev_pm_opp_disable`.
    pub fn disable(&self, freq: u64) -> Result<(), OppError> {
        self.set_availability(freq, false)
    }

    /// `dev_pm_opp_adjust_voltage`.
    pub fn adjust_voltage(
        &self,
        freq: u64,
        u_volt: u64,
        u_volt_min: u64,
        u_volt_max: u64,
    ) -> Result<(), OppError> {
        let opp = {
            let mut g = self.inner.lock();
            if g.clk_count > 1 {
                return Err(OppError::Invalid);
            }
            let Some(o) = g.opps.iter_mut().find(|o| o.freq() == freq) else {
                return Err(OppError::NoDevice);
            };
            let Some(s) = o.supplies.first_mut() else {
                return Err(OppError::Invalid);
            };
            if s.u_volt == u_volt {
                return Ok(());
            }
            s.u_volt = u_volt;
            s.u_volt_min = u_volt_min;
            s.u_volt_max = u_volt_max;
            o.clone()
        };
        self.notify(OppEvent::AdjustVoltage, &opp);
        Ok(())
    }

    fn find_freq(
        &self,
        freq: u64,
        available: bool,
        pick: fn(&mut Option<usize>, usize, u64, u64) -> bool,
    ) -> Result<Opp, OppError> {
        let g = self.inner.lock();
        if g.clk_count > 1 {
            return Err(OppError::Invalid);
        }
        let mut found = None;
        for (i, o) in g.opps.iter().enumerate() {
            if o.available == available && pick(&mut found, i, o.freq(), freq) {
                break;
            }
        }
        found.map(|i| g.opps[i].clone()).ok_or(OppError::Range)
    }

    /// `dev_pm_opp_find_freq_exact(dev, freq, available)`.
    pub fn find_freq_exact(&self, freq: u64, available: bool) -> Result<Opp, OppError> {
        self.find_freq(freq, available, |found, i, key, want| {
            if key == want {
                *found = Some(i);
                true
            } else {
                false
            }
        })
    }

    /// `dev_pm_opp_find_freq_ceil`: the first available point at or above
    /// `freq`.
    pub fn find_freq_ceil(&self, freq: u64) -> Result<Opp, OppError> {
        self.find_freq(freq, true, |found, i, key, want| {
            if key >= want {
                *found = Some(i);
                true
            } else {
                false
            }
        })
    }

    /// `dev_pm_opp_find_freq_floor`: the last available point at or below
    /// `freq`.
    pub fn find_freq_floor(&self, freq: u64) -> Result<Opp, OppError> {
        self.find_freq(freq, true, |found, i, key, want| {
            if key > want {
                true
            } else {
                *found = Some(i);
                false
            }
        })
    }

    /// `dev_pm_opp_get_suspend_opp_freq`: 0 without an available
    /// `opp-suspend` point.
    pub fn suspend_freq(&self) -> u64 {
        self.inner
            .lock()
            .opps
            .iter()
            .find(|o| o.suspend && o.available)
            .map_or(0, Opp::freq)
    }

    /// Link the point at `freq` of this table to the point `key` of `dst`
    /// (a driver-built `required-opps`), making `dst` one of this table's
    /// required tables.
    pub fn set_required(&self, freq: u64, dst: &OppTable, key: u64) -> Result<(), OppError> {
        let r = dst.table_ref();
        let mut g = self.inner.lock();
        let Some(o) = g.opps.iter_mut().find(|o| o.freq() == freq) else {
            return Err(OppError::NoDevice);
        };
        o.required.retain(|q| q.table != r);
        o.required.push(RequiredOpp {
            table: r.clone(),
            key,
        });
        if !g.required_tables.contains(&r) {
            g.required_tables.push(r);
        }
        Ok(())
    }

    /// `dev_pm_opp_xlate_required_opp(src, dst, src_opp)`: the point of
    /// `dst` that `src_opp` (a point of `src`) lists in `required-opps`.
    /// `-EINVAL` when `src` has no required tables, `-ENODEV` when none of
    /// them is `dst` or the linked point is not in it.
    pub fn xlate_required(src: &OppTable, dst: &OppTable, src_opp: &Opp) -> Result<Opp, OppError> {
        let want = dst.table_ref();
        {
            let g = src.inner.lock();
            if g.required_tables.is_empty() {
                return Err(OppError::Invalid);
            }
            if !g.required_tables.contains(&want) {
                return Err(OppError::NoDevice);
            }
        }
        let Some(link) = src_opp.required.iter().find(|r| r.table == want) else {
            return Err(OppError::NoDevice);
        };
        dst.inner
            .lock()
            .opps
            .iter()
            .find(|o| o.link_key() == link.key)
            .cloned()
            .ok_or(OppError::NoDevice)
    }

    /// `dev_pm_opp_register_notifier`: `f` hears every add, remove,
    /// availability and voltage change. Returns the id to unregister with.
    pub fn register_notifier(&self, f: OppNotifier) -> u64 {
        let id = self.next_notifier.fetch_add(1, Ordering::Relaxed);
        self.notifiers.lock().push((id, f));
        id
    }

    /// `dev_pm_opp_unregister_notifier`.
    pub fn unregister_notifier(&self, id: u64) -> bool {
        let mut g = self.notifiers.lock();
        let before = g.len();
        g.retain(|(i, _)| *i != id);
        g.len() != before
    }
}

#[cfg(feature = "kernel-test")]
mod tests;
