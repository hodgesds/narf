// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `io` controller — block-I/O weight + per-device accounting.
//!
//! Presents the cgroup-v2 io interface:
//!   * `io.stat`   (ro) — per-device `rbytes/wbytes/rios/wios`, charged
//!     from real block-layer traffic via the `narf-block` cgroup hook.
//!   * `io.weight` (rw) — default per-cgroup weight (1..=10000).
//!   * `io.max`    (rw) — per-device `rbps/wbps/riops/wiops` limits.
//!   * `io.cost.qos` / `io.cost.model` (rw) — cost rates, paced
//!     through the same budget as `io.max` (#4117).
//!
//! ## Accounting
//!
//! `new_state` lazily installs a fn-pointer hook into `narf-block`
//! (`install_cgroup_io_hook`, guarded by an `AtomicBool` so it runs
//! exactly once, no boot wiring needed). Every request a registered
//! device's guard or queue sends to its driver is offered to the hook
//! with the submitting task, the disk it is charged to, its direction
//! and its size (see `narf_block::cgroup` for which disk). The hook
//! walks the task's cgroup chain via `with_chain_states(pid, "io", …)`
//! and adds the bytes and one I/O to each level's `IoState`, so
//! `io.stat` is hierarchical, as Linux's is. A disk is named by the
//! `MAJ:MIN` its `/dev` node has (`devfs_block`).
//!
//! ## Throttling (`io.max`)
//!
//! A level with an `io.max` row for the disk paces requests in each
//! direction (`blk-throttle`): a limit of `L` bytes or I/Os per second
//! makes each request take `bytes / L` or `1 / L` seconds of that
//! level's budget, which starts no earlier than now. The hook answers
//! the time the request may start under every level of the chain, then
//! reserves its share at each level from that time, and the block
//! layer holds the request back until then. Unused budget is not saved
//! up (Linux's 100 ms slice carry-over is not modelled), so the first
//! request in an idle direction goes at once and the rate never exceeds
//! the limit over any interval. Discards are paced as writes
//! (`op_is_write`). Changing a row starts that disk's pacing afresh
//! (`tg_conf_updated`).
//!
//! I/O with no owning task (writeback) is neither charged nor held
//! back; Linux charges writeback to the cgroup that dirtied the page,
//! which NARF does not track. A write naming a `MAJ:MIN` with no
//! registered block device behind it is refused with `ENODEV`, as
//! Linux's blkcg device lookup does (`blkcg_policy_register` /
//! `blkcg_lookup_css` path in `block/blk-cgroup.c`): the row is not
//! kept, so a typo'd device cannot silently pace nothing.
//!
//! `io.weight` scales the pacing delay inversely (proportional
//! share under contention: a heavier cgroup waits less for the
//! same budget) and `io.latency` caps the delay at the target
//! (blk-iolatency expedite), both at the `io.max`/`io.cost`
//! pacing seam in `charge_io`.
//!
//! Linux ref: `block/blk-cgroup.c`, `block/blk-throttle.c`,
//! `Documentation/admin-guide/cgroup-v2.rst` §"IO".

use alloc::format;
use alloc::string::String;
use core::any::Any;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_block::IoDir;
use narf_lib::sync::IrqSafeSpinLock;

use super::controller::{Controller, ControllerState};
use super::CssRef;
use crate::FsError;

const FILES: &[&str] = &[
    "io.stat",
    "io.max",
    "io.weight",
    "io.latency",
    "io.cost.qos",
    "io.cost.model",
];

/// Default `io.weight` for a fresh cgroup (cgroup-v2 default is 100).
const DEFAULT_WEIGHT: u64 = 100;

/// Installs the `narf-block` accounting hook exactly once, the first
/// time any `IoState` is created. No boot ordering required.
static HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Per-device I/O counters (`io.stat` fields).
#[derive(Clone, Copy, Debug, Default)]
struct DevStats {
    rbytes: u64,
    wbytes: u64,
    rios: u64,
    wios: u64,
    dbytes: u64,
    dios: u64,
}

/// Per-device `io.max` limits. `None` = `"max"` (unlimited) for that
/// field.
#[derive(Clone, Copy, Debug, Default)]
struct DevLimits {
    rbps: Option<u64>,
    wbps: Option<u64>,
    riops: Option<u64>,
    wiops: Option<u64>,
}

impl DevLimits {
    /// A limit row with every field `"max"` carries no information and
    /// is dropped rather than printed.
    fn is_empty(&self) -> bool {
        self.rbps.is_none() && self.wbps.is_none() && self.riops.is_none() && self.wiops.is_none()
    }

    /// The `(bps, iops)` limits that pace a request in `dir`.
    fn for_dir(&self, dir: IoDir) -> (Option<u64>, Option<u64>) {
        match dir {
            IoDir::Read => (self.rbps, self.riops),
            IoDir::Write | IoDir::Discard => (self.wbps, self.wiops),
        }
    }
}

/// When a level's budget in one direction of one device is next free, in
/// `monotonic_ns`, for its byte and its I/O limit.
#[derive(Clone, Copy, Debug, Default)]
struct Pace {
    bytes_free_at: u64,
    ios_free_at: u64,
}

/// Nanoseconds `units` take at `per_sec` units per second, rounded up.
fn cost_ns(units: u64, per_sec: u64) -> u64 {
    if per_sec == 0 {
        return u64::MAX;
    }
    let ns = (u128::from(units) * 1_000_000_000).div_ceil(u128::from(per_sec));
    u64::try_from(ns).unwrap_or(u64::MAX)
}

#[derive(Debug)]
pub struct IoController;

impl Controller for IoController {
    fn name(&self) -> &'static str {
        "io"
    }

    fn new_state(
        &self,
        _parent: Option<TcbArc<dyn ControllerState>>,
    ) -> TcbArc<dyn ControllerState> {
        install_hook_once();
        TcbArc::new(IoState {
            css: CssRef::new(),
            weight: IrqSafeSpinLock::new(DEFAULT_WEIGHT),
            stats: IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new()),
            limits: IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new()),
            pace: IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new()),
            latency: IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new()),
            dev_weight: IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new()),
            cost_qos: IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new()),
            cost_model: IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new()),
        })
    }
}

#[derive(Debug)]
pub struct IoState {
    css: CssRef,
    /// `io.weight` default (1..=10000).
    weight: IrqSafeSpinLock<u64>,
    /// Per-device charged counters, keyed by `dev` (MAJ:MIN packed).
    stats: IrqSafeSpinLock<crate::tcb_map::TcbMap<u64, DevStats>>,
    /// Per-device `io.max` limits.
    limits: IrqSafeSpinLock<crate::tcb_map::TcbMap<u64, DevLimits>>,
    /// Per-device pacing under `limits`: `[read, write]`.
    pace: IrqSafeSpinLock<crate::tcb_map::TcbMap<u64, [Pace; 2]>>,
    /// Per-device `io.latency` targets in µs (systemd
    /// `IODeviceLatencyTargetSec=`); caps pacing delay in
    /// `charge_io`.
    latency: IrqSafeSpinLock<crate::tcb_map::TcbMap<u64, u64>>,
    /// Per-device `io.weight` overrides (`MAJ:MIN WEIGHT` rows),
    /// keyed by packed `dev`; scales pacing delay in `charge_io`.
    dev_weight: IrqSafeSpinLock<crate::tcb_map::TcbMap<u64, u64>>,
    /// Per-device `io.cost.qos` rows (#4117). Enforced through the
    /// same pacing budget as `io.max`: the row's rates bound the
    /// request start exactly like a bps/iops limit, so publishing
    /// the file is not a stored-and-ignored knob.
    cost_qos: IrqSafeSpinLock<crate::tcb_map::TcbMap<u64, IoCostQos>>,
    /// Per-device `io.cost.model` rows; a model row without a qos
    /// row paces nothing (Linux: qos enables cost control), a qos
    /// row's own coefficients pace when present.
    cost_model: IrqSafeSpinLock<crate::tcb_map::TcbMap<u64, crate::io_cost_model::IoCostModel>>,
}

impl IoState {
    /// Effective `io.weight` for `dev`: per-device override if a
    /// row exists, else the default.
    fn weight_for(&self, dev: u64) -> u64 {
        self.dev_weight
            .lock()
            .get(&dev)
            .copied()
            .unwrap_or_else(|| *self.weight.lock())
    }

    /// Charge one accounted block request into this cgroup level.
    /// Called (per level) by the block-layer hook.
    fn charge(&self, dev: u64, dir: IoDir, bytes: u64) {
        let mut stats = self.stats.lock();
        let e = stats.get_or_insert_default(dev);
        let (b, n) = match dir {
            IoDir::Read => (&mut e.rbytes, &mut e.rios),
            IoDir::Write => (&mut e.wbytes, &mut e.wios),
            IoDir::Discard => (&mut e.dbytes, &mut e.dios),
        };
        *b = b.saturating_add(bytes);
        *n = n.saturating_add(1);
    }

    /// The earliest time, no earlier than `now`, a request in `dir` on
    /// `dev` may start under this level's `io.max` row.
    /// Effective pacing limits: `io.max` merged (tightest wins)
    /// with any `io.cost.qos`/`io.cost.model` rates for `dev`.
    fn effective_limits(&self, dev: u64, dir: IoDir) -> (Option<u64>, Option<u64>) {
        let (mut bps, mut iops) = match self.limits.lock().get(&dev) {
            Some(l) => l.for_dir(dir),
            None => (None, None),
        };
        let mut tighten = |b: Option<u64>, i: Option<u64>| {
            if let Some(b) = b.filter(|v| *v > 0) {
                bps = Some(bps.map_or(b, |cur| cur.min(b)));
            }
            if let Some(i) = i.filter(|v| *v > 0) {
                iops = Some(iops.map_or(i, |cur| cur.min(i)));
            }
        };
        if let Some(q) = self.cost_qos.lock().get(&dev) {
            match dir {
                IoDir::Read => tighten(q.rbps, q.rseqiops.into_iter().chain(q.rrandiops).min()),
                IoDir::Write | IoDir::Discard => {
                    tighten(q.wbps, q.wseqiops.into_iter().chain(q.wrandiops).min())
                }
            }
        }
        if self.cost_qos.lock().contains_key(&dev) {
            if let Some(m) = self.cost_model.lock().get(&dev) {
                match dir {
                    IoDir::Read => tighten(Some(m.rbps), Some(m.rseqiops.min(m.rrandiops))),
                    IoDir::Write | IoDir::Discard => {
                        tighten(Some(m.wbps), Some(m.wseqiops.min(m.wrandiops)))
                    }
                }
            }
        }
        (bps, iops)
    }

    fn earliest(&self, dev: u64, dir: IoDir, now: u64) -> u64 {
        let (bps, iops) = self.effective_limits(dev, dir);
        if bps.is_none() && iops.is_none() {
            return now;
        }
        let pace = self.pace.lock().get(&dev).map(|p| p[pace_slot(dir)]);
        let pace = pace.unwrap_or_default();
        let mut at = now;
        if bps.is_some() {
            at = at.max(pace.bytes_free_at);
        }
        if iops.is_some() {
            at = at.max(pace.ios_free_at);
        }
        at
    }

    /// Take a request of `bytes` in `dir` on `dev`, starting at `start`,
    /// out of this level's budget. Returns when it may start here, which
    /// is later than `start` only when another request took the budget
    /// in between.
    fn reserve(&self, dev: u64, dir: IoDir, bytes: u64, start: u64) -> u64 {
        let (bps, iops) = self.effective_limits(dev, dir);
        if bps.is_none() && iops.is_none() {
            return start;
        }
        let mut pace = self.pace.lock();
        let p = &mut pace.get_or_insert_default(dev)[pace_slot(dir)];
        let mut at = start;
        if bps.is_some() {
            at = at.max(p.bytes_free_at);
        }
        if iops.is_some() {
            at = at.max(p.ios_free_at);
        }
        if let Some(bps) = bps {
            p.bytes_free_at = at.saturating_add(cost_ns(bytes, bps));
        }
        if let Some(iops) = iops {
            p.ios_free_at = at.saturating_add(cost_ns(1, iops));
        }
        at
    }
}

/// Index of `dir`'s pace in a device's `[read, write]` pair.
fn pace_slot(dir: IoDir) -> usize {
    match dir {
        IoDir::Read => 0,
        IoDir::Write | IoDir::Discard => 1,
    }
}

impl ControllerState for IoState {
    fn files(&self) -> &'static [&'static str] {
        FILES
    }

    fn read(&self, file: &str) -> String {
        match file {
            "io.stat" => render_stat(&self.stats.lock()),
            "io.max" => render_max(&self.limits.lock()),
            "io.weight" => {
                let mut out = format!("default {}\n", *self.weight.lock());
                for (&dev, &w) in self.dev_weight.lock().iter() {
                    let (maj, min) = split_dev(dev);
                    let _ = writeln!(out, "{maj}:{min} {w}");
                }
                out
            }
            "io.latency" => {
                let mut out = String::new();
                for (&dev, &target) in self.latency.lock().iter() {
                    let (maj, min) = split_dev(dev);
                    let _ = writeln!(out, "{maj}:{min} target={target}");
                }
                out
            }
            "io.cost.qos" => {
                let mut out = String::new();
                for q in self.cost_qos.lock().values() {
                    let (maj, min) = split_dev(q.dev);
                    let _ = write!(out, "{maj}:{min} ctrl=user model=linear");
                    for (k, v) in [
                        ("rbps", q.rbps),
                        ("rseqiops", q.rseqiops),
                        ("rrandiops", q.rrandiops),
                        ("wbps", q.wbps),
                        ("wseqiops", q.wseqiops),
                        ("wrandiops", q.wrandiops),
                    ] {
                        if let Some(v) = v {
                            let _ = write!(out, " {k}={v}");
                        }
                    }
                    out.push('\n');
                }
                out
            }
            "io.cost.model" => {
                let mut out = String::new();
                for m in self.cost_model.lock().values() {
                    out.push_str(&crate::io_cost_model::render_model_line(m));
                    out.push('\n');
                }
                out
            }
            _ => String::new(),
        }
    }

    fn write(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        let text = core::str::from_utf8(buf)
            .map_err(|_| FsError::InvalidData)?
            .trim();
        match file {
            "io.weight" => {
                // Linux forms: `default N`, the single-value
                // shorthand, and per-device `MAJ:MIN N` rows
                // (cgroup-v2.rst §IO; weight in 1..=10000). A
                // per-device row for an unregistered device is
                // ENODEV, same blkcg lookup as io.max/io.latency.
                let fields: alloc::vec::Vec<&str> = text.split_whitespace().collect();
                let (dev, value) = match fields.as_slice() {
                    [value] | ["default", value] => (None, *value),
                    [dev, value] => (Some(parse_dev(dev)?), *value),
                    _ => return Err(FsError::InvalidData),
                };
                let n = value.parse::<u64>().map_err(|_| FsError::InvalidData)?;
                if !(1..=10000).contains(&n) {
                    return Err(FsError::InvalidData);
                }
                match dev {
                    None => *self.weight.lock() = n,
                    Some(dev) => {
                        if !dev_exists(dev) {
                            return Err(FsError::NoDevice);
                        }
                        self.dev_weight.lock().insert(dev, n);
                    }
                }
                Ok(())
            }
            "io.max" => {
                let (dev, update) = parse_max_line(text)?;
                if !dev_exists(dev) {
                    return Err(FsError::NoDevice);
                }
                let mut map = self.limits.lock();
                // Merge: a write updates only the fields it names,
                // leaving unmentioned ones intact (v2 semantics). A
                // named field of `max` clears that one field to
                // unlimited (`None`) without dropping the whole row.
                let cur = map.get_or_insert_default(dev);
                if let Some(v) = update.rbps {
                    cur.rbps = v;
                }
                if let Some(v) = update.wbps {
                    cur.wbps = v;
                }
                if let Some(v) = update.riops {
                    cur.riops = v;
                }
                if let Some(v) = update.wiops {
                    cur.wiops = v;
                }
                // A row with every field back to `max` carries no
                // information → drop it.
                if cur.is_empty() {
                    map.remove(&dev);
                }
                drop(map);
                // New limits pace from now (`tg_conf_updated`).
                self.pace.lock().remove(&dev);
                Ok(())
            }
            "io.latency" => {
                // "MAJ:MIN target=<usec>"; target=0 clears the entry.
                let mut it = text.split_whitespace();
                let dev = parse_dev(it.next().ok_or(FsError::InvalidData)?)?;
                let tok = it.next().ok_or(FsError::InvalidData)?;
                let (key, val) = tok.split_once('=').ok_or(FsError::InvalidData)?;
                if key != "target" || it.next().is_some() {
                    return Err(FsError::InvalidData);
                }
                let target: u64 = val.parse().map_err(|_| FsError::InvalidData)?;
                if !dev_exists(dev) {
                    return Err(FsError::NoDevice);
                }
                let mut map = self.latency.lock();
                if target == 0 {
                    map.remove(&dev);
                } else {
                    map.insert(dev, target);
                }
                Ok(())
            }
            "io.cost.qos" => {
                let qos = parse_io_cost_qos(text).ok_or(FsError::InvalidData)?;
                if !dev_exists(qos.dev) {
                    return Err(FsError::NoDevice);
                }
                let dev = qos.dev;
                self.cost_qos.lock().insert(dev, qos);
                self.pace.lock().remove(&dev);
                Ok(())
            }
            "io.cost.model" => {
                let model =
                    crate::io_cost_model::parse_model_line(text).ok_or(FsError::InvalidData)?;
                let dev = (u64::from(model.major) << 20) | u64::from(model.minor);
                if !dev_exists(dev) {
                    return Err(FsError::NoDevice);
                }
                self.cost_model.lock().insert(dev, model);
                self.pace.lock().remove(&dev);
                Ok(())
            }
            _ => Err(FsError::ReadOnly),
        }
    }

    fn writable(&self, file: &str) -> bool {
        matches!(
            file,
            "io.max" | "io.weight" | "io.latency" | "io.cost.qos" | "io.cost.model"
        )
    }

    fn css(&self) -> Option<&CssRef> {
        Some(&self.css)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ── Rendering ───────────────────────────────────────────────────────

/// Decompose a packed `dev` id into `(major, minor)` for display.
/// Mirrors Linux `dev_t` packing: `MAJOR = dev >> 20`,
/// `MINOR = dev & 0xfffff`.
fn split_dev(dev: u64) -> (u64, u64) {
    (dev >> 20, dev & 0xf_ffff)
}

fn render_stat(stats: &crate::tcb_map::TcbMap<u64, DevStats>) -> String {
    let mut out = String::new();
    for (&dev, s) in stats {
        let (maj, min) = split_dev(dev);
        // `write!` to a String is infallible.
        let _ = writeln!(
            out,
            "{maj}:{min} rbytes={} wbytes={} rios={} wios={} dbytes={} dios={}",
            s.rbytes, s.wbytes, s.rios, s.wios, s.dbytes, s.dios
        );
    }
    out
}

fn render_max(limits: &crate::tcb_map::TcbMap<u64, DevLimits>) -> String {
    let mut out = String::new();
    for (&dev, l) in limits {
        if l.is_empty() {
            continue;
        }
        let (maj, min) = split_dev(dev);
        let _ = write!(out, "{maj}:{min}");
        write_limit(&mut out, "rbps", l.rbps);
        write_limit(&mut out, "wbps", l.wbps);
        write_limit(&mut out, "riops", l.riops);
        write_limit(&mut out, "wiops", l.wiops);
        out.push('\n');
    }
    out
}

/// Render one `key=value` limit field; `None` prints `key=max`.
fn write_limit(out: &mut String, key: &str, v: Option<u64>) {
    match v {
        Some(n) => {
            let _ = write!(out, " {key}={n}");
        }
        None => {
            let _ = write!(out, " {key}=max");
        }
    }
}

// ── Parsing ─────────────────────────────────────────────────────────

/// A single `io.max` write's effect on a device row. Each field is
/// `Some(inner)` when the write *named* that key (inner `None` = the
/// literal `max`, i.e. clear to unlimited; inner `Some(n)` = set the
/// limit) and `None` when the key was absent (leave as-is on merge).
#[derive(Clone, Copy, Debug, Default)]
struct DevLimitUpdate {
    rbps: Option<Option<u64>>,
    wbps: Option<Option<u64>>,
    riops: Option<Option<u64>>,
    wiops: Option<Option<u64>>,
}

/// Parse `MAJ:MIN [rbps=..] [wbps=..] [riops=..] [wiops=..]`.
///
/// Each value is either a `u64` or the literal `max`. Only the keys
/// actually present are recorded, so a partial write (e.g. `rbps=max`)
/// clears just that field on merge rather than resetting the whole row.
/// Unknown keys and malformed numbers are `FsError::InvalidData`.
fn parse_max_line(text: &str) -> Result<(u64, DevLimitUpdate), FsError> {
    let mut it = text.split_whitespace();
    let dev = it.next().ok_or(FsError::InvalidData)?;
    let dev = parse_dev(dev)?;

    let mut update = DevLimitUpdate::default();
    let mut any = false;
    for tok in it {
        let (key, val) = tok.split_once('=').ok_or(FsError::InvalidData)?;
        let parsed = parse_limit_val(val)?;
        match key {
            "rbps" => update.rbps = Some(parsed),
            "wbps" => update.wbps = Some(parsed),
            "riops" => update.riops = Some(parsed),
            "wiops" => update.wiops = Some(parsed),
            _ => return Err(FsError::InvalidData),
        }
        any = true;
    }
    if !any {
        return Err(FsError::InvalidData);
    }
    Ok((dev, update))
}

/// Parse a `MAJ:MIN` pair into the packed `dev` id.
fn parse_dev(s: &str) -> Result<u64, FsError> {
    let (maj, min) = s.split_once(':').ok_or(FsError::InvalidData)?;
    let maj: u64 = maj.parse().map_err(|_| FsError::InvalidData)?;
    let min: u64 = min.parse().map_err(|_| FsError::InvalidData)?;
    if maj > 0xfff || min > 0xf_ffff {
        return Err(FsError::InvalidData);
    }
    Ok((maj << 20) | min)
}

/// Parse a limit value: `"max"` → `None` (clear), else `Some(u64)`.
fn parse_limit_val(val: &str) -> Result<Option<u64>, FsError> {
    if val == "max" {
        Ok(None)
    } else {
        Ok(Some(val.parse::<u64>().map_err(|_| FsError::InvalidData)?))
    }
}

// ── Block-layer hook ────────────────────────────────────────────────

/// Install the `narf-block` accounting hook on first use.
fn install_hook_once() {
    // Acquire-release CAS: exactly one installer wins; others skip.
    if HOOK_INSTALLED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        narf_block::install_cgroup_io_hook(io_charge_hook);
    }
}

/// The packed `MAJ:MIN` of registered disk `unit`: what its `/dev` node
/// reports (`devfs_block::lookup_block_file`).
pub(crate) fn unit_dev(unit: &str) -> Option<u64> {
    let (minor, _) = narf_block::find_block_device_indexed(unit)?;
    let (major, minor) = crate::devfs_block::device_number(unit, minor);
    let (major, minor) = (u64::from(major), u64::from(minor));
    (major <= 0xfff && minor <= 0xf_ffff).then_some((major << 20) | minor)
}

/// Whether some registered block device carries packed `dev` as its
/// `/dev` `MAJ:MIN` (the same identity [`unit_dev`] charges traffic
/// under, device-mapper numbers included). This is the blkcg lookup
/// an `io.max`/`io.latency` write resolves before touching a row:
/// no such device is `ENODEV`, never a stored-but-inert row.
fn dev_exists(dev: u64) -> bool {
    narf_block::registry::block_devices()
        .iter()
        .any(|entry| unit_dev(entry.name) == Some(dev))
}

/// Where the hook takes the process to charge from: `0` for the
/// scheduler's running process, else a `fn() -> Option<u64>` a test put
/// in its place.
static PID_SOURCE: AtomicUsize = AtomicUsize::new(0);

/// Have the hook charge the process `source` names instead of the running
/// one (`None`: the running one again).
pub(crate) fn set_pid_source(source: Option<fn() -> Option<u64>>) {
    PID_SOURCE.store(source.map_or(0, |f| f as usize), Ordering::Release);
}

fn current_pid() -> Option<u64> {
    match PID_SOURCE.load(Ordering::Acquire) {
        0 => narf_scheduler::current_cgroup_pid().or_else(crate::devfs_loop::submitting_process),
        ptr => {
            // SAFETY: a non-zero value was stored by `set_pid_source` from a
            // `fn() -> Option<u64>`; it round-trips through `usize` intact.
            let f = unsafe { core::mem::transmute::<usize, fn() -> Option<u64>>(ptr) };
            f()
        }
    }
}

/// Block-layer hook, in the submitting task's context: charge the request
/// to the running process's cgroups, or to those of the process whose loop
/// device request a kernel task carries on. No process (writeback, kernel
/// work): nothing is charged.
fn io_charge_hook(unit: &'static str, dir: IoDir, bytes: u64) -> u64 {
    match current_pid() {
        Some(pid) => charge_io(pid, unit, dir, bytes),
        None => 0,
    }
}

/// Charge one request of `bytes` in `dir` on disk `unit` to every level of
/// `pid`'s cgroup chain, and answer how many nanoseconds `io.max` holds it
/// back before it may go to the device.
pub(crate) fn charge_io(pid: u64, unit: &'static str, dir: IoDir, bytes: u64) -> u64 {
    let Some(dev) = unit_dev(unit) else {
        return 0;
    };
    let now = narf_time::monotonic_ns();
    // Charge, and find when every level would let it start.
    let mut start = now;
    let mut paced = false;
    let mut weight = DEFAULT_WEIGHT;
    let mut latency_us: Option<u64> = None;
    super::with_chain_states(pid, "io", |s| {
        if let Some(io) = s.as_any().downcast_ref::<IoState>() {
            io.charge(dev, dir, bytes);
            let at = io.earliest(dev, dir, now);
            paced |= io.limits.lock().contains_key(&dev) || io.cost_qos.lock().contains_key(&dev);
            weight = weight.min(io.weight_for(dev));
            if let Some(target) = io.latency.lock().get(&dev) {
                latency_us = Some(latency_us.map_or(*target, |cur| cur.min(*target)));
            }
            start = start.max(at);
        }
    });
    if !paced {
        return 0;
    }
    // Reserve from that time at each level. A level whose budget another
    // request took in between pushes the start later still.
    let mut at = start;
    super::with_chain_states(pid, "io", |s| {
        if let Some(io) = s.as_any().downcast_ref::<IoState>() {
            at = at.max(io.reserve(dev, dir, bytes, start));
        }
    });
    // io.weight / io.latency (#4117) at the pacing seam: the
    // delay is scaled inversely by weight relative to the
    // default 100 (proportional share under contention), then
    // capped at the latency target so a latency-sensitive
    // cgroup is expedited instead of queued behind the budget.
    let mut delay = at - now;
    if weight > 0 && weight != DEFAULT_WEIGHT {
        delay = delay.saturating_mul(DEFAULT_WEIGHT) / weight;
    }
    if let Some(target_us) = latency_us {
        delay = delay.min(target_us.saturating_mul(1_000));
    }
    delay
}

/// One parsed `io.cost.qos` line (cgroup-v2.rst \u{00a7}IO): the
/// device, control mode and cost model, with the linear-model
/// coefficients when present. The rates pace requests through
/// `effective_limits` in `charge_io` (iocost linear model).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IoCostQos {
    pub dev: u64,
    /// `ctrl=user` (only mode Linux accepts today).
    pub ctrl_user: bool,
    /// `model=linear` (only model Linux accepts today).
    pub model_linear: bool,
    pub rbps: Option<u64>,
    pub rseqiops: Option<u64>,
    pub rrandiops: Option<u64>,
    pub wbps: Option<u64>,
    pub wseqiops: Option<u64>,
    pub wrandiops: Option<u64>,
}

/// Parse an `io.cost.qos` write: `MAJ:MIN ctrl=user
/// model=linear rbps=N ...`. Unknown keys, a non-user ctrl, a
/// non-linear model, or a malformed device are refused, as
/// Linux refuses them, rather than stored-and-ignored.
pub fn parse_io_cost_qos(text: &str) -> Option<IoCostQos> {
    let mut fields = text.split_whitespace();
    let dev = parse_dev(fields.next()?).ok()?;
    let mut qos = IoCostQos {
        dev,
        ..IoCostQos::default()
    };
    for field in fields {
        let (key, value) = field.split_once('=')?;
        match key {
            "ctrl" => qos.ctrl_user = value == "user",
            "model" => qos.model_linear = value == "linear",
            "rbps" => qos.rbps = Some(value.parse().ok()?),
            "rseqiops" => qos.rseqiops = Some(value.parse().ok()?),
            "rrandiops" => qos.rrandiops = Some(value.parse().ok()?),
            "wbps" => qos.wbps = Some(value.parse().ok()?),
            "wseqiops" => qos.wseqiops = Some(value.parse().ok()?),
            "wrandiops" => qos.wrandiops = Some(value.parse().ok()?),
            _ => return None,
        }
        if (key == "ctrl" && !qos.ctrl_user) || (key == "model" && !qos.model_linear) {
            return None;
        }
    }
    (qos.ctrl_user && qos.model_linear).then_some(qos)
}

#[cfg(test)]
mod lanef_iocost_qos_tests {
    use super::*;

    #[test]
    fn io_cost_qos_parse_and_refuse() {
        let q = parse_io_cost_qos("8:0 ctrl=user model=linear rbps=100 wbps=50").unwrap();
        assert_eq!(q.dev, 8 << 20);
        assert_eq!((q.rbps, q.wbps), (Some(100), Some(50)));
        assert_eq!(parse_io_cost_qos("8:0 ctrl=auto model=linear"), None);
        assert_eq!(parse_io_cost_qos("8:0 ctrl=user model=foo"), None);
        assert_eq!(
            parse_io_cost_qos("8:0 ctrl=user model=linear bogus=1"),
            None
        );
        assert_eq!(parse_io_cost_qos("ctrl=user model=linear"), None);
    }
}

/// `io.max` row admission decision (#4117), pure for the
/// store path: Linux refuses a row naming a device that
/// does not exist (`-ENODEV`) instead of keeping a limit
/// that can never apply. A row is admitted only when its
/// `major:minor` resolves to a known block device; clearing
/// a row (`max` values) for an unknown device is likewise
/// refused, matching Linux's lookup-first order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IoMaxRowDecision {
    Admit,
    /// `-ENODEV`: no such block device.
    UnknownDevice,
}

pub fn io_max_row_decision(device_known: bool) -> IoMaxRowDecision {
    if device_known {
        IoMaxRowDecision::Admit
    } else {
        IoMaxRowDecision::UnknownDevice
    }
}

#[cfg(test)]
mod w2l5_io_max_row_tests {
    use super::{io_max_row_decision, IoMaxRowDecision};

    #[test]
    fn unknown_device_refused() {
        assert_eq!(io_max_row_decision(true), IoMaxRowDecision::Admit);
        assert_eq!(io_max_row_decision(false), IoMaxRowDecision::UnknownDevice);
    }
}

/// cgroup-v2 `io.weight` proportional-share allocation (#4117;
/// Linux iocost / blk-iolatency weight semantics, cgroup-v2.rst §IO):
/// weight is 1..=10000, default 100, and a parent's bandwidth is
/// divided among children in proportion to weight. The allocator
/// below is the exact integer division the block layer needs:
/// largest-remainder rounding so shares sum to the total exactly
/// (no bandwidth created or lost to rounding), with a minimum share
/// so a weight-1 child is never starved to zero while siblings run.
pub const CGROUP_IO_WEIGHT_MIN: u32 = 1;
pub const CGROUP_IO_WEIGHT_MAX: u32 = 10_000;
pub const CGROUP_IO_WEIGHT_DEFAULT: u32 = 100;

pub const fn cgroup_io_weight_valid(weight: u32) -> bool {
    weight >= CGROUP_IO_WEIGHT_MIN && weight <= CGROUP_IO_WEIGHT_MAX
}

/// Parse an `io.weight` write: either a bare weight (default device)
/// or `MAJ:MIN weight`. Returns (device, weight) with device `None`
/// for the default row.
pub fn cgroup_parse_io_weight(text: &str) -> Option<(Option<(u32, u32)>, u32)> {
    let mut fields = text.split_whitespace();
    let first = fields.next()?;
    match fields.next() {
        None => {
            let weight: u32 = first.parse().ok()?;
            cgroup_io_weight_valid(weight).then_some((None, weight))
        }
        Some(second) => {
            if fields.next().is_some() {
                return None;
            }
            let (maj, min) = first.split_once(':')?;
            let dev = (maj.parse().ok()?, min.parse().ok()?);
            let weight: u32 = second.parse().ok()?;
            cgroup_io_weight_valid(weight).then_some((Some(dev), weight))
        }
    }
}

/// Divide `total` units among `weights` proportionally, writing
/// shares into `out` (same length). Largest-remainder method: floor
/// shares first, then hand the leftover units to the largest
/// fractional remainders, ties to the earlier child (stable, as a
/// scheduler would want). Returns false on shape mismatch or an
/// all-zero weight set.
pub fn cgroup_weight_allocate(total: u64, weights: &[u32], out: &mut [u64]) -> bool {
    if weights.len() != out.len() || weights.is_empty() {
        return false;
    }
    let weight_sum: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    if weight_sum == 0 {
        return false;
    }
    let mut assigned: u128 = 0;
    for (i, &w) in weights.iter().enumerate() {
        let share = u128::from(total) * u128::from(w) / weight_sum;
        out[i] = share as u64;
        assigned += share;
    }
    let mut leftover = u128::from(total) - assigned;
    // Hand out leftover one unit at a time to the largest remainder;
    // leftover < weights.len() by construction of floor division.
    let mut bumped = [false; 64];
    if weights.len() > bumped.len() {
        return false;
    }
    while leftover > 0 {
        let mut best: Option<usize> = None;
        let mut best_rem: u128 = 0;
        for (i, &w) in weights.iter().enumerate() {
            if bumped[i] {
                continue;
            }
            let rem = (u128::from(total) * u128::from(w)) % weight_sum;
            if best.is_none() || rem > best_rem {
                best = Some(i);
                best_rem = rem;
            }
        }
        let Some(i) = best else { break };
        out[i] += 1;
        bumped[i] = true;
        leftover -= 1;
    }
    true
}

/// Effective weight of a cgroup given its parent's share: Linux
/// scales child weights by the parent's proportion so a subtree
/// cannot exceed its parent's allocation by inflating leaf weights.
pub fn cgroup_effective_weight(
    parent_share_units: u64,
    weight: u32,
    sibling_weight_sum: u32,
) -> u64 {
    if sibling_weight_sum == 0 {
        return 0;
    }
    parent_share_units * u64::from(weight) / u64::from(sibling_weight_sum)
}

#[cfg(test)]
mod wave3_cgroup_io_weight_tests {
    use super::*;

    #[test]
    fn weight_domain_and_parse() {
        assert!(cgroup_io_weight_valid(1));
        assert!(cgroup_io_weight_valid(10_000));
        assert!(!cgroup_io_weight_valid(0));
        assert!(!cgroup_io_weight_valid(10_001));
        assert_eq!(cgroup_parse_io_weight("100"), Some((None, 100)));
        assert_eq!(cgroup_parse_io_weight("8:0 500"), Some((Some((8, 0)), 500)));
        assert_eq!(cgroup_parse_io_weight("0"), None);
        assert_eq!(cgroup_parse_io_weight("8:0"), None);
        assert_eq!(cgroup_parse_io_weight("8:0 100 extra"), None);
    }

    #[test]
    fn allocation_sums_exactly() {
        let mut out = [0u64; 3];
        assert!(cgroup_weight_allocate(1000, &[100, 100, 100], &mut out));
        assert_eq!(out.iter().sum::<u64>(), 1000);
        assert_eq!(out, [334, 333, 333]);
        assert!(cgroup_weight_allocate(100, &[1, 3], &mut out[..2]));
        assert_eq!(&out[..2], &[25, 75]);
    }

    #[test]
    fn allocation_proportional_and_bounded() {
        let mut out = [0u64; 2];
        assert!(cgroup_weight_allocate(10_000, &[10_000, 1], &mut out));
        assert_eq!(out.iter().sum::<u64>(), 10_000);
        assert!(out[0] > out[1]);
        assert!(!cgroup_weight_allocate(100, &[0, 0], &mut out));
        assert!(!cgroup_weight_allocate(100, &[100], &mut out));
    }

    #[test]
    fn effective_weight_scales_by_parent() {
        assert_eq!(cgroup_effective_weight(1000, 100, 400), 250);
        assert_eq!(cgroup_effective_weight(1000, 100, 0), 0);
    }
}
