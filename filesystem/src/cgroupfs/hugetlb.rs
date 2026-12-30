// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `hugetlb` controller — limit and account hugetlb pages per hstate.
//!
//! Each hstate (2 MiB, and 1 GiB where present) gets its own set of
//! interface files, named after the page size the way Linux names them
//! (`hugetlb.2MB.*`, `hugetlb.1GB.*`):
//!
//!   * `.current` (ro) — bytes of huge pages charged to the subtree
//!   * `.max` (rw) — limit on `.current`; `"max"` for none
//!   * `.rsvd.current` (ro) — bytes of huge-page reservations
//!   * `.rsvd.max` (rw) — limit on `.rsvd.current`
//!   * `.events` (ro) — `max <n>`: charges refused in this subtree
//!   * `.events.local` (ro) — `max <n>`: refusals of this cgroup's tasks
//!   * `.numa_stat` (ro) — `total=<bytes> N<nid>=<bytes> ...`
//!
//! None of them exist on the root (`CFTYPE_NOT_ON_ROOT`).
//!
//! ## Accounting (REAL)
//!
//! The first `new_state` installs `narf-memory`'s hugetlb charge hooks. A
//! `MAP_HUGETLB` mapping charges its pages to the mapping task's cgroup chain
//! once they are allocated, and each page is uncharged when its last owner
//! returns it to the pool. The chain a page was charged to is recorded against
//! its physical address, so the uncharge lands on the cgroups that took the
//! charge even if the task has moved or the cgroup has been removed since
//! (Linux keeps the charging cgroup in the folio, `folio->_hugetlb_cgroup`).
//! A charge that would take any level past `.max` or `.rsvd.max` is refused
//! whole, and counts one `max` event on the charging cgroup and each of its
//! ancestors (`hugetlb_event`).
//!
//! NARF populates hugetlb mappings at `mmap`, so a page is reserved and
//! faulted in one step: both counters move together and a refusal of either
//! fails the `mmap` with `-ENOMEM` (Linux refuses the fault charge with
//! `SIGBUS` at the first touch). See `narf_memory::hugepage::charge_hugetlb_cgroup`.
//!
//! Linux ref: `mm/hugetlb_cgroup.c`,
//! `Documentation/admin-guide/cgroup-v2.rst` §"HugeTLB".

use crate::tcb_map::TcbMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::frame::MAX_NUMA_NODES;
use narf_memory::hugepage::{HugeSize, HUGEPAGE_1G_BYTES, HUGEPAGE_2M_BYTES};

use super::controller::{Controller, ControllerState};
use super::CssRef;
use crate::FsError;

/// Files when only the 2 MiB hstate exists.
const FILES_2M: &[&str] = &[
    "hugetlb.2MB.current",
    "hugetlb.2MB.events",
    "hugetlb.2MB.events.local",
    "hugetlb.2MB.max",
    "hugetlb.2MB.numa_stat",
    "hugetlb.2MB.rsvd.current",
    "hugetlb.2MB.rsvd.max",
];

/// Files when both the 2 MiB and the 1 GiB hstate exist.
const FILES_ALL: &[&str] = &[
    "hugetlb.1GB.current",
    "hugetlb.1GB.events",
    "hugetlb.1GB.events.local",
    "hugetlb.1GB.max",
    "hugetlb.1GB.numa_stat",
    "hugetlb.1GB.rsvd.current",
    "hugetlb.1GB.rsvd.max",
    "hugetlb.2MB.current",
    "hugetlb.2MB.events",
    "hugetlb.2MB.events.local",
    "hugetlb.2MB.max",
    "hugetlb.2MB.numa_stat",
    "hugetlb.2MB.rsvd.current",
    "hugetlb.2MB.rsvd.max",
];

/// Number of hstates NARF can have (`HugeSize::M2`, `HugeSize::G1`).
const HSTATES: usize = 2;

/// `events_file` and `events_local_file` of each hstate.
const EVENT_FILES: [[&str; 2]; HSTATES] = [
    ["hugetlb.2MB.events", "hugetlb.2MB.events.local"],
    ["hugetlb.1GB.events", "hugetlb.1GB.events.local"],
];

/// Installs the `narf-memory` charge hooks once, from the first `new_state`.
static HOOKS_INSTALLED: AtomicBool = AtomicBool::new(false);

/// One charged huge page: the chain it was charged to (leaf first), its
/// hstate and its node. Shared by every page of one charge.
struct PageCharge {
    chain: Arc<[TcbArc<dyn ControllerState>]>,
    idx: usize,
    node: usize,
}

/// Charged pages by physical address. Its lock also serialises the
/// check-then-charge of a whole chain, so two racing mappings cannot both fit
/// under one limit (`page_counter_try_charge` is atomic per level; one lock is
/// the simplest equivalent here).
static CHARGES: IrqSafeSpinLock<TcbMap<u64, PageCharge>> = IrqSafeSpinLock::new(TcbMap::new());

/// hstate index of a huge page size in bytes.
fn idx_of_bytes(bytes: u64) -> Option<usize> {
    match bytes {
        HUGEPAGE_2M_BYTES => Some(0),
        HUGEPAGE_1G_BYTES => Some(1),
        _ => None,
    }
}

/// Page size in bytes of hstate `idx`.
fn bytes_of_idx(idx: usize) -> u64 {
    if idx == 0 {
        HUGEPAGE_2M_BYTES
    } else {
        HUGEPAGE_1G_BYTES
    }
}

/// `hugetlb.<size>.<attr>` → (hstate index, attr).
fn split_file(file: &str) -> Option<(usize, &str)> {
    let rest = file.strip_prefix("hugetlb.")?;
    if let Some(attr) = rest.strip_prefix("2MB.") {
        Some((0, attr))
    } else {
        rest.strip_prefix("1GB.").map(|attr| (1, attr))
    }
}

#[derive(Debug)]
pub struct HugetlbController;

impl Controller for HugetlbController {
    fn name(&self) -> &'static str {
        "hugetlb"
    }

    fn new_state(
        &self,
        _parent: Option<TcbArc<dyn ControllerState>>,
    ) -> TcbArc<dyn ControllerState> {
        if !HOOKS_INSTALLED.swap(true, Ordering::AcqRel) {
            narf_memory::install_hugetlb_charge_hooks(charge_hook, uncharge_hook);
        }
        TcbArc::new(HugetlbState {
            css: CssRef::new(),
            hs: [const { Hstate::new() }; HSTATES],
        })
    }
}

/// One hstate's counters and limits on one cgroup. Counts are in huge pages
/// and hierarchical: a level counts its own tasks' pages and its descendants'.
#[derive(Debug)]
struct Hstate {
    usage: AtomicU64,
    rsvd: AtomicU64,
    /// `.max` in bytes, rounded down to the page size; `None` = "max".
    max: IrqSafeSpinLock<Option<u64>>,
    rsvd_max: IrqSafeSpinLock<Option<u64>>,
    /// `.events` `max`: refusals of this cgroup's and its descendants' tasks.
    events: AtomicU64,
    /// `.events.local` `max`: refusals of this cgroup's own tasks.
    events_local: AtomicU64,
    /// `usage` split by node (`nodeinfo[nid]->usage`, summed over the subtree).
    node_usage: [AtomicU64; MAX_NUMA_NODES],
}

impl Hstate {
    const fn new() -> Self {
        Self {
            usage: AtomicU64::new(0),
            rsvd: AtomicU64::new(0),
            max: IrqSafeSpinLock::new(None),
            rsvd_max: IrqSafeSpinLock::new(None),
            events: AtomicU64::new(0),
            events_local: AtomicU64::new(0),
            node_usage: [const { AtomicU64::new(0) }; MAX_NUMA_NODES],
        }
    }

    /// Would `pages` more pages of `page_bytes` fit under both limits?
    fn fits(&self, pages: u64, page_bytes: u64) -> bool {
        let under = |count: &AtomicU64, limit: Option<u64>| {
            limit.is_none_or(|max| {
                (count.load(Ordering::Acquire) + pages).saturating_mul(page_bytes) <= max
            })
        };
        under(&self.usage, *self.max.lock()) && under(&self.rsvd, *self.rsvd_max.lock())
    }
}

#[derive(Debug)]
pub struct HugetlbState {
    css: CssRef,
    hs: [Hstate; HSTATES],
}

impl HugetlbState {
    /// Bytes of hstate `idx` charged to this subtree (`.current`).
    pub fn current_bytes(&self, size: HugeSize) -> u64 {
        let idx = match size {
            HugeSize::M2 => 0,
            HugeSize::G1 => 1,
        };
        self.hs[idx].usage.load(Ordering::Acquire) * bytes_of_idx(idx)
    }

    fn write_limit(&self, idx: usize, rsvd: bool, buf: &[u8]) -> Result<(), FsError> {
        let text = core::str::from_utf8(buf)
            .map_err(|_| FsError::InvalidData)?
            .trim();
        let page_bytes = bytes_of_idx(idx);
        // `page_counter_memparse`: "max" or a memparse size, nothing after it,
        // then `round_down` to whole huge pages.
        let limit = if text == "max" {
            None
        } else {
            let (bytes, rest) = narf_memory::hugetlb::memparse(text.as_bytes());
            if !rest.is_empty() {
                return Err(FsError::InvalidData);
            }
            Some(bytes - bytes % page_bytes)
        };
        let hs = &self.hs[idx];
        let (count, slot) = if rsvd {
            (&hs.rsvd, &hs.rsvd_max)
        } else {
            (&hs.usage, &hs.max)
        };
        // `page_counter_set_max`: a limit below the current usage is -EBUSY.
        let _charges = CHARGES.lock();
        if let Some(max) = limit {
            if count.load(Ordering::Acquire).saturating_mul(page_bytes) > max {
                return Err(FsError::Busy);
            }
        }
        *slot.lock() = limit;
        Ok(())
    }
}

fn render_limit(limit: Option<u64>) -> String {
    match limit {
        None => "max\n".into(),
        Some(bytes) => format!("{bytes}\n"),
    }
}

impl ControllerState for HugetlbState {
    fn files(&self) -> &'static [&'static str] {
        if narf_memory::hugetlb::hstate_present(HugeSize::G1) {
            FILES_ALL
        } else {
            FILES_2M
        }
    }

    fn read(&self, file: &str) -> String {
        let Some((idx, attr)) = split_file(file) else {
            return String::new();
        };
        let hs = &self.hs[idx];
        let page_bytes = bytes_of_idx(idx);
        match attr {
            "current" => format!("{}\n", hs.usage.load(Ordering::Acquire) * page_bytes),
            "rsvd.current" => format!("{}\n", hs.rsvd.load(Ordering::Acquire) * page_bytes),
            "max" => render_limit(*hs.max.lock()),
            "rsvd.max" => render_limit(*hs.rsvd_max.lock()),
            "events" => format!("max {}\n", hs.events.load(Ordering::Acquire)),
            "events.local" => format!("max {}\n", hs.events_local.load(Ordering::Acquire)),
            "numa_stat" => {
                // `hugetlb_cgroup_read_numa_stat` on the default hierarchy:
                // the hierarchical total, then each memory node's subtree
                // usage.
                let mut s = format!("total={}", hs.usage.load(Ordering::Acquire) * page_bytes);
                let nodes = narf_memory::hugetlb::memory_nodes();
                for (nid, usage) in hs.node_usage.iter().enumerate() {
                    if nid < 64 && nodes & (1 << nid) != 0 {
                        let _ = write!(s, " N{nid}={}", usage.load(Ordering::Acquire) * page_bytes);
                    }
                }
                s.push('\n');
                s
            }
            _ => String::new(),
        }
    }

    fn write(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        match split_file(file) {
            Some((idx, "max")) => self.write_limit(idx, false, buf),
            Some((idx, "rsvd.max")) => self.write_limit(idx, true, buf),
            _ => Err(FsError::ReadOnly),
        }
    }

    fn writable(&self, file: &str) -> bool {
        matches!(split_file(file), Some((_, "max" | "rsvd.max")))
    }

    fn css(&self) -> Option<&CssRef> {
        Some(&self.css)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn hstate_of(state: &TcbArc<dyn ControllerState>, idx: usize) -> Option<&Hstate> {
    state
        .as_any()
        .downcast_ref::<HugetlbState>()
        .map(|s| &s.hs[idx])
}

/// `hugetlb_cgroup_charge_cgroup{,_rsvd}` + commit for a batch of pages of one
/// hstate. See the module docs.
fn charge_hook(pid: u64, page_bytes: u64, pages: &[(u64, usize)]) -> bool {
    let Some(idx) = idx_of_bytes(page_bytes) else {
        return true;
    };
    let mut chain: Vec<TcbArc<dyn ControllerState>> = Vec::new();
    super::with_chain_states(pid, "hugetlb", |s| chain.push(s.clone()));
    if chain.is_empty() {
        return true;
    }
    let chain: Arc<[TcbArc<dyn ControllerState>]> = chain.into();
    let n = pages.len() as u64;

    let mut charges = CHARGES.lock();
    if !chain
        .iter()
        .all(|s| hstate_of(s, idx).is_none_or(|hs| hs.fits(n, page_bytes)))
    {
        // `hugetlb_event(h_cg, idx, HUGETLB_MAX)`: local on the charging
        // cgroup, hierarchical on it and every ancestor below the root.
        if let Some(hs) = hstate_of(&chain[0], idx) {
            hs.events_local.fetch_add(1, Ordering::Relaxed);
        }
        for s in chain.iter() {
            if let Some(hs) = hstate_of(s, idx) {
                hs.events.fetch_add(1, Ordering::Relaxed);
            }
        }
        drop(charges);
        let [file, local_file] = EVENT_FILES[idx];
        if let Some(css) = chain[0].css() {
            css.notify(local_file);
        }
        for css in chain.iter().filter_map(|state| state.css()) {
            css.notify(file);
        }
        return false;
    }
    for s in chain.iter() {
        if let Some(hs) = hstate_of(s, idx) {
            hs.usage.fetch_add(n, Ordering::AcqRel);
            hs.rsvd.fetch_add(n, Ordering::AcqRel);
            for &(_, node) in pages {
                hs.node_usage[node.min(MAX_NUMA_NODES - 1)].fetch_add(1, Ordering::AcqRel);
            }
        }
    }
    for &(phys, node) in pages {
        charges.insert(
            phys,
            PageCharge {
                chain: chain.clone(),
                idx,
                node: node.min(MAX_NUMA_NODES - 1),
            },
        );
    }
    true
}

/// `hugetlb_cgroup_uncharge_folio{,_rsvd}` for the page at `phys`.
fn uncharge_hook(phys: u64) {
    let Some(charge) = CHARGES.lock().remove(&phys) else {
        return;
    };
    for s in charge.chain.iter() {
        if let Some(hs) = hstate_of(s, charge.idx) {
            let dec = |count: &AtomicU64| {
                let _ = count.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                    Some(v.saturating_sub(1))
                });
            };
            dec(&hs.usage);
            dec(&hs.rsvd);
            dec(&hs.node_usage[charge.node]);
        }
    }
}

/// Pages currently charged to any hugetlb cgroup (diagnostics/tests).
#[doc(hidden)]
pub fn charged_pages() -> usize {
    CHARGES.lock().len()
}

/// cgroup-v2 `hugetlb` controller accounting (#4117; Linux
/// mm/hugetlb_cgroup.c): per page-size `hugetlb.<size>.max`,
/// `.current`, `.rsvd.current`, `.events`. Reservation accounting is
/// the subtle part: a reservation charges `rsvd` at mmap time and
/// converts to `current` at fault, and the limit is checked against
/// current+rsvd so two mappings cannot over-commit the same pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HugetlbAccount {
    /// Pages faulted in.
    pub current: u64,
    /// Pages reserved but not yet faulted.
    pub rsvd: u64,
    /// `hugetlb.<size>.max` in bytes; `None` is `max`.
    pub max_bytes: Option<u64>,
    /// `hugetlb.<size>.rsvd.max` in bytes; `None` is `max`.
    pub rsvd_max_bytes: Option<u64>,
    /// Events: times the limit refused an allocation.
    pub max_events: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HugetlbChargeVerdict {
    Admit,
    /// Would exceed max (current+rsvd); bump events, `-ENOMEM`.
    RefuseOverMax,
    /// Reservation would exceed rsvd.max.
    RefuseOverRsvdMax,
    /// Page size is not a supported huge size.
    RefuseBadPageSize,
}

pub const HUGETLB_PAGE_SIZES: &[u64] = &[1 << 21, 1 << 30];

pub fn hugetlb_page_size_supported(page_size: u64) -> bool {
    HUGETLB_PAGE_SIZES.contains(&page_size)
}

fn bytes_for(pages: u64, page_size: u64) -> u64 {
    pages.saturating_mul(page_size)
}

/// Charge a reservation of `pages` at mmap time.
pub fn hugetlb_reserve_verdict(
    account: &HugetlbAccount,
    page_size: u64,
    pages: u64,
) -> HugetlbChargeVerdict {
    if !hugetlb_page_size_supported(page_size) {
        return HugetlbChargeVerdict::RefuseBadPageSize;
    }
    if let Some(rsvd_max) = account.rsvd_max_bytes {
        if bytes_for(account.rsvd + pages, page_size) > rsvd_max {
            return HugetlbChargeVerdict::RefuseOverRsvdMax;
        }
    }
    if let Some(max) = account.max_bytes {
        if bytes_for(account.current + account.rsvd + pages, page_size) > max {
            return HugetlbChargeVerdict::RefuseOverMax;
        }
    }
    HugetlbChargeVerdict::Admit
}

/// Fault-in conversion: a reserved page becoming current does not
/// change current+rsvd, so it is never refused by the limit; an
/// unreserved fault (shared mapping past reservation) is checked
/// like a fresh charge.
pub fn hugetlb_fault_verdict(
    account: &HugetlbAccount,
    page_size: u64,
    reserved_pages_available: u64,
) -> HugetlbChargeVerdict {
    if !hugetlb_page_size_supported(page_size) {
        return HugetlbChargeVerdict::RefuseBadPageSize;
    }
    if reserved_pages_available > 0 {
        return HugetlbChargeVerdict::Admit;
    }
    if let Some(max) = account.max_bytes {
        if bytes_for(account.current + account.rsvd + 1, page_size) > max {
            return HugetlbChargeVerdict::RefuseOverMax;
        }
    }
    HugetlbChargeVerdict::Admit
}

impl HugetlbAccount {
    pub fn apply_reserve(&mut self, pages: u64) {
        self.rsvd += pages;
    }

    pub fn apply_fault(&mut self, was_reserved: bool) {
        if was_reserved {
            self.rsvd = self.rsvd.saturating_sub(1);
        }
        self.current += 1;
    }

    pub fn apply_free(&mut self, pages: u64) {
        self.current = self.current.saturating_sub(pages);
    }

    pub fn apply_unreserve(&mut self, pages: u64) {
        self.rsvd = self.rsvd.saturating_sub(pages);
    }

    pub fn note_refusal(&mut self) {
        self.max_events += 1;
    }
}

/// Parse a `hugetlb.<size>.max` write: bytes or `max`. Linux rounds
/// the limit down to a page-size multiple when enforcing.
pub fn hugetlb_parse_max(text: &str, page_size: u64) -> Option<Option<u64>> {
    let text = text.trim();
    if text == "max" {
        return Some(None);
    }
    let bytes: u64 = text.parse().ok()?;
    Some(Some(bytes / page_size.max(1) * page_size.max(1)))
}

#[cfg(test)]
mod wave3_cgroup_hugetlb_tests {
    use super::*;

    const PAGE_2M: u64 = 1 << 21;

    #[test]
    fn reserve_checks_current_plus_rsvd() {
        let account = HugetlbAccount {
            current: 4,
            rsvd: 4,
            max_bytes: Some(10 * PAGE_2M),
            ..Default::default()
        };
        assert_eq!(
            hugetlb_reserve_verdict(&account, PAGE_2M, 2),
            HugetlbChargeVerdict::Admit
        );
        assert_eq!(
            hugetlb_reserve_verdict(&account, PAGE_2M, 3),
            HugetlbChargeVerdict::RefuseOverMax
        );
    }

    #[test]
    fn rsvd_max_is_separate() {
        let account = HugetlbAccount {
            rsvd: 1,
            rsvd_max_bytes: Some(2 * PAGE_2M),
            ..Default::default()
        };
        assert_eq!(
            hugetlb_reserve_verdict(&account, PAGE_2M, 2),
            HugetlbChargeVerdict::RefuseOverRsvdMax
        );
    }

    #[test]
    fn fault_conversion_never_refused_when_reserved() {
        let account = HugetlbAccount {
            current: 10,
            rsvd: 1,
            max_bytes: Some(10 * PAGE_2M),
            ..Default::default()
        };
        assert_eq!(
            hugetlb_fault_verdict(&account, PAGE_2M, 1),
            HugetlbChargeVerdict::Admit
        );
        assert_eq!(
            hugetlb_fault_verdict(&account, PAGE_2M, 0),
            HugetlbChargeVerdict::RefuseOverMax
        );
        assert_eq!(
            hugetlb_fault_verdict(&account, 4096, 1),
            HugetlbChargeVerdict::RefuseBadPageSize
        );
    }

    #[test]
    fn accounting_transitions_and_parse() {
        let mut account = HugetlbAccount::default();
        account.apply_reserve(4);
        account.apply_fault(true);
        assert_eq!((account.current, account.rsvd), (1, 3));
        account.apply_free(1);
        account.apply_unreserve(3);
        assert_eq!((account.current, account.rsvd), (0, 0));
        assert_eq!(hugetlb_parse_max("max", PAGE_2M), Some(None));
        assert_eq!(
            hugetlb_parse_max("4194305", PAGE_2M),
            Some(Some(2 * PAGE_2M))
        );
    }
}
