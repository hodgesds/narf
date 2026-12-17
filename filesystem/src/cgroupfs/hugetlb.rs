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
//! Both counters are charged together, page by page: a private mapping
//! charges each page at its fault, where a refusal is `SIGBUS` as on Linux,
//! and a shared anonymous one, populated at `mmap`, charges all its pages
//! there and fails the `mmap` with `-ENOMEM`. Linux charges `.rsvd` for the
//! whole range at `mmap` instead. See
//! `narf_memory::hugepage::charge_hugetlb_cgroup`.
//!
//! Linux ref: `mm/hugetlb_cgroup.c`,
//! `Documentation/admin-guide/cgroup-v2.rst` §"HugeTLB".

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::frame::MAX_NUMA_NODES;
use narf_memory::hugepage::{HugeSize, HUGEPAGE_1G_BYTES, HUGEPAGE_2M_BYTES};

use super::controller::{Controller, ControllerState};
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

/// Installs the `narf-memory` charge hooks once, from the first `new_state`.
static HOOKS_INSTALLED: AtomicBool = AtomicBool::new(false);

/// One charged huge page: the chain it was charged to (leaf first), its
/// hstate and its node. Shared by every page of one charge.
struct PageCharge {
    chain: Arc<[Arc<dyn ControllerState>]>,
    idx: usize,
    node: usize,
}

/// Charged pages by physical address. Its lock also serialises the
/// check-then-charge of a whole chain, so two racing mappings cannot both fit
/// under one limit (`page_counter_try_charge` is atomic per level; one lock is
/// the simplest equivalent here).
static CHARGES: IrqSafeSpinLock<BTreeMap<u64, PageCharge>> = IrqSafeSpinLock::new(BTreeMap::new());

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

    fn new_state(&self, _parent: Option<Arc<dyn ControllerState>>) -> Arc<dyn ControllerState> {
        if !HOOKS_INSTALLED.swap(true, Ordering::AcqRel) {
            narf_memory::install_hugetlb_charge_hooks(charge_hook, uncharge_hook);
        }
        Arc::new(HugetlbState {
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

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn hstate_of(state: &Arc<dyn ControllerState>, idx: usize) -> Option<&Hstate> {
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
    let mut chain: Vec<Arc<dyn ControllerState>> = Vec::new();
    super::with_chain_states(pid, "hugetlb", |s| chain.push(s.clone()));
    if chain.is_empty() {
        return true;
    }
    let chain: Arc<[Arc<dyn ControllerState>]> = chain.into();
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
