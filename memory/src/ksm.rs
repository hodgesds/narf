// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel samepage merging (Linux `mm/ksm.c`).
//!
//! Address spaces enter KSM through `madvise(MADV_MERGEABLE)` or
//! `prctl(PR_SET_MEMORY_MERGE)` ([`madvise`], [`set_merge_any`]). ksmd
//! ([`ksmd_scan`], driven by a task the sysfs `run` knob starts) walks their
//! `VM_MERGEABLE` regions `pages_to_scan` pages at a time and, as Linux's
//! `cmp_and_merge_page` does:
//!
//! 1. leaves a page alone until its checksum has held still for a whole scan;
//! 2. looks it up in the stable tree, the set of KSM pages, and maps the KSM
//!    page in its place when the bytes match;
//! 3. otherwise looks it up in the unstable tree, this scan's set of
//!    candidate pages, and merges the pair into a new KSM page on a match;
//! 4. otherwise inserts it into the unstable tree.
//!
//! A KSM page is write-protected in every mapping; a write breaks the
//! sharing with a private copy, also when only one mapping is left
//! (`cow::sharers`, `address_space::ksm_vm`).
//!
//! The stable tree has no reference to its pages ([`crate::ksm_pages`]). A
//! page goes with its last mapping, by a write, an exit, or reclaim, which
//! swaps it out for all who have it at once (`address_space::swap_shared`).
//! ksmd finds its node stale later and drops it. A page that comes back from
//! swap is no KSM page any more ([`needs_copy`]).
//!
//! Linux keeps both trees ordered by page contents; here pages are found by
//! a keyed 64-bit hash of the contents, and every match is confirmed by
//! comparing the bytes, so the merges are the same. With
//! `merge_across_nodes` off the memory node is part of the key.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::alloc::Allocator;
use core::ops::Bound::{Excluded, Unbounded};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbSet;

use crate::address_space::{ksm_compatible, AddressSpace, KsmCursor, RegionPerms};
use crate::frame::{cow, free_frame, node_for_phys, PhysFrame};
use crate::ksm_pages::{self, Got, NodeId};
use crate::region_backing::AnonPlace;
use crate::swap_cache::CachedPage;
use crate::PhysAddr;

pub use crate::ksm_pages::is_merged;

pub const KSM_RUN_STOP: u32 = 0;
pub const KSM_RUN_MERGE: u32 = 1;
pub const KSM_RUN_UNMERGE: u32 = 2;
/// `DEFAULT_PAGES_TO_SCAN`.
pub const DEFAULT_PAGES_TO_SCAN: u32 = 100;
/// `sizeof(struct ksm_rmap_item)` on a 64-bit kernel, which the profit
/// figures charge per tracked page.
pub const RMAP_ITEM_SIZE: i64 = 64;
const PAGE_SIZE: i64 = 4096;
/// `EWMA_WEIGHT`, `KSM_ADVISOR_MIN_CPU`.
const EWMA_WEIGHT: u64 = 30;
const ADVISOR_MIN_CPU: u64 = 10;

static RUN: AtomicU32 = AtomicU32::new(KSM_RUN_STOP);
static PAGES_TO_SCAN: AtomicU32 = AtomicU32::new(DEFAULT_PAGES_TO_SCAN);
static MERGE_ACROSS_NODES: AtomicU32 = AtomicU32::new(1);
static MAX_PAGE_SHARING: AtomicI32 = AtomicI32::new(256);
static ADVISOR_SCAN_TIME: AtomicBool = AtomicBool::new(false);
/// `ksm_thread_sleep_millisecs`.
pub static SLEEP_MILLISECS: AtomicU32 = AtomicU32::new(20);
/// `ksm_stable_node_chains_prune_millisecs`: how often a search goes through
/// all pages of a chain, drops those that are gone and takes the one that most
/// have, and not just the first that has room.
pub static PRUNE_MILLISECS: AtomicU32 = AtomicU32::new(2000);
/// `ksm_use_zero_pages`.
pub static USE_ZERO_PAGES: AtomicBool = AtomicBool::new(false);
/// `ksm_smart_scan`.
pub static SMART_SCAN: AtomicBool = AtomicBool::new(true);
/// `ksm_advisor_max_cpu`, `ksm_advisor_min_pages_to_scan`,
/// `ksm_advisor_max_pages_to_scan`, `ksm_advisor_target_scan_time` (s).
pub static ADVISOR_MAX_CPU: AtomicU32 = AtomicU32::new(70);
pub static ADVISOR_MIN_PAGES: AtomicU64 = AtomicU64::new(500);
pub static ADVISOR_MAX_PAGES: AtomicU64 = AtomicU64::new(30000);
pub static ADVISOR_TARGET_SCAN_TIME: AtomicU64 = AtomicU64::new(200);

/// Address spaces with `MMF_VM_MERGE_ANY`, by identity. A leaf lock: the
/// mmap path consults it with the region transaction held.
static MERGE_ANY: IrqSafeSpinLock<TcbSet<u64>> = IrqSafeSpinLock::new(TcbSet::new());

fn merge_any_insert(id: u64) -> bool {
    MERGE_ANY.lock().insert(id)
}

fn merge_any_remove(id: u64) -> bool {
    MERGE_ANY.lock().remove(&id)
}
static MERGE_ANY_COUNT: AtomicUsize = AtomicUsize::new(0);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KsmError {
    /// `-EINVAL`.
    Invalid,
    /// `-EBUSY`: pages are shared.
    Busy,
    /// `-ENOMEM`: unsharing could not allocate a copy.
    NoMemory,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ItemState {
    /// Tracked, in no tree.
    Volatile,
    /// In the unstable tree (inserted under `Item::nid` and `Item::checksum`).
    Unstable,
    /// Mapped to the KSM page of this node.
    Stable(NodeId),
}

/// `struct ksm_rmap_item`.
#[derive(Copy, Clone, Debug)]
struct Item {
    checksum: u64,
    nid: u8,
    age: u8,
    remaining_skips: u8,
    state: ItemState,
}

const NEW_ITEM: Item = Item {
    checksum: 0,
    nid: 0,
    age: 0,
    remaining_skips: 0,
    state: ItemState::Volatile,
};

/// `struct ksm_mm_slot`.
struct Slot {
    aspace: Weak<AddressSpace>,
    items: BTreeMap<u64, Item>,
    /// The scan that was under way when it came. That one leaves it out, "to
    /// let the area settle down a little" (`__ksm_enter`).
    came_during: Option<u64>,
    /// Its fork family, 0 for none ([`places_of`]). It is known here also once the
    /// address space has ended (`rmap_item->anon_vma`).
    family: u64,
}

/// `get_kpfn_nid` and the contents: where a page is in either tree.
type Key = (u8, u64);

/// `struct ksm_stable_node`: the mappings known to share the page. Which page
/// that is, [`ksm_pages`] knows.
struct Node {
    key: Key,
    /// It is in the tree. If not, its page moved to another memory node, whose
    /// tree it goes to when ksmd meets the page again (`migrate_nodes`).
    placed: bool,
    sharers: Vec<(u64, u64)>,
}

/// The KSM pages with the same contents: more than one where so many mappings
/// have them that one page has no room for all (`max_page_sharing`).
#[derive(Default)]
struct Chain {
    nodes: Vec<NodeId>,
    /// `chain_prune_time`.
    pruned_ns: u64,
}

/// What a look into the stable tree gave (`stable_tree_search`).
enum Found {
    /// A page with these contents and room for one mapping more. The caller has a
    /// reference to it.
    Page(NodeId, PhysAddr),
    /// Reclaim or migration is at work on the page.
    Busy,
    Nothing,
}

/// `struct advisor_ctx`.
#[derive(Default)]
struct AdvisorCtx {
    start_scan_ns: u64,
    scan_time: u64,
    change: u64,
    cpu_time: u64,
}

/// TCB-arena leftover, justified: the stable/unstable/slot trees
/// are unbounded per-page structures whose scan algorithms rely
/// on ordered-map complexity; lib provides no arena B-tree, and a
/// linear `TcbVec` would make ksmd scans quadratic in tracked
/// pages. Needs a `TcbBTreeMap` in lib to migrate without that
/// regression.
#[derive(Default)]
struct State {
    /// The key of [`page_hash`], drawn once.
    hash_key: [u64; 2],
    slots: BTreeMap<u64, Slot>,
    /// `ksm_scan`: (slot, next address), `None` between scans.
    cursor: Option<(u64, u64)>,
    seqnr: u64,
    nodes: BTreeMap<NodeId, Node>,
    stable: BTreeMap<Key, Chain>,
    unstable: BTreeMap<Key, Vec<(u64, u64)>>,
    /// The node to look at next for whether its page is gone.
    prune_from: NodeId,
    now_ns: u64,
    rmap_items: u64,
    pages_shared: u64,
    pages_sharing: u64,
    pages_unshared: u64,
    pages_scanned: u64,
    pages_skipped: u64,
    advisor: AdvisorCtx,
    cpu_ns: u64,
}

/// The page of `use_zero_pages`, once there is one. It stays, and KSM has a
/// reference to it.
static ZERO_PAGE: AtomicU64 = AtomicU64::new(0);

/// Whether `phys` is the zero page that KSM maps (`is_ksm_zero_pte`).
pub fn is_zero_page(phys: PhysAddr) -> bool {
    let zero = ZERO_PAGE.load(Ordering::Acquire);
    zero != 0 && zero == phys.raw()
}

/// The mappings of it (`ksm_zero_pages`), by their references: one that a fork child has
/// not touched is not in the reverse map.
fn zero_pages() -> u64 {
    match ZERO_PAGE.load(Ordering::Acquire) {
        0 => 0,
        // One is that of KSM.
        zero => u64::from(cow::count(PhysAddr::new(zero)).saturating_sub(1)),
    }
}

/// Those of one address space (`mm->ksm_zero_pages`).
fn zero_pages_of(aspace: &AddressSpace) -> u64 {
    if ZERO_PAGE.load(Ordering::Acquire) == 0 {
        return 0;
    }
    aspace.ksm_count_pages(is_zero_page)
}

/// The zero page. The caller is ksmd.
fn zero_page() -> Option<PhysAddr> {
    let known = ZERO_PAGE.load(Ordering::Acquire);
    if known != 0 {
        return Some(PhysAddr::new(known));
    }
    let frame = crate::frame::alloc_frame().ok()?.start_address();
    // SAFETY: a fresh frame no one else maps yet.
    unsafe { core::ptr::write_bytes(frame.kernel_mut_ptr::<u8>(), 0, 4096) };
    ZERO_PAGE.store(frame.raw(), Ordering::Release);
    Some(frame)
}

static STATE: IrqSafeSpinLock<Option<State>> = IrqSafeSpinLock::new(None);

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut g = STATE.lock();
    f(g.get_or_insert_with(State::new))
}

fn words(p: PhysAddr) -> *const u64 {
    p.kernel_ptr::<u64>()
}

/// `calc_checksum`, widened to 64 bits and keyed: SipHash-1-3 of the page.
///
/// Linux orders its trees by the contents of the pages; here pages are found by
/// this hash, so how many different ones share a value must not depend on what
/// is in them.
fn page_hash(key: &[u64; 2], p: PhysAddr) -> u64 {
    let w = words(p);
    let mut v = [
        key[0] ^ 0x736f_6d65_7073_6575,
        key[1] ^ 0x646f_7261_6e64_6f6d,
        key[0] ^ 0x6c79_6765_6e65_7261,
        key[1] ^ 0x7465_6462_7974_6573,
    ];
    let round = |v: &mut [u64; 4]| {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    };
    for i in 0..512 {
        // SAFETY: `p` is a live RAM frame reached through the direct map;
        // a user may be writing it, hence the volatile reads.
        let word = unsafe { core::ptr::read_volatile(w.add(i)) };
        v[3] ^= word;
        round(&mut v);
        v[0] ^= word;
    }
    // The last block has the length's low byte, which is 0 for a page.
    round(&mut v);
    v[2] ^= 0xff;
    for _ in 0..3 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// `pages_identical`.
fn pages_identical(a: PhysAddr, b: PhysAddr) -> bool {
    let (x, y) = (words(a), words(b));
    // SAFETY: as `page_hash`, for both frames.
    (0..512).all(|i| unsafe {
        core::ptr::read_volatile(x.add(i)) == core::ptr::read_volatile(y.add(i))
    })
}

fn page_is_zero(p: PhysAddr) -> bool {
    let w = words(p);
    // SAFETY: as `page_hash`.
    (0..512).all(|i| unsafe { core::ptr::read_volatile(w.add(i)) } == 0)
}

fn release(p: PhysAddr) {
    free_frame(PhysFrame::new(p));
}

/// `try_to_merge_with_ksm_page`: map `kpage` at `va` in place of `page`.
fn merge_with_ksm_page(aspace: &AddressSpace, va: u64, page: PhysAddr, kpage: PhysAddr) -> bool {
    // SAFETY: `aspace` is live (the caller holds an `Arc`), the direct map
    // is live, and `kpage` is a KSM page whose bytes cannot change.
    unsafe {
        if !aspace.ksm_write_protect(va, page) {
            return false;
        }
        let ok = pages_identical(page, kpage) && aspace.ksm_replace(va, page, kpage);
        release(page);
        if ok {
            release(page);
        }
        ok
    }
}

/// `try_to_merge_two_pages`: turn `p` into a KSM page in place, then map it
/// at `va2` in place of `q`. On success the write-protect reference on `p`
/// is the caller's, who lets go of it once the page has its node.
fn merge_two_pages(
    aspace: &AddressSpace,
    va: u64,
    p: PhysAddr,
    aspace2: &AddressSpace,
    va2: u64,
    q: PhysAddr,
) -> bool {
    // SAFETY: as `merge_with_ksm_page`; `p` is write-protected before it is
    // used as the KSM page.
    unsafe {
        if !aspace.ksm_write_protect(va, p) {
            return false;
        }
        let ok = aspace2.ksm_write_protect(va2, q) && {
            let same = pages_identical(p, q) && aspace2.ksm_replace(va2, q, p);
            release(q);
            if same {
                release(q);
            }
            same
        };
        if !ok {
            // `break_cow` on the half-made KSM page: nothing else maps it.
            release(p);
        }
        ok
    }
}

/// `skip_age`.
fn skip_age(age: u8) -> u8 {
    match age {
        0..=3 => 1,
        4..=5 => 2,
        6..=8 => 4,
        _ => 8,
    }
}

enum Step {
    Scanned,
    Busy,
    PassDone,
    Empty,
}

impl State {
    fn new() -> Self {
        let random = || crate::kaslr::random_u64().0;
        Self {
            hash_key: [random(), random()],
            ..Self::default()
        }
    }

    /// `get_kpfn_nid`: the tree that the page at `phys` belongs in.
    fn tree_of(phys: PhysAddr) -> u8 {
        if merge_across_nodes() != 0 {
            0
        } else {
            node_for_phys(phys.raw()) as u8
        }
    }

    /// Put the node into the tree under `key`, beside others with the same
    /// contents (`stable_node_chain_add_dup`).
    fn place(&mut self, id: NodeId, key: Key) {
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        node.key = key;
        node.placed = true;
        let chain = self.stable.entry(key).or_default();
        chain.nodes.insert(0, id);
        if chain.nodes.len() == 2 {
            chain.pruned_ns = self.now_ns;
        }
    }

    /// Take it out of the tree (`stable_node_dup_del`).
    fn unplace(&mut self, id: NodeId) {
        let Some(node) = self.nodes.get_mut(&id).filter(|node| node.placed) else {
            return;
        };
        node.placed = false;
        if let Some(chain) = self.stable.get_mut(&node.key) {
            chain.nodes.retain(|&other| other != id);
            if chain.nodes.is_empty() {
                self.stable.remove(&node.key);
            }
        }
    }

    /// A node for the page at `phys`, which is a KSM page from now on
    /// (`stable_tree_insert`).
    fn new_node(&mut self, phys: PhysAddr, key: Key) -> NodeId {
        let id = loop {
            match ksm_pages::add(phys) {
                Ok(id) => break id,
                Err(stale) => self.remove_node(stale),
            }
        };
        let node = Node {
            key,
            placed: false,
            sharers: Vec::new(),
        };
        self.nodes.insert(id, node);
        self.place(id, key);
        id
    }

    /// `remove_node_from_stable_tree`: its page is gone, or to be no KSM page.
    fn remove_node(&mut self, id: NodeId) {
        self.unplace(id);
        if let Some(node) = self.nodes.remove(&id) {
            if let Some(more) = node.sharers.len().checked_sub(1) {
                self.pages_shared -= 1;
                self.pages_sharing -= more as u64;
            }
            for (sid, va) in node.sharers {
                let slot = self.slots.get_mut(&sid);
                if let Some(item) = slot.and_then(|slot| slot.items.get_mut(&va)) {
                    if item.state == ItemState::Stable(id) {
                        *item = NEW_ITEM;
                    }
                }
            }
        }
        ksm_pages::remove(id);
    }

    /// `remove_all_stable_nodes`. `false`: some page is still mapped, or in use.
    fn remove_all_nodes(&mut self) -> bool {
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        let mut all = true;
        for id in ids {
            match ksm_pages::get(id) {
                Got::Gone => self.remove_node(id),
                Got::Busy => all = false,
                Got::Page(page) => {
                    // Beside the reference that this has just taken. Not every mapping is
                    // in the reverse map.
                    if cow::count_beside_cache(page) <= 1 {
                        self.remove_node(id);
                    } else {
                        all = false;
                    }
                    release(page);
                }
            }
        }
        all
    }

    /// Drop some of the nodes whose page is gone, as a search through Linux's
    /// tree does with those that it meets.
    fn prune(&mut self) {
        const LOOK: usize = 4;
        for _ in 0..LOOK {
            let Some((&id, _)) = self.nodes.range(self.prune_from..).next() else {
                self.prune_from = 0;
                return;
            };
            self.prune_from = id + 1;
            if ksm_pages::is_gone(id) {
                self.remove_node(id);
            }
        }
    }

    /// `remove_rmap_item_from_tree`.
    fn untree(&mut self, sid: u64, va: u64, item: &mut Item) {
        match item.state {
            ItemState::Volatile => {}
            ItemState::Unstable => {
                if let Some(v) = self.unstable.get_mut(&(item.nid, item.checksum)) {
                    v.retain(|&e| e != (sid, va));
                }
                self.pages_unshared -= 1;
            }
            ItemState::Stable(id) => {
                if ksm_pages::is_gone(id) {
                    self.remove_node(id);
                } else if let Some(node) = self.nodes.get_mut(&id) {
                    let before = node.sharers.len();
                    node.sharers.retain(|&e| e != (sid, va));
                    if node.sharers.len() != before {
                        if node.sharers.is_empty() {
                            self.pages_shared -= 1;
                        } else {
                            self.pages_sharing -= 1;
                        }
                    }
                }
                // What Linux keeps for the reverse map lies over the checksum
                // and the age, so these begin anew.
                *item = NEW_ITEM;
            }
        }
        item.state = ItemState::Volatile;
    }

    /// `stable_tree_append`.
    fn append(&mut self, sid: u64, va: u64, item: &mut Item, id: NodeId) {
        if let Some(node) = self.nodes.get_mut(&id) {
            node.sharers.push((sid, va));
            if node.sharers.len() == 1 {
                self.pages_shared += 1;
            } else {
                self.pages_sharing += 1;
            }
            item.state = ItemState::Stable(id);
        }
    }

    fn take_item(&mut self, sid: u64, va: u64) -> Option<Item> {
        self.slots.get_mut(&sid)?.items.remove(&va)
    }

    fn put_item(&mut self, sid: u64, va: u64, item: Item) {
        if let Some(slot) = self.slots.get_mut(&sid) {
            slot.items.insert(va, item);
        }
    }

    /// `remove_trailing_rmap_items` / `get_next_rmap_item`: forget the
    /// pages in `[lo, hi)` that are no longer there.
    fn trim(&mut self, sid: u64, lo: u64, hi: u64) {
        let gone: Vec<u64> = match self.slots.get(&sid) {
            Some(slot) => slot.items.range(lo..hi).map(|(&va, _)| va).collect(),
            None => return,
        };
        for va in gone {
            if let Some(mut item) = self.take_item(sid, va) {
                self.untree(sid, va, &mut item);
                self.rmap_items -= 1;
            }
        }
    }

    fn remove_slot(&mut self, sid: u64) {
        self.trim(sid, 0, u64::MAX);
        self.slots.remove(&sid);
        if merge_any_remove(sid) {
            MERGE_ANY_COUNT.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// `__ksm_enter`, dropping the slots of address spaces that are gone. Those in which
    /// ksmd has seen pages are left to it (`__ksm_exit`): a fork may have the pages still,
    /// and is found by them ([`places_of`]).
    fn enter(&mut self, aspace: &Arc<AddressSpace>) {
        let dead: Vec<u64> = self
            .slots
            .iter()
            .filter(|(_, s)| s.items.is_empty() && s.aspace.strong_count() == 0)
            .map(|(&id, _)| id)
            .collect();
        for id in dead {
            if self.cursor.is_some_and(|(c, _)| c == id) {
                continue;
            }
            self.remove_slot(id);
        }
        let came_during = self.cursor.map(|_| self.seqnr);
        let slot = self.slots.entry(aspace.identity()).or_insert_with(|| Slot {
            aspace: Arc::downgrade(aspace),
            items: BTreeMap::new(),
            came_during,
            family: 0,
        });
        slot.family = aspace.fork_family();
    }

    /// `should_skip_rmap_item`.
    fn should_skip(&mut self, sid: u64, va: u64, item: &mut Item, page: PhysAddr) -> bool {
        if !SMART_SCAN.load(Ordering::Relaxed)
            || is_merged(page)
            || matches!(item.state, ItemState::Stable(_))
        {
            return false;
        }
        let age = item.age;
        if age != u8::MAX {
            item.age += 1;
        }
        if age < 3 {
            return false;
        }
        if item.remaining_skips == 0 {
            item.remaining_skips = skip_age(age);
            return false;
        }
        self.pages_skipped += 1;
        item.remaining_skips -= 1;
        self.untree(sid, va, item);
        true
    }

    /// `stable_tree_search` for the contents of `page` under `key`, with
    /// `chain_prune` where several pages have them.
    fn stable_search(&mut self, key: Key, page: PhysAddr) -> Found {
        let max = MAX_PAGE_SHARING.load(Ordering::Relaxed).max(2) as usize;
        let now = self.now_ns;
        let Some(chain) = self.stable.get_mut(&key) else {
            return Found::Nothing;
        };
        let interval = u64::from(PRUNE_MILLISECS.load(Ordering::Relaxed)) * 1_000_000;
        let all = chain.nodes.len() > 1 && now >= chain.pruned_ns.saturating_add(interval);
        if all {
            chain.pruned_ns = now;
        }
        let ids = chain.nodes.clone();
        let mut best: Option<(NodeId, PhysAddr, usize)> = None;
        for id in ids {
            if best.is_some() && !all {
                break;
            }
            let there = match ksm_pages::get(id) {
                Got::Page(there) => there,
                Got::Gone => {
                    self.remove_node(id);
                    continue;
                }
                Got::Busy if best.is_none() => return Found::Busy,
                Got::Busy => continue,
            };
            if Self::tree_of(there) != key.0 {
                self.unplace(id);
                release(there);
                continue;
            }
            let sharers = self.nodes.get(&id).map_or(0, |node| node.sharers.len());
            // One that nobody has any more is about to be freed.
            let has_room = sharers != 0 && sharers < max;
            if has_room
                && best.is_none_or(|(_, _, most)| sharers > most)
                && pages_identical(page, there)
            {
                if let Some((_, before, _)) = best.replace((id, there, sharers)) {
                    release(before);
                }
            } else {
                release(there);
            }
        }
        let Some((id, there, sharers)) = best else {
            return Found::Nothing;
        };
        // The next search finds it at once, if it still has room then.
        if sharers + 1 < max {
            if let Some(chain) = self.stable.get_mut(&key) {
                if chain.nodes.first() != Some(&id) {
                    chain.nodes.retain(|&other| other != id);
                    chain.nodes.insert(0, id);
                }
            }
        }
        Found::Page(id, there)
    }

    /// `cmp_and_merge_page` for a page at `va` that has a node: one that ksmd
    /// mapped there, or a fork, or that moved.
    fn scan_ksm_page(
        &mut self,
        sid: u64,
        aspace: &Arc<AddressSpace>,
        va: u64,
        phys: PhysAddr,
        id: NodeId,
        item: &mut Item,
    ) {
        let Some(&Node { key, placed, .. }) = self.nodes.get(&id) else {
            return;
        };
        let here = (Self::tree_of(phys), key.1);
        if placed && key.0 != here.0 {
            self.unplace(id);
        }
        if !placed || key.0 != here.0 {
            match self.stable_search(here, phys) {
                Found::Busy => return self.untree(sid, va, item),
                Found::Page(other, there) => {
                    // With one mapping it can go to the page that is there already.
                    let merge = cow::count_beside_cache(phys) <= 1;
                    if merge {
                        self.untree(sid, va, item);
                        if merge_with_ksm_page(aspace, va, phys, there) {
                            self.append(sid, va, item, other);
                        }
                    }
                    release(there);
                    if merge {
                        return;
                    }
                }
                Found::Nothing => {}
            }
            self.place(id, here);
        }
        if item.state != ItemState::Stable(id) {
            // As many as there are forks, also beyond `max_page_sharing`.
            self.untree(sid, va, item);
            self.append(sid, va, item, id);
        }
    }

    /// `cmp_and_merge_page` for the page `phys` at `va` of slot `sid`.
    fn cmp_and_merge_page(
        &mut self,
        sid: u64,
        aspace: &Arc<AddressSpace>,
        va: u64,
        phys: PhysAddr,
        mut item: Item,
        keep: &mut Vec<Arc<AddressSpace>>,
    ) {
        if let Some(id) = ksm_pages::node_of(phys) {
            self.scan_ksm_page(sid, aspace, va, phys, id, &mut item);
            return self.put_item(sid, va, item);
        }
        self.untree(sid, va, &mut item);
        let hash = page_hash(&self.hash_key, phys);
        // A page whose checksum moved since the last scan is changing: do not
        // waste time on it.
        if item.checksum != hash {
            item.checksum = hash;
            return self.put_item(sid, va, item);
        }
        // `try_to_merge_with_zero_page`.
        if USE_ZERO_PAGES.load(Ordering::Relaxed) && page_is_zero(phys) {
            if let Some(zero) = zero_page() {
                if merge_with_ksm_page(aspace, va, phys, zero) {
                    return self.put_item(sid, va, item);
                }
            }
        }
        let key = (Self::tree_of(phys), hash);
        match self.stable_search(key, phys) {
            Found::Busy => return self.put_item(sid, va, item),
            Found::Page(id, there) => {
                if merge_with_ksm_page(aspace, va, phys, there) {
                    self.append(sid, va, &mut item, id);
                }
                release(there);
                return self.put_item(sid, va, item);
            }
            Found::Nothing => {}
        }
        // `unstable_tree_search_insert`.
        let candidates = self.unstable.get(&key).cloned().unwrap_or_default();
        let mut stale = Vec::new();
        for (sid2, va2) in candidates {
            if (sid2, va2) == (sid, va) {
                continue;
            }
            let live = self
                .slots
                .get(&sid2)
                .and_then(|s| s.items.get(&va2).map(|i| (i.state, s.aspace.upgrade())));
            let Some((state, Some(aspace2))) = live else {
                stale.push((sid2, va2));
                continue;
            };
            if state != ItemState::Unstable {
                stale.push((sid2, va2));
                keep.push(aspace2);
                continue;
            }
            let Some(q) = aspace2.ksm_page_at(va2) else {
                stale.push((sid2, va2));
                keep.push(aspace2);
                continue;
            };
            // The same page through another mapping (fork), or one that moved to
            // another memory node, whose tree it goes to in the next scan.
            if q == phys || Self::tree_of(q) != key.0 {
                keep.push(aspace2);
                return self.put_item(sid, va, item);
            }
            if is_merged(q) || !pages_identical(phys, q) {
                keep.push(aspace2);
                continue;
            }
            if ksm_pages::make_room() && merge_two_pages(aspace, va, phys, &aspace2, va2, q) {
                let id = self.new_node(phys, key);
                if let Some(mut item2) = self.take_item(sid2, va2) {
                    self.untree(sid2, va2, &mut item2);
                    self.append(sid2, va2, &mut item2, id);
                    self.put_item(sid2, va2, item2);
                }
                self.append(sid, va, &mut item, id);
                release(phys);
            }
            keep.push(aspace2);
            return self.put_item(sid, va, item);
        }
        if let Some(v) = self.unstable.get_mut(&key) {
            v.retain(|e| !stale.contains(e));
        }
        self.unstable.entry(key).or_default().push((sid, va));
        item.nid = key.0;
        item.state = ItemState::Unstable;
        self.pages_unshared += 1;
        self.put_item(sid, va, item);
    }

    /// One page of `scan_get_next_rmap_item` + `cmp_and_merge_page`.
    fn scan_step(&mut self, keep: &mut Vec<Arc<AddressSpace>>) -> Step {
        loop {
            let (sid, from) = match self.cursor {
                Some(c) => c,
                None => {
                    let Some(&first) = self.slots.keys().next() else {
                        return Step::Empty;
                    };
                    // A new scan rebuilds the unstable tree.
                    self.unstable.clear();
                    self.cursor = Some((first, 0));
                    (first, 0)
                }
            };
            let next_slot = |st: &Self| {
                st.slots
                    .range((Excluded(sid), Unbounded))
                    .find(|(_, slot)| slot.came_during != Some(st.seqnr))
                    .map(|(&id, _)| id)
            };
            let aspace = self.slots.get(&sid).and_then(|s| s.aspace.upgrade());
            let Some(aspace) = aspace else {
                let next = next_slot(self);
                self.remove_slot(sid);
                match next {
                    Some(n) => self.cursor = Some((n, 0)),
                    None => {
                        self.cursor = None;
                        self.seqnr += 1;
                        return Step::PassDone;
                    }
                }
                continue;
            };
            match aspace.ksm_next_page(from) {
                KsmCursor::Page(va, phys) => {
                    self.trim(sid, from, va);
                    self.cursor = Some((sid, va + 4096));
                    let mut item = match self.take_item(sid, va) {
                        Some(item) => item,
                        None => {
                            self.rmap_items += 1;
                            NEW_ITEM
                        }
                    };
                    if self.should_skip(sid, va, &mut item, phys) {
                        self.put_item(sid, va, item);
                        keep.push(aspace);
                        return Step::Busy;
                    }
                    self.cmp_and_merge_page(sid, &aspace, va, phys, item, keep);
                    self.prune();
                    self.pages_scanned += 1;
                    keep.push(aspace);
                    return Step::Scanned;
                }
                KsmCursor::Resume(next) => {
                    self.trim(sid, from, next);
                    self.cursor = Some((sid, next));
                    keep.push(aspace);
                    return Step::Busy;
                }
                KsmCursor::End => {
                    self.trim(sid, from, u64::MAX);
                    let next = next_slot(self);
                    // A whole look found nothing that may be merged. madvise
                    // brings it back.
                    if from == 0 && !merge_any(&aspace) && !aspace.ksm_any_mergeable() {
                        self.remove_slot(sid);
                    }
                    keep.push(aspace);
                    match next {
                        Some(n) => self.cursor = Some((n, 0)),
                        None => {
                            self.cursor = None;
                            self.seqnr += 1;
                            return Step::PassDone;
                        }
                    }
                }
            }
        }
    }

    /// `scan_time_advisor`.
    fn scan_time_advisor(&mut self, now_ns: u64) {
        let ctx = &mut self.advisor;
        let scan_time = (now_ns.saturating_sub(ctx.start_scan_ns) / 1_000_000 / 1000).max(1);
        let cpu_time_diff_ms = self.cpu_ns.saturating_sub(ctx.cpu_time) / 1_000_000;
        let cpu_percent = (cpu_time_diff_ms * 100 / (scan_time * 1000)).max(1);
        let last_scan_time = if ctx.scan_time != 0 {
            ctx.scan_time
        } else {
            scan_time
        };
        let factor = (ADVISOR_TARGET_SCAN_TIME.load(Ordering::Relaxed) * 100 / scan_time).max(1);
        let change = (scan_time * 100 / last_scan_time).max(1);
        let change = ((100 - EWMA_WEIGHT) * ctx.change + EWMA_WEIGHT * change) / 100;
        let to_scan = u64::from(PAGES_TO_SCAN.load(Ordering::Relaxed));
        let mut pages = to_scan * 100 / factor;
        pages = pages * change / 100;
        let per_page_cost = (to_scan / cpu_percent).max(1);
        pages = pages.min(per_page_cost * u64::from(ADVISOR_MAX_CPU.load(Ordering::Relaxed)));
        pages = pages.max(per_page_cost * ADVISOR_MIN_CPU);
        pages = pages.min(ADVISOR_MAX_PAGES.load(Ordering::Relaxed));
        ctx.change = change;
        ctx.scan_time = scan_time;
        ctx.cpu_time = self.cpu_ns;
        PAGES_TO_SCAN.store(pages as u32, Ordering::Relaxed);
    }
}

/// Unshare every KSM page `[lo, hi)` of `aspace` maps (`break_ksm`).
fn unshare(aspace: &AddressSpace, lo: u64, hi: u64) -> Result<(), KsmError> {
    // SAFETY: `aspace` is live and the direct map is up.
    unsafe { aspace.ksm_break_range(lo, hi, |page| is_merged(page) || is_zero_page(page)) }
        .map_err(|_| KsmError::NoMemory)
}

/// `__ksm_del_vma`: the mergeable mappings in `[lo, hi)`, one after the other, are not
/// that any more, and have pages of their own. The first that finds no memory for that
/// stays as it is, and so do those after it.
fn unmerge(aspace: &AddressSpace, lo: u64, hi: u64) -> Result<(), KsmError> {
    for (base, end) in aspace.ksm_mergeable_spans(lo, hi) {
        // Clear VM_MERGEABLE first, so that ksmd merges nothing new there.
        aspace
            .ksm_set_mergeable(base, end, false)
            .map_err(|_| KsmError::NoMemory)?;
        if let Err(error) = unshare(aspace, base, end) {
            let _ = aspace.ksm_set_mergeable(base, end, true);
            return Err(error);
        }
    }
    Ok(())
}

/// Where ksmd had the merged page at `phys` when it last came by: the fork family of each
/// mapping, and the address there (`rmap_walk_ksm`, which goes by the `anon_vma` and the
/// address of each `rmap_item`). That of an address space which is in no family is left out,
/// for no other can have the page through it. Nothing if KSM did not merge the page.
///
/// It goes through `most` mappings at the most, and returns how many it went through: with
/// those that have ended since, there can be many more than the page has now. A caller that
/// misses somebody leaves the page alone. No spinlock may be held. The list is in memory of
/// `memory`.
pub(crate) fn places_of<A: Allocator>(
    phys: PhysAddr,
    most: usize,
    memory: A,
) -> (Vec<(u64, u64), A>, usize) {
    /// Mappings under one hold of the lock, which keeps interrupts off.
    const BATCH: usize = 256;

    let mut places = Vec::new_in(memory);
    let mut seen = 0;
    let Some(id) = ksm_pages::node_of(phys) else {
        return (places, seen);
    };
    while seen < most {
        let wanted = BATCH.min(most - seen);
        // Not under the lock.
        if places.try_reserve(wanted).is_err() {
            break;
        }
        let guard = STATE.lock();
        let node = guard.as_ref().and_then(|st| Some((st, st.nodes.get(&id)?)));
        let Some((state, node)) = node else {
            break;
        };
        let rest = node.sharers.get(seen..).unwrap_or_default();
        let part = &rest[..rest.len().min(wanted)];
        places.extend(part.iter().filter_map(|&(sid, va)| {
            let family = state.slots.get(&sid)?.family;
            (family != 0).then_some((family, va))
        }));
        seen += part.len();
        if part.len() < wanted {
            break;
        }
    }
    (places, seen)
}

/// Whether `aspace` has a KSM page in `[base, base + len)`. mremap asks before it moves
/// them, which is to give the range pages of its own ([`unshare_range`],
/// `prep_move_vma`).
pub fn has_merged_pages(aspace: &AddressSpace, base: u64, len: u64) -> bool {
    // No look at every page of the range where KSM never merged any.
    if !ksm_pages::is_used() && ZERO_PAGE.load(Ordering::Acquire) == 0 {
        return false;
    }
    let end = base.saturating_add(len);
    aspace.ksm_has_page(base, end, |page| is_merged(page) || is_zero_page(page))
}

/// Give `[base, base + len)` pages of its own in place of KSM pages. It may be merged again.
pub fn unshare_range(aspace: &AddressSpace, base: u64, len: u64) -> Result<(), KsmError> {
    unshare(aspace, base, base.saturating_add(len))
}

/// `ksm_might_need_to_copy`: whether the page that came back from swap has to be copied for
/// the mapping that has it at `place`.
///
/// A page that is a KSM page still, because it was merged while the swap cache had it, can
/// be mapped anywhere. Any other belongs to the area that has it first, and to those of its
/// forks. That a KSM page had one slot for areas that have nothing to do with each other is
/// no reason for them to share memory now: ksmd looks whether to merge them again.
pub(crate) fn needs_copy(page: &CachedPage, place: AnonPlace) -> bool {
    if is_merged(page.phys()) {
        return run() & KSM_RUN_UNMERGE != 0 || ksm_pages::node_of(page.phys()).is_none();
    }
    !page.belongs_to(place)
}

fn page_range(base: u64, len: u64) -> Result<(u64, u64), KsmError> {
    let hi = base
        .checked_add(len)
        .and_then(|e| e.checked_add(0xFFF))
        .ok_or(KsmError::Invalid)?
        & !0xFFF;
    Ok((base & !0xFFF, hi))
}

/// `ksm_madvise` for `MADV_MERGEABLE` (`mergeable`) or `MADV_UNMERGEABLE`
/// over the mapped parts of `[base, base + len)`. Holes are the caller's to
/// report (`-ENOMEM`).
pub fn madvise(
    aspace: &Arc<AddressSpace>,
    base: u64,
    len: u64,
    mergeable: bool,
) -> Result<(), KsmError> {
    let (lo, hi) = page_range(base, len)?;
    if mergeable {
        let any = aspace
            .ksm_set_mergeable(lo, hi, true)
            .map_err(|_| KsmError::NoMemory)?;
        if any {
            with_state(|st| st.enter(aspace));
        }
        return Ok(());
    }
    unmerge(aspace, lo, hi)
}

/// `MMF_VM_MERGE_ANY` (`PR_GET_MEMORY_MERGE`).
pub fn merge_any(aspace: &AddressSpace) -> bool {
    MERGE_ANY_COUNT.load(Ordering::Relaxed) != 0 && MERGE_ANY.lock().contains(&aspace.identity())
}

/// `ksm_add_vmas`. A mapping that a failed split leaves without the flag is only not merged.
fn add_all(aspace: &AddressSpace) {
    let _ = aspace.ksm_set_mergeable(0, u64::MAX, true);
}

/// `ksm_enable_merge_any` / `ksm_disable_merge_any` (`PR_SET_MEMORY_MERGE`).
pub fn set_merge_any(aspace: &Arc<AddressSpace>, on: bool) -> Result<(), KsmError> {
    let id = aspace.identity();
    if on == merge_any(aspace) {
        return Ok(());
    }
    if on {
        with_state(|st| st.enter(aspace));
        if merge_any_insert(id) {
            MERGE_ANY_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        add_all(aspace);
        return Ok(());
    }
    // `ksm_del_vmas`, undone with `ksm_add_vmas` on failure.
    if let Err(error) = unmerge(aspace, 0, u64::MAX) {
        add_all(aspace);
        return Err(error);
    }
    if merge_any_remove(id) {
        MERGE_ANY_COUNT.fetch_sub(1, Ordering::Relaxed);
    }
    Ok(())
}

/// `ksm_vma_flags`: `VM_MERGEABLE` for a new compatible VMA of a
/// `MMF_VM_MERGE_ANY` address space.
pub(crate) fn vma_flags(aspace: &AddressSpace, perms: RegionPerms) -> RegionPerms {
    if MERGE_ANY_COUNT.load(Ordering::Relaxed) == 0 || !ksm_compatible(perms) {
        return perms;
    }
    if MERGE_ANY.lock().contains(&aspace.identity()) {
        perms | RegionPerms::MERGEABLE
    } else {
        perms
    }
}

/// `ksm_fork`: a child of a KSM address space is one too, and inherits
/// `MMF_VM_MERGE_ANY` (`MMF_INIT_LEGACY_MASK`). Its `VM_MERGEABLE` regions
/// came with the region table. The two are in one family already
/// ([`AddressSpace::join_fork_family`]).
pub fn fork(parent: &AddressSpace, child: &Arc<AddressSpace>) {
    let pid = parent.identity();
    let registered = with_state(|st| {
        let Some(slot) = st.slots.get_mut(&pid) else {
            return false;
        };
        // The parent may have none before its first fork.
        slot.family = parent.fork_family();
        st.enter(child);
        true
    });
    if registered && merge_any(parent) && merge_any_insert(child.identity()) {
        MERGE_ANY_COUNT.fetch_add(1, Ordering::Relaxed);
    }
}

/// `ksm_execve`: `MMF_VM_MERGE_ANY` survives execve, and the new image's
/// VMAs are mergeable from the start.
pub fn execve(old: &AddressSpace, new: &Arc<AddressSpace>) {
    if merge_any(old) {
        let _ = set_merge_any(new, true);
    }
}

pub fn run() -> u32 {
    RUN.load(Ordering::Relaxed)
}

/// `run_store`. Returns whether ksmd should be woken.
pub fn set_run(flags: u32) -> Result<bool, KsmError> {
    if flags > KSM_RUN_UNMERGE {
        return Err(KsmError::Invalid);
    }
    if RUN.swap(flags, Ordering::AcqRel) != flags && flags & KSM_RUN_UNMERGE != 0 {
        if let Err(e) = unmerge_all() {
            RUN.store(KSM_RUN_STOP, Ordering::Relaxed);
            return Err(e);
        }
    }
    Ok(flags & KSM_RUN_MERGE != 0)
}

/// `unmerge_and_remove_all_rmap_items`.
fn unmerge_all() -> Result<(), KsmError> {
    // One after the other, by their numbers: that of a child is higher than its parent's,
    // so one that is forked meanwhile gets its turn too.
    let mut last: Option<u64> = None;
    loop {
        let next = with_state(|st| {
            let from = last.map_or(Unbounded, Excluded);
            let (&id, slot) = st.slots.range((from, Unbounded)).next()?;
            Some((id, slot.aspace.upgrade()))
        });
        let Some((id, aspace)) = next else {
            break;
        };
        // This may wait for memory.
        if let Some(aspace) = &aspace {
            unshare(aspace, 0, u64::MAX)?;
        }
        with_state(|st| {
            if aspace.is_some() {
                st.trim(id, 0, u64::MAX);
            } else {
                st.remove_slot(id);
            }
        });
        last = Some(id);
    }
    with_state(|st| {
        st.unstable.clear();
        st.cursor = None;
        // Some may be in use still; they go once they are not.
        st.remove_all_nodes();
        for slot in st.slots.values_mut() {
            slot.came_during = None;
        }
        st.seqnr = 0;
    });
    Ok(())
}

pub fn pages_to_scan() -> u32 {
    PAGES_TO_SCAN.load(Ordering::Relaxed)
}

/// `pages_to_scan_store`: the scan-time advisor owns the value.
pub fn set_pages_to_scan(n: u32) -> Result<(), KsmError> {
    if ADVISOR_SCAN_TIME.load(Ordering::Relaxed) {
        return Err(KsmError::Invalid);
    }
    PAGES_TO_SCAN.store(n, Ordering::Relaxed);
    Ok(())
}

pub fn advisor_scan_time() -> bool {
    ADVISOR_SCAN_TIME.load(Ordering::Relaxed)
}

/// `advisor_mode_store` + `set_advisor_defaults`.
pub fn set_advisor_scan_time(on: bool) {
    if ADVISOR_SCAN_TIME.swap(on, Ordering::Relaxed) != on {
        if on {
            with_state(|st| st.advisor = AdvisorCtx::default());
            let min = ADVISOR_MIN_PAGES.load(Ordering::Relaxed);
            PAGES_TO_SCAN.store(min as u32, Ordering::Relaxed);
        } else {
            PAGES_TO_SCAN.store(DEFAULT_PAGES_TO_SCAN, Ordering::Relaxed);
        }
    }
}

pub fn merge_across_nodes() -> u32 {
    MERGE_ACROSS_NODES.load(Ordering::Relaxed)
}

/// `merge_across_nodes_store`: whether pages of two memory nodes are merged.
/// Refused while pages are shared.
pub fn set_merge_across_nodes(knob: u64) -> Result<(), KsmError> {
    if knob > 1 {
        return Err(KsmError::Invalid);
    }
    with_state(|st| {
        if u64::from(merge_across_nodes()) != knob {
            if st.pages_shared != 0 || !st.remove_all_nodes() {
                return Err(KsmError::Busy);
            }
            MERGE_ACROSS_NODES.store(knob as u32, Ordering::Relaxed);
        }
        Ok(())
    })
}

pub fn max_page_sharing() -> i32 {
    MAX_PAGE_SHARING.load(Ordering::Relaxed)
}

/// `max_page_sharing_store`: at least 2, refused while pages are shared.
pub fn set_max_page_sharing(knob: i32) -> Result<(), KsmError> {
    if knob < 2 {
        return Err(KsmError::Invalid);
    }
    with_state(|st| {
        if max_page_sharing() != knob {
            if st.pages_shared != 0 || !st.remove_all_nodes() {
                return Err(KsmError::Busy);
            }
            MAX_PAGE_SHARING.store(knob, Ordering::Relaxed);
        }
        Ok(())
    })
}

/// `ksmd_should_run`.
pub fn ksmd_should_run() -> bool {
    run() & KSM_RUN_MERGE != 0 && with_state(|st| !st.slots.is_empty())
}

/// One ksmd wake (`ksm_do_scan(ksm_thread_pages_to_scan)`). `now_ns` is a
/// monotonic clock; ksmd's CPU time is the time spent in here.
pub fn ksmd_scan(now_ns: &dyn Fn() -> u64) {
    let mut left = pages_to_scan();
    while left > 0 {
        let t0 = now_ns();
        let mut keep = Vec::new();
        let step = {
            let mut g = STATE.lock();
            let st = g.get_or_insert_with(State::new);
            let at_head = st.cursor.is_none();
            st.now_ns = t0;
            let step = st.scan_step(&mut keep);
            if at_head && advisor_scan_time() {
                st.advisor.start_scan_ns = t0;
            }
            let t1 = now_ns();
            st.cpu_ns += t1.saturating_sub(t0);
            if matches!(step, Step::PassDone) && advisor_scan_time() {
                st.scan_time_advisor(t1);
            }
            step
        };
        // Address spaces are released outside the lock: a last reference
        // tears the space down.
        drop(keep);
        match step {
            Step::Scanned => left -= 1,
            Step::Busy => {}
            Step::PassDone | Step::Empty => return,
        }
    }
}

/// `/sys/kernel/mm/ksm` counters.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct KsmStats {
    pub pages_scanned: u64,
    pub pages_shared: u64,
    pub pages_sharing: u64,
    pub pages_unshared: u64,
    pub pages_volatile: i64,
    pub pages_skipped: u64,
    pub ksm_zero_pages: i64,
    pub full_scans: u64,
    pub stable_node_chains: u64,
    pub stable_node_dups: u64,
    pub general_profit: i64,
    pub rmap_items: u64,
}

pub fn stats() -> KsmStats {
    let zero_pages = zero_pages() as i64;
    with_state(|st| {
        let (mut chains, mut dups) = (0, 0);
        for chain in st.stable.values().filter(|chain| chain.nodes.len() > 1) {
            chains += 1;
            dups += chain.nodes.len() as u64;
        }
        let items = st.rmap_items as i64;
        KsmStats {
            pages_scanned: st.pages_scanned,
            pages_shared: st.pages_shared,
            pages_sharing: st.pages_sharing,
            pages_unshared: st.pages_unshared,
            pages_volatile: (items
                - st.pages_shared as i64
                - st.pages_sharing as i64
                - st.pages_unshared as i64)
                .max(0),
            pages_skipped: st.pages_skipped,
            ksm_zero_pages: zero_pages,
            full_scans: st.seqnr,
            stable_node_chains: chains,
            stable_node_dups: dups,
            general_profit: (st.pages_sharing as i64 + zero_pages) * PAGE_SIZE
                - items * RMAP_ITEM_SIZE,
            rmap_items: st.rmap_items,
        }
    })
}

/// `/proc/<pid>/ksm_stat` for one address space.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct MmStat {
    pub rmap_items: u64,
    pub zero_pages: i64,
    pub merging_pages: u64,
    pub process_profit: i64,
    pub merge_any: bool,
    pub mergeable: bool,
}

/// `proc_pid_ksm_stat` for the address space `identity`.
pub fn mm_stat(identity: u64) -> MmStat {
    let (items, merging, aspace) = with_state(|st| match st.slots.get(&identity) {
        Some(s) => {
            let merging = s
                .items
                .values()
                .filter(|i| matches!(i.state, ItemState::Stable(_)))
                .count();
            (s.items.len() as u64, merging as u64, s.aspace.upgrade())
        }
        None => (0, 0, None),
    });
    let mergeable = aspace.as_ref().is_some_and(|a| a.ksm_any_mergeable());
    let zero = aspace.as_ref().map_or(0, |a| zero_pages_of(a)) as i64;
    drop(aspace);
    MmStat {
        rmap_items: items,
        zero_pages: zero,
        merging_pages: merging,
        process_profit: (merging as i64 + zero) * PAGE_SIZE - items as i64 * RMAP_ITEM_SIZE,
        merge_any: MERGE_ANY_COUNT.load(Ordering::Relaxed) != 0
            && MERGE_ANY.lock().contains(&identity),
        mergeable,
    }
}

mod tests {
    use super::{page_hash, words};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The hash of a page depends on its contents to the last word, and on the
    /// key.
    fn smoke_ksm_page_hash_is_keyed() -> TestResult {
        const KEY: [u64; 2] = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
        let Ok(frame) = crate::frame::alloc_frame() else {
            return TestResult::Skip("no frame");
        };
        let page = frame.start_address();
        let word = words(page).cast_mut();
        // SAFETY: the test owns the frame, which the direct map reaches.
        unsafe { core::ptr::write_bytes(word, 0, 512) };
        let zero = page_hash(&KEY, page);
        let again = page_hash(&KEY, page);
        let other_key = page_hash(&[KEY[0], KEY[1] ^ 1], page);
        // SAFETY: as above; 511 is the last word of the page.
        unsafe { word.add(511).write(1) };
        let last_word = page_hash(&KEY, page);
        crate::frame::free_frame(frame);
        if zero != again {
            return TestResult::Fail("one page has two hashes");
        }
        if zero == other_key {
            return TestResult::Fail("the hash does not depend on the key");
        }
        if zero == last_word {
            return TestResult::Fail("the hash does not depend on the last word");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/ksm", smoke_ksm_page_hash_is_keyed);
}
