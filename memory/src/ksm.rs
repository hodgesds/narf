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
//! 1. looks the page up in the stable tree, the set of KSM pages, and maps
//!    the KSM page in its place when the bytes match;
//! 2. otherwise, once its checksum has held still for a whole scan, looks
//!    it up in the unstable tree, this scan's set of candidate pages, and
//!    merges the pair into a new KSM page on a match;
//! 3. otherwise inserts it into the unstable tree.
//!
//! A KSM page is write-protected in every mapping; a write breaks the
//! sharing with a private copy (the ordinary COW split, see
//! `address_space::ksm_vm`). The stable tree holds one frame reference per
//! KSM page, so a KSM page is never written in place.
//!
//! Linux keeps both trees ordered by page contents; here pages are found by
//! a keyed 64-bit hash of the contents, and every match is confirmed by
//! comparing the bytes, so the merges are the same.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::Bound::{Excluded, Unbounded};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::address_space::{ksm_compatible, AddressSpace, KsmCursor, RegionPerms};
use crate::frame::{cow, free_frame, PhysFrame};
use crate::vmstat::KSM;
use crate::PhysAddr;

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
/// `ksm_stable_node_chains_prune_millisecs`. A stable node is dropped as
/// soon as its last mapping goes, so there are no stale chain entries for
/// a periodic prune to collect; the value is kept for the interface.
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
static MERGE_ANY: IrqSafeSpinLock<TcbVec<u64>> = IrqSafeSpinLock::new(TcbVec::new());

fn merge_any_insert(id: u64) -> bool {
    let mut set = MERGE_ANY.lock();
    if set.contains(&id) {
        false
    } else {
        set.push(id);
        true
    }
}

fn merge_any_remove(id: u64) -> bool {
    let mut set = MERGE_ANY.lock();
    match set.iter().position(|&x| x == id) {
        Some(at) => {
            set.remove(at);
            true
        }
        None => false,
    }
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
    /// In the unstable tree (inserted under the hash `Item::checksum`).
    Unstable,
    /// Mapped to the KSM page at this frame.
    Stable(u64),
    /// Mapped to the KSM zero page (`use_zero_pages`).
    Zero,
}

/// `struct ksm_rmap_item`.
#[derive(Copy, Clone, Debug)]
struct Item {
    checksum: u64,
    age: u8,
    remaining_skips: u8,
    state: ItemState,
}

const NEW_ITEM: Item = Item {
    checksum: 0,
    age: 0,
    remaining_skips: 0,
    state: ItemState::Volatile,
};

/// `struct ksm_mm_slot`.
struct Slot {
    aspace: Weak<AddressSpace>,
    items: BTreeMap<u64, Item>,
}

/// `struct ksm_stable_node`: the mappings known to share the page.
struct Node {
    hash: u64,
    sharers: Vec<(u64, u64)>,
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
    stable: BTreeMap<u64, Node>,
    by_hash: BTreeMap<u64, Vec<u64>>,
    unstable: BTreeMap<u64, Vec<(u64, u64)>>,
    zero_frame: u64,
    rmap_items: u64,
    pages_shared: u64,
    pages_sharing: u64,
    pages_unshared: u64,
    pages_scanned: u64,
    pages_skipped: u64,
    zero_pages: u64,
    advisor: AdvisorCtx,
    cpu_ns: u64,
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
/// is the stable tree's.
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

    fn is_ksm_frame(&self, p: PhysAddr) -> bool {
        self.stable.contains_key(&p.raw()) || (self.zero_frame != 0 && self.zero_frame == p.raw())
    }

    fn drop_node(&mut self, k: u64) {
        if let Some(node) = self.stable.remove(&k) {
            if let Some(v) = self.by_hash.get_mut(&node.hash) {
                v.retain(|&x| x != k);
                if v.is_empty() {
                    self.by_hash.remove(&node.hash);
                }
            }
            let page = PhysAddr::new(k);
            cow::change_frame_word(page, |word| (word & KSM != 0).then_some(word & !KSM));
            release(page);
        }
    }

    /// `remove_rmap_item_from_tree`.
    fn untree(&mut self, sid: u64, va: u64, item: &mut Item) {
        match item.state {
            ItemState::Volatile => {}
            ItemState::Unstable => {
                if let Some(v) = self.unstable.get_mut(&item.checksum) {
                    v.retain(|&e| e != (sid, va));
                }
                self.pages_unshared -= 1;
            }
            ItemState::Stable(k) => {
                let mut empty = false;
                if let Some(node) = self.stable.get_mut(&k) {
                    node.sharers.retain(|&e| e != (sid, va));
                    empty = node.sharers.is_empty();
                    if empty {
                        self.pages_shared -= 1;
                    } else {
                        self.pages_sharing -= 1;
                    }
                }
                if empty {
                    self.drop_node(k);
                }
            }
            ItemState::Zero => self.zero_pages -= 1,
        }
        item.state = ItemState::Volatile;
    }

    /// `stable_tree_append`.
    fn append(&mut self, sid: u64, va: u64, item: &mut Item, k: u64) {
        if let Some(node) = self.stable.get_mut(&k) {
            node.sharers.push((sid, va));
            if node.sharers.len() == 1 {
                self.pages_shared += 1;
            } else {
                self.pages_sharing += 1;
            }
            item.state = ItemState::Stable(k);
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

    /// `__ksm_enter`, dropping the slots of address spaces that are gone.
    fn enter(&mut self, aspace: &Arc<AddressSpace>) {
        let dead: Vec<u64> = self
            .slots
            .iter()
            .filter(|(_, s)| s.aspace.strong_count() == 0)
            .map(|(&id, _)| id)
            .collect();
        for id in dead {
            if self.cursor.is_some_and(|(c, _)| c == id) {
                continue;
            }
            self.remove_slot(id);
        }
        self.slots.entry(aspace.identity()).or_insert_with(|| Slot {
            aspace: Arc::downgrade(aspace),
            items: BTreeMap::new(),
        });
    }

    /// `should_skip_rmap_item`.
    fn should_skip(&mut self, sid: u64, va: u64, item: &mut Item, page: PhysAddr) -> bool {
        if !SMART_SCAN.load(Ordering::Relaxed)
            || self.is_ksm_frame(page)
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

    /// A KSM page with room for another mapping holding `page`'s bytes.
    fn stable_search(&self, hash: u64, page: PhysAddr) -> Option<u64> {
        let max = MAX_PAGE_SHARING.load(Ordering::Relaxed).max(2) as usize;
        self.by_hash.get(&hash)?.iter().copied().find(|&k| {
            k != page.raw()
                && self.stable.get(&k).is_some_and(|n| n.sharers.len() < max)
                && pages_identical(page, PhysAddr::new(k))
        })
    }

    fn zero_frame(&mut self) -> Option<PhysAddr> {
        if self.zero_frame == 0 {
            let frame = crate::frame::alloc_frame().ok()?.start_address();
            // SAFETY: a fresh frame no one else maps yet.
            unsafe { core::ptr::write_bytes(frame.kernel_mut_ptr::<u8>(), 0, 4096) };
            self.zero_frame = frame.raw();
        }
        Some(PhysAddr::new(self.zero_frame))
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
        match item.state {
            ItemState::Stable(k) if k == phys.raw() => return self.put_item(sid, va, item),
            ItemState::Zero if self.zero_frame == phys.raw() => {
                return self.put_item(sid, va, item);
            }
            _ => self.untree(sid, va, &mut item),
        }
        // Already a KSM page: another mapping of it, through fork.
        if self.stable.contains_key(&phys.raw()) {
            self.append(sid, va, &mut item, phys.raw());
            return self.put_item(sid, va, item);
        }
        if self.zero_frame != 0 && phys.raw() == self.zero_frame {
            item.state = ItemState::Zero;
            self.zero_pages += 1;
            return self.put_item(sid, va, item);
        }
        let hash = page_hash(&self.hash_key, phys);
        if let Some(k) = self.stable_search(hash, phys) {
            if merge_with_ksm_page(aspace, va, phys, PhysAddr::new(k)) {
                self.append(sid, va, &mut item, k);
            }
            return self.put_item(sid, va, item);
        }
        // A page whose checksum moved since the last scan is changing:
        // keep it out of the unstable tree.
        if item.checksum != hash {
            item.checksum = hash;
            return self.put_item(sid, va, item);
        }
        // `try_to_merge_with_zero_page`.
        if USE_ZERO_PAGES.load(Ordering::Relaxed) && page_is_zero(phys) {
            if let Some(z) = self.zero_frame() {
                if merge_with_ksm_page(aspace, va, phys, z) {
                    item.state = ItemState::Zero;
                    self.zero_pages += 1;
                    return self.put_item(sid, va, item);
                }
            }
        }
        // `unstable_tree_search_insert`.
        let candidates = self.unstable.get(&hash).cloned().unwrap_or_default();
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
            if q == phys {
                // The same page through another mapping (fork).
                keep.push(aspace2);
                return self.put_item(sid, va, item);
            }
            if self.is_ksm_frame(q) || !pages_identical(phys, q) {
                keep.push(aspace2);
                continue;
            }
            if merge_two_pages(aspace, va, phys, &aspace2, va2, q) {
                self.stable.insert(
                    phys.raw(),
                    Node {
                        hash,
                        sharers: Vec::new(),
                    },
                );
                cow::change_frame_word(phys, |word| (word != 0).then_some(word | KSM));
                self.by_hash.entry(hash).or_default().push(phys.raw());
                if let Some(mut item2) = self.take_item(sid2, va2) {
                    self.untree(sid2, va2, &mut item2);
                    self.append(sid2, va2, &mut item2, phys.raw());
                    self.put_item(sid2, va2, item2);
                }
                self.append(sid, va, &mut item, phys.raw());
            }
            keep.push(aspace2);
            return self.put_item(sid, va, item);
        }
        if let Some(v) = self.unstable.get_mut(&hash) {
            v.retain(|e| !stale.contains(e));
        }
        self.unstable.entry(hash).or_default().push((sid, va));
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
                    .next()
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
                    keep.push(aspace);
                    match next_slot(self) {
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

    /// The KSM frames, for unsharing.
    fn ksm_frames(&self) -> TcbVec<u64> {
        // `stable` keys iterate in order; keep the snapshot sorted
        // for binary-search membership in `unshare`.
        let mut set: TcbVec<u64> = self.stable.keys().copied().collect();
        if self.zero_frame != 0 {
            if let Err(at) = set.binary_search(&self.zero_frame) {
                set.insert(at, self.zero_frame);
            }
        }
        set
    }
}

/// Unshare every KSM page `[lo, hi)` of `aspace` maps (`break_ksm`).
fn unshare(aspace: &AddressSpace, lo: u64, hi: u64) -> Result<(), KsmError> {
    let frames = with_state(|st| st.ksm_frames());
    if frames.is_empty() {
        return Ok(());
    }
    // SAFETY: `aspace` is live and the direct map is up.
    unsafe { aspace.ksm_break_range(lo, hi, |p| frames.binary_search(&p.raw()).is_ok()) }
        .map_err(|_| KsmError::NoMemory)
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
    // Clear VM_MERGEABLE first so ksmd merges nothing new in the range,
    // then unshare what it already merged; a failure restores the flag.
    aspace
        .ksm_set_mergeable(lo, hi, false)
        .map_err(|_| KsmError::NoMemory)?;
    if let Err(e) = unshare(aspace, lo, hi) {
        let _ = aspace.ksm_set_mergeable(lo, hi, true);
        return Err(e);
    }
    Ok(())
}

/// `MMF_VM_MERGE_ANY` (`PR_GET_MEMORY_MERGE`).
pub fn merge_any(aspace: &AddressSpace) -> bool {
    MERGE_ANY_COUNT.load(Ordering::Relaxed) != 0 && MERGE_ANY.lock().contains(&aspace.identity())
}

fn set_all_mergeable(aspace: &AddressSpace, set: bool) -> Result<(), KsmError> {
    for (b, e) in aspace.ksm_region_spans() {
        aspace
            .ksm_set_mergeable(b, e, set)
            .map_err(|_| KsmError::NoMemory)?;
    }
    Ok(())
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
        // `ksm_add_vmas`; a VMA a failed split leaves unflagged is only
        // not merged.
        let _ = set_all_mergeable(aspace, true);
        return Ok(());
    }
    // `ksm_del_vmas`, undone with `ksm_add_vmas` on failure.
    if let Err(e) = set_all_mergeable(aspace, false).and_then(|()| unshare(aspace, 0, u64::MAX)) {
        let _ = set_all_mergeable(aspace, true);
        return Err(e);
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
/// came with the region table.
pub fn fork(parent: &AddressSpace, child: &Arc<AddressSpace>) {
    let pid = parent.identity();
    let registered = with_state(|st| {
        let r = st.slots.contains_key(&pid);
        if r {
            st.enter(child);
        }
        r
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
    let spaces: Vec<Weak<AddressSpace>> =
        with_state(|st| st.slots.values().map(|s| s.aspace.clone()).collect());
    // This may wait for memory, so no address space but the one at hand is kept
    // from going away.
    for aspace in spaces.iter().filter_map(Weak::upgrade) {
        unshare(&aspace, 0, u64::MAX)?;
    }
    with_state(|st| {
        let ids: Vec<u64> = st.slots.keys().copied().collect();
        for id in ids {
            st.trim(id, 0, u64::MAX);
            let dead = st
                .slots
                .get(&id)
                .is_some_and(|s| s.aspace.strong_count() == 0);
            if dead {
                st.remove_slot(id);
            }
        }
        st.unstable.clear();
        st.cursor = None;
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

/// `merge_across_nodes_store`: refused while pages are shared.
///
/// LINUX-GAP: with 0 Linux keeps one tree per NUMA node; NARF's trees are
/// global, so the value is kept but the merging does not change.
pub fn set_merge_across_nodes(knob: u64) -> Result<(), KsmError> {
    if knob > 1 {
        return Err(KsmError::Invalid);
    }
    if u64::from(merge_across_nodes()) != knob {
        if with_state(|st| st.pages_shared) != 0 {
            return Err(KsmError::Busy);
        }
        MERGE_ACROSS_NODES.store(knob as u32, Ordering::Relaxed);
    }
    Ok(())
}

pub fn max_page_sharing() -> i32 {
    MAX_PAGE_SHARING.load(Ordering::Relaxed)
}

/// `max_page_sharing_store`: at least 2, refused while pages are shared.
pub fn set_max_page_sharing(knob: i32) -> Result<(), KsmError> {
    if knob < 2 {
        return Err(KsmError::Invalid);
    }
    if max_page_sharing() != knob {
        if with_state(|st| st.pages_shared) != 0 {
            return Err(KsmError::Busy);
        }
        MAX_PAGE_SHARING.store(knob, Ordering::Relaxed);
    }
    Ok(())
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

/// `folio_test_ksm`: whether `phys` is a page that ksmd merged.
pub(crate) fn is_merged(phys: PhysAddr) -> bool {
    STATE.lock().as_ref().is_some_and(|s| s.is_ksm_frame(phys))
}

pub fn stats() -> KsmStats {
    with_state(|st| {
        let (mut chains, mut dups) = (0, 0);
        for v in st.by_hash.values().filter(|v| v.len() > 1) {
            chains += 1;
            dups += v.len() as u64;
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
            ksm_zero_pages: st.zero_pages as i64,
            full_scans: st.seqnr,
            stable_node_chains: chains,
            stable_node_dups: dups,
            general_profit: (st.pages_sharing as i64 + st.zero_pages as i64) * PAGE_SIZE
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
    let (items, merging, zero, aspace) = with_state(|st| match st.slots.get(&identity) {
        Some(s) => {
            let merging = s
                .items
                .values()
                .filter(|i| matches!(i.state, ItemState::Stable(_)))
                .count();
            let zero = s
                .items
                .values()
                .filter(|i| i.state == ItemState::Zero)
                .count();
            (
                s.items.len() as u64,
                merging as u64,
                zero as i64,
                s.aspace.upgrade(),
            )
        }
        None => (0, 0, 0, None),
    });
    let mergeable = aspace.as_ref().is_some_and(|a| a.ksm_any_mergeable());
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
