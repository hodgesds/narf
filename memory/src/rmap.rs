// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Reverse mapping: physical frame → the `(address space, virtual address)`
//! mappings that reference it.
//!
//! NARF's frame allocator has no per-frame descriptor (frame state is the buddy
//! free-list + the [`cow`](crate::frame::cow) refcount shards), so there was no
//! way to answer "who maps this frame?". That question is the prerequisite for
//! page MIGRATION (compaction relocates a frame and must rewrite every
//! referencing PTE), a per-cgroup reclaim LRU (frame → owning address space →
//! cgroup).
//!
//! Storage mirrors the COW refcount shards: a phys-frame-keyed map, sharded
//! 64-way by frame number so unrelated frames on other CPUs don't contend.
//! Most anonymous frames have exactly ONE owner (COW refcount 1) — only
//! fork-shared frames have several — so that owner is stored inline. A `Vec`
//! is allocated only when a second alias appears or failure-atomic alias
//! publication reserves capacity. `cow::count(phys)` already reports HOW MANY
//! owners a frame has; this records WHO.
//!
//! This is standalone storage + API. The map / unmap / fork / COW-split paths
//! are wired to it in separate changes, and the consumers (migration,
//! per-cgroup LRU, swap) come after.

use alloc::vec::Vec;
use core::alloc::Allocator;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::vmstat::{count_event, counts_when_mapped, kind_of, mod_node_of, shmem_stays};
use crate::vmstat::{NodeItem, PageKind, VmEvent};
use crate::{PhysAddr, VirtAddr};

/// One mapping of a physical frame: the address space (page-table root) and the
/// virtual address at which the frame is mapped there.
#[derive(Copy, Clone, Debug)]
pub struct Owner {
    /// Architecture page-table root (`pml4` phys) naming the address space.
    pub root: PhysAddr,
    /// Page-aligned virtual address the frame is mapped at in `root`. In the table its
    /// bit 0 says that the mapping is locked in memory ([`Self::is_locked`]).
    pub va: VirtAddr,
}

/// The same mapping, locked or not.
impl PartialEq for Owner {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root && self.plain().va == other.plain().va
    }
}
impl Eq for Owner {}

impl Owner {
    /// Of a locked mapping, as mlock(2) makes it.
    const LOCKED: u64 = 1;

    fn is_locked(&self) -> bool {
        self.va.as_u64() & Self::LOCKED != 0
    }

    fn with_lock(self, locked: bool) -> Self {
        let va = self.va.as_u64() & !Self::LOCKED;
        Self {
            root: self.root,
            va: VirtAddr::new(va | u64::from(locked)),
        }
    }

    /// With the address alone, for others than the table.
    fn plain(self) -> Self {
        self.with_lock(false)
    }
}

// Same 64-way sharding transform as the COW refcount table: a frame always maps
// to one shard, but unrelated frames on other CPUs no longer contend on a
// single lock.
const RMAP_SHARDS: usize = 64;
/// Retain a bounded hot set of empty keys in each shard. Anonymous
/// teardown commonly returns the same physical frames that the next mapping
/// consumes; keeping their occupied hash slots avoids reinsertion work without
/// letting reusable empty metadata grow with total machine RAM.
const RETAINED_EMPTY_KEYS_PER_SHARD: usize = 64;
const RMAP_INITIAL_CAPACITY: usize = 16;

#[repr(align(64))]
struct RmapShard {
    map: IrqSafeSpinLock<Option<RmapTable>>,
}

enum Owners {
    Empty,
    One(Owner),
    Many(TcbVec<Owner>),
}

/// Per-frame owners plus capacity promised to an in-flight failure-atomic
/// publisher. The overwhelmingly common unique owner stays inline; ordinary
/// map paths must leave `reserved` vector slots unused after promotion.
struct OwnerList {
    owners: Owners,
    reserved: u32,
    /// The frame counts as [`NodeItem::ShmemMapped`].
    counted: bool,
    /// The page counts as taken from reclaim because it is locked.
    culled: bool,
}

impl OwnerList {
    const fn new(owner: Owner) -> Self {
        Self {
            owners: Owners::One(owner),
            reserved: 0,
            counted: false,
            culled: false,
        }
    }

    /// Who maps the frame `key` has changed: bring the count of mapped pages up to date.
    fn count_mapped(&mut self, key: u64) {
        let phys = PhysAddr::new(key);
        let counts = self.len() != 0 && (self.counted || counts_when_mapped(phys));
        if counts != self.counted {
            self.counted = counts;
            let change = if counts { 1 } else { -1 };
            mod_node_of(phys, NodeItem::ShmemMapped, change);
            crate::memcg::count_file_use(phys, crate::memcg::FileUse::Mapped, change);
        }
    }

    fn len(&self) -> usize {
        match &self.owners {
            Owners::Empty => 0,
            Owners::One(_) => 1,
            Owners::Many(owners) => owners.len(),
        }
    }

    fn contains(&self, owner: Owner) -> bool {
        match &self.owners {
            Owners::Empty => false,
            Owners::One(existing) => *existing == owner,
            Owners::Many(owners) => owners.contains(&owner),
        }
    }

    fn add(&mut self, owner: Owner) {
        if self.contains(owner) {
            return;
        }
        let promised = self.reserved as usize;
        match &mut self.owners {
            Owners::Empty if promised == 0 => self.owners = Owners::One(owner),
            Owners::Empty => {
                // A normal publisher raced a promised first owner. Preserve
                // the reservation by promoting with capacity for both; normal
                // `add` is explicitly allowed to allocate.
                let mut owners = TcbVec::new();
                owners.reserve(promised + 1);
                owners.push(owner);
                self.owners = Owners::Many(owners);
            }
            Owners::One(existing) => {
                let first = *existing;
                let mut owners = TcbVec::new();
                owners.reserve(promised + 2);
                // Capacity promised to a failure-atomic alias is not available
                // to this ordinary add.
                owners.push(first);
                owners.push(owner);
                self.owners = Owners::Many(owners);
            }
            Owners::Many(owners) => {
                owners.reserve(promised + 1);
                owners.push(owner);
            }
        }
    }

    fn try_reserve(&mut self, additional: usize) -> Result<(), ()> {
        let promised = self.promise(additional)?;
        match &mut self.owners {
            Owners::Empty => return Err(()),
            Owners::One(owner) => {
                let first = *owner;
                let mut owners = TcbVec::new();
                owners.reserve(promised as usize + 1);
                owners.push(first);
                self.owners = Owners::Many(owners);
            }
            Owners::Many(owners) => {
                owners.reserve(promised as usize);
            }
        }
        self.reserved = promised;
        Ok(())
    }

    /// How many slots are promised with `additional` more.
    fn promise(&self, additional: usize) -> Result<u32, ()> {
        let additional = u32::try_from(additional).map_err(|_| ())?;
        self.reserved.checked_add(additional).ok_or(())
    }

    fn add_reserved(&mut self, owner: Owner) {
        assert!(
            !self.contains(owner),
            "reserved rmap owner already existed before commit"
        );
        match &mut self.owners {
            // A fresh frame's first owner needs no separate allocation. The
            // table row itself is the fallible reservation; commit it into the
            // inline representation used by ordinary unique mappings.
            Owners::Empty => {
                assert!(
                    self.reserved == 1,
                    "inline rmap reservation has an invalid owner count"
                );
                self.reserved = 0;
                self.owners = Owners::One(owner);
            }
            Owners::Many(owners) => {
                assert!(
                    self.reserved != 0 && owners.len() < owners.capacity(),
                    "reserved rmap owner capacity was consumed before commit"
                );
                self.reserved -= 1;
                owners.push(owner);
            }
            Owners::One(_) => panic!("reserved rmap owner list lost its prepared storage"),
        }
    }

    /// `__mlock_folio` and `__munlock_folio`: the first mapping of the frame `key` that is
    /// locked came, or the last one went, if that is not as `before`.
    fn count_lock(&mut self, key: u64, before: bool) {
        let locked = self.is_locked();
        if locked != before {
            count_event(
                if locked {
                    VmEvent::UnevictablePgmlocked
                } else {
                    VmEvent::UnevictablePgmunlocked
                },
                1,
            );
        }
        self.count_evictable(key);
    }

    /// The part of it that says whether reclaim may take the page. It leaves one of shared
    /// memory without swap alone, locked or not, so that does not cease to be evictable, or
    /// become it. While a page moves to another frame, what that holds is not known, and it
    /// waits.
    fn count_evictable(&mut self, key: u64) {
        let could_go = || match kind_of(PhysAddr::new(key)) {
            Some(PageKind::Anon | PageKind::File) => true,
            Some(PageKind::Shmem) => !shmem_stays(PhysAddr::new(key)),
            None => false,
        };
        let culled = self.is_locked() && (self.culled || could_go());
        if culled != self.culled {
            self.culled = culled;
            crate::lru::set_unevictable(PhysAddr::new(key), culled);
            count_event(
                if culled {
                    VmEvent::UnevictablePgculled
                } else {
                    VmEvent::UnevictablePgrescued
                },
                1,
            );
        }
    }

    /// `PG_mlocked`: one of the mappings is locked.
    fn is_locked(&self) -> bool {
        match &self.owners {
            Owners::Empty => false,
            Owners::One(owner) => owner.is_locked(),
            Owners::Many(owners) => owners.iter().any(Owner::is_locked),
        }
    }

    /// Whether `owner` of the frame `key` is locked, from now on.
    fn set_locked(&mut self, key: u64, owner: Owner, locked: bool) {
        let before = self.is_locked();
        let found = match &mut self.owners {
            Owners::Empty => None,
            Owners::One(existing) => Some(existing).filter(|existing| **existing == owner),
            Owners::Many(owners) => owners.iter_mut().find(|existing| **existing == owner),
        };
        if let Some(existing) = found {
            *existing = existing.with_lock(locked);
        }
        self.count_lock(key, before);
    }

    /// Drop `owner` of the frame `key`.
    fn remove(&mut self, key: u64, owner: Owner) {
        let before = self.is_locked();
        match &mut self.owners {
            Owners::Empty => {}
            Owners::One(existing) => {
                if *existing == owner {
                    self.owners = Owners::Empty;
                }
            }
            Owners::Many(owners) => owners.retain(|existing| *existing != owner),
        }
        if before {
            self.count_lock(key, before);
        }
    }

    /// A locked mapping stays locked where it moves.
    fn move_owner(&mut self, old: Owner, new: Owner) -> bool {
        match &mut self.owners {
            Owners::Empty => false,
            Owners::One(existing) => {
                if *existing != old {
                    return false;
                }
                *existing = new.with_lock(existing.is_locked());
                true
            }
            Owners::Many(owners) => {
                let Some(old_index) = owners.iter().position(|owner| *owner == old) else {
                    return false;
                };
                if old != new && owners.contains(&new) {
                    let locked = owners.swap_remove(old_index).is_locked();
                    for owner in owners.iter_mut().filter(|owner| **owner == new) {
                        *owner = owner.with_lock(locked || owner.is_locked());
                    }
                } else {
                    owners[old_index] = new.with_lock(owners[old_index].is_locked());
                }
                true
            }
        }
    }

    fn snapshot(&self) -> Vec<Owner> {
        match &self.owners {
            Owners::Empty => Vec::new(),
            Owners::One(owner) => Vec::from([owner.plain()]),
            Owners::Many(owners) => owners.iter().copied().map(Owner::plain).collect(),
        }
    }
}

enum RmapSlot {
    Vacant,
    Tombstone,
    Occupied { key: u64, owners: OwnerList },
}

/// Open-addressed physical-frame index. Reverse-map operations are on fault,
/// unmap, COW, and migration hot paths; a B-tree made the common unique-owner
/// lookup logarithmic and allocated one node per newly-seen frame. This table
/// grows in amortized chunks and keeps lookup O(1) on average.
struct RmapTable {
    slots: TcbVec<RmapSlot>,
    len: usize,
    tombstones: usize,
    retained_empty: usize,
}

impl RmapTable {
    fn new() -> Self {
        Self {
            slots: TcbVec::new(),
            len: 0,
            tombstones: 0,
            retained_empty: 0,
        }
    }

    #[inline]
    fn hash(key: u64) -> usize {
        // SplitMix64 finalizer over the page number. The shard already used
        // its low six bits, so mixing is important for sequential frames.
        let mut value = key >> 12;
        value ^= value >> 30;
        value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value ^= value >> 27;
        value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
        (value ^ (value >> 31)) as usize
    }

    fn find(&self, key: u64) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let mut index = Self::hash(key) & mask;
        for _ in 0..self.slots.len() {
            match &self.slots[index] {
                RmapSlot::Vacant => return None,
                RmapSlot::Occupied { key: existing, .. } if *existing == key => {
                    return Some(index);
                }
                RmapSlot::Tombstone | RmapSlot::Occupied { .. } => {}
            }
            index = (index + 1) & mask;
        }
        None
    }

    fn insertion_slot(&self, key: u64) -> usize {
        let mask = self.slots.len() - 1;
        let mut index = Self::hash(key) & mask;
        let mut first_tombstone = None;
        for _ in 0..self.slots.len() {
            match &self.slots[index] {
                RmapSlot::Vacant => return first_tombstone.unwrap_or(index),
                RmapSlot::Tombstone => {
                    first_tombstone.get_or_insert(index);
                }
                RmapSlot::Occupied { key: existing, .. } => {
                    assert_ne!(*existing, key, "duplicate rmap table insertion");
                }
            }
            index = (index + 1) & mask;
        }
        first_tombstone.expect("rmap table has no insertion slot")
    }

    fn replace_slots(&mut self, slots: TcbVec<RmapSlot>) -> TcbVec<RmapSlot> {
        debug_assert!(slots.len().is_power_of_two());
        let mut old = core::mem::replace(&mut self.slots, slots);
        self.len = 0;
        self.tombstones = 0;
        for slot in &mut old {
            if let RmapSlot::Occupied { key, owners } = core::mem::replace(slot, RmapSlot::Vacant) {
                self.insert_rehashed(key, owners);
            }
        }
        old
    }

    fn rehash(&mut self, capacity: usize) {
        debug_assert!(capacity.is_power_of_two());
        let mut slots = TcbVec::new();
        slots.reserve(capacity);
        for _ in 0..capacity {
            slots.push(RmapSlot::Vacant);
        }
        drop(self.replace_slots(slots));
    }

    fn try_empty_slots(capacity: usize) -> Option<TcbVec<RmapSlot>> {
        debug_assert!(capacity.is_power_of_two());
        let mut slots = TcbVec::new();
        slots.try_reserve_exact(capacity).ok()?;
        for _ in 0..capacity {
            slots.push(RmapSlot::Vacant);
        }
        Some(slots)
    }

    fn insert_rehashed(&mut self, key: u64, owners: OwnerList) {
        let index = self.insertion_slot(key);
        self.slots[index] = RmapSlot::Occupied { key, owners };
        self.len += 1;
    }

    fn prepare_insert(&mut self) {
        if self.slots.is_empty() {
            self.rehash(RMAP_INITIAL_CAPACITY);
            return;
        }
        // Keep at least 25% truly-vacant slots so a missing-key probe stays
        // bounded. Rebuild in place when tombstones, rather than live keys,
        // are what crossed the threshold.
        let occupied_after_insert = self.len + self.tombstones + 1;
        let load_ceiling = self.slots.len() - self.slots.len() / 4;
        if occupied_after_insert >= load_ceiling {
            let capacity = if self.len + 1 < self.slots.len() / 2 {
                self.slots.len()
            } else {
                self.slots
                    .len()
                    .checked_mul(2)
                    .expect("rmap table capacity overflow")
            };
            self.rehash(capacity);
        }
    }

    /// Fallible [`Self::prepare_insert`]: grow or rebuild before an insert
    /// whose caller must not later enter the allocator.
    fn try_prepare_insert(&mut self) -> Result<(), ()> {
        let capacity = if self.slots.is_empty() {
            RMAP_INITIAL_CAPACITY
        } else {
            let occupied_after_insert = self.len + self.tombstones + 1;
            let load_ceiling = self.slots.len() - self.slots.len() / 4;
            if occupied_after_insert < load_ceiling {
                return Ok(());
            }
            if self.len + 1 < self.slots.len() / 2 {
                self.slots.len()
            } else {
                self.slots.len().checked_mul(2).ok_or(())?
            }
        };
        let slots = Self::try_empty_slots(capacity).ok_or(())?;
        drop(self.replace_slots(slots));
        Ok(())
    }

    /// Insert after a successful [`Self::try_prepare_insert`]; never grows.
    fn insert_prepared(&mut self, key: u64, owners: OwnerList) {
        let index = self.insertion_slot(key);
        if matches!(self.slots[index], RmapSlot::Tombstone) {
            self.tombstones -= 1;
        }
        self.slots[index] = RmapSlot::Occupied { key, owners };
        self.len += 1;
    }

    fn minimum_capacity(len: usize) -> usize {
        let mut capacity = RMAP_INITIAL_CAPACITY;
        while len.saturating_add(1) >= capacity - capacity / 4 {
            capacity = capacity
                .checked_mul(2)
                .expect("rmap table capacity overflow");
        }
        capacity
    }

    fn shrink_target(&self) -> Option<usize> {
        let capacity = self.slots.len();
        if capacity <= RMAP_INITIAL_CAPACITY {
            return None;
        }
        let all_empty = self.len == self.retained_empty;
        if !all_empty && self.len > capacity / 8 {
            return None;
        }
        let target = Self::minimum_capacity(self.len);
        (target < capacity).then_some(target)
    }

    fn get(&self, key: u64) -> Option<&OwnerList> {
        let index = self.find(key)?;
        match &self.slots[index] {
            RmapSlot::Occupied { owners, .. } => Some(owners),
            _ => unreachable!(),
        }
    }

    fn get_mut(&mut self, key: u64) -> Option<&mut OwnerList> {
        let index = self.find(key)?;
        match &mut self.slots[index] {
            RmapSlot::Occupied { owners, .. } => Some(owners),
            _ => unreachable!(),
        }
    }

    fn insert(&mut self, key: u64, owners: OwnerList) {
        self.prepare_insert();
        self.insert_prepared(key, owners);
    }

    fn remove(&mut self, key: u64) {
        let Some(index) = self.find(key) else {
            return;
        };
        self.slots[index] = RmapSlot::Tombstone;
        self.len -= 1;
        self.tombstones += 1;
    }

    /// Take all owners of the frame `key`, `None` if there are none, and leave what the end of
    /// the last one leaves. `Err` while somebody has slots reserved there: nothing changes.
    fn take_owners(&mut self, key: u64) -> Result<Option<Owners>, ()> {
        let Some(list) = self.get_mut(key) else {
            return Ok(None);
        };
        if list.reserved != 0 {
            return Err(());
        }
        if list.len() == 0 {
            return Ok(None);
        }
        let locked = list.is_locked();
        let owners = core::mem::replace(&mut list.owners, Owners::Empty);
        if locked {
            list.count_lock(key, locked);
        }
        list.count_mapped(key);
        if self.retained_empty < RETAINED_EMPTY_KEYS_PER_SHARD {
            self.retained_empty += 1;
        } else {
            self.remove(key);
        }
        Ok(Some(owners))
    }
}

impl RmapShard {
    const fn new() -> Self {
        Self {
            map: IrqSafeSpinLock::new(None),
        }
    }
}

static RMAP: [RmapShard; RMAP_SHARDS] = [const { RmapShard::new() }; RMAP_SHARDS];

#[inline]
fn shard(frame_key: u64) -> usize {
    // Frames are page-aligned; the low 12 bits are always zero.
    ((frame_key >> 12) as usize) & (RMAP_SHARDS - 1)
}

/// Record that `(root, va)` maps `phys`. Idempotent — a duplicate mapping for
/// the same frame is not added twice. No-op for the null frame. The first owner
/// stays inline, but map insertion or later alias growth may allocate, so this
/// must run on a normal map path, never the allocation-failure path.
pub fn add(phys: PhysAddr, root: PhysAddr, va: VirtAddr) {
    let key = phys.raw();
    if key == 0 {
        return;
    }
    let owner = Owner { root, va };
    let mut g = RMAP[shard(key)].map.lock();
    let map = g.get_or_insert_with(RmapTable::new);
    add_owner_in_map(map, key, owner);
}

/// Record one owner in an already-locked shard table. The single-frame and
/// batched adds share this body so a batch keeps the single frame's exact
/// semantics, including reuse-shell accounting.
fn add_owner_in_map(map: &mut RmapTable, key: u64, owner: Owner) {
    if let Some(list) = map.get_mut(key) {
        // Only an unreserved empty row is a counted reuse shell; a prepared
        // empty row belongs to its in-flight publisher instead.
        let was_shell = list.len() == 0 && list.reserved == 0;
        list.add(owner);
        list.count_mapped(key);
        if was_shell {
            debug_assert!(map.retained_empty != 0);
            map.retained_empty -= 1;
        }
    } else {
        let mut list = OwnerList::new(owner);
        list.count_mapped(key);
        map.insert(key, list);
    }
}

/// Batched counterpart to [`add`]: record many `(phys, root, va)` owners
/// with one shard-lock acquisition per touched shard instead of one per
/// entry.
///
/// Fork materialization (`materialize_window`) installs a whole window of
/// leaves with one batched page-table walk and then recorded one rmap owner
/// per leaf. The batch keeps `add`'s exact per-entry semantics — idempotent
/// per owner, no-op for the null frame — with the lock held once per shard.
pub fn add_multi(entries: &[(PhysAddr, PhysAddr, VirtAddr)]) {
    for (shard_index, _shard) in RMAP.iter().enumerate().take(RMAP_SHARDS) {
        // One scan per shard, no allocation: a shard with no entry in
        // this batch is skipped without touching its lock.
        if !entries
            .iter()
            .any(|(phys, _, _)| phys.raw() != 0 && shard(phys.raw()) == shard_index)
        {
            continue;
        }
        let mut g = RMAP[shard_index].map.lock();
        let map = g.get_or_insert_with(RmapTable::new);
        for &(phys, root, va) in entries {
            let key = phys.raw();
            if key == 0 || shard(key) != shard_index {
                continue;
            }
            add_owner_in_map(map, key, Owner { root, va });
        }
    }
}

/// Fallibly reserve `additional` owner slots for an already-tracked frame.
///
/// Shared-alias publication uses this before touching a destination PTE. Its
/// source PTE proves the frame already has a map entry, so only the per-frame
/// owner Vec can need capacity. The reservation is explicit in the frame's
/// owner list: concurrent ordinary additions allocate beyond promised slots,
/// and removal cannot retire the entry until commit or rollback consumes them.
pub(crate) fn try_reserve_owner_slots(phys: PhysAddr, additional: usize) -> Result<(), ()> {
    if phys.raw() == 0 || additional == 0 {
        return Ok(());
    }
    let key = phys.raw();
    let mut g = RMAP[shard(key)].map.lock();
    let list = g.as_mut().and_then(|map| map.get_mut(key)).ok_or(())?;
    list.try_reserve(additional)
}

/// Fallibly prepare `additional` owner slots for any frame, including one with
/// no row yet or only a retained empty shell.
///
/// Relocation into a fresh destination uses this before revoking a source
/// leaf: neither the table nor the owner `Vec` may grow afterwards. A
/// prepared empty row is not a reuse shell (it is excluded from
/// `retained_empty`) and survives ordinary removal until the matching
/// [`add_reserved`] or [`release_reserved_owner_slots`].
pub(crate) fn try_prepare_owner_slots(phys: PhysAddr, additional: usize) -> Result<(), ()> {
    let key = phys.raw();
    if key == 0 || additional == 0 {
        return Ok(());
    }
    let mut g = RMAP[shard(key)].map.lock();
    let map = g.get_or_insert_with(RmapTable::new);
    prepare_owner_slots_in_map(map, key, additional)
}

/// Prepare `additional` owner slots for one frame in an already-locked
/// shard table. The single-frame and batched preparations share this body
/// so a batch keeps the single frame's exact semantics.
fn prepare_owner_slots_in_map(map: &mut RmapTable, key: u64, additional: usize) -> Result<(), ()> {
    if let Some(list) = map.get_mut(key) {
        if list.len() != 0 {
            return list.try_reserve(additional);
        }
        let was_shell = list.reserved == 0;
        let promised = list.promise(additional)?;
        if additional == 1 && was_shell {
            // The first owner is stored inline. Mark the existing hash row as
            // promised without allocating a one-element Vec merely to reserve
            // an operation that cannot grow `Owners::One`.
            list.reserved = 1;
            debug_assert!(map.retained_empty != 0);
            map.retained_empty -= 1;
            return Ok(());
        }
        let mut owners = match core::mem::replace(&mut list.owners, Owners::Empty) {
            Owners::Many(owners) => owners,
            _ => TcbVec::new(),
        };
        if owners.try_reserve_exact(promised as usize).is_err() {
            list.owners = Owners::Many(owners);
            return Err(());
        }
        list.owners = Owners::Many(owners);
        list.reserved = promised;
        if was_shell {
            debug_assert!(map.retained_empty != 0);
            map.retained_empty -= 1;
        }
        return Ok(());
    }
    if additional == 1 {
        // Reserve the hash-table insertion fallibly, but keep the promised
        // first owner inline. `add_reserved` turns this Empty row into One
        // without touching the allocator after the PTE is published.
        map.try_prepare_insert()?;
        map.insert_prepared(
            key,
            OwnerList {
                owners: Owners::Empty,
                reserved: 1,
                counted: false,
                culled: false,
            },
        );
        return Ok(());
    }
    let reserved = u32::try_from(additional).map_err(|_| ())?;
    let mut owners = TcbVec::new();
    owners.try_reserve_exact(additional).map_err(|_| ())?;
    map.try_prepare_insert()?;
    map.insert_prepared(
        key,
        OwnerList {
            owners: Owners::Many(owners),
            reserved,
            counted: false,
            culled: false,
        },
    );
    Ok(())
}

/// Batched counterpart to [`try_prepare_owner_slots`]: prepare one owner
/// slot for every frame in `phys` with one shard-lock acquisition per
/// touched shard instead of one per frame.
///
/// Bulk demand publication (`demand_alloc_range`) fills a whole range
/// before publishing it; per-page preparation re-locked a shard (and
/// re-probed its table) for every page of the range. The batch
/// keeps the single-frame semantics — a fresh frame stays inline, a retained
/// empty shell is uncounted once, an existing alias's owner `Vec` grows by
/// exactly one per entry — and is failure-atomic: if any frame cannot be
/// prepared, every slot this call reserved is released before `Err`
/// returns, so the caller never has to track a partial batch. The null
/// frame is skipped, and a frame listed twice reserves one slot per entry.
pub(crate) fn try_prepare_owner_slots_multi(phys: &[PhysAddr]) -> Result<(), ()> {
    for (shard_index, _shard) in RMAP.iter().enumerate().take(RMAP_SHARDS) {
        // One scan per shard, no allocation: a shard with no entry in
        // this batch is skipped without touching its lock.
        if !phys
            .iter()
            .any(|p| p.raw() != 0 && shard(p.raw()) == shard_index)
        {
            continue;
        }
        let failed_at = {
            let mut g = RMAP[shard_index].map.lock();
            let map = g.get_or_insert_with(RmapTable::new);
            let mut failed_at = None;
            for (index, p) in phys.iter().enumerate() {
                let key = p.raw();
                if key == 0 || shard(key) != shard_index {
                    continue;
                }
                if prepare_owner_slots_in_map(map, key, 1).is_err() {
                    failed_at = Some(index);
                    break;
                }
            }
            failed_at
        };
        if let Some(failed_at) = failed_at {
            release_prepared_owner_slots(phys, shard_index, failed_at);
            return Err(());
        }
    }
    Ok(())
}

/// Release the slots [`try_prepare_owner_slots_multi`] reserved before its
/// failure point: every entry of an earlier shard (all prepared), plus the
/// entries of the failing shard that precede the failing entry in slice
/// order. Runs only on the failure path, so one lock hold per released
/// frame is acceptable. The counts are exact because each successful
/// preparation added exactly one reservation, and a reservation pins its
/// row against retirement by a concurrent removal.
fn release_prepared_owner_slots(phys: &[PhysAddr], failed_shard: usize, failed_at: usize) {
    for (index, p) in phys.iter().enumerate() {
        let key = p.raw();
        if key == 0 {
            continue;
        }
        let entry_shard = shard(key);
        if entry_shard < failed_shard || (entry_shard == failed_shard && index < failed_at) {
            release_reserved_owner_slots(*p, 1);
        }
    }
}

/// Allocation-free counterpart to [`try_reserve_owner_slots`] and
/// [`try_prepare_owner_slots`].
///
/// Panics if the caller did not reserve capacity or if the frame's existing
/// rmap authority disappeared between reservation and commit.
pub(crate) fn add_reserved(phys: PhysAddr, root: PhysAddr, va: VirtAddr) {
    let key = phys.raw();
    if key == 0 {
        return;
    }
    let owner = Owner { root, va };
    let mut g = RMAP[shard(key)].map.lock();
    let list = g
        .as_mut()
        .and_then(|map| map.get_mut(key))
        .expect("reserved rmap frame disappeared before commit");
    list.add_reserved(owner);
    list.count_mapped(key);
}

/// Batched counterpart to [`add_reserved`]: commit many previously reserved
/// owners with one shard-lock acquisition per touched shard instead of one
/// per entry.
///
/// Shared-alias duplication reserves one slot per duplicated leaf and then
/// committed them one by one; the batch keeps `add_reserved`'s exact
/// per-entry semantics — the caller must have reserved one slot per entry,
/// and a duplicate owner in the batch panics exactly as a duplicate single
/// commit would. The null frame is skipped.
pub(crate) fn add_reserved_multi(entries: &[(PhysAddr, PhysAddr, VirtAddr)]) {
    for (shard_index, _shard) in RMAP.iter().enumerate().take(RMAP_SHARDS) {
        // One scan per shard, no allocation: a shard with no entry in
        // this batch is skipped without touching its lock.
        if !entries
            .iter()
            .any(|(phys, _, _)| phys.raw() != 0 && shard(phys.raw()) == shard_index)
        {
            continue;
        }
        let mut g = RMAP[shard_index].map.lock();
        let map = g
            .as_mut()
            .expect("reserved rmap table disappeared before batch commit");
        for &(phys, root, va) in entries {
            let key = phys.raw();
            if key == 0 || shard(key) != shard_index {
                continue;
            }
            let list = map
                .get_mut(key)
                .expect("reserved rmap frame disappeared before batch commit");
            list.add_reserved(Owner { root, va });
            list.count_mapped(key);
        }
    }
}

/// Release owner slots reserved by [`try_reserve_owner_slots`] when the
/// page-table publication rolls back before [`add_reserved`].
pub(crate) fn release_reserved_owner_slots(phys: PhysAddr, count: usize) {
    if phys.raw() == 0 || count == 0 {
        return;
    }
    let key = phys.raw();
    let mut g = RMAP[shard(key)].map.lock();
    let list = g
        .as_mut()
        .and_then(|map| map.get_mut(key))
        .expect("reserved rmap frame disappeared before rollback");
    assert!(
        list.reserved as usize >= count,
        "rmap rollback released more slots than it reserved"
    );
    list.reserved -= count as u32;
    if list.len() == 0 && list.reserved == 0 {
        // The prepared row became an ordinary empty key: count it as a
        // bounded reuse shell, or retire it like a last-owner removal.
        let map = g.as_mut().expect("reserved rmap table disappeared");
        if map.retained_empty < RETAINED_EMPTY_KEYS_PER_SHARD {
            map.retained_empty += 1;
        } else {
            map.remove(key);
        }
    }
}

/// Drop the `(root, va)` mapping of `phys`. The last-owner key is either kept
/// as a bounded reuse shell or changed to a probe-preserving tombstone. No-op
/// for the null frame or an unknown mapping.
pub fn remove(phys: PhysAddr, root: PhysAddr, va: VirtAddr) {
    let key = phys.raw();
    if key == 0 {
        return;
    }
    let shard_index = shard(key);
    let shrink_target = remove_owner(key, Owner { root, va });

    // Allocate with the IRQ-safe shard lock released. If allocation fails,
    // leave the valid high-water table alone; a later removal can retry.
    let Some(target) = shrink_target else {
        return;
    };
    let Some(slots) = RmapTable::try_empty_slots(target) else {
        return;
    };

    let mut slots = Some(slots);
    let old = {
        let mut g = RMAP[shard_index].map.lock();
        g.as_mut().and_then(|map| {
            // A racing add may have made the prepared table too small, while a
            // racing removal may already have contracted past this target.
            let current_target = map.shrink_target()?;
            if current_target <= target && map.slots.len() > target {
                Some(map.replace_slots(slots.take().expect("prepared rmap slots missing")))
            } else {
                None
            }
        })
    };
    // Deallocation may re-enter the heap, so release it outside the IRQ-safe
    // shard lock just like the allocation above.
    drop(slots);
    drop(old);
}

/// Retire one owner without the opportunistic table shrink, so it never
/// allocates. Shared-alias relocation calls this while every affected region
/// table is locked; a later ordinary [`remove`] may contract the table.
pub(crate) fn remove_without_shrink(phys: PhysAddr, root: PhysAddr, va: VirtAddr) {
    let key = phys.raw();
    if key != 0 {
        let _ = remove_owner(key, Owner { root, va });
    }
}

/// Batched counterpart to [`remove`]: retire many `(phys, root, va)`
/// owners with one shard-lock acquisition per touched shard instead of
/// one per entry.
///
/// Address-space teardown (`exit_mmap`-style) retires every present
/// leaf's owner; per-leaf `remove` paid a lock acquisition plus a hash
/// probe per page. The batch keeps `remove`'s exact per-entry semantics
/// — a last-owner key becomes a bounded reuse shell or a tombstone, and
/// the table shrink still allocates outside the shard lock — but the
/// shrink target is computed once per shard, after all of that shard's
/// removals, instead of once per leaf.
pub(crate) fn remove_batch(entries: &[(PhysAddr, PhysAddr, VirtAddr)]) {
    for (shard_index, _shard) in RMAP.iter().enumerate().take(RMAP_SHARDS) {
        // One scan per shard, no allocation: a shard with no entry in
        // this batch is skipped without touching its lock.
        if !entries
            .iter()
            .any(|(phys, _, _)| phys.raw() != 0 && shard(phys.raw()) == shard_index)
        {
            continue;
        }
        let shrink_target = {
            let mut g = RMAP[shard_index].map.lock();
            let Some(map) = g.as_mut() else {
                continue;
            };
            let mut became_empty = false;
            for &(phys, root, va) in entries {
                let key = phys.raw();
                if key == 0 || shard(key) != shard_index {
                    continue;
                }
                if let Some(list) = map.get_mut(key) {
                    let was_nonempty = list.len() != 0;
                    list.remove(key, Owner { root, va });
                    list.count_mapped(key);
                    if was_nonempty && list.len() == 0 && list.reserved == 0 {
                        became_empty = true;
                        if map.retained_empty < RETAINED_EMPTY_KEYS_PER_SHARD {
                            map.retained_empty += 1;
                        } else {
                            map.remove(key);
                        }
                    }
                }
            }
            if became_empty {
                map.shrink_target()
            } else {
                None
            }
        };
        // Allocate with the IRQ-safe shard lock released, exactly as
        // `remove` does; if allocation fails, leave the valid
        // high-water table alone — a later removal can retry.
        let Some(target) = shrink_target else {
            continue;
        };
        let Some(slots) = RmapTable::try_empty_slots(target) else {
            continue;
        };
        let mut slots = Some(slots);
        let old = {
            let mut g = RMAP[shard_index].map.lock();
            g.as_mut().and_then(|map| {
                // A racing add may have made the prepared table too small,
                // while a racing removal may already have contracted past
                // this target.
                let current_target = map.shrink_target()?;
                if current_target <= target && map.slots.len() > target {
                    Some(map.replace_slots(slots.take().expect("prepared rmap slots missing")))
                } else {
                    None
                }
            })
        };
        // Deallocation may re-enter the heap, so release it outside the
        // IRQ-safe shard lock just like the allocation above.
        drop(slots);
        drop(old);
    }
}

/// Remove `owner` under the shard lock, returning the contraction target the
/// removal made available.
fn remove_owner(key: u64, owner: Owner) -> Option<usize> {
    let mut g = RMAP[shard(key)].map.lock();
    g.as_mut().and_then(|map| {
        let became_empty = if let Some(list) = map.get_mut(key) {
            let was_nonempty = list.len() != 0;
            list.remove(key, owner);
            list.count_mapped(key);
            was_nonempty && list.len() == 0 && list.reserved == 0
        } else {
            false
        };
        if became_empty {
            if map.retained_empty < RETAINED_EMPTY_KEYS_PER_SHARD {
                map.retained_empty += 1;
            } else {
                map.remove(key);
            }
            map.shrink_target()
        } else {
            None
        }
    })
}

/// Allocation-free exact-owner membership check.
pub fn contains_owner(phys: PhysAddr, root: PhysAddr, va: VirtAddr) -> bool {
    let key = phys.raw();
    if key == 0 {
        return false;
    }
    let owner = Owner { root, va };
    RMAP[shard(key)]
        .map
        .lock()
        .as_ref()
        .and_then(|map| map.get(key))
        .is_some_and(|list| list.contains(owner))
}

/// Change one recorded virtual coordinate without allocating.
///
/// Address-space relocation uses this while holding its topology lock, after
/// the destination leaf is installed and the source leaf is retired. Keeping
/// the existing owner slot avoids entering the allocator (and therefore
/// reclaim) while VMA/page ownership is mid-transaction.
pub fn move_owner(phys: PhysAddr, root: PhysAddr, old_va: VirtAddr, new_va: VirtAddr) -> bool {
    let key = phys.raw();
    if key == 0 {
        return false;
    }
    let old = Owner { root, va: old_va };
    let new = Owner { root, va: new_va };
    let mut g = RMAP[shard(key)].map.lock();
    let Some(list) = g.as_mut().and_then(|map| map.get_mut(key)) else {
        return false;
    };
    list.move_owner(old, new)
}

/// The page in the frame `old` lies in `new` from now on, for every mapping of it
/// (`folio_remove_rmap_pte` and `folio_add_anon_rmap_pte` of each). A locked one stays locked.
/// `false`, and nothing changes, if somebody is about to add a mapping of `old`.
///
/// Nobody maps `new` yet, and it has the one slot that [`try_prepare_owner_slots`] prepares,
/// which this uses up, or leaves if it fails. Nothing is allocated, however many there are. The
/// caller keeps the mappings of `old` from changing.
pub(crate) fn move_all(old: PhysAddr, new: PhysAddr) -> bool {
    let taken = {
        let mut g = RMAP[shard(old.raw())].map.lock();
        g.as_mut()
            .map_or(Ok(None), |map| map.take_owners(old.raw()))
    };
    let owners = match taken {
        Ok(Some(owners)) => owners,
        Ok(None) => {
            release_reserved_owner_slots(new, 1);
            return true;
        }
        Err(()) => return false,
    };
    let key = new.raw();
    let spare = {
        let mut g = RMAP[shard(key)].map.lock();
        let list = g
            .as_mut()
            .and_then(|map| map.get_mut(key))
            .expect("the slot prepared for a page that moves disappeared");
        assert!(
            list.len() == 0 && list.reserved == 1,
            "somebody maps the frame that a page moves to"
        );
        list.reserved = 0;
        let spare = core::mem::replace(&mut list.owners, owners);
        if list.is_locked() {
            list.count_lock(key, false);
        }
        list.count_mapped(key);
        spare
    };
    // An empty list may have memory. That goes back without the lock.
    drop(spare);
    true
}

/// `mlock_vma_folio` and `munlock_vma_folio`: whether the mapping of `phys` at `va` under
/// `root` is locked in memory. Nothing if there is no such mapping. Its end unlocks it
/// too. Allocation-free.
pub(crate) fn set_locked(phys: PhysAddr, root: PhysAddr, va: VirtAddr, locked: bool) {
    let key = phys.raw();
    if key == 0 {
        return;
    }
    let mut g = RMAP[shard(key)].map.lock();
    if let Some(list) = g.as_mut().and_then(|map| map.get_mut(key)) {
        list.set_locked(key, Owner { root, va }, locked);
    }
}

/// What `phys` holds is known only now, as after a move of the page to another frame:
/// count it as mapped if it is and if that kind of page does, and as taken from reclaim if
/// it is locked.
pub(crate) fn count_mapped(phys: PhysAddr) {
    let key = phys.raw();
    let mut g = RMAP[shard(key)].map.lock();
    if let Some(list) = g.as_mut().and_then(|map| map.get_mut(key)) {
        list.count_mapped(key);
        list.count_evictable(key);
    }
}

/// Number of distinct mappings recorded for `phys` (`0` if untracked). Fewer than
/// `cow::count(phys)` if a fork child has the page and has not touched it: whoever needs
/// everybody asks [`crate::address_space::fork_family`] too.
pub fn owner_count(phys: PhysAddr) -> usize {
    let key = phys.raw();
    if key == 0 {
        return 0;
    }
    RMAP[shard(key)]
        .map
        .lock()
        .as_ref()
        .and_then(|m| m.get(key))
        .map_or(0, OwnerList::len)
}

/// The single recorded owner of `phys`, or `None` when it has zero or several.
///
/// Allocation-free (unlike [`for_each_owner`], which snapshots into a `Vec`):
/// single-owner migration runs inside direct compaction, i.e. on the failure
/// path of an allocation, where entering the heap could recurse into the
/// allocator that just failed.
pub fn sole_owner(phys: PhysAddr) -> Option<Owner> {
    let key = phys.raw();
    if key == 0 {
        return None;
    }
    let guard = RMAP[shard(key)].map.lock();
    match guard.as_ref().and_then(|m| m.get(key)).map(|l| &l.owners) {
        Some(Owners::One(owner)) => Some(owner.plain()),
        Some(Owners::Many(owners)) if owners.len() == 1 => Some(owners[0].plain()),
        _ => None,
    }
}

/// Visit every recorded owner of `phys`. Snapshots the owner list under the
/// shard lock, then invokes `f` with the lock RELEASED, so the callback may take
/// page-table locks (e.g. to rewrite a PTE during migration) without a
/// lock-order hazard against the shard lock.
pub fn for_each_owner(phys: PhysAddr, mut f: impl FnMut(Owner)) {
    let key = phys.raw();
    if key == 0 {
        return;
    }
    let owners: Vec<Owner> = RMAP[shard(key)]
        .map
        .lock()
        .as_ref()
        .and_then(|m| m.get(key))
        .map(OwnerList::snapshot)
        .unwrap_or_default();
    for o in owners {
        f(o);
    }
}

/// Append what `make` makes of every recorded owner of `phys` to `list`, in the memory that it
/// has or gets. `false` if it gets too little.
pub(crate) fn owners_into<T, A: Allocator>(
    phys: PhysAddr,
    list: &mut Vec<T, A>,
    make: impl Fn(Owner) -> T,
) -> bool {
    let key = phys.raw();
    loop {
        // Not under the lock: memory may come from the heap.
        if list.try_reserve_exact(owner_count(phys)).is_err() {
            return false;
        }
        let g = RMAP[shard(key)].map.lock();
        let Some(found) = g.as_ref().and_then(|map| map.get(key)) else {
            return true;
        };
        if found.len() > list.capacity() - list.len() {
            continue;
        }
        match &found.owners {
            Owners::Empty => {}
            Owners::One(owner) => list.push(make(owner.plain())),
            Owners::Many(owners) => list.extend(owners.iter().map(|owner| make(owner.plain()))),
        }
        return true;
    }
}

/// Visit every physical frame currently tracked (i.e. mapped by at least one
/// owner), invoking `f` with every shard lock RELEASED so the callback may
/// migrate frames / take page-table locks. Used by the compaction driver to find
/// movable (user-mapped) frames. See [`try_for_each_tracked_frame`].
pub fn for_each_tracked_frame(mut f: impl FnMut(PhysAddr)) {
    try_for_each_tracked_frame(|phys| {
        f(phys);
        core::ops::ControlFlow::Continue(())
    });
}

/// Keys copied out of a shard per lock hold by [`try_for_each_tracked_frame`].
const TRACKED_SCAN_CHUNK: usize = 128;

/// Like [`for_each_tracked_frame`], but `f` may stop the walk early by
/// returning `ControlFlow::Break`.
///
/// ALLOCATION-FREE. Direct compaction calls this from the failure path of a
/// higher-order allocation, with IRQs masked under the node cache drain, so
/// it must not enter the heap: the previous implementation collected each
/// whole shard's keys into a `Vec` (tens of KiB on a loaded desktop), and when
/// that `Vec` could not grow the kernel panicked in `handle_alloc_error`
/// instead of the original allocation failing cleanly. Keys are instead
/// copied in bounded stack chunks, resuming at a slot cursor after each lock
/// drop. A concurrent table resize between chunks can make the walk skip or
/// repeat a key; callers treat the walk as a candidate hint and re-validate
/// every frame (compaction re-checks ownership under the region lock).
pub fn try_for_each_tracked_frame(mut f: impl FnMut(PhysAddr) -> core::ops::ControlFlow<()>) {
    for shard in RMAP.iter() {
        let mut cursor = 0usize;
        loop {
            let mut keys = [0u64; TRACKED_SCAN_CHUNK];
            let mut n = 0usize;
            let exhausted = {
                let guard = shard.map.lock();
                let Some(table) = guard.as_ref() else {
                    break;
                };
                while cursor < table.slots.len() && n < TRACKED_SCAN_CHUNK {
                    if let RmapSlot::Occupied { key, owners } = &table.slots[cursor] {
                        if owners.len() != 0 {
                            keys[n] = *key;
                            n += 1;
                        }
                    }
                    cursor += 1;
                }
                cursor >= table.slots.len()
            };
            for &key in &keys[..n] {
                if f(PhysAddr::new(key)).is_break() {
                    return;
                }
            }
            if exhausted {
                break;
            }
        }
    }
}

/// Test-only: owner slots currently promised to in-flight publishers.
#[cfg(feature = "kernel-test")]
pub(crate) fn __reserved_for_test(phys: PhysAddr) -> usize {
    RMAP[shard(phys.raw())]
        .map
        .lock()
        .as_ref()
        .and_then(|map| map.get(phys.raw()))
        .map_or(0, |list| list.reserved as usize)
}

/// Test-only: clear all rmap shards so a test's entries never leak into another
/// test or the live kernel.
#[doc(hidden)]
pub fn __reset_for_test() {
    for s in RMAP.iter() {
        *s.map.lock() = None;
    }
}

// ── Tests ────────────────────────────────────────────────────────
// Always compiled (not `#[cfg(test)]`) so they register into the in-kernel
// `narf.tests` section and actually run under `cargo narf test test`.
mod tests {
    use super::{
        __reset_for_test, add, add_multi, add_reserved, add_reserved_multi, for_each_owner,
        for_each_tracked_frame, move_all, move_owner, owner_count, release_reserved_owner_slots,
        remove, remove_batch, remove_without_shrink, shard, try_prepare_owner_slots,
        try_prepare_owner_slots_multi, try_reserve_owner_slots, Owner, OwnerList, Owners,
        RmapTable, RETAINED_EMPTY_KEYS_PER_SHARD, RMAP,
    };
    use crate::{PhysAddr, VirtAddr};
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// All owners of a frame go to another one at once, and nobody else has them. While somebody
    /// is about to add one, none goes.
    fn smoke_rmap_moves_all_owners() -> TestResult {
        __reset_for_test();
        let (old, new) = (PhysAddr::new(0x20_0000), PhysAddr::new(0x20_1000));
        let owner = |index: u64| {
            let root = PhysAddr::new(0x1000 * (index + 1));
            (root, VirtAddr::new(0x4000_0000 + 0x1000 * index))
        };
        let owners = |phys| {
            let mut found = Vec::new();
            for_each_owner(phys, |owner| found.push((owner.root, owner.va)));
            found
        };
        let result = (|| {
            for count in [0, 1, 5] {
                let all: Vec<_> = (0..count).map(owner).collect();
                for &(root, va) in &all {
                    add(old, root, va);
                }
                if try_prepare_owner_slots(new, 1).is_err() {
                    return TestResult::Skip("no memory for an owner");
                }
                if count != 0 {
                    if try_reserve_owner_slots(old, 1).is_err() {
                        return TestResult::Skip("no memory for an owner");
                    }
                    if move_all(old, new) || owners(old) != all || owner_count(new) != 0 {
                        return TestResult::Fail("they went from under a new owner");
                    }
                    release_reserved_owner_slots(old, 1);
                }
                if !move_all(old, new) || owners(new) != all || owner_count(old) != 0 {
                    return TestResult::Fail("not all of them went");
                }
                // Both rows take others now.
                let (root, va) = owner(9);
                for phys in [old, new] {
                    add(phys, root, va);
                    remove(phys, root, va);
                }
                for &(root, va) in &all {
                    remove(new, root, va);
                }
                if owner_count(new) != 0 || owner_count(old) != 0 {
                    return TestResult::Fail("an owner was left");
                }
            }
            TestResult::Pass
        })();
        __reset_for_test();
        result
    }
    kernel_test_in!("memory/rmap", smoke_rmap_moves_all_owners);

    fn smoke_rmap_add_count_remove() -> TestResult {
        __reset_for_test();
        let phys = PhysAddr::new(0x20_0000);
        let (r0, r1) = (PhysAddr::new(0x1000), PhysAddr::new(0x2000));
        let (v0, v1) = (VirtAddr::new(0x4000_0000), VirtAddr::new(0x5000_0000));

        // Two distinct owners of one frame (as a COW-shared page would have).
        add(phys, r0, v0);
        let first_is_inline = RMAP[shard(phys.raw())]
            .map
            .lock()
            .as_ref()
            .and_then(|map| map.get(phys.raw()))
            .is_some_and(|list| matches!(list.owners, Owners::One(owner) if owner == Owner { root: r0, va: v0 }));
        if !first_is_inline {
            __reset_for_test();
            return TestResult::Fail("first rmap owner was not stored inline");
        }
        add(phys, r1, v1);
        // Idempotent: re-adding the same mapping does not double-count.
        add(phys, r0, v0);
        let result = (|| {
            if owner_count(phys) != 2 {
                return TestResult::Fail("expected exactly 2 distinct owners");
            }
            // for_each visits both, with the lock released.
            let mut seen = 0usize;
            let mut saw_r0 = false;
            for_each_owner(phys, |o: Owner| {
                seen += 1;
                if o.root == r0 && o.va == v0 {
                    saw_r0 = true;
                }
            });
            if seen != 2 || !saw_r0 {
                return TestResult::Fail("for_each_owner did not visit both owners");
            }
            // Remove one → 1 left; remove the last → entry gone.
            remove(phys, r0, v0);
            if owner_count(phys) != 1 {
                return TestResult::Fail("remove of one owner should leave 1");
            }
            remove(phys, r1, v1);
            if owner_count(phys) != 0 {
                return TestResult::Fail("removing the last owner should free the entry");
            }
            let mut still_tracked = false;
            for_each_tracked_frame(|candidate| still_tracked |= candidate == phys);
            if still_tracked {
                return TestResult::Fail("retained empty rmap key was reported as an owner");
            }
            // Null frame + unknown mapping are no-ops.
            add(PhysAddr::new(0), r0, v0);
            remove(phys, r0, v0);
            if owner_count(PhysAddr::new(0)) != 0 {
                return TestResult::Fail("null frame must never be tracked");
            }
            TestResult::Pass
        })();
        __reset_for_test();
        result
    }
    kernel_test_in!("memory/rmap", smoke_rmap_add_count_remove);

    fn smoke_rmap_hash_index_grows_through_tombstones() -> TestResult {
        let root = PhysAddr::new(0x1000);
        let mut table = RmapTable::new();
        for page in 1..=192u64 {
            table.insert(
                page << 12,
                OwnerList::new(Owner {
                    root,
                    va: VirtAddr::new(page << 20),
                }),
            );
        }
        for page in (2..=192u64).step_by(2) {
            table.remove(page << 12);
        }
        for page in 193..=320u64 {
            table.insert(
                page << 12,
                OwnerList::new(Owner {
                    root,
                    va: VirtAddr::new(page << 20),
                }),
            );
        }
        let old_survived =
            (1..=192u64).all(|page| table.get(page << 12).is_some() == (page & 1 != 0));
        let new_visible = (193..=320u64).all(|page| table.get(page << 12).is_some());
        if old_survived && new_visible && table.len == 224 {
            TestResult::Pass
        } else {
            TestResult::Fail("rmap hash growth lost a live key across tombstones")
        }
    }
    kernel_test_in!(
        "memory/rmap",
        smoke_rmap_hash_index_grows_through_tombstones
    );

    fn smoke_rmap_retained_empty_keys_are_bounded() -> TestResult {
        __reset_for_test();
        let root = PhysAddr::new(0x1000);
        let va = VirtAddr::new(0x4000_0000);
        const HIGH_WATER_KEYS: usize = 512;
        let count = HIGH_WATER_KEYS.max(RETAINED_EMPTY_KEYS_PER_SHARD + 2);
        // Keep every key in shard 7 and grow its table to the 1024-slot
        // high-water observed after a populated 128 MiB process exited.
        for index in 0..count {
            let pfn = 7 + index as u64 * super::RMAP_SHARDS as u64;
            add(PhysAddr::new(pfn << 12), root, va);
        }
        for index in 0..count {
            let pfn = 7 + index as u64 * super::RMAP_SHARDS as u64;
            remove(PhysAddr::new(pfn << 12), root, va);
        }
        let shard = shard(7 << 12);
        let bounded = RMAP[shard].map.lock().as_ref().is_some_and(|table| {
            table.retained_empty == RETAINED_EMPTY_KEYS_PER_SHARD
                && table.len == RETAINED_EMPTY_KEYS_PER_SHARD
                && table.slots.len() == 128
        });
        let mut reported = false;
        for_each_tracked_frame(|_| reported = true);
        __reset_for_test();
        if bounded && !reported {
            TestResult::Pass
        } else {
            TestResult::Fail("rmap empty-key table did not shrink after teardown")
        }
    }
    kernel_test_in!("memory/rmap", smoke_rmap_retained_empty_keys_are_bounded);

    fn smoke_rmap_move_owner_updates_coordinate() -> TestResult {
        __reset_for_test();
        let phys = PhysAddr::new(0x28_0000);
        let root = PhysAddr::new(0x1000);
        let old = VirtAddr::new(0x4000_0000);
        let new = VirtAddr::new(0x5000_0000);
        add(phys, root, old);
        let moved = move_owner(phys, root, old, new);
        let mut saw_old = false;
        let mut saw_new = false;
        for_each_owner(phys, |owner| {
            saw_old |= owner.root == root && owner.va == old;
            saw_new |= owner.root == root && owner.va == new;
        });
        let result = moved && !saw_old && saw_new && owner_count(phys) == 1;
        __reset_for_test();
        if result {
            TestResult::Pass
        } else {
            TestResult::Fail("move_owner did not replace the old coordinate")
        }
    }
    kernel_test_in!("memory/rmap", smoke_rmap_move_owner_updates_coordinate);

    fn smoke_rmap_reservation_survives_racing_add() -> TestResult {
        __reset_for_test();
        let phys = PhysAddr::new(0x2c_0000);
        let root = PhysAddr::new(0x1000);
        let source = VirtAddr::new(0x4000_0000);
        let racing = VirtAddr::new(0x5000_0000);
        let reserved = VirtAddr::new(0x6000_0000);
        add(phys, root, source);
        if try_reserve_owner_slots(phys, 1).is_err() {
            __reset_for_test();
            return TestResult::Fail("failed to reserve rmap owner slot");
        }
        // A concurrent demand completion must allocate beyond the promised
        // slot rather than consuming it.
        add(phys, root, racing);
        add_reserved(phys, root, reserved);
        let ok = owner_count(phys) == 3;
        __reset_for_test();
        if ok {
            TestResult::Pass
        } else {
            TestResult::Fail("ordinary rmap add consumed reserved alias capacity")
        }
    }
    kernel_test_in!("memory/rmap", smoke_rmap_reservation_survives_racing_add);

    fn retained_empty(phys: PhysAddr) -> usize {
        RMAP[shard(phys.raw())]
            .map
            .lock()
            .as_ref()
            .map_or(0, |table| table.retained_empty)
    }

    /// Relocation destinations may have no row or only a reuse shell. Both
    /// are prepared fallibly, consumed without allocation, and a released
    /// preparation returns to exact shell accounting.
    fn smoke_rmap_prepare_fresh_and_shell_destinations() -> TestResult {
        __reset_for_test();
        let fresh = PhysAddr::new(0x34_0000);
        let shell = PhysAddr::new(0x34_0000 + (64 << 12));
        let inline = PhysAddr::new(0x34_0000 + (128 << 12));
        let root = PhysAddr::new(0x1000);
        let (v0, v1) = (VirtAddr::new(0x4000_0000), VirtAddr::new(0x5000_0000));
        let result = (|| {
            if try_prepare_owner_slots(fresh, 2).is_err() || owner_count(fresh) != 0 {
                return TestResult::Fail("fresh rmap destination was not prepared");
            }
            // A prepared empty row is neither a shell nor removable.
            remove(fresh, root, v0);
            add_reserved(fresh, root, v0);
            add_reserved(fresh, root, v1);
            if owner_count(fresh) != 2 || retained_empty(fresh) != 0 {
                return TestResult::Fail("prepared rmap row lost capacity or miscounted");
            }
            if try_prepare_owner_slots(inline, 1).is_err() {
                return TestResult::Fail("fresh inline rmap destination was not prepared");
            }
            let inline_reserved = RMAP[shard(inline.raw())]
                .map
                .lock()
                .as_ref()
                .and_then(|table| table.get(inline.raw()))
                .is_some_and(|list| matches!(list.owners, Owners::Empty) && list.reserved == 1);
            if !inline_reserved {
                return TestResult::Fail("one-owner rmap reservation allocated alias storage");
            }
            add_reserved(inline, root, v0);
            let inline_committed = RMAP[shard(inline.raw())]
                .map
                .lock()
                .as_ref()
                .and_then(|table| table.get(inline.raw()))
                .is_some_and(|list| {
                    matches!(list.owners, Owners::One(owner) if owner == Owner { root, va: v0 })
                        && list.reserved == 0
                });
            if !inline_committed {
                return TestResult::Fail("one-owner rmap reservation did not commit inline");
            }
            // Same shard: turn `shell` into a counted reuse shell.
            add(shell, root, v0);
            remove(shell, root, v0);
            if retained_empty(shell) != 1 {
                return TestResult::Fail("emptied rmap row was not a counted shell");
            }
            if try_prepare_owner_slots(shell, 1).is_err() || retained_empty(shell) != 0 {
                return TestResult::Fail("preparing a shell did not uncount it");
            }
            // An ordinary add on a prepared row must not uncount again.
            add(shell, root, v1);
            remove_without_shrink(shell, root, v1);
            release_reserved_owner_slots(shell, 1);
            if retained_empty(shell) != 1 || owner_count(shell) != 0 {
                return TestResult::Fail("released preparation did not restore its shell");
            }
            add(shell, root, v0);
            if retained_empty(shell) != 0 || owner_count(shell) != 1 {
                return TestResult::Fail("restored shell was not reusable");
            }
            TestResult::Pass
        })();
        __reset_for_test();
        result
    }
    kernel_test_in!(
        "memory/rmap",
        smoke_rmap_prepare_fresh_and_shell_destinations
    );

    /// A batch preparation touches every shard once, skips the null frame,
    /// reserves one slot per entry for a duplicated frame, and commits
    /// through the batch commit with the same per-frame counts as the
    /// single-frame calls.
    fn smoke_rmap_prepare_multi_and_reserved_multi() -> TestResult {
        __reset_for_test();
        let root = PhysAddr::new(0x1000);
        let base = 0x40_0000u64;
        let result = (|| {
            // 130 consecutive frames touch every one of the 64 shards
            // twice; the null entry is skipped and the duplicated frame
            // reserves one slot per entry.
            let mut frames = Vec::new();
            for index in 0..130u64 {
                frames.push(PhysAddr::new(base + (index << 12)));
            }
            frames.push(PhysAddr::new(0));
            let dup = PhysAddr::new(base + (130 << 12));
            frames.push(dup);
            frames.push(dup);
            if try_prepare_owner_slots_multi(&frames).is_err() {
                return TestResult::Fail("batch rmap preparation failed");
            }
            if owner_count(PhysAddr::new(0)) != 0 {
                return TestResult::Fail("batch preparation tracked the null frame");
            }
            // Every shard gained a table from the batch.
            let all_shards_live = RMAP.iter().all(|shard| shard.map.lock().is_some());
            if !all_shards_live {
                return TestResult::Fail("batch preparation did not reach every shard");
            }
            // The duplicated frame reserved two slots, one per entry.
            let dup_reserved = RMAP[shard(dup.raw())]
                .map
                .lock()
                .as_ref()
                .and_then(|map| map.get(dup.raw()))
                .is_some_and(|list| list.reserved == 2);
            if !dup_reserved {
                return TestResult::Fail("duplicated batch frame did not reserve two slots");
            }
            // Commit the whole batch (skipping the null) as one call.
            let mut entries = Vec::new();
            for (index, &phys) in frames.iter().enumerate() {
                if phys.raw() == 0 {
                    continue;
                }
                entries.push((
                    phys,
                    root,
                    VirtAddr::new(0x4000_0000 + ((index as u64) << 12)),
                ));
            }
            add_reserved_multi(&entries);
            let committed = frames.iter().all(|&phys| {
                if phys.raw() == 0 {
                    return true;
                }
                let expected = if phys == dup { 2 } else { 1 };
                owner_count(phys) == expected
            });
            if !committed {
                return TestResult::Fail("batch rmap commit miscounted owners");
            }
            let dup_consumed = RMAP[shard(dup.raw())]
                .map
                .lock()
                .as_ref()
                .and_then(|map| map.get(dup.raw()))
                .is_some_and(|list| list.reserved == 0);
            if !dup_consumed {
                return TestResult::Fail("batch rmap commit left reservations behind");
            }
            TestResult::Pass
        })();
        __reset_for_test();
        result
    }
    kernel_test_in!("memory/rmap", smoke_rmap_prepare_multi_and_reserved_multi);

    /// A batch add records exactly what the same single adds would: one
    /// owner per frame, a duplicate owner idempotent, the null frame
    /// skipped, and a repeated batch adding nothing new.
    fn smoke_rmap_add_multi_matches_add() -> TestResult {
        __reset_for_test();
        let root = PhysAddr::new(0x1000);
        let base = 0x50_0000u64;
        let result = (|| {
            let mut entries = Vec::new();
            for index in 0..70u64 {
                entries.push((
                    PhysAddr::new(base + (index << 12)),
                    root,
                    VirtAddr::new(0x6000_0000 + (index << 12)),
                ));
            }
            // Duplicate owner: idempotent, like a repeated single add.
            entries.push(entries[3]);
            // Null frame: skipped, like a single add.
            entries.push((PhysAddr::new(0), root, VirtAddr::new(0x7000_0000)));
            add_multi(&entries);
            let counted =
                (0..70u64).all(|index| owner_count(PhysAddr::new(base + (index << 12))) == 1);
            if !counted || owner_count(PhysAddr::new(0)) != 0 {
                return TestResult::Fail("batch rmap add miscounted owners");
            }
            // A second identical batch adds nothing new.
            add_multi(&entries);
            let still_counted =
                (0..70u64).all(|index| owner_count(PhysAddr::new(base + (index << 12))) == 1);
            if !still_counted {
                return TestResult::Fail("repeated batch rmap add double-counted owners");
            }
            TestResult::Pass
        })();
        __reset_for_test();
        result
    }
    kernel_test_in!("memory/rmap", smoke_rmap_add_multi_matches_add);

    /// A batch remove drops exactly what the same single removes would:
    /// every listed owner, a duplicate entry once, the null frame skipped,
    /// and an unknown owner a no-op — with other frames untouched.
    fn smoke_rmap_remove_batch_matches_remove() -> TestResult {
        __reset_for_test();
        let root = PhysAddr::new(0x1000);
        let base = 0x60_0000u64;
        let result = (|| {
            let mut entries = Vec::new();
            for index in 0..70u64 {
                entries.push((
                    PhysAddr::new(base + (index << 12)),
                    root,
                    VirtAddr::new(0x8000_0000 + (index << 12)),
                ));
            }
            // A frame the batch must leave alone.
            let untouched = PhysAddr::new(base + (70 << 12));
            add(untouched, root, VirtAddr::new(0x9000_0000));
            // Duplicate owner: batch-adding it once is idempotent, and
            // batch-removing it once drops it.
            entries.push(entries[3]);
            // Null frame: skipped by both batch calls.
            entries.push((PhysAddr::new(0), root, VirtAddr::new(0x7000_0000)));
            add_multi(&entries);
            // An owner removed singly first proves the batch does not
            // resurrect it when it meets the entry again.
            remove(entries[5].0, root, entries[5].2);
            if owner_count(entries[5].0) != 0 {
                return TestResult::Fail("single remove did not drop its owner");
            }
            remove_batch(&entries);
            let dropped =
                (0..70u64).all(|index| owner_count(PhysAddr::new(base + (index << 12))) == 0);
            if !dropped || owner_count(PhysAddr::new(0)) != 0 {
                return TestResult::Fail("batch rmap remove left owners behind");
            }
            if owner_count(untouched) != 1 {
                return TestResult::Fail("batch rmap remove touched an unrelated frame");
            }
            // A second identical batch is a no-op.
            remove_batch(&entries);
            if owner_count(untouched) != 1 {
                return TestResult::Fail("repeated batch rmap remove touched an unrelated frame");
            }
            TestResult::Pass
        })();
        __reset_for_test();
        result
    }
    kernel_test_in!("memory/rmap", smoke_rmap_remove_batch_matches_remove);

    fn smoke_rmap_frames_independent() -> TestResult {
        __reset_for_test();
        let (a, b) = (PhysAddr::new(0x30_0000), PhysAddr::new(0x30_1000));
        let root = PhysAddr::new(0x1000);
        add(a, root, VirtAddr::new(0x1_0000));
        add(b, root, VirtAddr::new(0x2_0000));
        let ok = owner_count(a) == 1 && owner_count(b) == 1;
        remove(a, root, VirtAddr::new(0x1_0000));
        let independent = ok && owner_count(a) == 0 && owner_count(b) == 1;
        __reset_for_test();
        if independent {
            TestResult::Pass
        } else {
            TestResult::Fail("distinct frames must track owners independently")
        }
    }
    kernel_test_in!("memory/rmap", smoke_rmap_frames_independent);
}

fn smoke_rmap_can_grow_under_its_lock() -> narf_kernel_test::TestResult {
    crate::tcb_arena::grows_under(|| RMAP[0].map.lock())
}
narf_kernel_test::kernel_test_in!("memory/tcb_arena", smoke_rmap_can_grow_under_its_lock);
