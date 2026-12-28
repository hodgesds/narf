// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Stable indexed object metadata. Published directories/leaves are never
//! moved or reclaimed, and live in fixed static pools rather than
//! the heap (see `allocate`): the first registration in a
//! protection domain must not key the table's nodes to that
//! domain. Readers perform three pointer loads and one epoch
//! load, without a lock.
//!
//! An index is reused once its object is [`release`]d (the EROS design the
//! 128-bit slot exists for: generation + index, AGENTS.md invariant 6). The
//! epoch's parity says what an entry is: **odd = live**, **even = released**
//! (zero = never allocated or exhausted). Registration publishes an odd
//! epoch, revocation (`bump_epoch`) adds two, release adds one and puts the
//! index on a lock-free free list, re-registration rewrites the kind and
//! adds one again. `check_live` is an equality test against a live epoch, so
//! every capability minted before a release keeps failing it after the index
//! is reused, whatever the new object is; readers never read the kind of an
//! entry that is not live. An epoch that would wrap retires the entry for
//! good (epoch 0), so a generation can never recur.
//!
//! The CDT (capability derivation tree, spec §9.6, SEC-B6 #1294) is
//! recorded per entry as a 36-bit edge mask over the six single-bit
//! rights (`Read`..`Create`): bit `p * 6 + c` is set when a cap with
//! the single-bit right `1 << p` was derived into a cap with the
//! single-bit right `1 << c`. A derivation never changes the slot's
//! index, generation, or `type_tag`, so the rights pair identifies
//! the edge completely; two derivations that yield the same rights
//! are the same authority and share the edge. The mask is bounded
//! (8 bytes per entry, cleared on index reuse), recorded with one
//! `fetch_or` on the cold derive path, and never consulted by
//! `check_live` / `invoke` — the authority check is still the single
//! epoch comparison. `revoke_subtree` walks the mask to enumerate
//! which derived rights-subsets a revoke covers, then bumps the
//! per-object epoch once; the kill is object-wide by construction
//! (siblings die too — see `revoke_subtree`).

use crate::{CapError, CapKind};
use core::{
    ptr,
    sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

struct Directory {
    children: [AtomicPtr<()>; 256],
}

impl Directory {
    const fn new() -> Self {
        Self {
            children: [const { AtomicPtr::new(ptr::null_mut()) }; 256],
        }
    }
}
struct Entry {
    /// `CapKind as u32`; written only while the entry is not live
    /// (registration precedes the release-store of the odd epoch).
    kind: AtomicU32,
    epoch: AtomicU32,
    /// Next index on the free list while this one is released; `NONE`
    /// otherwise.
    next_free: AtomicU32,
    /// CDT edge mask (spec §9.6): bit `p * 6 + c` set ⟺ a cap with
    /// the single-bit right `1 << p` was derived into a cap with the
    /// single-bit right `1 << c`. Cleared on index reuse; fresh
    /// leaves are zero-initialized (see `allocate`).
    cdt: AtomicU64,
}
impl Entry {
    const fn new() -> Self {
        Self {
            kind: AtomicU32::new(0),
            epoch: AtomicU32::new(0),
            next_free: AtomicU32::new(NONE),
            cdt: AtomicU64::new(0),
        }
    }
}

struct Leaf {
    entries: [Entry; 256],
}

impl Leaf {
    const fn new() -> Self {
        Self {
            entries: [const { Entry::new() }; 256],
        }
    }
}

/// Free-list terminator.
const NONE: u32 = u32::MAX;

/// Head of the free list: the index in the low word, an ABA tag in the
/// high word (entries are never deallocated, so a stale `next_free` read is
/// benign and the tag makes a stale head lose its CAS).
static FREE_HEAD: AtomicU64 = AtomicU64::new(NONE as u64);

fn pack(index: u32, tag: u32) -> u64 {
    (u64::from(tag) << 32) | u64::from(index)
}

fn push_free(index: u32, entry: &Entry) {
    let mut head = FREE_HEAD.load(Ordering::Acquire);
    loop {
        entry.next_free.store(head as u32, Ordering::Relaxed);
        let new = pack(index, (head >> 32) as u32 + 1);
        match FREE_HEAD.compare_exchange_weak(head, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(seen) => head = seen,
        }
    }
}

fn pop_free() -> Option<(u32, &'static Entry)> {
    let mut head = FREE_HEAD.load(Ordering::Acquire);
    loop {
        let index = head as u32;
        if index == NONE {
            return None;
        }
        let entry = entry(index, false).ok()??;
        let next = entry.next_free.load(Ordering::Acquire);
        let new = pack(next, (head >> 32) as u32 + 1);
        match FREE_HEAD.compare_exchange_weak(head, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                entry.next_free.store(NONE, Ordering::Relaxed);
                return Some((index, entry));
            }
            Err(seen) => head = seen,
        }
    }
}

fn is_live(epoch: u32) -> bool {
    epoch & 1 == 1
}

static ROOT: [AtomicPtr<()>; 256] = [const { AtomicPtr::new(ptr::null_mut()) }; 256];
static NEXT: AtomicU64 = AtomicU64::new(0);
static COUNT: AtomicUsize = AtomicUsize::new(0);

/// Directory / leaf storage: fixed pools in static memory, claimed
/// by cursor and never returned (published nodes are permanent, as
/// before). The table is read by `check_live` from every domain,
/// so its nodes must not come from the heap: a leaf first created
/// by a registration inside a driver / module / KEYS domain would
/// land in that domain's keyed slab, and every foreign domain's
/// capability check would fault on it (the shared-allocation
/// sweep; this crate sits below `narf-memory`, so it cannot call a
/// shared-allocation seam — static storage is the seam). Pool
/// exhaustion is the old allocation-failure error,
/// [`CapError::CapTableFull`]. A node claimed by a creator that
/// loses the publication race is wasted (bounded by the number of
/// such races), never reused: its contents were never published,
/// but reclaiming it would need a free list on this path for no
/// benefit at these pool sizes.
///
/// 128 leaves cover 32,768 indices (released indices are reused,
/// so this bounds peak live objects plus holes, not lifetime
/// registrations); 32 directories cover the sparse paths to them
/// many times over.
const MAX_LEAVES: usize = 128;
const MAX_DIRECTORIES: usize = 32;
/// Page-aligned pool wrappers: the pools are TCB-tagged by VA
/// range at boot (`tcb_pool_ranges`), and PKS names pages, so
/// the pools must not share a page with a neighbour that would
/// be keyed along with them.
#[repr(align(4096))]
struct LeafPool([Leaf; MAX_LEAVES]);
#[repr(align(4096))]
struct DirectoryPool([Directory; MAX_DIRECTORIES]);
static LEAF_POOL: LeafPool = LeafPool([const { Leaf::new() }; MAX_LEAVES]);
static DIRECTORY_POOL: DirectoryPool = DirectoryPool([const { Directory::new() }; MAX_DIRECTORIES]);

/// Pool ranges for `FRAME_TCB` tagging: the object table is
/// read from every domain (`check_live`), so its static pools
/// sit on the TCB key like the trap tables. Dynamic cap-table
/// slot buffers are the arena's half (`narf_lib::tcb_arena`).
pub fn tcb_pool_ranges() -> [(u64, u64); 2] {
    [
        (
            core::ptr::addr_of!(LEAF_POOL) as u64,
            core::mem::size_of_val(&LEAF_POOL) as u64,
        ),
        (
            core::ptr::addr_of!(DIRECTORY_POOL) as u64,
            core::mem::size_of_val(&DIRECTORY_POOL) as u64,
        ),
    ]
}
static NEXT_LEAF: AtomicUsize = AtomicUsize::new(0);
static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

fn allocate(leaf: bool) -> Result<*mut (), CapError> {
    if leaf {
        let slot = NEXT_LEAF.fetch_add(1, Ordering::AcqRel);
        LEAF_POOL
            .0
            .get(slot)
            .map(|leaf| ptr::from_ref(leaf).cast_mut().cast())
            .ok_or(CapError::CapTableFull)
    } else {
        let slot = NEXT_DIRECTORY.fetch_add(1, Ordering::AcqRel);
        DIRECTORY_POOL
            .0
            .get(slot)
            .map(|directory| ptr::from_ref(directory).cast_mut().cast())
            .ok_or(CapError::CapTableFull)
    }
}

fn entry_in(
    root: &[AtomicPtr<()>; 256],
    index: u32,
    create: bool,
) -> Result<Option<&'static Entry>, CapError> {
    let mut directory = root;
    for shift in [24, 16, 8] {
        let slot = &directory[((index >> shift) & 255) as usize];
        let mut address = slot.load(Ordering::Acquire);
        if address.is_null() && create {
            let fresh = allocate(shift == 8)?;
            match slot.compare_exchange(ptr::null_mut(), fresh, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => address = fresh,
                Err(published) => {
                    // Our unpublished pool node is wasted (see the
                    // pool docs); the winning peer's node is the
                    // published one.
                    let _ = fresh;
                    address = published;
                }
            }
        }
        if address.is_null() {
            return Ok(None);
        }
        // SAFETY: the acquire load observes a fully initialized allocation of
        // the type selected by this fixed tree level. Published storage is
        // permanent, so the reference needs neither a refcount nor RCU pin.
        unsafe {
            if shift == 8 {
                return Ok(Some(
                    &(*address.cast::<Leaf>()).entries[(index & 255) as usize],
                ));
            }
            directory = &(*address.cast::<Directory>()).children;
        }
    }
    unreachable!()
}

fn entry(index: u32, create: bool) -> Result<Option<&'static Entry>, CapError> {
    entry_in(&ROOT, index, create)
}

/// Register an object of `kind`: a released index when one is free, else
/// the next never-used one. Returns `(index, generation)`; the generation
/// is odd and greater than every one the index carried before.
///
/// A failed allocation consumes a fresh index, leaving a permanently invalid
/// hole. No creator can obtain a capability until entry publication succeeds.
pub fn try_register(kind: CapKind) -> Result<(u32, u32), CapError> {
    if let Some((index, entry)) = pop_free() {
        // Sole owner between pop and publication: nothing else reaches a
        // released entry's kind (readers stop at the even epoch).
        entry.kind.store(kind as u32, Ordering::Relaxed);
        // The new incarnation starts with an empty CDT: edges recorded
        // against the previous object must not pollute its
        // `revoke_subtree` enumeration.
        entry.cdt.store(0, Ordering::Relaxed);
        let released = entry.epoch.load(Ordering::Relaxed);
        debug_assert!(released != 0 && !is_live(released));
        let generation = released.wrapping_add(1);
        entry.epoch.store(generation, Ordering::Release);
        COUNT.fetch_add(1, Ordering::Relaxed);
        return Ok((index, generation));
    }
    let index = NEXT
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            (next <= u64::from(u32::MAX)).then_some(next + 1)
        })
        .map_err(|_| CapError::CapTableFull)? as u32;
    let entry = entry(index, true)?.ok_or(CapError::CapTableFull)?;
    // NEXT gives this creator exclusive write ownership of the slot; the
    // release store of the odd epoch publishes the kind.
    entry.kind.store(kind as u32, Ordering::Relaxed);
    entry.epoch.store(1, Ordering::Release);
    COUNT.fetch_add(1, Ordering::Relaxed);
    Ok((index, 1))
}

/// Legacy infallible mint retains its existing allocation-failure policy.
pub fn register(kind: CapKind) -> (u32, u32) {
    try_register(kind).expect("capability object metadata exhausted")
}

/// The live epoch and kind of `index`, or `None` for an index that is not
/// live (never allocated, released, exhausted). The kind is read between
/// two loads of the epoch so it belongs to the incarnation reported.
pub fn epoch_and_kind(index: u32) -> Option<(u32, CapKind)> {
    let entry = entry(index, false).ok()??;
    loop {
        let epoch = entry.epoch.load(Ordering::Acquire);
        if !is_live(epoch) {
            return None;
        }
        let kind = entry.kind.load(Ordering::Relaxed);
        if entry.epoch.load(Ordering::Acquire) != epoch {
            continue;
        }
        // SAFETY: `kind` was stored from a `CapKind as u32` by the
        // registration that published `epoch` (acquire pairs with its
        // release store, and the epoch did not move in between), and
        // `CapKind` is `repr(u32)`, so the value is one of its discriminants.
        return Some((epoch, unsafe { core::mem::transmute::<u32, CapKind>(kind) }));
    }
}

/// The live epoch of `index`, or `None` when it is not live.
pub fn current_epoch(index: u32) -> Option<u32> {
    let entry = entry(index, false).ok()??;
    let epoch = entry.epoch.load(Ordering::Acquire);
    is_live(epoch).then_some(epoch)
}

/// Revoke every capability of a live object without releasing its index:
/// the epoch moves by two (it stays odd / live). Returns the new epoch; `0`
/// when the epoch space is exhausted and the entry retired for good; `None`
/// for an index that is not live.
pub fn bump_epoch(index: u32) -> Option<u32> {
    let entry = entry(index, false).ok()??;
    entry
        .epoch
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |epoch| {
            is_live(epoch).then(|| epoch.checked_add(2).unwrap_or(0))
        })
        .ok()
        .map(|previous| previous.checked_add(2).unwrap_or(0))
}

/// Bit position of a single-bit rights value (`Read` = 0 ..
/// `Create` = 5), or `None` for zero, multi-bit, or out-of-range
/// values. In-kernel minted caps always carry a single-bit rights
/// value (`R::BITS`); a hand-forged slot can carry a combination,
/// which has no CDT node and is never recorded.
fn single_bit_position(rights: u32) -> Option<u32> {
    if rights == 0 || rights & (rights - 1) != 0 {
        return None;
    }
    let pos = rights.trailing_zeros();
    (pos < 6).then_some(pos)
}

/// Record a CDT edge for a derivation `parent_rights -> child_rights`
/// on the entry for `index`, whose live generation must still be
/// `generation`. Allocation-free (one epoch load, one `fetch_or`)
/// so the per-I/O derive sites (e.g. a filesystem deriving a `Read`
/// cap per sector read) pay no table growth: the edge mask is fixed
/// size and re-recording the same edge is idempotent. Reflexive
/// derives (same rights — a copy, not a weakening) and multi-bit
/// rights record nothing. An edge recorded while its object is
/// concurrently released may land on the entry's next incarnation
/// if the epoch check races the reuse; the walk below only ever
/// enumerates rights-subsets and the kill is always the epoch bump,
/// so a stale edge can inflate the reported count but can never
/// revive or spare authority.
pub fn record_derivation(index: u32, generation: u32, parent_rights: u32, child_rights: u32) {
    if parent_rights == child_rights {
        return;
    }
    let (Some(parent), Some(child)) = (
        single_bit_position(parent_rights),
        single_bit_position(child_rights),
    ) else {
        return;
    };
    let entry = match entry(index, false) {
        Ok(Some(entry)) => entry,
        _ => return,
    };
    // Do not record against a dead or recycled incarnation: the
    // caller checked liveness before deriving, and a release +
    // reuse since then names a different object.
    if entry.epoch.load(Ordering::Acquire) != generation {
        return;
    }
    entry
        .cdt
        .fetch_or(1u64 << (parent * 6 + child), Ordering::Relaxed);
}

/// Revoke the derivation subtree rooted at the cap with `rights` on
/// object `index` (spec §9.6, SEC-B6 #1294): walk the CDT
/// depth-first from `rights` and bump the per-object epoch once at
/// the end — not once per descendant. Returns the number of distinct
/// derived rights-subsets the bump covered, including the root
/// cap's own rights; `0` when the cap's `generation` no longer
/// matches the object's epoch (already revoked or released).
///
/// The kill is object-wide by construction: the epoch is per object,
/// not per cap, so every other cap of the object — siblings included
/// — dies with the subtree. The CDT enumerates WHICH derived
/// rights-subsets were covered (for audit logs); it does not spare
/// siblings. Per-node sparing would need a per-derivation epoch, and
/// that is held, not implemented: `derive` runs per I/O (a filesystem
/// derives a `Read` cap per sector read), `Cap` is `Copy` with no
/// `Drop` and no in-tree release path for derived caps, so a
/// per-derivation entry would grow the table at I/O rate with no
/// reclaim — the unbounded-growth hole this issue's table bound had
/// just closed. The selective operation this model does support is
/// per-holder revocation: `CapTable::revoke_slot` clears one task's
/// table entry while the object and every other holder stay live.
pub fn revoke_subtree(index: u32, generation: u32, rights: u32) -> usize {
    let entry = match entry(index, false) {
        Ok(Some(entry)) => entry,
        _ => return 0,
    };
    // A revoke bumps the epoch by two and leaves it odd, so parity
    // alone cannot tell a revoked object from a live one — the
    // caller's generation is the liveness test, exactly as in
    // `check_live`.
    if entry.epoch.load(Ordering::Acquire) != generation {
        return 0;
    }
    let mut count = 1usize;
    if let Some(root) = single_bit_position(rights) {
        let mask = entry.cdt.load(Ordering::Acquire);
        // At most six nodes; a fixed stack, no allocation. Nodes are
        // marked visited at push time, so each is pushed at most once
        // and the stack can never overflow.
        let mut stack = [root; 6];
        let mut len = 1usize;
        let mut visited: u64 = 1u64 << root;
        while len > 0 {
            len -= 1;
            let node = stack[len];
            for child in 0..6u32 {
                if mask & (1u64 << (node * 6 + child)) != 0 && visited & (1u64 << child) == 0 {
                    visited |= 1u64 << child;
                    stack[len] = child;
                    len += 1;
                }
            }
        }
        count = visited.count_ones() as usize;
    }
    // The kill: one epoch bump, exactly as `revoke` does. It lands
    // whether or not a concurrent revoke already bumped first (a
    // second bump keeps the object dead); the returned count is what
    // the CDT enumerated for this call.
    let _ = bump_epoch(index);
    count
}

/// Release a live object's index for reuse: every capability of it fails
/// `check_live` from now on (the epoch moves to the next, even, value),
/// and the next registration may hand the index out again under a greater
/// generation. Returns the released epoch; `0` when the epoch space is
/// exhausted (the entry retires instead of joining the free list); `None`
/// for an index that is not live (a second release is refused).
pub fn release(index: u32) -> Option<u32> {
    let entry = entry(index, false).ok()??;
    let released = entry
        .epoch
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |epoch| {
            // `+ 1` is even; keep headroom so the re-registration's `+ 1`
            // cannot wrap either.
            is_live(epoch).then(|| if epoch >= u32::MAX - 2 { 0 } else { epoch + 1 })
        })
        .ok()
        .map(|previous| {
            if previous >= u32::MAX - 2 {
                0
            } else {
                previous + 1
            }
        })?;
    COUNT.fetch_sub(1, Ordering::Relaxed);
    if released != 0 {
        push_free(index, entry);
    }
    Some(released)
}

pub fn kind_at(index: u32) -> Option<CapKind> {
    epoch_and_kind(index).map(|(_, kind)| kind)
}

/// Live objects.
pub fn len() -> usize {
    COUNT.load(Ordering::Relaxed)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_cap_stable_index_sparse_boundaries() -> TestResult {
        let root = alloc::boxed::Box::new([const { AtomicPtr::new(ptr::null_mut()) }; 256]);
        for index in [0, 255, 256, 65535, 65536, 0x0100_0000, u32::MAX] {
            if entry_in(&root, index, false)
                .unwrap()
                .is_some_and(|entry| entry.epoch.load(Ordering::Acquire) != 0)
            {
                return TestResult::Fail("unpublished sparse entry is live");
            }
            let entry = entry_in(&root, index, true).unwrap().unwrap();
            entry
                .kind
                .store(CapKind::Endpoint as u32, Ordering::Relaxed);
            entry.epoch.store(1, Ordering::Release);
            let again = entry_in(&root, index, false).unwrap().unwrap();
            if !ptr::eq(entry, again) || again.epoch.load(Ordering::Acquire) != 1 {
                return TestResult::Fail("indexed entry moved or aliased");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("capabilities", smoke_cap_stable_index_sparse_boundaries);

    fn smoke_cap_object_epoch_wrap_stays_revoked() -> TestResult {
        let (index, _) = register(CapKind::Endpoint);
        let entry = entry(index, false).unwrap().unwrap();
        entry.epoch.store(u32::MAX, Ordering::Release);
        if bump_epoch(index) != Some(0) {
            return TestResult::Fail("epoch exhaustion did not retire entry");
        }
        if current_epoch(index).is_some()
            || epoch_and_kind(index).is_some()
            || bump_epoch(index).is_some()
        {
            return TestResult::Fail("exhausted entry revived");
        }
        TestResult::Pass
    }
    kernel_test_in!("capabilities", smoke_cap_object_epoch_wrap_stays_revoked);

    /// A released index is handed out again under a greater generation; the
    /// capability minted before the release keeps failing, a second release
    /// is refused, and the kind follows the new object.
    fn smoke_cap_object_index_reused_after_release() -> TestResult {
        let (index, generation) = register(CapKind::Endpoint);
        let released = release(index);
        if released != Some(generation + 1) || current_epoch(index).is_some() {
            return TestResult::Fail("a released entry still reads live");
        }
        if release(index).is_some() || bump_epoch(index).is_some() {
            return TestResult::Fail("a released entry was released or revoked again");
        }
        let (again, generation_2) = register(CapKind::Ring);
        if again != index {
            // Another CPU may have taken the slot first; still, nothing of
            // the old generation may be live.
            let _ = release(again);
            if current_epoch(index) == Some(generation) {
                return TestResult::Fail("the old generation came back");
            }
            return TestResult::Pass;
        }
        if generation_2 != generation + 2 || current_epoch(index) != Some(generation_2) {
            return TestResult::Fail("a reused index did not advance its generation");
        }
        if epoch_and_kind(index) != Some((generation_2, CapKind::Ring)) {
            return TestResult::Fail("a reused index kept the old kind");
        }
        if current_epoch(index) == Some(generation) {
            return TestResult::Fail("a stale generation passes on a reused index");
        }
        let _ = release(index);
        TestResult::Pass
    }
    kernel_test_in!("capabilities", smoke_cap_object_index_reused_after_release);

    /// Many register / release cycles stay within a handful of indices.
    fn smoke_cap_object_release_bounds_the_table() -> TestResult {
        let (first, _) = register(CapKind::Endpoint);
        let _ = release(first);
        let next_before = NEXT.load(Ordering::Relaxed);
        let count_before = len();
        for _ in 0..1_000_000u32 {
            let (index, _) = register(CapKind::Endpoint);
            if release(index).is_none() {
                return TestResult::Fail("release refused a live index");
            }
        }
        if NEXT.load(Ordering::Relaxed) != next_before || len() != count_before {
            return TestResult::Fail("register / release cycles consumed new indices");
        }
        TestResult::Pass
    }
    kernel_test_in!("capabilities", smoke_cap_object_release_bounds_the_table);

    /// A CDT edge recorded for one object does not survive its index
    /// being released and handed to the next registration: reuse
    /// clears the mask, so the new object's `revoke_subtree`
    /// enumerates only itself.
    fn smoke_cap_cdt_cleared_on_index_reuse() -> TestResult {
        use crate::{Read, Rights, Write};
        let (index, generation) = register(CapKind::Endpoint);
        record_derivation(index, generation, Write::BITS, Read::BITS);
        if release(index).is_none() {
            return TestResult::Fail("release refused a live index");
        }
        let (again, generation_2) = register(CapKind::Ring);
        if again != index {
            // Another CPU may have taken the slot first; the released
            // entry's edges went with it either way.
            let _ = release(again);
            return TestResult::Pass;
        }
        if revoke_subtree(again, generation_2, Write::BITS) != 1 {
            return TestResult::Fail("reused index inherited the old object's CDT edges");
        }
        TestResult::Pass
    }
    kernel_test_in!("capabilities", smoke_cap_cdt_cleared_on_index_reuse);

    /// `revoke_subtree` walks the CDT from the given rights and
    /// counts the distinct derived rights-subsets it covers — and
    /// still kills the whole object (the epoch bump is object-wide).
    fn smoke_cap_object_revoke_subtree_counts() -> TestResult {
        use crate::{Invoke, Read, Rights, Write};
        // Write -> Read, Write -> Invoke, Invoke -> Read.
        let (index, generation) = register(CapKind::Endpoint);
        record_derivation(index, generation, Write::BITS, Read::BITS);
        record_derivation(index, generation, Write::BITS, Invoke::BITS);
        record_derivation(index, generation, Invoke::BITS, Read::BITS);
        // Rooted at Read: only Read itself.
        if revoke_subtree(index, generation, Read::BITS) != 1 {
            return TestResult::Fail("revoke_subtree(Read) covered more than the Read node");
        }
        if current_epoch(index) == Some(generation) {
            return TestResult::Fail("revoke_subtree left the object live");
        }
        // Rooted at Invoke: Invoke + Read.
        let (index, generation) = register(CapKind::Endpoint);
        record_derivation(index, generation, Write::BITS, Read::BITS);
        record_derivation(index, generation, Write::BITS, Invoke::BITS);
        record_derivation(index, generation, Invoke::BITS, Read::BITS);
        if revoke_subtree(index, generation, Invoke::BITS) != 2 {
            return TestResult::Fail("revoke_subtree(Invoke) did not cover Invoke + Read");
        }
        // Rooted at Write: the whole tree.
        let (index, generation) = register(CapKind::Endpoint);
        record_derivation(index, generation, Write::BITS, Read::BITS);
        record_derivation(index, generation, Write::BITS, Invoke::BITS);
        record_derivation(index, generation, Invoke::BITS, Read::BITS);
        if revoke_subtree(index, generation, Write::BITS) != 3 {
            return TestResult::Fail("revoke_subtree(Write) did not cover the whole tree");
        }
        // A dead object revokes nothing.
        if revoke_subtree(index, generation, Write::BITS) != 0 {
            return TestResult::Fail("revoke_subtree on a dead object reported coverage");
        }
        TestResult::Pass
    }
    kernel_test_in!("capabilities", smoke_cap_object_revoke_subtree_counts);

    /// A registration made while a driver domain is current leaves
    /// a table every domain can read: nodes come from the static
    /// pools, so nothing is keyed to the registering domain. The
    /// logical domain byte is what the allocator routes on; the
    /// hardware rights stay the caller's (FRAME), which is exactly
    /// the foreign reader this protects.
    fn smoke_cap_register_in_domain_readable_in_frame() -> TestResult {
        let previous = narf_arch::enter_domain_scope(narf_lib::id::DomainId::DRIVER_3.raw());
        let registered = try_register(CapKind::Endpoint);
        narf_arch::exit_domain_scope(previous);
        let Ok((index, generation)) = registered else {
            return TestResult::Fail("registration in a domain was refused");
        };
        let readable = current_epoch(index) == Some(generation)
            && epoch_and_kind(index) == Some((generation, CapKind::Endpoint));
        let _ = release(index);
        if !readable {
            return TestResult::Fail("a domain-registered object is not readable from FRAME");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "capabilities",
        smoke_cap_register_in_domain_readable_in_frame
    );
}
