// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux-shaped dentry cache and RCU pathname walk.
//!
//! A [`Dentry`] is the VFS name object: it has stable parent/name identity,
//! is either positive or negative, and is distinct from the filesystem's
//! [`DirOps`] / [`FileOps`] inode-operation objects. Hash buckets publish
//! immutable dentry lists through QSBR. RCU walk follows those lists without
//! taking a lock and validates each parent/child step with the dentry sequence
//! before converting the result to owned `Arc` references. A cache miss,
//! symlink, revalidation requirement, or sequence mismatch asks the caller to
//! restart in reference-walk mode.
//!
//! This is the same division used by Linux's `__d_lookup_rcu`, `lookup_fast`,
//! and `try_to_unlazy`: the dcache supplies name objects; filesystem lookup is
//! authoritative only on the slow path; mutation unhashes a dentry before the
//! backing namespace changes; retired hash snapshots survive an RCU grace
//! period.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_lib::bitmap::Bitmap;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbVec};
use narf_memory::kmem::{KernelCharge, KernelItem};

use crate::tcb_map::ArenaString;
use narf_rcu::{Atomic as RcuAtomic, Owned as RcuOwned, ReadGuard};

use crate::{DirOps, FileOps, FileType, FsError};

mod name_lists;

#[cfg(feature = "cgroup-memory")]
pub(crate) use name_lists::reparent as reparent_names;

// 2048 × 8 = 16384 cacheable names. The previous 64 × 8 = 512 held less
// than a single large directory: any workload cycling through more names
// than that (stress-ng --chdir walks 8192 directories; a compiler walks a
// whole source tree) evicted on every insert and paid the filesystem
// lookup on every walk. The static cost is one RcuAtomic pointer per
// bucket (16 KiB); dentries themselves are heap-allocated only when
// cached, ≲3 MiB fully populated — the sizing Linux gets from a
// memory-pressure-shrunk dcache. Referenced dentries and their ancestors
// cannot be reclaimed: a bucket may exceed this target while they are
// pinned, then shrinks back as those references are released.
const DENTRY_BUCKET_COUNT: usize = 2048;
const DENTRY_BUCKET_WAYS: usize = 8;

/// The inode-facing state attached to a VFS name.
#[derive(Clone)]
enum DentryTarget {
    Positive {
        file: Option<TcbArc<dyn FileOps>>,
        directory: Option<TcbArc<dyn DirOps>>,
        file_type: FileType,
        /// Synthesised stand-in for a mountpoint name that does not exist
        /// in the covering filesystem. It is only an identity/marker for
        /// the mount table: walkers without a mount table must treat it
        /// as absent, and a negative dentry must never replace it.
        mountpoint_placeholder: bool,
    },
    Negative,
}

/// A cached VFS name, separate from the filesystem inode-operation object.
///
/// Parent and name never change while this object is hashed. Rename/unlink
/// unhash it and advance `sequence`; a later lookup publishes another dentry.
/// This makes an RCU reader's sampled fields immutable while retaining the
/// Linux rule that the sampled sequence must be validated before use.
///
/// The one exception is a same-directory rename
/// ([`rename_dentry_same_dir`]): the dentry keeps its identity and parent
/// and only its name changes. The name lives behind an RCU cell so that
/// change is an atomic pointer swap — an RCU reader never observes a torn
/// name, and the old spelling stays readable until the grace period ends —
/// while the sequence is bumped on both sides of the swap so a reader
/// sampling across it retries instead of mixing old and new spellings.
pub struct Dentry {
    /// Arena bytes (#5565): the name is read by RCU walkers in
    /// every domain; only the RCU cell node and the public
    /// `TcbArc<Dentry>` itself remain caller-allocated.
    name: RcuAtomic<ArenaString>,
    parent: Option<TcbArc<Dentry>>,
    target: DentryTarget,
    sequence: AtomicU64,
    hashed: AtomicBool,
    /// Whether the dcache ever held this dentry. One it never held -- a
    /// walk's reference to a directory the cache refused (a filesystem
    /// outside RCU walk, or a lookup raced by a mutation), or a detached
    /// root -- is never unhashed, so `hashed == false` does not mean it
    /// was dropped: it stays live for as long as it is referenced.
    in_dcache: bool,
    /// Its place on the list that reclaim goes through, 0 for none ([`name_lists`]).
    ticket: AtomicU64,
    /// `DCACHE_REFERENCED`: it was looked up again since reclaim looked at it last.
    used: AtomicBool,
    /// Who pays for this and for the inode object it names ([`charge_dentry`]).
    memory: KernelCharge,
}

/// The memory cgroup of the task that looks a name up is charged for the dentry, and for
/// what the filesystem made of its inode for it (`__d_alloc`, `iget_locked`; both caches are
/// `SLAB_RECLAIM_ACCOUNT` and `SLAB_ACCOUNT`). That object goes with the last dentry or open
/// file. A filesystem whose inodes are nowhere else charges for them where it makes them.
fn charge_dentry(target: &DentryTarget) -> KernelCharge {
    let inode = match target {
        DentryTarget::Positive {
            file, directory, ..
        } => {
            let file = (file.as_deref())
                .filter(|file| !file.inode_is_charged())
                .map_or(0, core::mem::size_of_val);
            let directory = (directory.as_deref())
                .filter(|directory| !directory.inode_is_charged())
                .map_or(0, core::mem::size_of_val);
            file + directory
        }
        DentryTarget::Negative => 0,
    };
    let bytes = core::mem::size_of::<Dentry>() + inode;
    KernelCharge::anyway(KernelItem::SlabReclaimable, bytes as u64)
}

/// Have the [`name_lists`] asked when memory is short, in a memory cgroup or at all.
fn register_reclaimer() {
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if !REGISTERED.load(Ordering::Relaxed) && !REGISTERED.swap(true, Ordering::AcqRel) {
        narf_memory::memcg::register_slab_reclaimer(name_lists::shrink);
    }
}

impl core::fmt::Debug for Dentry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let guard = narf_rcu::pin();
        f.debug_struct("Dentry")
            .field("name", &self.name_under(&guard))
            .field(
                "positive",
                &matches!(self.target, DentryTarget::Positive { .. }),
            )
            .field("hashed", &self.hashed.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Drop for Dentry {
    /// `dput`: a directory whose last child goes may go with it, and so may the
    /// one above.
    #[inline(never)]
    fn drop(&mut self) {
        name_lists::remove(self);
        drop_above(self.parent.take());
    }
}

/// Let go of `above` and, where that was the last reference to it, of what is
/// above it. That is a loop, as a path can be as deep as there is memory.
///
/// Out of line like the drop: each entry's own drop comes back here once, with no
/// parent, and the stack-frame gate takes no function that calls itself.
#[inline(never)]
fn drop_above(mut above: Option<TcbArc<Dentry>>) {
    while let Some(mut dentry) = above.and_then(TcbArc::into_inner) {
        // Its list goes by the directory it is in.
        name_lists::remove(&dentry);
        above = dentry.parent.take();
    }
}

impl Dentry {
    pub(crate) fn root(directory: TcbArc<dyn DirOps>) -> TcbArc<Self> {
        Self::new_root(directory, true)
    }

    pub(crate) fn detached_root(directory: TcbArc<dyn DirOps>) -> TcbArc<Self> {
        Self::new_root(directory, false)
    }

    fn new_root(directory: TcbArc<dyn DirOps>, hashed: bool) -> TcbArc<Self> {
        let target = DentryTarget::Positive {
            file: None,
            directory: Some(directory),
            file_type: FileType::Dir,
            mountpoint_placeholder: false,
        };
        TcbArc::new(Self {
            memory: charge_dentry(&target),
            name: RcuAtomic::new(ArenaString::copy_from_str("/")),
            parent: None,
            target,
            sequence: AtomicU64::new(1),
            hashed: AtomicBool::new(hashed),
            in_dcache: hashed,
            ticket: AtomicU64::new(0),
            used: AtomicBool::new(false),
        })
    }

    /// Referenced directory inode attached to this positive dentry.
    pub fn directory(&self) -> Option<TcbArc<dyn DirOps>> {
        match &self.target {
            DentryTarget::Positive { directory, .. } => directory.clone(),
            DentryTarget::Negative => None,
        }
    }

    /// Sequence-validated read of this dentry's name (Linux `d_name`).
    ///
    /// Returns `None` when the dentry was dropped from the dcache or its
    /// sequence moved while the name was read; the caller retries instead
    /// of trusting a possibly torn value.
    pub fn name(&self) -> Option<String> {
        let sequence = self.live_sequence()?;
        let guard = narf_rcu::pin();
        let name = self.name_under(&guard)?.to_string();
        self.live_sequence_valid(sequence).then_some(name)
    }

    /// The current name under an RCU guard the caller holds. The borrow
    /// is tied to the guard: the old spelling stays alive until the
    /// guard's grace period ends, so a concurrent in-place rename can
    /// never make this dangle or tear.
    fn name_under<'g>(&self, guard: &'g ReadGuard<'static>) -> Option<&'g str> {
        self.name.load(guard).as_ref().map(ArenaString::as_str)
    }

    /// Swap this dentry's name in place (Linux `d_move`'s name half).
    /// The caller must hold the writer lock for every bucket that can
    /// contain this dentry: no other writer can be moving or invalidating
    /// it, and the bucket transfer below is atomic with the rename.
    ///
    /// The sequence is bumped on both sides of the swap — the seqlock
    /// pattern — so a reader that sampled the old sequence and loads the
    /// name after the swap fails validation and retries, and a reader
    /// that loads the name first still validates against the sequence it
    /// sampled. Either way the reader sees one spelling or retries; it
    /// never mixes the old name with the new sequence. The new name node
    /// is allocated here, under the bucket lock, as MemFs already
    /// allocates its directory map under its own IRQ-safe lock.
    fn rename_name(&self, new_name: &str) {
        self.sequence.fetch_add(1, Ordering::AcqRel);
        let guard = narf_rcu::pin();
        self.name
            .store(RcuOwned::new(ArenaString::copy_from_str(new_name)), &guard);
        self.sequence.fetch_add(1, Ordering::AcqRel);
    }

    /// Sequence-validated read of this dentry's parent.
    ///
    /// The outer `None` means the dentry was dropped from the dcache or its
    /// sequence moved while the parent was read (retry); the inner `None`
    /// is a tree root, which has no parent.
    pub fn parent(&self) -> Option<Option<TcbArc<Dentry>>> {
        let sequence = self.live_sequence()?;
        let parent = self.parent.clone();
        self.live_sequence_valid(sequence).then_some(parent)
    }

    /// The directory this dentry was looked up in and the name it has there, or
    /// had last if it was dropped since. `None` for a tree root.
    ///
    /// For an operation on the name, which looks it up again in that directory
    /// (Linux: `LOOKUP_PARENT` keeps the parent and `nd->last`). A dentry that
    /// the cache let go of for want of room is still there by that name.
    pub fn looked_up_in(&self) -> Option<(TcbArc<Dentry>, String)> {
        let parent = self.parent.clone()?;
        let guard = narf_rcu::pin();
        let name = self.name_under(&guard)?.to_string();
        Some((parent, name))
    }

    /// Whether the two, on one mount, are at the same place in it, by the names
    /// they have or had last ([`Self::looked_up_in`]).
    pub(crate) fn is_at_the_path_of(&self, other: &Self) -> bool {
        let mut up = (self.looked_up_in(), other.looked_up_in());
        loop {
            up = match &up {
                (Some((a, name_a)), Some((b, name_b))) if name_a == name_b => {
                    if TcbArc::ptr_eq(a, b) {
                        return true;
                    }
                    (a.looked_up_in(), b.looked_up_in())
                }
                (None, None) => return true,
                _ => return false,
            };
        }
    }

    fn directory_ref(&self) -> Option<&dyn DirOps> {
        match &self.target {
            DentryTarget::Positive { directory, .. } => directory.as_deref(),
            DentryTarget::Negative => None,
        }
    }

    fn file(&self) -> Option<TcbArc<dyn FileOps>> {
        match &self.target {
            DentryTarget::Positive { file, .. } => file.clone(),
            DentryTarget::Negative => None,
        }
    }

    fn file_type(&self) -> Option<FileType> {
        match self.target {
            DentryTarget::Positive { file_type, .. } => Some(file_type),
            DentryTarget::Negative => None,
        }
    }

    pub(crate) fn is_negative(&self) -> bool {
        matches!(self.target, DentryTarget::Negative)
    }

    /// Whether this dentry is the synthesised stand-in for a mountpoint
    /// name absent from the covering filesystem (see
    /// `DentryTarget::Positive::mountpoint_placeholder`).
    pub fn is_mountpoint_placeholder(&self) -> bool {
        matches!(
            self.target,
            DentryTarget::Positive {
                mountpoint_placeholder: true,
                ..
            }
        )
    }

    fn read_sequence(&self) -> Option<u64> {
        let before = self.sequence.load(Ordering::Acquire);
        if !self.hashed.load(Ordering::Acquire) {
            return None;
        }
        let after = self.sequence.load(Ordering::Acquire);
        (before == after && self.hashed.load(Ordering::Acquire)).then_some(after)
    }

    fn sequence_valid(&self, sequence: u64) -> bool {
        self.hashed.load(Ordering::Acquire) && self.sequence.load(Ordering::Acquire) == sequence
    }

    /// Whether the dcache holds this dentry now, so a later walk of the
    /// same name reaches this very object (Linux: the hashed dentry is
    /// the one `d_lookup` returns). False for a dropped dentry and for one
    /// the cache never held: a later walk reaches that name through a
    /// fresh dentry, so identity with it has to be by path.
    pub fn is_cached(&self) -> bool {
        self.in_dcache && self.hashed.load(Ordering::Acquire)
    }

    /// Dropped from the dcache (rename, unlink, eviction): its name and
    /// parent are no longer live.
    pub fn is_dropped(&self) -> bool {
        self.in_dcache && !self.hashed.load(Ordering::Acquire)
    }

    /// [`Self::read_sequence`] for a reader that names or climbs this
    /// dentry (`d_path`, `..`) rather than trusting a cache lookup: `None`
    /// only when the dentry was dropped. Linux's `d_path` renders any
    /// dentry it is handed. A dentry the dcache never held cannot be
    /// unhashed, so it is live; without this, every walk through a
    /// directory the cache refused -- procfs, sysfs, an overlay, FUSE --
    /// could neither render nor climb, and fell back to string paths.
    fn live_sequence(&self) -> Option<u64> {
        if self.in_dcache {
            self.read_sequence()
        } else {
            Some(self.sequence.load(Ordering::Acquire))
        }
    }

    fn live_sequence_valid(&self, sequence: u64) -> bool {
        if self.in_dcache {
            self.sequence_valid(sequence)
        } else {
            self.sequence.load(Ordering::Acquire) == sequence
        }
    }

    /// Equivalent to `d_drop`: stop new hash lookups and make readers that
    /// found this object through an older RCU bucket retry.
    fn unhash(&self) {
        self.sequence.fetch_add(1, Ordering::AcqRel);
        self.hashed.store(false, Ordering::Release);
        name_lists::remove(self);
    }

    /// The part of `retain_dentry` for a name that was found and had a reference.
    fn note_use(&self) {
        if !self.used.load(Ordering::Relaxed) {
            self.used.store(true, Ordering::Relaxed);
        }
    }

    /// Render the path of `from` relative to `root` (Linux `d_path`).
    ///
    /// Walks parent pointers from `from` up to `root`, prepending each
    /// component name; the result is absolute from `root` (`"/"` when
    /// `from == root`). Returns `None` when `from` is not under `root`
    /// or when `from` (or any ancestor strictly below `root`) was
    /// dropped. A rename or unhash landing anywhere on the chain
    /// mid-render discards the sample and retries from scratch, so the
    /// result is never a torn mix of old and new names.
    ///
    /// The root itself is identified by pointer and its sequence is never
    /// read: its name is not rendered, so a detached (unhashed) root can
    /// still anchor a render of the live chain below it.
    pub fn d_path(from: &Dentry, root: &Dentry) -> Option<String> {
        loop {
            let render = match d_path_collect(from, root) {
                DPathCollect::Collected(render) => render,
                DPathCollect::Dead => return None,
                DPathCollect::Stale => continue,
            };
            if d_path_validate(from, &render) {
                return Some(render.path());
            }
            // A sequence moved between sampling and validation; re-sample.
        }
    }
}

/// One `d_path` sample: the component names from `from` up to (excluding)
/// `root`, bottom-up, with the sequence sampled for each dentry whose name
/// was read, so the whole render can be validated before use.
struct DPathRender {
    components: Vec<String>,
    /// Sequence sampled for `from` itself; `None` when `from == root`
    /// (nothing was sampled).
    from_sequence: Option<u64>,
    /// Ancestors strictly between `from` and `root`, bottom-up, kept alive
    /// with the sequence sampled while reading each one.
    chain: Vec<(TcbArc<Dentry>, u64)>,
}

impl DPathRender {
    fn path(&self) -> String {
        if self.components.is_empty() {
            return "/".to_string();
        }
        let mut path = String::new();
        for component in self.components.iter().rev() {
            path.push('/');
            path.push_str(component);
        }
        path
    }
}

enum DPathCollect {
    Collected(DPathRender),
    /// `from` is not under `root`, or `from` (or an ancestor) is unhashed.
    Dead,
    /// A sequence moved while a field was being read; the sample is stale
    /// and the caller retries.
    Stale,
}

/// Sample the chain from `from` up to `root`, one sequence-validated step
/// at a time. The root is matched by pointer before its sequence is read,
/// so an unhashed root can still anchor the render (its name is never
/// used); every dentry whose name IS rendered must be hashed and stable.
fn d_path_collect(from: &Dentry, root: &Dentry) -> DPathCollect {
    let mut components: Vec<String> = Vec::new();
    let mut chain: Vec<(TcbArc<Dentry>, u64)> = Vec::new();
    let mut from_sequence: Option<u64> = None;
    let mut current: &Dentry = from;
    // Keep-alive for `current` once it is a parent Arc.
    let mut current_arc: Option<TcbArc<Dentry>> = None;
    loop {
        if core::ptr::eq(current, root) {
            break;
        }
        let Some(sequence) = current.live_sequence() else {
            return DPathCollect::Dead;
        };
        let Some(name) = current.name() else {
            return DPathCollect::Stale;
        };
        let Some(parent) = current.parent() else {
            return DPathCollect::Stale;
        };
        // Record this dentry's sampled sequence before moving up: the
        // first step is `from` itself, later steps are parent Arcs.
        match current_arc.take() {
            Some(arc) => chain.push((arc, sequence)),
            None => from_sequence = Some(sequence),
        }
        let Some(parent) = parent else {
            return DPathCollect::Dead;
        };
        components.push(name);
        current_arc = Some(parent);
        current = current_arc.as_deref().expect("parent just stored");
    }
    DPathCollect::Collected(DPathRender {
        components,
        from_sequence,
        chain,
    })
}

/// Re-check every sequence sampled by [`d_path_collect`]. A rename or
/// unhash anywhere on the chain after sampling fails the whole render,
/// even if the change landed on a dentry already walked past.
fn d_path_validate(from: &Dentry, render: &DPathRender) -> bool {
    let Some(sequence) = render.from_sequence else {
        return true;
    };
    from.live_sequence_valid(sequence)
        && render
            .chain
            .iter()
            .all(|(dentry, sequence)| dentry.live_sequence_valid(*sequence))
}

struct DentryBucket {
    /// Arena-backed (#5565): snapshots are built by walkers/
    /// mutators in any domain and read locklessly by all.
    entries: TcbVec<TcbArc<Dentry>>,
    replace: usize,
    generation: u64,
}

/// Select cache-only dentries for replacement, retaining every directory
/// pin and every ancestor held by a child. The current bucket and this
/// proposed snapshot each own one reference. Anything above those two is
/// a user (or a retired RCU snapshot, conservatively retained).
///
/// A publisher rechecks the selected counts under the bucket writer lock.
/// The first owned reference obtained from an RCU lookup takes that same
/// lock, so it cannot race the final count check and unhash. Cloning an
/// already owned reference needs no lock: its original already pins it.
fn select_unused_dentries(
    entries: &mut TcbVec<TcbArc<Dentry>>,
    replace: &mut usize,
) -> Vec<TcbArc<Dentry>> {
    let mut unused = Vec::new();
    while entries.len() >= DENTRY_BUCKET_WAYS {
        let start = *replace % entries.len();
        let Some(index) = (0..entries.len())
            .map(|offset| (start + offset) % entries.len())
            .find(|index| TcbArc::strong_count(&entries[*index]) == 2)
        else {
            break;
        };
        unused.push(entries.remove(index));
        *replace = index;
    }
    unused
}

static DENTRY_BUCKETS: [RcuAtomic<DentryBucket>; DENTRY_BUCKET_COUNT] =
    [const { RcuAtomic::null() }; DENTRY_BUCKET_COUNT];
static DENTRY_WRITERS: [IrqSafeSpinLock<()>; DENTRY_BUCKET_COUNT] =
    [const { IrqSafeSpinLock::new(()) }; DENTRY_BUCKET_COUNT];

// The bucket sequence closes the lookup-vs-create race when no dentry existed
// at mutation start. Existing objects also carry their own sequence, as Linux
// dentries do. A count is used instead of odd/even parity because two writers
// may overlap after leaving the short bucket critical section.
static ACTIVE_MUTATIONS: [AtomicUsize; DENTRY_BUCKET_COUNT] =
    [const { AtomicUsize::new(0) }; DENTRY_BUCKET_COUNT];
static MUTATION_GENERATIONS: [AtomicU64; DENTRY_BUCKET_COUNT] =
    [const { AtomicU64::new(1) }; DENTRY_BUCKET_COUNT];

/// Marks a namespace mutation in a filesystem that participates in RCU walk.
///
/// Construct this before the first directory-entry change and retain it until
/// the change is fully visible. It holds no lock and may cross `.await`.
#[must_use = "an RCU path mutation must stay guarded until publication completes"]
pub struct PathMutationGuard {
    // Keep coverage coupled to the cache's size. A machine-word mask silently
    // omitted high chains when the cache grew beyond 64 buckets.
    buckets: Bitmap<DENTRY_BUCKET_COUNT>,
}

impl core::fmt::Debug for PathMutationGuard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PathMutationGuard")
            .field("buckets", &self.buckets)
            .finish()
    }
}

fn directory_key(directory: &dyn DirOps) -> (usize, u64, u64) {
    directory.dcache_identity()
}

fn hash(directory: (usize, u64, u64), name: &str, fold_case: bool) -> usize {
    let mut value = (directory.0 as u64) ^ 0xcbf2_9ce4_8422_2325;
    value ^= directory.1;
    value = value.wrapping_mul(0x100_0000_01b3);
    value ^= directory.2;
    value = value.wrapping_mul(0x100_0000_01b3);
    for byte in name.bytes() {
        let byte = if fold_case {
            byte.to_ascii_lowercase()
        } else {
            byte
        };
        value ^= u64::from(byte);
        value = value.wrapping_mul(0x100_0000_01b3);
    }
    value as usize % DENTRY_BUCKET_COUNT
}

/// Name comparison for dcache keys: byte-exact, unless the directory
/// declares case-insensitive names, in which case ASCII case folds —
/// mirroring the equivalence the filesystem's own lookup applies.
fn names_equal(fold_case: bool, cached: &str, name: &str) -> bool {
    if fold_case {
        cached.eq_ignore_ascii_case(name)
    } else {
        cached == name
    }
}

/// Mark every set bucket as under mutation, so `lookup_token` refuses
/// new publications into those chains until the guard drops.
fn mark_buckets_active(buckets: &Bitmap<DENTRY_BUCKET_COUNT>) {
    for bucket in buckets.iter_set() {
        ACTIVE_MUTATIONS[bucket].fetch_add(1, Ordering::AcqRel);
    }
}

/// Begin changing `names` in an RCU-walkable directory.
///
/// Every alias of each affected dentry is unhashed before the backing
/// namespace can change. An empty name list invalidates every child of the
/// directory. Unrelated hash chains remain available to RCU readers.
pub fn begin_path_mutation(parent: &dyn DirOps, names: &[&str]) -> PathMutationGuard {
    let parent_key = directory_key(parent);
    let fold_case = parent.dcache_case_insensitive();
    let mut buckets = if names.is_empty() {
        Bitmap::new_full()
    } else {
        Bitmap::new()
    };
    if !names.is_empty() {
        for name in names {
            buckets.set(hash(parent_key, name, fold_case));
        }
    }

    mark_buckets_active(&buckets);
    if names.is_empty() {
        for bucket in buckets.iter_set() {
            invalidate_bucket(parent, None, bucket, false);
        }
    } else {
        for name in names {
            invalidate_bucket(parent, Some(name), hash(parent_key, name, fold_case), false);
        }
    }
    PathMutationGuard { buckets }
}

/// Begin attaching a mount at `name` in `parent`.
///
/// Like [`begin_path_mutation`] for the one name, except only a negative
/// dentry is unhashed: a positive entry (a real mountpoint directory, or
/// the synthesised placeholder another mount at the same name already
/// published) keeps its identity, because recorded mountpoints point at
/// it. The guard still blocks token publication into the chain, so a
/// lookup that observed absence before the attach cannot publish a
/// negative over the mountpoint afterwards.
pub fn begin_mountpoint_attach(parent: &dyn DirOps, name: &str) -> PathMutationGuard {
    let parent_key = directory_key(parent);
    let fold_case = parent.dcache_case_insensitive();
    let bucket = hash(parent_key, name, fold_case);
    let mut buckets = Bitmap::new();
    buckets.set(bucket);
    mark_buckets_active(&buckets);
    invalidate_bucket(parent, Some(name), bucket, true);
    PathMutationGuard { buckets }
}

/// Begin a same-directory rename of `old_name` to `new_name`.
///
/// Like [`begin_path_mutation`] for both names — both hash chains are
/// guarded, so no concurrent lookup can publish a competing dentry for
/// either spelling while the rename runs — but only the DESTINATION is
/// unhashed (a rename-over victim is dead from the start). The source
/// dentry stays hashed under its old name until the caller moves it with
/// [`rename_dentry_same_dir`] once the backing rename has succeeded; a
/// refused rename therefore leaves the source exactly as it was. Hold
/// the returned guard until the move (or the refusal) is complete.
pub fn begin_path_rename(parent: &dyn DirOps, old_name: &str, new_name: &str) -> PathMutationGuard {
    let parent_key = directory_key(parent);
    let fold_case = parent.dcache_case_insensitive();
    let mut buckets = Bitmap::new();
    buckets.set(hash(parent_key, old_name, fold_case));
    buckets.set(hash(parent_key, new_name, fold_case));
    mark_buckets_active(&buckets);
    invalidate_bucket(
        parent,
        Some(new_name),
        hash(parent_key, new_name, fold_case),
        false,
    );
    PathMutationGuard { buckets }
}

/// Move every cached alias of (`parent`, `old_name`) to `new_name` in
/// place (Linux `d_move` for the same-parent case).
///
/// Each moved dentry keeps its identity — the same `Arc`, the same
/// parent — only its name changes, so a pin to the renamed directory
/// (and any child's parent chain through it) survives the rename and
/// [`Dentry::d_path`] renders the new name. The move is atomic with
/// respect to RCU readers: the bucket transfer runs under the writer
/// locks of both chains, and each name swap is bracketed by sequence
/// bumps, so a concurrent walk sees the old spelling, the new spelling,
/// or retries — never a torn mix.
///
/// Returns the first moved dentry, or `None` when nothing was cached
/// for the old name (cold dcache): the next lookup then publishes fresh
/// under the new name. A negative dentry for the old name is left alone
/// — the name is still absent after the rename — and a stale entry at
/// the new name is unhashed and dropped, so a rename-over victim never
/// shadows the moved dentry.
///
/// The caller must hold the [`begin_path_rename`] guard for both names:
/// without it a concurrent lookup could publish a second dentry for
/// either spelling while the move runs. Cross-directory renames are
/// NOT moved by this function — the moved dentry's parent pointer
/// cannot be re-pointed at this layer, where only the parent `DirOps`
/// (not its dentry) is in hand — so those keep the unhash + republish
/// path, as does `RENAME_EXCHANGE`, which swaps two names at once.
pub fn rename_dentry_same_dir(
    parent: &dyn DirOps,
    old_name: &str,
    new_name: &str,
) -> Option<TcbArc<Dentry>> {
    let parent_key = directory_key(parent);
    let fold_case = parent.dcache_case_insensitive();
    let old_bucket = hash(parent_key, old_name, fold_case);
    let new_bucket = hash(parent_key, new_name, fold_case);

    // Lock in index order; one lock when both names share a bucket.
    let (first, second) = if old_bucket <= new_bucket {
        (old_bucket, new_bucket)
    } else {
        (new_bucket, old_bucket)
    };
    let _first = DENTRY_WRITERS[first].lock();
    let _second = if second != first {
        Some(DENTRY_WRITERS[second].lock_nested(1))
    } else {
        None
    };
    let guard = narf_rcu::pin();

    let snapshot = |bucket: usize| -> (TcbVec<TcbArc<Dentry>>, usize, u64) {
        match DENTRY_BUCKETS[bucket].load(&guard).as_ref() {
            Some(bucket) => (bucket.entries.clone(), bucket.replace, bucket.generation),
            None => (TcbVec::new(), 0, 0),
        }
    };
    let publish =
        |bucket: usize, entries: TcbVec<TcbArc<Dentry>>, replace: usize, generation: u64| {
            DENTRY_BUCKETS[bucket].store(
                RcuOwned::new(DentryBucket {
                    entries,
                    replace,
                    generation: generation.wrapping_add(1),
                }),
                &guard,
            );
        };
    let is_source = |dentry: &Dentry| -> bool {
        dentry
            .name_under(&guard)
            .is_some_and(|cached| names_equal(fold_case, cached, old_name))
            && dentry_parent_directory_is(dentry, parent)
            && !dentry.is_negative()
            && dentry.read_sequence().is_some()
    };
    let is_victim = |dentry: &Dentry| -> bool {
        dentry
            .name_under(&guard)
            .is_some_and(|cached| names_equal(fold_case, cached, new_name))
            && dentry_parent_directory_is(dentry, parent)
    };

    let (mut old_entries, old_replace, old_generation) = snapshot(old_bucket);
    // Every positive, hashed alias of the old name moves. (A directory
    // reached through a bind mount has one alias per attachment; all of
    // them name the same entry, so all of them take the new name.)
    let mut moving: Vec<TcbArc<Dentry>> = Vec::new();
    old_entries.retain(|dentry| {
        if is_source(dentry) {
            moving.push(dentry.clone());
            false
        } else {
            true
        }
    });
    let moved = moving.first().cloned();
    if moving.is_empty() {
        return None;
    }
    // Swap each name before publication, so no snapshot ever pairs a
    // chain with the wrong spelling.
    for dentry in &moving {
        dentry.rename_name(new_name);
    }

    if new_bucket == old_bucket {
        // One chain holds both spellings: the sources left it, the
        // victims leave it, the moved dentries rejoin it. Length is
        // unchanged or smaller, so no eviction is needed.
        old_entries.retain(|dentry| {
            if is_victim(dentry) {
                dentry.unhash();
                false
            } else {
                true
            }
        });
        old_entries.extend(moving);
        publish(old_bucket, old_entries, old_replace, old_generation);
        return moved;
    }

    let (mut new_entries, mut new_replace, new_generation) = snapshot(new_bucket);
    // A stale entry at the new name is unhashed and dropped, so it can
    // never shadow the moved dentry. (The rename guard normally removed
    // it already; this is the defensive half for a caller that moved a
    // dentry without one.)
    new_entries.retain(|dentry| {
        if is_victim(dentry) {
            dentry.unhash();
            false
        } else {
            true
        }
    });
    // A move must not invalidate an unrelated cwd in a full destination
    // chain. Both bucket locks are held, including against RCU-to-owned
    // conversions, so only cache-only entries can be reclaimed here.
    for dentry in moving {
        for evicted in select_unused_dentries(&mut new_entries, &mut new_replace) {
            evicted.unhash();
        }
        new_entries.push(dentry);
    }
    publish(old_bucket, old_entries, old_replace, old_generation);
    publish(new_bucket, new_entries, new_replace, new_generation);
    moved
}

impl Drop for PathMutationGuard {
    fn drop(&mut self) {
        for bucket in self.buckets.iter_set() {
            MUTATION_GENERATIONS[bucket].fetch_add(1, Ordering::Release);
            ACTIVE_MUTATIONS[bucket].fetch_sub(1, Ordering::Release);
        }
        self.buckets = Bitmap::new();
    }
}

#[derive(Copy, Clone)]
pub(crate) struct LookupToken {
    bucket: usize,
    generation: u64,
    parent_sequence: u64,
}

/// Sample the hash-chain generation before a blocking filesystem lookup.
pub(crate) fn lookup_token(parent: &Dentry, name: &str) -> Option<LookupToken> {
    let parent_sequence = parent.read_sequence()?;
    let directory = parent.directory_ref()?;
    let bucket = hash(
        directory_key(directory),
        name,
        directory.dcache_case_insensitive(),
    );
    let before = MUTATION_GENERATIONS[bucket].load(Ordering::Acquire);
    if ACTIVE_MUTATIONS[bucket].load(Ordering::Acquire) != 0 {
        return None;
    }
    let after = MUTATION_GENERATIONS[bucket].load(Ordering::Acquire);
    (before == after && ACTIVE_MUTATIONS[bucket].load(Ordering::Acquire) == 0).then_some(
        LookupToken {
            bucket,
            generation: after,
            parent_sequence,
        },
    )
}

fn token_valid(parent: &Dentry, token: LookupToken) -> bool {
    parent.sequence_valid(token.parent_sequence)
        && ACTIVE_MUTATIONS[token.bucket].load(Ordering::Acquire) == 0
        && MUTATION_GENERATIONS[token.bucket].load(Ordering::Acquire) == token.generation
}

fn dentry_parent_directory_is(dentry: &Dentry, directory: &dyn DirOps) -> bool {
    let Some(parent) = dentry.parent.as_ref() else {
        return false;
    };
    let Some(parent_directory) = parent.directory_ref() else {
        return false;
    };
    directory_key(parent_directory) == directory_key(directory)
}

fn invalidate_bucket(
    parent: &dyn DirOps,
    name: Option<&str>,
    bucket_index: usize,
    only_negative: bool,
) {
    let fold_case = parent.dcache_case_insensitive();
    loop {
        // Build the replacement snapshot before taking the IRQ-safe writer
        // lock. Linux likewise allocates dentries outside d_lock and keeps the
        // hash critical section to validation, unlink, and publication.
        let guard = narf_rcu::pin();
        let current = DENTRY_BUCKETS[bucket_index].load(&guard);
        let Some(bucket) = current.as_ref() else {
            return;
        };
        let generation = bucket.generation;
        let replace = bucket.replace;
        let mut changed = false;
        let mut next = TcbVec::new();
        next.reserve(bucket.entries.len());
        for dentry in &bucket.entries {
            let matches = name.is_none_or(|name| {
                dentry
                    .name_under(&guard)
                    .is_some_and(|cached| names_equal(fold_case, cached, name))
            }) && dentry_parent_directory_is(dentry, parent)
                && (!only_negative || dentry.is_negative());
            if matches {
                changed = true;
            } else {
                next.push(dentry.clone());
            }
        }
        drop(guard);
        if !changed {
            return;
        }
        let next = RcuOwned::new(DentryBucket {
            entries: next,
            replace,
            generation: generation.wrapping_add(1),
        });

        let writer = DENTRY_WRITERS[bucket_index].lock();
        let guard = narf_rcu::pin();
        let current = DENTRY_BUCKETS[bucket_index].load(&guard);
        let Some(bucket) = current.as_ref() else {
            continue;
        };
        if bucket.generation != generation {
            continue;
        }
        for dentry in &bucket.entries {
            let matches = name.is_none_or(|name| {
                dentry
                    .name_under(&guard)
                    .is_some_and(|cached| names_equal(fold_case, cached, name))
            }) && dentry_parent_directory_is(dentry, parent)
                && (!only_negative || dentry.is_negative());
            if matches {
                dentry.unhash();
            }
        }
        DENTRY_BUCKETS[bucket_index].store(next, &guard);
        drop(guard);
        drop(writer);
        return;
    }
}

fn dentry_matches(
    guard: &ReadGuard<'static>,
    dentry: &Dentry,
    parent: &Dentry,
    name: &str,
) -> bool {
    let fold_case = parent
        .directory_ref()
        .is_some_and(|directory| directory.dcache_case_insensitive());
    dentry
        .name_under(guard)
        .is_some_and(|cached| names_equal(fold_case, cached, name))
        && dentry
            .parent
            .as_ref()
            .is_some_and(|candidate| core::ptr::eq(candidate.as_ref(), parent))
}

fn lookup_rcu<'guard>(
    guard: &'guard ReadGuard<'static>,
    parent: &Dentry,
    name: &str,
) -> Option<(&'guard TcbArc<Dentry>, u64, LookupToken)> {
    let directory = parent.directory_ref()?;
    if !directory.rcu_walkable() {
        return None;
    }
    let token = lookup_token(parent, name)?;
    let bucket = DENTRY_BUCKETS[token.bucket].load(guard);
    let child = bucket
        .as_ref()?
        .entries
        .iter()
        .rev()
        .find(|dentry| dentry_matches(guard, dentry, parent, name))?;
    let sequence = child.read_sequence()?;
    token_valid(parent, token).then_some((child, sequence, token))
}

fn merged_target(old: &DentryTarget, new: DentryTarget) -> DentryTarget {
    // A synthesised mountpoint placeholder never merges with a real
    // target: the real entry replaces it wholesale (the name was created
    // in the covering filesystem), and a placeholder published over a
    // real entry is dropped in favour of the real one.
    let old_placeholder = matches!(
        old,
        DentryTarget::Positive {
            mountpoint_placeholder: true,
            ..
        }
    );
    let new_placeholder = matches!(
        new,
        DentryTarget::Positive {
            mountpoint_placeholder: true,
            ..
        }
    );
    if old_placeholder != new_placeholder {
        return if old_placeholder { new } else { old.clone() };
    }
    match (old, new) {
        (
            DentryTarget::Positive {
                file: old_file,
                directory: old_directory,
                file_type: old_type,
                ..
            },
            DentryTarget::Positive {
                file,
                directory,
                file_type,
                mountpoint_placeholder,
            },
        ) => DentryTarget::Positive {
            file: file.or_else(|| old_file.clone()),
            directory: directory.or_else(|| old_directory.clone()),
            file_type: if file_type == FileType::Dir {
                *old_type
            } else {
                file_type
            },
            mountpoint_placeholder,
        },
        (_, new) => new,
    }
}

fn reusable_target(old: &DentryTarget, new: &DentryTarget) -> bool {
    // A synthesised mountpoint placeholder is never replaced by a
    // negative dentry: the name is absent from the covering filesystem
    // by construction, so every covering-fs lookup misses, and letting
    // that miss publish would shadow the mount. A real positive target
    // does replace it (handled by `merged_target`), and a placeholder
    // published over a real entry or another placeholder reuses the
    // entry already there, keeping mountpoint identity stable.
    match (old, new) {
        (
            DentryTarget::Positive {
                mountpoint_placeholder: true,
                ..
            },
            DentryTarget::Negative,
        ) => return true,
        (
            DentryTarget::Positive { .. },
            DentryTarget::Positive {
                mountpoint_placeholder: true,
                ..
            },
        ) => return true,
        (
            DentryTarget::Positive {
                mountpoint_placeholder: true,
                ..
            },
            DentryTarget::Positive { .. },
        ) => return false,
        _ => {}
    }
    match (old, new) {
        // Once a directory dentry is reachable, descendants may already name
        // it as their parent. Keep that identity stable even if a later
        // file-shaped lookup could add another inode-ops view.
        (
            DentryTarget::Positive {
                directory: Some(_), ..
            },
            DentryTarget::Positive { .. },
        ) => true,
        (
            DentryTarget::Positive { file: Some(_), .. },
            DentryTarget::Positive { file: Some(_), .. },
        ) => true,
        (DentryTarget::Negative, DentryTarget::Negative) => true,
        _ => false,
    }
}

fn cache(
    parent: &TcbArc<Dentry>,
    name: &str,
    token: LookupToken,
    target: DentryTarget,
) -> Option<TcbArc<Dentry>> {
    cache_with_token(parent, name, Some(token), target)
}

/// `token: None` is the mountpoint-attach publication: the caller holds
/// the [`begin_mountpoint_attach`] guard for the name, which is what
/// blocks competing publications, so there is no lookup token to
/// validate (the guard itself makes `lookup_token` refuse).
fn cache_with_token(
    parent: &TcbArc<Dentry>,
    name: &str,
    token: Option<LookupToken>,
    target: DentryTarget,
) -> Option<TcbArc<Dentry>> {
    register_reclaimer();
    parent.read_sequence()?;
    let directory = parent.directory_ref()?;
    if !directory.rcu_walkable() || token.is_some_and(|token| !token_valid(parent, token)) {
        return None;
    }
    let bucket_index = hash(
        directory_key(directory),
        name,
        directory.dcache_case_insensitive(),
    );
    if token.is_some_and(|token| token.bucket != bucket_index) {
        return None;
    }

    loop {
        let guard = narf_rcu::pin();
        let current = DENTRY_BUCKETS[bucket_index].load(&guard);
        let (mut entries, mut replace, generation) = current.as_ref().map_or_else(
            || {
                let mut entries = TcbVec::new();
                entries.reserve(DENTRY_BUCKET_WAYS);
                (entries, 0, 0)
            },
            |bucket| (bucket.entries.clone(), bucket.replace, bucket.generation),
        );

        // The guard stays live for the name match: the match borrows each
        // dentry's current spelling from its RCU name cell, and the old
        // spelling is only guaranteed alive while this guard is held.
        let existing = entries
            .iter()
            .position(|dentry| dentry_matches(&guard, dentry, parent.as_ref(), name));
        drop(guard);

        let reusable = existing.filter(|index| reusable_target(&entries[*index].target, &target));
        let merged = existing
            .map(|index| merged_target(&entries[index].target, target.clone()))
            .unwrap_or_else(|| target.clone());
        let dentry = TcbArc::new(Dentry {
            memory: charge_dentry(&merged),
            name: RcuAtomic::new(ArenaString::copy_from_str(name)),
            parent: Some(parent.clone()),
            target: merged,
            sequence: AtomicU64::new(1),
            hashed: AtomicBool::new(true),
            in_dcache: true,
            ticket: AtomicU64::new(0),
            used: AtomicBool::new(false),
        });

        let (replaced, unused) = if let Some(index) = existing {
            (
                Some(core::mem::replace(&mut entries[index], dentry.clone())),
                Vec::new(),
            )
        } else {
            let unused = select_unused_dentries(&mut entries, &mut replace);
            // A miss need not be cached. Keep negative probes bounded even
            // when every slot is held by a cwd, child, or retired snapshot.
            if entries.len() >= DENTRY_BUCKET_WAYS && dentry.is_negative() {
                return None;
            }
            entries.push(dentry.clone());
            (None, unused)
        };
        let next = RcuOwned::new(DentryBucket {
            entries,
            replace,
            generation: generation.wrapping_add(1),
        });

        let writer = DENTRY_WRITERS[bucket_index].lock();
        if token.is_some_and(|token| !token_valid(parent, token)) {
            return None;
        }
        let guard = narf_rcu::pin();
        let current = DENTRY_BUCKETS[bucket_index].load(&guard);
        let current_generation = current.as_ref().map_or(0, |bucket| bucket.generation);
        if current_generation != generation {
            continue;
        }
        if let Some(index) = reusable {
            let existing = current.as_ref()?.entries[index].clone();
            if existing.read_sequence().is_some() {
                existing.note_use();
                return Some(existing);
            }
            continue;
        }
        // RCU readers take this lock before acquiring their first owned
        // reference. A pin acquired while the snapshot was being built
        // cancels eviction, even when the bucket generation did not move.
        if unused
            .iter()
            .any(|dentry| TcbArc::strong_count(dentry) != 2)
        {
            continue;
        }
        for evicted in unused.into_iter().chain(replaced) {
            evicted.unhash();
        }
        name_lists::add(&dentry);
        DENTRY_BUCKETS[bucket_index].store(next, &guard);
        drop(guard);
        drop(writer);
        return Some(dentry);
    }
}

pub(crate) enum FastFile {
    Hit(TcbArc<dyn FileOps>),
    Negative,
    Retry,
}

pub(crate) enum FastDirectory {
    Hit(TcbArc<Dentry>),
    Negative,
    Retry,
}

/// Try a complete file lookup using only RCU dentry operations.
pub(crate) fn resolve_file(root: TcbArc<Dentry>, path: &str) -> FastFile {
    resolve_file_in(root, path, None)
}

/// [`resolve_file`]; on a hit, `parent` (when given) receives the directory
/// the file was found in, Linux `dget_parent` of the final dentry.
pub(crate) fn resolve_file_in(
    root: TcbArc<Dentry>,
    path: &str,
    parent: Option<&mut Option<TcbArc<dyn DirOps>>>,
) -> FastFile {
    if path.is_empty() || path.starts_with('/') {
        return FastFile::Retry;
    }
    let guard = narf_rcu::pin();
    let mut current = root.as_ref();
    let Some(mut current_sequence) = current.read_sequence() else {
        return FastFile::Retry;
    };
    let mut components = path
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .peekable();
    let Some(mut component) = components.next() else {
        return FastFile::Retry;
    };

    loop {
        if component == ".." {
            return FastFile::Retry;
        }
        let Some((child, child_sequence, token)) = lookup_rcu(&guard, current, component) else {
            return FastFile::Retry;
        };
        // Interlocking validation: after finding the child, prove the parent
        // was stable while the hash lookup ran. The child sequence protects
        // the next step and eventual conversion to a referenced result.
        if !current.sequence_valid(current_sequence) || !token_valid(current, token) {
            return FastFile::Retry;
        }
        // A synthesised mountpoint placeholder is not a name in this
        // filesystem: only a mount-table-aware walk may cross it, and
        // it does so by consulting the table, not by trusting the
        // placeholder's empty directory.
        if child.is_mountpoint_placeholder() {
            return FastFile::Retry;
        }
        let final_component = components.peek().is_none();
        if final_component {
            if child.file_type() == Some(FileType::Symlink) {
                return FastFile::Retry;
            }
            if !child.sequence_valid(child_sequence) || !token_valid(current, token) {
                return FastFile::Retry;
            }
            if child.is_negative() {
                return FastFile::Negative;
            }
            let Some(file) = child.file() else {
                return FastFile::Retry;
            };
            if let Some(parent) = parent {
                *parent = current.directory();
            }
            child.note_use();
            return FastFile::Hit(file);
        }
        if child.file_type() == Some(FileType::Symlink) || child.directory().is_none() {
            return FastFile::Retry;
        }
        current = child.as_ref();
        current_sequence = child_sequence;
        component = components.next().expect("peek reported a component");
    }
}

/// Try a complete directory lookup using only RCU dentry operations.
pub(crate) fn resolve_directory(root: TcbArc<Dentry>, path: &str) -> FastDirectory {
    if path.starts_with('/') {
        return FastDirectory::Retry;
    }
    if path.is_empty() {
        return FastDirectory::Hit(root);
    }
    let guard = narf_rcu::pin();
    let mut current = root.as_ref();
    let mut current_arc = None;
    let mut current_bucket = None;
    let Some(mut current_sequence) = current.read_sequence() else {
        return FastDirectory::Retry;
    };
    for component in path
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
    {
        if component == ".." {
            return FastDirectory::Retry;
        }
        let Some((child, child_sequence, token)) = lookup_rcu(&guard, current, component) else {
            return FastDirectory::Retry;
        };
        if !current.sequence_valid(current_sequence) || !token_valid(current, token) {
            return FastDirectory::Retry;
        }
        if child.is_negative() {
            return FastDirectory::Negative;
        }
        if child.is_mountpoint_placeholder() {
            return FastDirectory::Retry;
        }
        if child.file_type() == Some(FileType::Symlink) || child.directory().is_none() {
            return FastDirectory::Retry;
        }
        current = child.as_ref();
        current_arc = Some(child);
        current_bucket = Some(token.bucket);
        current_sequence = child_sequence;
    }
    // Serialize the first owned reference with cache-pressure eviction.
    let _writer = current_bucket.map(|bucket| DENTRY_WRITERS[bucket].lock());
    if current.sequence_valid(current_sequence) {
        current.note_use();
        FastDirectory::Hit(current_arc.map_or(root, TcbArc::clone))
    } else {
        FastDirectory::Retry
    }
}

pub(crate) fn cache_directory(
    parent: &TcbArc<Dentry>,
    name: &str,
    token: LookupToken,
    directory: TcbArc<dyn DirOps>,
) -> Option<TcbArc<Dentry>> {
    cache(
        parent,
        name,
        token,
        DentryTarget::Positive {
            file: None,
            directory: Some(directory),
            file_type: FileType::Dir,
            mountpoint_placeholder: false,
        },
    )
}

pub(crate) fn reference_directory(
    parent: &TcbArc<Dentry>,
    name: &str,
    directory: TcbArc<dyn DirOps>,
) -> TcbArc<Dentry> {
    let target = DentryTarget::Positive {
        file: None,
        directory: Some(directory),
        file_type: FileType::Dir,
        mountpoint_placeholder: false,
    };
    TcbArc::new(Dentry {
        memory: charge_dentry(&target),
        name: RcuAtomic::new(ArenaString::copy_from_str(name)),
        parent: Some(parent.clone()),
        target,
        sequence: AtomicU64::new(1),
        hashed: AtomicBool::new(false),
        in_dcache: false,
        ticket: AtomicU64::new(0),
        used: AtomicBool::new(false),
    })
}

pub(crate) fn cache_file(
    parent: &TcbArc<Dentry>,
    name: &str,
    token: LookupToken,
    file: TcbArc<dyn FileOps>,
    file_type: FileType,
) -> Option<TcbArc<Dentry>> {
    cache(
        parent,
        name,
        token,
        DentryTarget::Positive {
            file: Some(file),
            directory: None,
            file_type,
            mountpoint_placeholder: false,
        },
    )
}

pub(crate) fn cache_negative(parent: &TcbArc<Dentry>, name: &str, token: LookupToken) {
    let _ = cache(parent, name, token, DentryTarget::Negative);
}

/// The dentry currently cached for `name` under `parent`, positive or
/// negative, when the parent is RCU-walkable and hashed.
pub(crate) fn cached_child(parent: &TcbArc<Dentry>, name: &str) -> Option<TcbArc<Dentry>> {
    let guard = narf_rcu::pin();
    let (child, sequence, token) = lookup_rcu(&guard, parent.as_ref(), name)?;
    let _writer = DENTRY_WRITERS[token.bucket].lock();
    (child.sequence_valid(sequence) && token_valid(parent.as_ref(), token)).then(|| {
        child.note_use();
        TcbArc::clone(child)
    })
}

/// Publish the synthesised placeholder for a mountpoint name that does
/// not exist in the covering filesystem. The caller holds the
/// [`begin_mountpoint_attach`] guard for the name (which already
/// unhashed any negative entry). An existing positive entry — a real
/// mountpoint, or the placeholder a stacked mount published — is
/// returned unchanged. `None` when the parent cannot be cached under
/// (non-RCU-walkable filesystem, unhashed parent); the caller then
/// records a [`reference_mountpoint_placeholder`] instead.
pub(crate) fn publish_mountpoint_placeholder(
    parent: &TcbArc<Dentry>,
    name: &str,
    directory: TcbArc<dyn DirOps>,
    _attach: &PathMutationGuard,
) -> Option<TcbArc<Dentry>> {
    cache_with_token(
        parent,
        name,
        None,
        DentryTarget::Positive {
            file: None,
            directory: Some(directory),
            file_type: FileType::Dir,
            mountpoint_placeholder: true,
        },
    )
}

/// Unhashed placeholder for a mountpoint the dcache cannot hold. It
/// gives the mount a stable mountpoint identity and a `d_path` chain;
/// crossing into the mount is the mount table's job.
pub(crate) fn reference_mountpoint_placeholder(
    parent: &TcbArc<Dentry>,
    name: &str,
    directory: TcbArc<dyn DirOps>,
) -> TcbArc<Dentry> {
    let target = DentryTarget::Positive {
        file: None,
        directory: Some(directory),
        file_type: FileType::Dir,
        mountpoint_placeholder: true,
    };
    TcbArc::new(Dentry {
        memory: charge_dentry(&target),
        name: RcuAtomic::new(ArenaString::copy_from_str(name)),
        parent: Some(parent.clone()),
        target,
        sequence: AtomicU64::new(1),
        hashed: AtomicBool::new(false),
        in_dcache: false,
        ticket: AtomicU64::new(0),
        used: AtomicBool::new(false),
    })
}

/// Unhashed reference to an existing file mountpoint (a bind mount onto
/// a file the dcache could not hold).
pub(crate) fn reference_file(
    parent: &TcbArc<Dentry>,
    name: &str,
    file: TcbArc<dyn FileOps>,
    file_type: FileType,
) -> TcbArc<Dentry> {
    let target = DentryTarget::Positive {
        file: Some(file),
        directory: None,
        file_type,
        mountpoint_placeholder: false,
    };
    TcbArc::new(Dentry {
        memory: charge_dentry(&target),
        name: RcuAtomic::new(ArenaString::copy_from_str(name)),
        parent: Some(parent.clone()),
        target,
        sequence: AtomicU64::new(1),
        hashed: AtomicBool::new(false),
        in_dcache: false,
        ticket: AtomicU64::new(0),
        used: AtomicBool::new(false),
    })
}

/// Unhashed placeholder for a file-rooted mount whose mountpoint name
/// does not exist in the covering filesystem. Never published: a file
/// placeholder in the global dcache would expose the bound file object
/// to namespaces where the mount does not exist.
pub(crate) fn reference_mountpoint_file(
    parent: &TcbArc<Dentry>,
    name: &str,
    file: TcbArc<dyn FileOps>,
    file_type: FileType,
) -> TcbArc<Dentry> {
    let target = DentryTarget::Positive {
        file: Some(file),
        directory: None,
        file_type,
        mountpoint_placeholder: true,
    };
    TcbArc::new(Dentry {
        memory: charge_dentry(&target),
        name: RcuAtomic::new(ArenaString::copy_from_str(name)),
        parent: Some(parent.clone()),
        target,
        sequence: AtomicU64::new(1),
        hashed: AtomicBool::new(false),
        in_dcache: false,
        ticket: AtomicU64::new(0),
        used: AtomicBool::new(false),
    })
}

/// Remove exactly this placeholder from the dcache, if it is still the
/// cached entry for its name. A real entry that replaced it, and
/// aliases under other parent dentries, are left alone.
pub(crate) fn invalidate_mountpoint_placeholder(dentry: &TcbArc<Dentry>) {
    if !dentry.is_mountpoint_placeholder() || !dentry.is_cached() {
        return;
    }
    let Some(parent) = dentry.parent.as_ref() else {
        return;
    };
    let Some(directory) = parent.directory_ref() else {
        return;
    };
    let Some(name) = dentry.name() else {
        return;
    };
    let bucket_index = hash(
        directory_key(directory),
        &name,
        directory.dcache_case_insensitive(),
    );
    loop {
        let guard = narf_rcu::pin();
        let current = DENTRY_BUCKETS[bucket_index].load(&guard);
        let Some(bucket) = current.as_ref() else {
            return;
        };
        let generation = bucket.generation;
        let replace = bucket.replace;
        if !bucket
            .entries
            .iter()
            .any(|entry| core::ptr::eq(entry.as_ref(), dentry.as_ref()))
        {
            return;
        }
        let next = RcuOwned::new(DentryBucket {
            entries: bucket
                .entries
                .iter()
                .filter(|entry| !core::ptr::eq(entry.as_ref(), dentry.as_ref()))
                .cloned()
                .collect(),
            replace,
            generation: generation.wrapping_add(1),
        });
        drop(guard);
        let writer = DENTRY_WRITERS[bucket_index].lock();
        let guard = narf_rcu::pin();
        let current = DENTRY_BUCKETS[bucket_index].load(&guard);
        let Some(bucket) = current.as_ref() else {
            continue;
        };
        if bucket.generation != generation {
            continue;
        }
        dentry.unhash();
        DENTRY_BUCKETS[bucket_index].store(next, &guard);
        drop(guard);
        drop(writer);
        return;
    }
}

pub(crate) fn map_fast_file(result: FastFile) -> Option<Result<TcbArc<dyn FileOps>, FsError>> {
    match result {
        FastFile::Hit(file) => Some(Ok(file)),
        FastFile::Negative => Some(Err(FsError::NotFound)),
        FastFile::Retry => None,
    }
}

/// The data addresses of the inode objects a positive dentry names, as
/// [`evict_inode_dentries`] matches them.
fn target_addresses(dentry: &Dentry) -> [usize; 2] {
    match &dentry.target {
        DentryTarget::Positive {
            file, directory, ..
        } => [
            file.as_ref()
                .map_or(0, |f| TcbArc::as_ptr(f) as *const () as usize),
            directory
                .as_ref()
                .map_or(0, |d| TcbArc::as_ptr(d) as *const () as usize),
        ],
        DentryTarget::Negative => [0, 0],
    }
}

/// Whether `dentry` names one of `targets`, or is a child of one.
fn pins_target(dentry: &Dentry, targets: &[usize]) -> bool {
    let hit = |d: &Dentry| {
        target_addresses(d)
            .iter()
            .any(|&a| a != 0 && targets.contains(&a))
    };
    hit(dentry) || dentry.parent.as_deref().is_some_and(hit)
}

/// Unhash cache-only dentries of bucket `bucket_index` that [`pins_target`];
/// referenced paths remain live. Returns how many went.
fn evict_bucket_targets(bucket_index: usize, targets: &[usize]) -> usize {
    evict_from_bucket(bucket_index, true, |dentry| pins_target(dentry, targets))
}

/// Unhash the dentries of bucket `bucket_index` that `matches` picks, with
/// `unused` only those that nothing but the cache holds. Returns how many went.
fn evict_from_bucket(
    bucket_index: usize,
    unused: bool,
    matches: impl Fn(&TcbArc<Dentry>) -> bool,
) -> usize {
    let may_go = |dentry: &TcbArc<Dentry>| !unused || TcbArc::strong_count(dentry) == 2;
    loop {
        let guard = narf_rcu::pin();
        let current = DENTRY_BUCKETS[bucket_index].load(&guard);
        let Some(bucket) = current.as_ref() else {
            return 0;
        };
        let generation = bucket.generation;
        let replace = bucket.replace;
        let mut next = bucket.entries.clone();
        let mut gone = Vec::new();
        next.retain(|dentry| {
            if matches(dentry) && may_go(dentry) {
                gone.push(dentry.clone());
                false
            } else {
                true
            }
        });
        let evicted = gone.len();
        drop(guard);
        if evicted == 0 {
            return 0;
        }
        // Built outside the writer lock, as `invalidate_bucket` does.
        let next = RcuOwned::new(DentryBucket {
            entries: next,
            replace,
            generation: generation.wrapping_add(1),
        });
        let writer = DENTRY_WRITERS[bucket_index].lock();
        let guard = narf_rcu::pin();
        let current = DENTRY_BUCKETS[bucket_index].load(&guard);
        let Some(bucket) = current.as_ref() else {
            continue;
        };
        if bucket.generation != generation {
            continue;
        }
        if !gone.iter().all(may_go) {
            continue;
        }
        for dentry in &gone {
            dentry.unhash();
        }
        DENTRY_BUCKETS[bucket_index].store(next, &guard);
        drop(guard);
        drop(writer);
        return evicted;
    }
}

/// Drop the cached dentries that pin some inodes (fscrypt's
/// `evict_dentries_for_decrypted_inodes`: `d_prune_aliases`, plus
/// `shrink_dcache_parent` for a directory), so that only real users —
/// open files, working directories, mappings — still hold them.
///
/// `targets` are the data addresses of the inodes' [`FileOps`] /
/// [`DirOps`] objects (`Arc::as_ptr(&node) as *const () as usize`). Every
/// cache-only dentry naming one of them, and every cache-only child of one,
/// is unhashed. Referenced dentries (working directories, directory fds,
/// children) remain hashed and keep their live path and inode. When any
/// went, one RCU grace period is awaited so the
/// retired bucket snapshots release their references before the caller
/// counts what is left. Returns how many dentries were dropped.
pub async fn evict_inode_dentries(targets: &[usize]) -> usize {
    if targets.is_empty() {
        return 0;
    }
    let evicted: usize = (0..DENTRY_BUCKET_COUNT)
        .map(|bucket| evict_bucket_targets(bucket, targets))
        .sum();
    if evicted != 0 {
        narf_rcu::sync_async().await;
    }
    evicted
}

/// `shrink_dcache_for_umount`: drop every dentry of the superblock whose root
/// directory is `root`, and return once none is left. They hold its inodes, and
/// those the filesystem with its device. No mount of it is left, and no
/// directory of it is in use.
///
/// LINUX-GAP: a lookup by path that began before the last mount went holds no
/// reference on it, and may still add a name after this, which stays until
/// others push it out.
pub(crate) async fn shrink_dcache_for_umount(root: TcbArc<dyn DirOps>) {
    let superblock = directory_key(&*root).0;
    // A filesystem whose directories do not name their superblock has one
    // object for each, and `root` is above every name.
    let is_of = |dentry: &Dentry| {
        core::iter::successors(Some(dentry), |dentry| dentry.parent.as_deref())
            .filter_map(Dentry::directory_ref)
            .any(|directory| directory_key(directory).0 == superblock)
    };
    for bucket in 0..DENTRY_BUCKET_COUNT {
        evict_from_bucket(bucket, false, |dentry| is_of(dentry));
    }
    drop(root);
    // Retired buckets still hold them, and names that went earlier.
    narf_rcu::barrier().await;
}

mod tests {
    use super::*;
    use alloc::boxed::Box;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn high_bucket_name(parent: &dyn DirOps) -> String {
        (0..4096)
            .map(|n| alloc::format!("mutation-high-{n}"))
            .find(|name| hash(directory_key(parent), name, false) >= u64::BITS as usize)
            .expect("test name must exercise a bucket beyond one bitmap word")
    }

    fn smoke_dcache_mutation_rejects_late_negative_in_high_bucket() -> TestResult {
        let fs = crate::MemFs::new("dcache-high-negative");
        let dir = crate::FsInstance::root(&fs);
        let root = Dentry::root(TcbArc::clone(&dir));
        let name = high_bucket_name(dir.as_ref());
        // A filesystem lookup observed absence before the creator started.
        // Its negative publication must be rejected both during the write
        // and after it completes, even though no dentry existed to unhash.
        let token = lookup_token(&root, &name).unwrap();
        let mutation = begin_path_mutation(dir.as_ref(), &[&name]);
        let guarded = lookup_token(&root, &name).is_none() && !token_valid(&root, token);
        cache_negative(&root, &name, token);
        drop(mutation);
        cache_negative(&root, &name, token);
        if !guarded || token_valid(&root, token) {
            return TestResult::Fail(
                "high hash bucket escaped mutation lifetime/generation checks",
            );
        }
        if map_fast_file(resolve_file(TcbArc::clone(&root), &name)).is_some() {
            return TestResult::Fail("a stale negative was published across directory creation");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_mutation_rejects_late_negative_in_high_bucket
    );

    fn smoke_dcache_mutation_all_names_invalidates_high_bucket() -> TestResult {
        let fs = crate::MemFs::new("dcache-all-names");
        let dir = crate::FsInstance::root(&fs);
        let root = Dentry::root(TcbArc::clone(&dir));
        let name = high_bucket_name(dir.as_ref());
        let token = lookup_token(&root, &name).unwrap();
        cache_negative(&root, &name, token);
        if !matches!(
            map_fast_file(resolve_file(TcbArc::clone(&root), &name)),
            Some(Err(FsError::NotFound))
        ) {
            return TestResult::Fail("negative dentry fixture did not warm");
        }
        let mutation = begin_path_mutation(dir.as_ref(), &[]);
        let guarded = lookup_token(&root, &name).is_none();
        let unhashed = map_fast_file(resolve_file(TcbArc::clone(&root), &name)).is_none();
        drop(mutation);
        if !guarded
            || !unhashed
            || token_valid(&root, token)
            || map_fast_file(resolve_file(TcbArc::clone(&root), &name)).is_some()
        {
            return TestResult::Fail("whole-directory mutation omitted a high hash bucket");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_mutation_all_names_invalidates_high_bucket
    );

    fn smoke_dcache_mutation_duplicate_names_and_overlapping_writers() -> TestResult {
        let fs = crate::MemFs::new("dcache-overlap");
        let dir = crate::FsInstance::root(&fs);
        let root = Dentry::root(TcbArc::clone(&dir));
        let name = high_bucket_name(dir.as_ref());
        let bucket = hash(directory_key(dir.as_ref()), &name, false);
        let before = ACTIVE_MUTATIONS[bucket].load(Ordering::Acquire);
        let outer = begin_path_mutation(dir.as_ref(), &[&name, &name]);
        let outer_count = ACTIVE_MUTATIONS[bucket].load(Ordering::Acquire) == before + 1;
        let inner = begin_path_mutation(dir.as_ref(), &[&name]);
        let inner_count = ACTIVE_MUTATIONS[bucket].load(Ordering::Acquire) == before + 2;
        drop(inner);
        let still_guarded = lookup_token(&root, &name).is_none()
            && ACTIVE_MUTATIONS[bucket].load(Ordering::Acquire) == before + 1;
        drop(outer);
        if !outer_count
            || !inner_count
            || !still_guarded
            || ACTIVE_MUTATIONS[bucket].load(Ordering::Acquire) != before
            || lookup_token(&root, &name).is_none()
        {
            return TestResult::Fail(
                "duplicate names or overlapping writers unbalanced mutation counts",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_mutation_duplicate_names_and_overlapping_writers
    );

    /// Synchronous-only future poll, copied from the FAT smoke tests:
    /// the in-memory operations driven here complete on the first poll.
    fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
        use core::pin::Pin;
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn raw_waker() -> RawWaker {
            unsafe fn no_clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            unsafe fn no_op(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: the vtable functions are no-ops that never dereference
        // the null data pointer, so the `Waker::from_raw` contract holds.
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        // SAFETY: `fut` is a local owned by this function and is only
        // polled through `pinned`, satisfying the pin guarantee.
        let pinned = unsafe { Pin::new_unchecked(&mut fut) };
        match pinned.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    /// A case-insensitive directory composed the way FAT is: lookups match
    /// with `eq_ignore_ascii_case`, and every mutator takes a
    /// [`PathMutationGuard`] naming the caller's spelling for the whole
    /// backing change. The backing store is a case-sensitive MemFs root;
    /// this wrapper resolves the canonical (stored) spelling itself,
    /// exactly like FAT's directory scanner does. The wrapper keeps the
    /// trait-default `dcache_identity` (its own address), so the inner
    /// MemDir's own mutation guards key a different bucket space and
    /// cannot mask what this wrapper's guards do or fail to do.
    struct CaseInsensitiveDir {
        inner: TcbArc<dyn DirOps>,
    }

    impl CaseInsensitiveDir {
        fn canonical_name(&self, name: &str) -> Option<String> {
            self.inner
                .enumerate(0, usize::MAX)
                .into_iter()
                .find(|(entry, _)| entry.eq_ignore_ascii_case(name))
                .map(|(entry, _)| entry)
        }
    }

    impl DirOps for CaseInsensitiveDir {
        fn ino(&self) -> u64 {
            self.inner.ino()
        }

        fn rcu_walkable(&self) -> bool {
            true
        }

        fn dcache_case_insensitive(&self) -> bool {
            true
        }

        fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
            let canonical = self.canonical_name(name)?;
            self.inner.lookup(&canonical)
        }

        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = crate::DirEntry> + 'a> {
            self.inner.iter()
        }

        fn create<'a>(&'a self, name: &'a str) -> crate::FsFuture<'a, TcbArc<dyn FileOps>> {
            Box::pin(async move {
                let _path_mutation = begin_path_mutation(self, &[name]);
                self.inner.create(name).await
            })
        }

        fn unlink<'a>(&'a self, name: &'a str) -> crate::FsFuture<'a, ()> {
            Box::pin(async move {
                let _path_mutation = begin_path_mutation(self, &[name]);
                let canonical = self.canonical_name(name).ok_or(FsError::NotFound)?;
                self.inner.unlink(&canonical).await
            })
        }
    }

    fn smoke_dcache_mutation_invalidates_case_variant_aliases() -> TestResult {
        let fs = crate::MemFs::new("dcache-case-alias");
        let dir: TcbArc<dyn DirOps> = TcbArc::new(CaseInsensitiveDir {
            inner: crate::FsInstance::root(&fs),
        });
        let root = Dentry::root(TcbArc::clone(&dir));

        // A lookup under one spelling publishes a negative dentry.
        let token = lookup_token(&root, "MAKEFILE").unwrap();
        cache_negative(&root, "MAKEFILE", token);
        if !matches!(
            map_fast_file(resolve_file(TcbArc::clone(&root), "MAKEFILE")),
            Some(Err(FsError::NotFound))
        ) {
            return TestResult::Fail("negative dentry fixture did not warm");
        }

        // Create under a different case spelling, through the directory's
        // own guarded mutator. The create's teardown must unhash the
        // negative cached under the first spelling: both spellings name
        // the same entry to this filesystem.
        if !matches!(poll_once(dir.create("Makefile")), Some(Ok(_))) {
            return TestResult::Fail("create under an alias spelling failed");
        }
        if matches!(
            map_fast_file(resolve_file(TcbArc::clone(&root), "MAKEFILE")),
            Some(Err(FsError::NotFound))
        ) {
            return TestResult::Fail(
                "negative cached under one case spelling survived create under another",
            );
        }
        if dir.lookup("MAKEFILE").is_none() || dir.lookup("Makefile").is_none() {
            return TestResult::Fail("backing lookup lost the created file");
        }

        // Warm a positive under the create spelling, then unlink under
        // the first spelling. The positive must be torn down too, or
        // resolves keep returning a ghost for a deleted file.
        let token = lookup_token(&root, "Makefile").unwrap();
        let file = dir.lookup("Makefile").unwrap();
        cache_file(&root, "Makefile", token, file, crate::FileType::File);
        if !matches!(
            map_fast_file(resolve_file(TcbArc::clone(&root), "Makefile")),
            Some(Ok(_))
        ) {
            return TestResult::Fail("positive dentry fixture did not warm");
        }
        if !matches!(poll_once(dir.unlink("MAKEFILE")), Some(Ok(()))) {
            return TestResult::Fail("unlink under an alias spelling failed");
        }
        if matches!(
            map_fast_file(resolve_file(TcbArc::clone(&root), "Makefile")),
            Some(Ok(_))
        ) {
            return TestResult::Fail(
                "positive cached under one case spelling survived unlink under another",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_mutation_invalidates_case_variant_aliases
    );

    /// A directory whose lookups fail with an injected error until it is
    /// cleared — a device returning EIO, or a lookup abandoned because its
    /// caller was killed — and otherwise answer from a MemFs root.
    struct FaultyDir {
        inner: TcbArc<dyn DirOps>,
        fault: IrqSafeSpinLock<Option<FsError>>,
    }

    impl FaultyDir {
        fn injected(&self) -> Option<FsError> {
            *self.fault.lock()
        }
    }

    impl DirOps for FaultyDir {
        fn ino(&self) -> u64 {
            self.inner.ino()
        }

        fn rcu_walkable(&self) -> bool {
            true
        }

        fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
            self.try_lookup(name).ok()
        }

        fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
            self.try_lookup_dir(name).ok()
        }

        fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
            match self.injected() {
                Some(error) => Err(error),
                None => self.inner.try_lookup(name),
            }
        }

        fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
            match self.injected() {
                Some(error) => Err(error),
                None => self.inner.try_lookup_dir(name),
            }
        }

        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = crate::DirEntry> + 'a> {
            self.inner.iter()
        }
    }

    /// `present` (a file) and `sub/leaf` (a file in a directory) under a
    /// fault-injecting root.
    fn faulty_tree(
        name: &'static str,
    ) -> Result<(TcbArc<FaultyDir>, TcbArc<Dentry>), &'static str> {
        let fs = crate::MemFs::new(name);
        let inner = crate::FsInstance::root(&fs);
        if !matches!(poll_once(inner.create("present")), Some(Ok(_))) {
            return Err("creating the fixture file failed");
        }
        let Some(Ok(sub)) = poll_once(inner.mkdir("sub")) else {
            return Err("creating the fixture directory failed");
        };
        if !matches!(poll_once(sub.create("leaf")), Some(Ok(_))) {
            return Err("creating the fixture leaf failed");
        }
        let dir = TcbArc::new(FaultyDir {
            inner,
            fault: IrqSafeSpinLock::new(None),
        });
        let root = Dentry::root(TcbArc::clone(&dir) as TcbArc<dyn DirOps>);
        Ok((dir, root))
    }

    /// Whether the dcache holds a negative dentry for `path` (which would
    /// make every later RCU walk answer ENOENT without asking the
    /// filesystem).
    fn cached_negative(root: &TcbArc<Dentry>, path: &str) -> bool {
        matches!(
            map_fast_file(resolve_file(TcbArc::clone(root), path)),
            Some(Err(FsError::NotFound))
        ) || matches!(
            resolve_directory(TcbArc::clone(root), path),
            FastDirectory::Negative
        )
    }

    /// Every reference walk — sync and async, file- and directory-shaped,
    /// at the leaf and mid-path — returns the injected lookup failure, and
    /// leaves no negative dentry behind; once the failure clears, the same
    /// names resolve.
    fn lookup_failure_is_returned_and_never_cached(error: FsError) -> Result<(), &'static str> {
        let (dir, root) = faulty_tree("lookup-failure")?;
        *dir.fault.lock() = Some(error);

        if crate::resolve_dentry(TcbArc::clone(&root), "present").err() != Some(error) {
            return Err("sync walk did not return the leaf lookup's failure");
        }
        if crate::resolve_dentry(TcbArc::clone(&root), "sub/leaf").err() != Some(error) {
            return Err("sync walk did not return a mid-path lookup's failure");
        }
        if crate::resolve_directory_dentry(TcbArc::clone(&root), "sub").err() != Some(error) {
            return Err("sync directory walk did not return the lookup's failure");
        }
        match poll_once(crate::resolve_async_dentry(TcbArc::clone(&root), "present")) {
            Some(Err(found)) if found == error => {}
            _ => return Err("async walk did not return the leaf lookup's failure"),
        }
        match poll_once(crate::resolve_async_dentry(
            TcbArc::clone(&root),
            "sub/leaf",
        )) {
            Some(Err(found)) if found == error => {}
            _ => return Err("async walk did not return a mid-path lookup's failure"),
        }
        match poll_once(crate::resolve_directory_dentry_async(
            TcbArc::clone(&root),
            "sub",
        )) {
            Some(Err(found)) if found == error => {}
            _ => return Err("async directory walk did not return the lookup's failure"),
        }
        if cached_negative(&root, "present") || cached_negative(&root, "sub") {
            return Err("a failed lookup was cached as a negative dentry");
        }

        // The failure clears (the device recovers; another, live task
        // looks): the names are found, not answered from the dcache.
        *dir.fault.lock() = None;
        if crate::resolve_dentry(TcbArc::clone(&root), "present").is_err() {
            return Err("the file was not found once the lookup failure cleared");
        }
        match poll_once(crate::resolve_async_dentry(
            TcbArc::clone(&root),
            "sub/leaf",
        )) {
            Some(Ok(_)) => {}
            _ => return Err("the nested file was not found once the lookup failure cleared"),
        }
        Ok(())
    }

    fn verdict(outcome: Result<(), &'static str>) -> TestResult {
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }

    /// (a) A lookup that hits a device error is EIO to its caller and is
    /// not remembered as a miss.
    fn smoke_dcache_lookup_io_error_is_returned_not_cached() -> TestResult {
        verdict(lookup_failure_is_returned_and_never_cached(FsError::Io(
            narf_block::BlockError::IOError,
        )))
    }
    kernel_test_in!(
        "filesystem/dcache/lookup_errors",
        smoke_dcache_lookup_io_error_is_returned_not_cached
    );

    /// (b) A lookup abandoned because its caller was killed is EINTR to
    /// that caller only: the next lookup of the name finds it.
    fn smoke_dcache_lookup_interrupted_is_returned_not_cached() -> TestResult {
        verdict(lookup_failure_is_returned_and_never_cached(
            FsError::Interrupted,
        ))
    }
    kernel_test_in!(
        "filesystem/dcache/lookup_errors",
        smoke_dcache_lookup_interrupted_is_returned_not_cached
    );

    /// (c) A genuine miss is still cached negative, by both walks, so a
    /// repeated probe of an absent name never reaches the filesystem.
    fn smoke_dcache_lookup_miss_still_caches_negative() -> TestResult {
        verdict((|| {
            let (_dir, root) = faulty_tree("lookup-miss")?;
            if crate::resolve_dentry(TcbArc::clone(&root), "absent").err()
                != Some(FsError::NotFound)
            {
                return Err("sync walk of an absent name was not ENOENT");
            }
            if !cached_negative(&root, "absent") {
                return Err("sync walk did not cache the miss");
            }
            match poll_once(crate::resolve_async_dentry(
                TcbArc::clone(&root),
                "absent-async",
            )) {
                Some(Err(FsError::NotFound)) => {}
                _ => return Err("async walk of an absent name was not ENOENT"),
            }
            if !cached_negative(&root, "absent-async") {
                return Err("async walk did not cache the miss");
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache/lookup_errors",
        smoke_dcache_lookup_miss_still_caches_negative
    );

    /// A cached `root/a/b/c` chain: (backing dir, root, `a`, `c`).
    /// Every dentry is published through the resolver, so all of them are
    /// hashed and the parent pointers form the real cache chain.
    type DpathTree = (
        TcbArc<dyn DirOps>,
        TcbArc<Dentry>,
        TcbArc<Dentry>,
        TcbArc<Dentry>,
    );

    fn dpath_tree(name: &'static str) -> Result<DpathTree, &'static str> {
        let fs = crate::MemFs::new(name);
        let dir = crate::FsInstance::root(&fs);
        let root = Dentry::root(TcbArc::clone(&dir));
        let Some(Ok(a)) = poll_once(dir.mkdir("a")) else {
            return Err("creating the fixture directory a failed");
        };
        let Some(Ok(b)) = poll_once(a.mkdir("b")) else {
            return Err("creating the fixture directory b failed");
        };
        let Some(Ok(_c)) = poll_once(b.mkdir("c")) else {
            return Err("creating the fixture directory c failed");
        };
        let a_dentry = crate::resolve_directory_dentry(TcbArc::clone(&root), "a")
            .map_err(|_| "resolving the fixture directory a failed")?;
        let c_dentry = crate::resolve_directory_dentry(TcbArc::clone(&root), "a/b/c")
            .map_err(|_| "resolving the fixture directory a/b/c failed")?;
        Ok((dir, root, a_dentry, c_dentry))
    }

    fn collision_names(dir: &dyn DirOps, anchor: &str, count: usize) -> Vec<String> {
        let key = directory_key(dir);
        let bucket = hash(key, anchor, false);
        (0..500_000)
            .map(|n| alloc::format!("cwd-pressure-{n}"))
            .filter(|name| hash(key, name, false) == bucket)
            .take(count)
            .collect()
    }

    fn smoke_dcache_pressure_preserves_referenced_cwd_chain() -> TestResult {
        verdict((|| {
            let (dir, root, a, c) = dpath_tree("cwd-cache-pressure")?;
            // Exercise the fast walk's conversion to an owned reference,
            // then leave only that cwd pin holding its ancestor chain.
            let FastDirectory::Hit(cwd) = resolve_directory(root.clone(), "a/b/c") else {
                return Err("the fixture did not take the RCU directory walk");
            };
            drop(a);
            drop(c);
            let names = collision_names(dir.as_ref(), "a", DENTRY_BUCKET_WAYS * 4);
            if names.len() != DENTRY_BUCKET_WAYS * 4 {
                return Err("not enough colliding fixture names");
            }
            for name in names {
                let token = lookup_token(&root, &name).ok_or("no lookup token")?;
                cache_negative(&root, &name, token);
            }
            if Dentry::d_path(&cwd, &root).as_deref() != Some("/a/b/c") {
                return Err("cache pressure made the referenced cwd look deleted");
            }
            // Actual namespace invalidation must still kill the path.
            let _mutation = begin_path_mutation(dir.as_ref(), &["a"]);
            if Dentry::d_path(&cwd, &root).is_some() {
                return Err("a removed ancestor still rendered as a live cwd");
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_pressure_preserves_referenced_cwd_chain
    );

    /// Reclaim for the whole machine takes names that nobody is charged for, the oldest first: one
    /// that nobody uses at the first look, one that was looked up again at the next. One in use
    /// does not count until its user lets go of it. The names of another filesystem are on a list
    /// of their own. `vm.drop_caches` takes all that nobody uses.
    fn smoke_dcache_reclaim_takes_unused_names() -> TestResult {
        /// A root and three names below it, in the order in which they were cached.
        type Cached = (TcbArc<Dentry>, [TcbArc<Dentry>; 3]);

        /// Each name has a bucket that is not among the `taken` ones, which it is from then on.
        fn cached(fs: &crate::MemFs, taken: &mut Vec<usize>) -> Result<Cached, &'static str> {
            let dir = crate::FsInstance::root(fs);
            let root = Dentry::root(dir.clone());
            let mut names: Vec<(usize, String)> = Vec::new();
            for at in 0..64 {
                let name = alloc::format!("name{at}");
                let bucket = hash(directory_key(dir.as_ref()), &name, false);
                if names.len() < 3 && !taken.contains(&bucket) {
                    taken.push(bucket);
                    names.push((bucket, name));
                }
            }
            // If one went from a bucket later, its last table would hold what else was there.
            for (bucket, _) in &names {
                evict_from_bucket(*bucket, true, |_| true);
            }
            let mut cached = Vec::new();
            for (_, name) in &names {
                let file = poll_once(dir.create(name)).and_then(Result::ok);
                let file = file.ok_or("could not make a file")?;
                let token = lookup_token(&root, name).ok_or("no lookup token")?;
                let dentry = cache_file(&root, name, token, file, FileType::File);
                cached.push(dentry.ok_or("a name was not cached")?);
            }
            let names = <[TcbArc<Dentry>; 3]>::try_from(cached);
            Ok((root, names.map_err(|_| "the names share their buckets")?))
        }

        verdict((|| {
            let [one, other] = ["dcache-reclaim", "dcache-reclaim-2"].map(crate::MemFs::new);
            let mut taken = Vec::new();
            let (root, [free, again, kept]) = cached(&one, &mut taken)?;
            let (_other_root, other_names) = cached(&other, &mut taken)?;
            let (list, other_list) = (
                name_lists::place_of(&free),
                name_lists::place_of(&other_names[0]),
            );
            if list.0 != 0 || list == other_list {
                return Err("the names are not listed for the root and their superblock");
            }
            let other_names = other_names.map(|name| TcbArc::downgrade(&name));
            let looked_up = again.name().ok_or("the name is gone")?;
            let [free, again] = [free, again].map(|name| TcbArc::downgrade(&name));
            let is_gone = |name: &narf_lib::tcb_arena::TcbWeak<Dentry>| {
                name.upgrade().is_none_or(|name| name.is_dropped())
            };
            if !matches!(resolve_file(root.clone(), &looked_up), FastFile::Hit(_)) {
                return Err("the name is not found in the cache");
            }
            if name_lists::scan(list, 1, false) != 1 || !is_gone(&free) {
                return Err("reclaim did not take the oldest name");
            }
            // The next one was looked up, and the last one is in use.
            if name_lists::scan(list, 2, false) != 0 || is_gone(&again) {
                return Err("a name that was looked up did not stay for one more look");
            }
            if name_lists::scan(list, 8, false) != 1 || !is_gone(&again) {
                return Err("reclaim did not take a name at the second look");
            }
            if kept.is_dropped() || name_lists::counted(list) != 0 {
                return Err("a name in use went, or still counts");
            }
            if other_names.iter().any(is_gone) || name_lists::counted(other_list) != 3 {
                return Err("reclaim from one superblock took names of another");
            }
            let last = TcbArc::downgrade(&kept);
            drop(kept);
            if name_lists::counted(list) != 1 {
                return Err("a name that nobody uses any more does not count");
            }
            if name_lists::shrink(list.0, list.1, 0, false) != 0 || is_gone(&last) {
                return Err("a pass that has to leave the names alone took one");
            }
            narf_memory::reclaim::drop_slab();
            if !is_gone(&last) || !other_names.iter().all(is_gone) {
                return Err("a name that nobody uses outlives vm.drop_caches");
            }
            Ok(())
        })())
    }
    kernel_test_in!("filesystem/dcache", smoke_dcache_reclaim_takes_unused_names);

    fn smoke_dcache_full_bucket_retains_all_pinned_directories() -> TestResult {
        verdict((|| {
            let fs = crate::MemFs::new("cwd-pinned-bucket");
            let dir = crate::FsInstance::root(&fs);
            let root = Dentry::root(dir.clone());
            let names = collision_names(dir.as_ref(), "held", DENTRY_BUCKET_WAYS + 4);
            if names.len() != DENTRY_BUCKET_WAYS + 4 {
                return Err("not enough colliding fixture names");
            }
            let mut pins = Vec::new();
            for name in &names {
                let Some(Ok(child)) = poll_once(dir.mkdir(name)) else {
                    return Err("creating pinned directories failed");
                };
                let token = lookup_token(&root, name).ok_or("no lookup token")?;
                pins.push(cache_directory(&root, name, token, child).ok_or("no dentry")?);
            }
            for (name, pin) in names.iter().zip(&pins) {
                let cached = cached_child(&root, name).ok_or("a pinned directory was evicted")?;
                if !TcbArc::ptr_eq(pin, &cached)
                    || Dentry::d_path(pin, &root).as_deref()
                        != Some(alloc::format!("/{name}").as_str())
                {
                    return Err("a pinned directory lost its identity or path");
                }
            }
            // Inode pruning is cache reclamation too, not directory removal.
            let target = TcbArc::as_ptr(&dir) as *const () as usize;
            let bucket = hash(directory_key(dir.as_ref()), &names[0], false);
            if evict_bucket_targets(bucket, &[target]) != 0 || pins.iter().any(|p| p.is_dropped()) {
                return Err("inode pruning invalidated a referenced path");
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_full_bucket_retains_all_pinned_directories
    );

    fn smoke_dpath_renders_nested_path() -> TestResult {
        verdict((|| {
            let (_dir, root, _a, c) = dpath_tree("dpath-render")?;
            if Dentry::d_path(&c, &root).as_deref() != Some("/a/b/c") {
                return Err("d_path did not render /a/b/c for a nested dentry");
            }
            Ok(())
        })())
    }
    kernel_test_in!("filesystem/dcache", smoke_dpath_renders_nested_path);

    /// The last reference to the end of a path takes the way there with it,
    /// however long that is.
    fn smoke_dentry_drop_of_a_deep_path() -> TestResult {
        const DEPTH: usize = 50_000;
        let fs = crate::MemFs::new("dentry-deep");
        let dir = crate::FsInstance::root(&fs);
        let root = Dentry::root(TcbArc::clone(&dir));
        let mut end = TcbArc::clone(&root);
        for _ in 0..DEPTH {
            end = reference_directory(&end, "d", TcbArc::clone(&dir));
        }
        let middle = {
            let mut at = TcbArc::clone(&end);
            for _ in 0..DEPTH / 2 {
                let Some(above) = at.parent.clone() else {
                    return TestResult::Fail("a dentry lost its parent");
                };
                at = above;
            }
            at
        };
        drop(end);
        // What somebody still has stays, with all that is above it.
        if TcbArc::strong_count(&middle) != 1 || TcbArc::strong_count(&root) != 2 {
            return TestResult::Fail("the wrong part of a path was freed");
        }
        drop(middle);
        if TcbArc::strong_count(&root) != 1 {
            return TestResult::Fail("a path stayed when its end was dropped");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/dcache", smoke_dentry_drop_of_a_deep_path);

    fn smoke_dpath_root_renders_slash() -> TestResult {
        verdict((|| {
            let (_dir, root, _a, _c) = dpath_tree("dpath-root")?;
            if Dentry::d_path(&root, &root).as_deref() != Some("/") {
                return Err("d_path did not render / for the root itself");
            }
            Ok(())
        })())
    }
    kernel_test_in!("filesystem/dcache", smoke_dpath_root_renders_slash);

    fn smoke_dentry_name_parent_accessors() -> TestResult {
        verdict((|| {
            let (_dir, root, a, c) = dpath_tree("dpath-accessors")?;
            if a.name().as_deref() != Some("a") || c.name().as_deref() != Some("c") {
                return Err("Dentry::name did not return the cached name");
            }
            if !matches!(root.parent(), Some(None)) {
                return Err("the root dentry reported a parent");
            }
            let Some(Some(parent)) = c.parent() else {
                return Err("Dentry::parent did not return the cached parent");
            };
            if parent.name().as_deref() != Some("b") {
                return Err("Dentry::parent did not return the b dentry");
            }
            Ok(())
        })())
    }
    kernel_test_in!("filesystem/dcache", smoke_dentry_name_parent_accessors);

    fn smoke_dpath_unhashed_from_returns_none() -> TestResult {
        verdict((|| {
            let (_dir, root, _a, c) = dpath_tree("dpath-unhashed-from")?;
            // Dropping a cached dentry (rename/unlink) kills it: there is
            // no live name to render.
            c.unhash();
            if Dentry::d_path(&c, &root).is_some() {
                return Err("d_path rendered a path for a dropped dentry");
            }
            if c.parent().is_some() {
                return Err("a dropped dentry still reported a parent");
            }
            Ok(())
        })())
    }
    kernel_test_in!("filesystem/dcache", smoke_dpath_unhashed_from_returns_none);

    fn smoke_dpath_renders_dentry_the_cache_never_held() -> TestResult {
        verdict((|| {
            let (dir, root, a, _c) = dpath_tree("dpath-reference")?;
            // A walk through a directory the cache refuses (procfs, an
            // overlay, FUSE: no RCU walk) holds reference dentries that
            // were never hashed. They were never dropped either, so they
            // render and climb like any live dentry (Linux `d_path`);
            // otherwise every such walk lost its result.
            let ghost = reference_directory(&a, "ghost", TcbArc::clone(&dir));
            let inner = reference_directory(&ghost, "inner", TcbArc::clone(&dir));
            if Dentry::d_path(&inner, &root).as_deref() != Some("/a/ghost/inner") {
                return Err("d_path did not render a chain of reference dentries");
            }
            let Some(Some(parent)) = inner.parent() else {
                return Err("a reference dentry did not report its parent");
            };
            if !TcbArc::ptr_eq(&parent, &ghost) || ghost.name().as_deref() != Some("ghost") {
                return Err("a reference dentry's parent or name was wrong");
            }
            // A reference dentry below a dropped ancestor is still dead.
            a.unhash();
            if Dentry::d_path(&inner, &root).is_some() {
                return Err("d_path rendered a reference dentry across a dropped ancestor");
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dpath_renders_dentry_the_cache_never_held
    );

    fn smoke_dpath_unhashed_ancestor_returns_none() -> TestResult {
        verdict((|| {
            let (_dir, root, a, c) = dpath_tree("dpath-unhashed-ancestor")?;
            // Unhashing `a` (rename/unlink) kills the chain below it:
            // the live `c` dentry can no longer be spelled from `root`.
            a.unhash();
            if Dentry::d_path(&c, &root).is_some() {
                return Err("d_path rendered a path across an unhashed ancestor");
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dpath_unhashed_ancestor_returns_none
    );

    fn smoke_dpath_not_under_root_returns_none() -> TestResult {
        verdict((|| {
            let (_dir, root, _a, _c) = dpath_tree("dpath-outside-root")?;
            let (_dir2, _root2, _a2, c2) = dpath_tree("dpath-outside-root-2")?;
            if Dentry::d_path(&c2, &root).is_some() {
                return Err("d_path rendered a path for a dentry outside the root");
            }
            Ok(())
        })())
    }
    kernel_test_in!("filesystem/dcache", smoke_dpath_not_under_root_returns_none);

    /// A rename through the filesystem moves the cached dentry in place:
    /// the same `a` object answers under the new name, and a child below
    /// it renders the new spelling — a pin to the renamed directory (or
    /// to anything under it) survives the rename instead of reading as
    /// deleted.
    fn smoke_dpath_renamed_dentry_renders_new_name() -> TestResult {
        verdict((|| {
            let (dir, root, a, _c) = dpath_tree("dpath-rename")?;
            if !matches!(poll_once(dir.rename("a", "a2")), Some(Ok(()))) {
                return Err("renaming the fixture directory failed");
            }
            if crate::resolve_directory_dentry(TcbArc::clone(&root), "a/b/c").is_ok() {
                return Err("the old spelling still resolved after the rename");
            }
            let c2 = crate::resolve_directory_dentry(TcbArc::clone(&root), "a2/b/c")
                .map_err(|_| "resolving the renamed directory a2/b/c failed")?;
            if Dentry::d_path(&c2, &root).as_deref() != Some("/a2/b/c") {
                return Err("d_path did not render the renamed directory's new name");
            }
            // Identity: the `a` dentry the test already holds is the
            // parent of `b` under the new spelling — the rename moved
            // the object, it did not publish a replacement.
            let Some(Some(b2)) = c2.parent() else {
                return Err("the renamed child's parent did not resolve");
            };
            let Some(Some(a2)) = b2.parent() else {
                return Err("the renamed directory's parent did not resolve");
            };
            if !TcbArc::ptr_eq(&a, &a2) {
                return Err("the rename published a new dentry instead of moving the old one");
            }
            if a.name().as_deref() != Some("a2") {
                return Err("the moved dentry did not take the new name");
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dpath_renamed_dentry_renders_new_name
    );

    /// The in-place move itself, without a filesystem rename: the same
    /// `a` object comes back, its name is the new spelling, the child
    /// below it renders the new name, the old spelling stops resolving,
    /// and the new spelling resolves to the same object.
    fn smoke_dcache_rename_same_dir_keeps_identity() -> TestResult {
        verdict((|| {
            let (dir, root, a, c) = dpath_tree("dcache-rename-identity")?;
            let moved = {
                let _guard = begin_path_rename(dir.as_ref(), "a", "a2");
                rename_dentry_same_dir(dir.as_ref(), "a", "a2")
            };
            let Some(moved) = moved else {
                return Err("the rename moved nothing for a cached directory");
            };
            if !TcbArc::ptr_eq(&a, &moved) {
                return Err("the rename returned a different dentry object");
            }
            if a.name().as_deref() != Some("a2") {
                return Err("the moved dentry did not take the new name");
            }
            if Dentry::d_path(&c, &root).as_deref() != Some("/a2/b/c") {
                return Err("a child's d_path did not render the new name");
            }
            if matches!(
                resolve_directory(TcbArc::clone(&root), "a"),
                FastDirectory::Hit(_)
            ) {
                return Err("the old spelling still resolved after the rename");
            }
            match resolve_directory(TcbArc::clone(&root), "a2") {
                FastDirectory::Hit(found) if TcbArc::ptr_eq(&a, &found) => {}
                _ => return Err("the new spelling did not resolve to the moved dentry"),
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_rename_same_dir_keeps_identity
    );

    /// A rename of a name nothing cached moves nothing, returns `None`,
    /// and leaves the live chain alone; the next lookup publishes fresh
    /// under the new name as before.
    fn smoke_dcache_rename_cold_name_returns_none() -> TestResult {
        verdict((|| {
            let (dir, root, _a, c) = dpath_tree("dcache-rename-cold")?;
            let moved = {
                let _guard = begin_path_rename(dir.as_ref(), "ghost", "ghost2");
                rename_dentry_same_dir(dir.as_ref(), "ghost", "ghost2")
            };
            if moved.is_some() {
                return Err("the rename moved a dentry that was never cached");
            }
            if Dentry::d_path(&c, &root).as_deref() != Some("/a/b/c") {
                return Err("a cold rename disturbed the live chain");
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_rename_cold_name_returns_none
    );

    /// Renaming over an existing name unhashes the victim: the moved
    /// directory answers under the new name and the victim file no
    /// longer does.
    fn smoke_dcache_rename_over_victim_unhashes_it() -> TestResult {
        verdict((|| {
            let (dir, root, a, _c) = dpath_tree("dcache-rename-victim")?;
            if !matches!(poll_once(dir.create("target")), Some(Ok(_))) {
                return Err("creating the victim file failed");
            }
            // Warm the victim through the reference walk, which publishes
            // its dentry; the fast walk below then answers from the cache.
            if crate::resolve_dentry(TcbArc::clone(&root), "target").is_err() {
                return Err("resolving the victim file failed");
            }
            if !matches!(
                map_fast_file(resolve_file(TcbArc::clone(&root), "target")),
                Some(Ok(_))
            ) {
                return Err("the victim file fixture did not warm");
            }
            let moved = {
                let _guard = begin_path_rename(dir.as_ref(), "a", "target");
                rename_dentry_same_dir(dir.as_ref(), "a", "target")
            };
            let Some(moved) = moved else {
                return Err("the rename moved nothing for a cached directory");
            };
            if !TcbArc::ptr_eq(&a, &moved) {
                return Err("the rename returned a different dentry object");
            }
            match resolve_directory(TcbArc::clone(&root), "target") {
                FastDirectory::Hit(found) if TcbArc::ptr_eq(&a, &found) => {}
                _ => return Err("the new spelling did not resolve to the moved dentry"),
            }
            if matches!(
                map_fast_file(resolve_file(TcbArc::clone(&root), "target")),
                Some(Ok(_))
            ) {
                return Err("the victim file still answered under the renamed-over name");
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_rename_over_victim_unhashes_it
    );

    /// The documented boundary: a cross-directory rename keeps the
    /// unhash + republish path — the moved dentry's parent pointer
    /// cannot be re-pointed at the `DirOps` layer, where the new parent
    /// dentry is not in hand — so a pin to the moved directory reads as
    /// deleted until a later lane wires the cross-directory move.
    fn smoke_dcache_rename_cross_dir_still_republishes() -> TestResult {
        verdict((|| {
            let (dir, root, a, c) = dpath_tree("dcache-rename-cross-dir")?;
            let Some(Ok(dest)) = poll_once(dir.mkdir("dest")) else {
                return Err("creating the destination directory failed");
            };
            if !matches!(
                poll_once(dir.rename_to("a", dest.as_ref(), "a2", 0)),
                Some(Ok(()))
            ) {
                return Err("renaming the fixture directory across directories failed");
            }
            // The old dentry is unhashed: the child's chain through it
            // no longer renders.
            if Dentry::d_path(&c, &root).is_some() {
                return Err("d_path rendered across an unhashed cross-directory rename");
            }
            if a.name().is_some() {
                return Err("the unhashed source dentry still reported a name");
            }
            // And the new spelling resolves fresh under the destination.
            let c2 = crate::resolve_directory_dentry(TcbArc::clone(&root), "dest/a2/b/c")
                .map_err(|_| "resolving the cross-directory renamed path failed")?;
            if Dentry::d_path(&c2, &root).as_deref() != Some("/dest/a2/b/c") {
                return Err("d_path did not render the cross-directory renamed path");
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_rename_cross_dir_still_republishes
    );

    /// The retry half of `d_path`: a sequence change landing between
    /// sampling the chain and validating it discards the sample instead of
    /// rendering a torn path, and the public render re-samples from
    /// scratch. The change is injected between the two phases the retry
    /// loop guards — exactly the window a concurrent rename would land
    /// in — by advancing `a`'s sequence after collecting the sample.
    fn smoke_dpath_sequence_change_mid_render_retries() -> TestResult {
        verdict((|| {
            let (_dir, root, a, c) = dpath_tree("dpath-retry")?;
            let render = match d_path_collect(&c, &root) {
                DPathCollect::Collected(render) => render,
                _ => return Err("collecting a live chain failed"),
            };
            if !d_path_validate(&c, &render) {
                return Err("a fresh sample failed validation");
            }
            a.sequence.fetch_add(1, Ordering::AcqRel);
            if d_path_validate(&c, &render) {
                return Err("a stale sample passed validation");
            }
            if Dentry::d_path(&c, &root).as_deref() != Some("/a/b/c") {
                return Err("the render did not retry to a fresh path after the sequence moved");
            }
            Ok(())
        })())
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dpath_sequence_change_mid_render_retries
    );

    /// A synthesised mountpoint placeholder (#3271): attach invalidates
    /// the parent's negative entry, a later negative publication cannot
    /// replace the placeholder, the fast path never returns it, a real
    /// directory replaces it, and targeted invalidation removes exactly
    /// it.
    fn smoke_dcache_mountpoint_placeholder_protection() -> TestResult {
        let fs = crate::MemFs::new("dcache-placeholder");
        let dir = crate::FsInstance::root(&fs);
        let root = Dentry::root(TcbArc::clone(&dir));
        // A negative entry predates the attach.
        let token = lookup_token(&root, "fresh").unwrap();
        cache_negative(&root, "fresh", token);
        if !matches!(
            map_fast_file(resolve_file(TcbArc::clone(&root), "fresh")),
            Some(Err(FsError::NotFound))
        ) {
            return TestResult::Fail("negative dentry fixture did not warm");
        }
        let guard = begin_mountpoint_attach(dir.as_ref(), "fresh");
        let Some(placeholder) = publish_mountpoint_placeholder(
            &root,
            "fresh",
            crate::mountpoint_placeholder_dir(),
            &guard,
        ) else {
            return TestResult::Fail("placeholder publication failed");
        };
        drop(guard);
        if !placeholder.is_mountpoint_placeholder() || !placeholder.is_cached() {
            return TestResult::Fail("published entry is not a cached placeholder");
        }
        // The fast path treats it as absent-without-publishing: Retry,
        // never a hit and never a negative.
        if !matches!(
            resolve_directory(TcbArc::clone(&root), "fresh"),
            FastDirectory::Retry
        ) || !matches!(resolve_file(TcbArc::clone(&root), "fresh"), FastFile::Retry)
        {
            return TestResult::Fail("fast path returned the placeholder");
        }
        // A covering-filesystem miss cannot publish a negative over it.
        let token = lookup_token(&root, "fresh").unwrap();
        cache_negative(&root, "fresh", token);
        match cached_child(&root, "fresh") {
            Some(cached) if TcbArc::ptr_eq(&cached, &placeholder) => {}
            _ => return TestResult::Fail("a negative dentry replaced the placeholder"),
        }
        // Targeted invalidation removes exactly the placeholder, and a
        // negative can publish afterwards.
        invalidate_mountpoint_placeholder(&placeholder);
        if placeholder.is_cached() || cached_child(&root, "fresh").is_some() {
            return TestResult::Fail("placeholder survived targeted invalidation");
        }
        let token = lookup_token(&root, "fresh").unwrap();
        cache_negative(&root, "fresh", token);
        if !matches!(
            map_fast_file(resolve_file(TcbArc::clone(&root), "fresh")),
            Some(Err(FsError::NotFound))
        ) {
            return TestResult::Fail("negative did not publish after invalidation");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_mountpoint_placeholder_protection
    );

    /// fscrypt's `evict_dentries_for_decrypted_inodes`: evicting a file's
    /// dentries unhashes the ones naming it and only those, and once the
    /// grace period passed nothing in the cache holds the file any more.
    fn smoke_dcache_evict_inode_dentries_drops_cached_references() -> TestResult {
        let fs = crate::MemFs::new("dcache-evict-inode");
        let dir = crate::FsInstance::root(&fs);
        let root = Dentry::root(TcbArc::clone(&dir));
        if poll_once(dir.create("victim")).is_none() || poll_once(dir.create("other")).is_none() {
            return TestResult::Fail("create failed");
        }
        let (Some(victim), Some(other)) = (dir.lookup("victim"), dir.lookup("other")) else {
            return TestResult::Fail("lookup failed");
        };
        let cached = |name: &str, file: &TcbArc<dyn FileOps>| {
            lookup_token(&root, name).and_then(|token| {
                cache_file(&root, name, token, file.clone(), crate::FileType::File)
            })
        };
        let (Some(victim_dentry), Some(_)) = (cached("victim", &victim), cached("other", &other))
        else {
            return TestResult::Fail("caching the fixtures failed");
        };
        let before = TcbArc::strong_count(&victim);
        let target = TcbArc::as_ptr(&victim) as *const () as usize;
        drop(victim_dentry);
        let targets = [target];
        let mut fut = Box::pin(evict_inode_dentries(&targets));
        let mut evicted = None;
        for _ in 0..1_000_000 {
            if let Some(n) = poll_once(fut.as_mut()) {
                evicted = Some(n);
                break;
            }
        }
        if evicted != Some(1) {
            return TestResult::Fail("not exactly the one dentry naming the file was evicted");
        }
        if cached_child(&root, "victim").is_some() || cached_child(&root, "other").is_none() {
            return TestResult::Fail("eviction hit the wrong dentry");
        }
        if TcbArc::strong_count(&victim) >= before {
            return TestResult::Fail("the evicted dentry still holds the file");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/dcache",
        smoke_dcache_evict_inode_dentries_drops_cached_references
    );
}

/// Process root/cwd pinning decision core (#3177; Linux `fs_struct`
/// root/pwd as `struct path` {mnt, dentry}, fs/fs_struct.c +
/// namei.c `follow_dotdot`): storing root/cwd as strings lets a
/// rename or a recreated path silently retarget them. The pinned
/// form is (mount id, inode id); resolution of `..` and absolute
/// paths is decided against the pin, never against a string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub struct FsPin {
    pub mount_id: u64,
    pub inode_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum PathStart {
    /// Absolute path: start at the pinned root.
    Root(FsPin),
    /// Relative path: start at the pinned cwd.
    Cwd(FsPin),
    /// `AT_FDCWD`-style explicit dirfd pin.
    Dirfd(FsPin),
}

#[cfg(test)]
pub fn path_start(absolute: bool, root: FsPin, cwd: FsPin, dirfd: Option<FsPin>) -> PathStart {
    if absolute {
        PathStart::Root(root)
    } else if let Some(pin) = dirfd {
        PathStart::Dirfd(pin)
    } else {
        PathStart::Cwd(cwd)
    }
}

/// `..` at a directory: Linux `follow_dotdot` climbs to the mount's
/// mountpoint parent when at a mount root, stays at the process root
/// (chroot jail: `..` at root is root), and otherwise goes to the
/// parent directory. The jail check compares pins, so a renamed root
/// directory is still the jail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum DotDotStep {
    ParentDir,
    CrossMountUp { mountpoint: FsPin },
    StayAtRoot,
}

#[cfg(test)]
pub fn dotdot_step(
    current: FsPin,
    root: FsPin,
    at_mount_root: bool,
    mountpoint: Option<FsPin>,
) -> DotDotStep {
    if current == root {
        DotDotStep::StayAtRoot
    } else if at_mount_root {
        match mountpoint {
            Some(pin) => DotDotStep::CrossMountUp { mountpoint: pin },
            None => DotDotStep::StayAtRoot,
        }
    } else {
        DotDotStep::ParentDir
    }
}

/// getcwd verdict from the pin: a deleted cwd (link count zero and
/// unhashed) is `-ENOENT` even if the path string was recreated;
/// a renamed cwd renders its new name (the pin followed the inode).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum GetcwdVerdict {
    RenderFromPin,
    DeletedCwdEnoent,
    CwdOutsideRoot,
}

#[cfg(test)]
pub fn getcwd_verdict(cwd_deleted: bool, cwd_under_root: bool) -> GetcwdVerdict {
    if cwd_deleted {
        GetcwdVerdict::DeletedCwdEnoent
    } else if !cwd_under_root {
        GetcwdVerdict::CwdOutsideRoot
    } else {
        GetcwdVerdict::RenderFromPin
    }
}

/// chroot admission (Linux `ksys_chroot`): needs CAP_SYS_CHROOT,
/// target must be a directory, and chroot does not move cwd (a cwd
/// outside the new root is the classic escape the caller must fix by
/// chdir("/") itself — the kernel does not do it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum ChrootVerdict {
    Admit { cwd_inside_new_root: bool },
    RefuseNotDir,
    RefuseNoCapability,
}

#[cfg(test)]
pub fn chroot_verdict(
    has_cap_sys_chroot: bool,
    target_is_dir: bool,
    cwd_inside_new_root: bool,
) -> ChrootVerdict {
    if !has_cap_sys_chroot {
        ChrootVerdict::RefuseNoCapability
    } else if !target_is_dir {
        ChrootVerdict::RefuseNotDir
    } else {
        ChrootVerdict::Admit {
            cwd_inside_new_root,
        }
    }
}

/// pivot_root shape checks that need pins, not strings: new root and
/// put_old must be directories, put_old must be under new root, new
/// root must not be the current root, and neither may be on the
/// initial ramfs mount (Linux `pivot_root` EINVAL arms).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum PivotRootVerdict {
    Admit,
    RefuseNotDir,
    RefusePutOldOutsideNewRoot,
    RefuseSameAsCurrentRoot,
    RefuseInitramfs,
}

#[derive(Clone, Copy, Debug, Default)]
#[cfg(test)]
pub struct PivotRootFacts {
    pub new_root_is_dir: bool,
    pub put_old_is_dir: bool,
    pub put_old_under_new_root: bool,
    pub new_root_is_current_root: bool,
    pub on_initramfs: bool,
}

#[cfg(test)]
pub fn pivot_root_verdict(facts: PivotRootFacts) -> PivotRootVerdict {
    if !facts.new_root_is_dir || !facts.put_old_is_dir {
        PivotRootVerdict::RefuseNotDir
    } else if facts.on_initramfs {
        PivotRootVerdict::RefuseInitramfs
    } else if facts.new_root_is_current_root {
        PivotRootVerdict::RefuseSameAsCurrentRoot
    } else if !facts.put_old_under_new_root {
        PivotRootVerdict::RefusePutOldOutsideNewRoot
    } else {
        PivotRootVerdict::Admit
    }
}

#[cfg(test)]
mod wave3_pathwalk_root_pin_tests {
    use super::*;

    const ROOT: FsPin = FsPin {
        mount_id: 1,
        inode_id: 2,
    };
    const CWD: FsPin = FsPin {
        mount_id: 1,
        inode_id: 50,
    };

    #[test]
    fn start_selection() {
        assert_eq!(path_start(true, ROOT, CWD, None), PathStart::Root(ROOT));
        assert_eq!(path_start(false, ROOT, CWD, None), PathStart::Cwd(CWD));
        assert_eq!(
            path_start(false, ROOT, CWD, Some(ROOT)),
            PathStart::Dirfd(ROOT)
        );
        // Absolute wins over dirfd, as in Linux.
        assert_eq!(
            path_start(true, ROOT, CWD, Some(CWD)),
            PathStart::Root(ROOT)
        );
    }

    #[test]
    fn dotdot_jail_and_mount_crossing() {
        assert_eq!(dotdot_step(ROOT, ROOT, true, None), DotDotStep::StayAtRoot);
        assert_eq!(
            dotdot_step(CWD, ROOT, true, Some(ROOT)),
            DotDotStep::CrossMountUp { mountpoint: ROOT }
        );
        assert_eq!(dotdot_step(CWD, ROOT, false, None), DotDotStep::ParentDir);
    }

    #[test]
    fn getcwd_and_chroot() {
        assert_eq!(getcwd_verdict(true, true), GetcwdVerdict::DeletedCwdEnoent);
        assert_eq!(getcwd_verdict(false, false), GetcwdVerdict::CwdOutsideRoot);
        assert_eq!(getcwd_verdict(false, true), GetcwdVerdict::RenderFromPin);
        assert_eq!(
            chroot_verdict(false, true, true),
            ChrootVerdict::RefuseNoCapability
        );
        assert_eq!(
            chroot_verdict(true, true, false),
            ChrootVerdict::Admit {
                cwd_inside_new_root: false
            }
        );
    }

    #[test]
    fn pivot_root_arms() {
        let ok = PivotRootFacts {
            new_root_is_dir: true,
            put_old_is_dir: true,
            put_old_under_new_root: true,
            new_root_is_current_root: false,
            on_initramfs: false,
        };
        assert_eq!(pivot_root_verdict(ok), PivotRootVerdict::Admit);
        assert_eq!(
            pivot_root_verdict(PivotRootFacts {
                put_old_under_new_root: false,
                ..ok
            }),
            PivotRootVerdict::RefusePutOldOutsideNewRoot
        );
        assert_eq!(
            pivot_root_verdict(PivotRootFacts {
                on_initramfs: true,
                ..ok
            }),
            PivotRootVerdict::RefuseInitramfs
        );
    }
}

// ── Root/cwd pin resolution, string-funnel retirement (#3177) ───────
// fs_struct pins (dentry + vfsmount) are the resolution authority:
// renames are followed through the pin, a deleted cwd is ENOENT
// even if the path was re-created, `..` jails at the root pin, and
// /proc/<pid>/cwd|root render from the pin. The string funnel may
// be deleted only when every caller resolves through pins.
#[cfg(test)]
pub mod pin_resolution {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum ResolveSource {
        /// Resolve from the pinned dentry/mount.
        Pin,
        /// Legacy lexical re-rooting of a stored path string.
        StringFunnel,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct CallerCensus {
        pub total_callers: u32,
        pub pin_callers: u32,
        pub proc_links_from_pin: bool,
        pub getcwd_from_pin: bool,
    }

    /// String funnel retirement gate: every caller on pins, proc
    /// links and getcwd rendering from pins. Anything less keeps
    /// the funnel — deleting it early reintroduces TOCTOU.
    pub fn string_funnel_retireable(census: CallerCensus) -> bool {
        census.total_callers > 0
            && census.pin_callers >= census.total_callers
            && census.proc_links_from_pin
            && census.getcwd_from_pin
    }

    pub fn resolve_source(pin_present: bool, funnel_retired: bool) -> Option<ResolveSource> {
        if pin_present {
            Some(ResolveSource::Pin)
        } else if funnel_retired {
            None
        } else {
            Some(ResolveSource::StringFunnel)
        }
    }

    /// `..` at the root pin stays at the root (chroot jail); below
    /// the root it moves to the parent dentry.
    pub fn dotdot_stays(at_root_pin: bool, at_mount_root: bool, mount_has_parent: bool) -> bool {
        at_root_pin || (at_mount_root && !mount_has_parent)
    }

    /// Deleted cwd: getcwd and relative resolution fail ENOENT
    /// from the pin even when a new directory exists at the old
    /// path — the pin, not the string, is the identity.
    pub fn deleted_cwd_enoent(pin_deleted: bool, path_recreated: bool) -> bool {
        pin_deleted && {
            let _ = path_recreated;
            true
        }
    }

    /// Rename survival: a pinned cwd follows the rename; the
    /// rendered path is the new name, never the stored string.
    pub fn cwd_follows_rename(pin_present: bool, renamed: bool) -> bool {
        pin_present && renamed
    }

    /// chroot swaps the root pin atomically: resolution either
    /// sees the old pin or the new one, never a torn pair of
    /// dentry from one and mount from the other.
    pub fn chroot_swap_atomic(dentry_and_mount_same_generation: bool) -> bool {
        dentry_and_mount_same_generation
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn retirement_gate() {
            let done = CallerCensus {
                total_callers: 12,
                pin_callers: 12,
                proc_links_from_pin: true,
                getcwd_from_pin: true,
            };
            assert!(string_funnel_retireable(done));
            let mut c = done;
            c.pin_callers = 11;
            assert!(!string_funnel_retireable(c));
            c = done;
            c.proc_links_from_pin = false;
            assert!(!string_funnel_retireable(c));
            assert_eq!(resolve_source(true, true), Some(ResolveSource::Pin));
            assert_eq!(resolve_source(false, true), None);
            assert_eq!(
                resolve_source(false, false),
                Some(ResolveSource::StringFunnel)
            );
        }
        #[test]
        fn pin_semantics() {
            assert!(dotdot_stays(true, false, true));
            assert!(dotdot_stays(false, true, false));
            assert!(!dotdot_stays(false, true, true));
            assert!(!dotdot_stays(false, false, true));
            assert!(deleted_cwd_enoent(true, true));
            assert!(!deleted_cwd_enoent(false, true));
            assert!(cwd_follows_rename(true, true));
            assert!(!cwd_follows_rename(false, true));
            assert!(chroot_swap_atomic(true));
            assert!(!chroot_swap_atomic(false));
        }
    }
}
