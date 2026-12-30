// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wave-72 — per-task Linux-style namespaces beyond CLONE_NEWNS.
//!
//! Three more namespace flavours stack on top of the Wave-67
//! MountNamespace work in `narf_filesystem`:
//!
//!   * `UtsNamespace`  — CLONE_NEWUTS (0x04000000). Per-ns
//!     hostname + domainname; uname(2) and {get,set}hostname
//!     read/write namespace-local fields.
//!   * `NetNamespace`  — CLONE_NEWNET (0x40000000). Per-ns iface
//!     identity seeded with a synthetic `lo`. Physical interfaces,
//!     IPv4 FIB entries, netfilter state, rtnetlink views, and raw
//!     ingress delivery are selected by that identity.
//!   * `IpcNamespace`  — CLONE_NEWIPC (0x08000000). Per-ns SysV
//!     IPC keyspace (shmget/semget/msgget) and POSIX mqueue keys.
//!     The real SysV object tables use this namespace's identity and
//!     independent id allocators, so an id is meaningful only together
//!     with the caller's current IPC namespace.
//!
//! All three are stored behind `Arc<…>` in per-task BTreeMaps
//! keyed by `current_task_id()`, mirroring how Wave-67's
//! mount-namespace plumbing is wired in `handlers.rs`. The
//! whole module is gated on `feature = "container"` so the
//! default kernel build pays no cost (the `mod namespaces`
//! declaration in `lib.rs` carries the `#[cfg]`).

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_memory::KernelCharge;

use crate::time_ns::{TimeNamespace, CLONE_NEWTIME};

// ── Stable namespace identity (NsId) ─────────────────────────────
//
// Every namespace flavour (uts/net/ipc/pid/mount/cgroup/user) carries
// a process-global, monotonically increasing `NsId`. Linux uses the
// namespace's inode number in the nsfs filesystem for the same job —
// it's what `readlink /proc/<pid>/ns/<flavour>` renders inside
// `flavour:[<id>]` and what `stat().st_ino` reports on an open ns-fd,
// so two fds naming the same namespace compare equal. A single shared
// counter across all flavours keeps ids globally unique (matches
// Linux nsfs, where the inode space is shared), which the ns-fd
// equality check below relies on.

/// A stable, process-global namespace identity. Minted from one shared
/// monotonic counter so ids never collide across flavours.
pub type NsId = u64;

/// `enum init_ns_id` (`include/uapi/linux/nsfs.h:71`) — the INITIAL
/// namespace of each flavour has a FIXED id, and those ids are UAPI, not
/// an implementation detail. `is_ns_init_id()` is spelled
/// `ns->ns_id <= NS_LAST_INIT_ID` (`include/linux/ns_common.h:23`), so the
/// values have to be exactly these and exactly contiguous — a caller may
/// hard-code them, and the kernel itself derives "is this an initial
/// namespace" from nothing but the numeric range.
///
/// These were previously allocated lazily from the shared counter, which
/// made an initial namespace's id depend on boot ordering and match the
/// UAPI constants only by coincidence.
pub mod init_ns_id {
    use super::NsId;

    pub const IPC: NsId = 1;
    pub const UTS: NsId = 2;
    pub const USER: NsId = 3;
    pub const PID: NsId = 4;
    pub const CGROUP: NsId = 5;
    pub const TIME: NsId = 6;
    pub const NET: NsId = 7;
    pub const MNT: NsId = 8;

    /// `NS_LAST_INIT_ID`. The dynamic counter starts one past this.
    pub const LAST: NsId = MNT;
}

/// `atomic64_t namespace_cookie = ATOMIC64_INIT(NS_LAST_INIT_ID + 1)`
/// (`kernel/nstree.c:382`) — dynamic ids begin above the reserved initial
/// block so the two can never collide.
static NS_ID_COUNTER: AtomicU64 = AtomicU64::new(init_ns_id::LAST + 1);

/// Allocate a fresh, never-reused namespace id.
pub fn alloc_ns_id() -> NsId {
    NS_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// `enum init_ns_ino` (`include/uapi/linux/nsfs.h:47`) — the nsfs inode
/// number of each flavour's INITIAL namespace.
///
/// Reserved just as the ids are (see [`init_ns_id`]), but a separate space:
/// Linux's `__ns_common_init` decides "is this namespace permanently
/// active" from the INUM (`is_ns_init_inum`) and `__ns_ref_put` decides the
/// same thing from the ID (`is_ns_init_id`), so the two blocks have to line
/// up flavour-for-flavour while being numerically unrelated.
pub mod init_ns_ino {
    pub const IPC: u32 = 0xEFFF_FFFF;
    pub const UTS: u32 = 0xEFFF_FFFE;
    pub const USER: u32 = 0xEFFF_FFFD;
    pub const PID: u32 = 0xEFFF_FFFC;
    pub const CGROUP: u32 = 0xEFFF_FFFB;
    pub const TIME: u32 = 0xEFFF_FFFA;
    pub const NET: u32 = 0xEFFF_FFF9;
    pub const MNT: u32 = 0xEFFF_FFF8;
}

/// `PROC_DYNAMIC_FIRST` (`fs/proc/generic.c:195`) — the floor
/// `proc_alloc_inum` allocates dynamic procfs/nsfs inodes from, which is
/// what keeps them clear of the reserved block above.
const PROC_DYNAMIC_FIRST: u32 = 0xF000_0000;

/// The nsfs inode number of the namespace with id `id`.
///
/// Derived rather than stored. Linux hands out dynamic inums from an ida,
/// so an inum is only ever "some unique number above the floor"; NARF's ids
/// are already dense and monotonic from `init_ns_id::LAST + 1`, so offsetting
/// them into the dynamic range is unique for the same reason the ida is,
/// with no second allocator to keep in step with the first.
///
/// The wrap at 2^28 namespaces-per-boot matches the ida's own ceiling
/// (`UINT_MAX - PROC_DYNAMIC_FIRST`), where Linux would start failing to
/// allocate; nothing reaches it, and an inum is identity for a LIVE
/// namespace, never a key into anything.
pub fn ns_inum(id: NsId) -> u32 {
    match id {
        init_ns_id::IPC => init_ns_ino::IPC,
        init_ns_id::UTS => init_ns_ino::UTS,
        init_ns_id::USER => init_ns_ino::USER,
        init_ns_id::PID => init_ns_ino::PID,
        init_ns_id::CGROUP => init_ns_ino::CGROUP,
        init_ns_id::TIME => init_ns_ino::TIME,
        init_ns_id::NET => init_ns_ino::NET,
        init_ns_id::MNT => init_ns_ino::MNT,
        _ => {
            let span = u64::from(u32::MAX - PROC_DYNAMIC_FIRST);
            PROC_DYNAMIC_FIRST + ((id - init_ns_id::LAST) % span) as u32
        }
    }
}

/// `is_ns_init_id` (`include/linux/ns_common.h:23`) — an initial namespace
/// is identified by its id falling in the reserved block, nothing else.
/// Id 0 is never assigned and is the ABI's spelling for "unset".
pub fn is_init_ns_id(id: NsId) -> bool {
    id != 0 && id <= init_ns_id::LAST
}

// ── The namespace tree ───────────────────────────────────────────
//
// Linux 6.17 added `kernel/nstree.c`: every namespace, of every flavour, is
// registered in one structure keyed by its id, so a namespace can be found
// or enumerated WITHOUT holding a task that happens to be in it. Before it,
// the only way to reach a namespace was through something already using it
// — which meant no way to ask "what namespaces exist" at all.
//
// NARF already had the hard half: `NsId` is drawn from one counter shared by
// every flavour, so ids are globally unique and an ns-fd comparison is just
// an id comparison. What was missing was the registry. This is it.
//
// A `BTreeMap` keyed by id is the whole data structure, and it is the right
// one for the reason Linux uses an rbtree: enumeration has to be in id order
// and has to resume from a cursor, because a caller with more namespaces
// than buffer must page without restarting. `range((Excluded(cursor), ..))`
// is that, exactly.

/// `enum ns_type` (`include/uapi/linux/nsfs.h`) — the CLONE_NEW* bit that
/// creates each flavour, reused as its type tag.
///
/// Reusing the clone flags is Linux's choice and worth keeping: a caller
/// filtering `listns` by type writes the same constant it would pass to
/// `unshare`, and there is no second numbering to keep in step.
pub mod ns_type {
    /// CLONE_NEWTIME.
    pub const TIME: u32 = 1 << 7;
    /// CLONE_NEWNS — the mount namespace, which predates the others.
    pub const MNT: u32 = 1 << 17;
    /// CLONE_NEWCGROUP.
    pub const CGROUP: u32 = 1 << 25;
    /// CLONE_NEWUTS.
    pub const UTS: u32 = 1 << 26;
    /// CLONE_NEWIPC.
    pub const IPC: u32 = 1 << 27;
    /// CLONE_NEWUSER.
    pub const USER: u32 = 1 << 28;
    /// CLONE_NEWPID.
    pub const PID: u32 = 1 << 29;
    /// CLONE_NEWNET.
    pub const NET: u32 = 1 << 30;

    /// `NS_ALL` — every flavour this ABI defines. A type filter outside it
    /// is -EOPNOTSUPP rather than an empty result: "no such namespace type"
    /// and "no namespaces of that type" are different answers, and a caller
    /// probing for support needs to tell them apart.
    pub const ALL: u32 = TIME | MNT | CGROUP | UTS | IPC | USER | PID | NET;
}

/// One namespace's entry in the tree.
#[derive(Debug, Clone)]
pub struct NsTreeEntry {
    /// The globally unique id, shared with `readlink /proc/<pid>/ns/<f>`.
    pub id: NsId,
    /// Which flavour, as a [`ns_type`] bit.
    pub ns_type: u32,
    /// The user namespace that owns this one — Linux's `ns->user_ns`, and
    /// what `listns`'s `user_ns_id` filter selects on. 0 means the initial
    /// user namespace, which is also what a namespace created before any
    /// user namespace existed reports.
    pub owner_user_ns: NsId,
    /// A WEAK handle to the namespace itself, so a lookup can return the
    /// object and not merely the fact that an id exists — which is what
    /// `setns`-by-id and the `NS_GET_*` ioctls need.
    ///
    /// Weak and not strong, for two reasons that both matter:
    ///
    ///   * A strong reference would keep every namespace alive forever, so
    ///     `Drop` would never run, so the entry would never be removed. The
    ///     tree would grow monotonically and `listns` would report
    ///     namespaces nothing can reach — a cycle, not a cache.
    ///   * `Drop` calls [`ns_tree_remove`], which takes this same lock, and
    ///     `IrqSafeSpinLock` is NOT reentrant. Holding strong references
    ///     means any code path that drops the last one while the tree is
    ///     locked self-deadlocks. Weak handles make that unrepresentable:
    ///     upgrading under the lock cannot drop anything, and the upgraded
    ///     `Arc` is released by the caller after the guard is gone.
    ///
    /// Linux solves the same problem with RCU and a deferred `ns_put`. NARF
    /// has no RCU; this is the discipline that stands in for it, and it is
    /// the same rule `mapped_file::drop_address_space` already follows for
    /// its own side table.
    pub object: Weak<dyn narf_filesystem::NsObject>,
}

/// A namespace entry whose object is still alive.
#[derive(Debug, Clone)]
pub struct NsTreeLive {
    pub id: NsId,
    pub ns_type: u32,
    pub owner_user_ns: NsId,
    pub object: Arc<dyn narf_filesystem::NsObject>,
}

type NsTreeMap = BTreeMap<NsId, NsTreeEntry>;

/// The tree, published through RCU.
///
/// Linux splits this as seqlock-write / RCU-read (`kernel/nstree.c:11`):
/// `write_seqlock` for add/remove, and every ordinary read lock-free under
/// `rcu_read_lock()` via `rb_find_rcu` / `list_entry_rcu`. `narf-rcu` gives
/// the same split with a copy-on-write cell — readers `pin()` and `load()`,
/// writers publish a whole new map and defer-drop the old one
/// (`userspace/specification/namespace-tree.md` R31).
///
/// The read side taking NO lock is the point. Under a spinlock, dropping
/// the last `Arc` to a namespace while the tree is locked re-enters
/// `ns_tree_remove` on a non-reentrant lock and self-deadlocks; that made
/// "never drop a namespace under the tree lock" a rule every call site had
/// to remember. A lock-free read side removes the hazard by construction
/// rather than by discipline (R32).
static NS_TREE: narf_rcu::Atomic<NsTreeMap> = narf_rcu::Atomic::null();

/// Writer mutual exclusion. Readers never take it.
///
/// `Atomic::store` is a swap, so two concurrent read-modify-publish writers
/// would lose one of the updates. This is the seqlock's write side and
/// nothing more — it is never held across a read.
static NS_TREE_WRITE: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// Read the tree lock-free. The pin is released when this returns, so the
/// closure must not stash the borrow.
fn read_tree<R>(f: impl FnOnce(Option<&NsTreeMap>) -> R) -> R {
    let g = narf_rcu::pin();
    let snapshot = NS_TREE.load(&g);
    f(snapshot.as_ref())
}

/// Copy-on-write publish: clone the map, apply `f`, publish the result.
///
/// No grace period is driven here. Retirement hands the displaced map to
/// `narf-rcu`'s per-CPU reclamation list, which is intrusive and
/// unbounded, and the executor drains it at its poll boundaries
/// (`report_quiescent` / `advance_epoch_if_pending`) like every other RCU
/// consumer. An earlier version called `narf_rcu::sync()` on every
/// mutation to keep the then-fixed 64-slot bucket from silently
/// discarding entries; that bucket is gone, and a consumer working around
/// its collector is exactly the kind of local patch that outlives the
/// problem it was for.
fn mutate_tree(f: impl FnOnce(&mut NsTreeMap)) {
    let _w = NS_TREE_WRITE.lock();
    let g = narf_rcu::pin();
    let mut next = NS_TREE.load(&g).as_ref().cloned().unwrap_or_default();
    f(&mut next);
    // Publishing retires the old map. It holds only `Weak` handles, so
    // nothing in it can run a namespace destructor and re-enter here.
    NS_TREE.store(narf_rcu::Owned::new(next), &g);
}

/// Register a namespace. Called once, from the constructor of each flavour.
///
/// Registering with id 0 is ignored: `alloc_mount_ns_id` in `narf-filesystem`
/// answers 0 until userspace installs the shared allocator, and a boot-time
/// namespace minted before that has no id to key on. Letting it in would
/// give every such namespace the same key and collapse them into one entry.
///
/// Re-registering an id is an idempotent insert, which is what lets
/// [`init_namespaces`] restore the initial namespaces rather than only
/// create them.
pub fn ns_tree_add(
    id: NsId,
    ns_type: u32,
    owner_user_ns: NsId,
    object: Weak<dyn narf_filesystem::NsObject>,
) {
    if id == 0 {
        return;
    }
    mutate_tree(|m| {
        m.insert(
            id,
            NsTreeEntry {
                id,
                ns_type,
                owner_user_ns,
                object,
            },
        );
    });
}

/// Retire a namespace. Called from `Drop`, so the tree holds only namespaces
/// that still exist — an entry outliving its namespace would answer a lookup
/// with an id nothing can be reached through.
///
/// An INITIAL namespace is never retired. Linux says the same thing through
/// `__ns_ref_put` (`include/linux/ns_common.h:71`), which short-circuits on
/// `is_ns_init_id(ns)` and asserts the count was 1: an initial namespace is
/// permanently active and never leaves the tree
/// (`userspace/specification/namespace-tree.md` R10).
///
/// It also closes a footgun the reserved-id block would otherwise open. A
/// reserved id names a SLOT, not an object, and the test hooks can replace
/// the object in a slot; if the displaced object's `Drop` ran after its
/// replacement registered, it would erase the live entry and the flavour
/// would vanish from the tree with nothing reporting it.
pub fn ns_tree_remove(id: NsId) {
    if id == 0 || is_init_ns_id(id) {
        return;
    }
    mutate_tree(|m| {
        m.remove(&id);
    });
}

/// Find one namespace by id.
///
/// An entry whose object is already gone reads as ABSENT, matching
/// `ns_get_unless_inactive` (R11): every Linux tree read path funnels
/// through it, and a namespace found in the tree but no longer reachable is
/// skipped rather than reported.
pub fn ns_tree_lookup(id: NsId) -> Option<NsTreeEntry> {
    read_tree(|m| m?.get(&id).filter(|e| e.object.strong_count() > 0).cloned())
}

/// Find one namespace by id AND recover the object behind it.
///
/// `None` also covers an entry whose object has already been dropped but
/// whose `Drop` has not yet reached [`ns_tree_remove`]. Reporting that as
/// absent is correct: the namespace is gone, and the window is exactly the
/// one Linux closes with `ns_get_unless_inactive`.
///
/// The upgrade happens under the lock — safe, because upgrading a `Weak`
/// only ever INCREMENTS a refcount — and the resulting `Arc` is handed back
/// to the caller, who drops it with the guard long released.
pub fn ns_tree_lookup_object(id: NsId) -> Option<NsTreeLive> {
    read_tree(|m| {
        let e = m?.get(&id)?;
        let object = e.object.upgrade()?;
        Some(NsTreeLive {
            id: e.id,
            ns_type: e.ns_type,
            owner_user_ns: e.owner_user_ns,
            object,
        })
    })
}

/// Namespaces after `cursor`, in id order, optionally filtered.
///
/// `cursor` is EXCLUSIVE and is the id last returned, so paging is
/// `list(0, ..)` then `list(last, ..)` — the shape `listns(2)` needs, and
/// the reason the tree is ordered rather than a hash. A caller with more
/// namespaces than buffer resumes instead of restarting, which is what makes
/// the call safe against a tree that is changing underneath it.
///
/// `ns_type` of 0 means every flavour; `owner_user_ns` of `None` means every
/// owner.
pub fn ns_tree_list(
    cursor: NsId,
    ns_type: u32,
    owner_user_ns: Option<NsId>,
    max: usize,
) -> Vec<NsId> {
    read_tree(|m| {
        let Some(m) = m else {
            return Vec::new();
        };
        m.range((
            core::ops::Bound::Excluded(cursor),
            core::ops::Bound::Unbounded,
        ))
        .filter(|(_, e)| ns_type == 0 || e.ns_type & ns_type != 0)
        .filter(|(_, e)| owner_user_ns.is_none_or(|o| e.owner_user_ns == o))
        // R11 again: an id nothing can be reached through must not be listed.
        .filter(|(_, e)| e.object.strong_count() > 0)
        .take(max)
        .map(|(&id, _)| id)
        .collect()
    })
}

/// Register the INITIAL namespaces, as Linux registers `init_user_ns`,
/// `init_pid_ns` and the rest at boot.
///
/// Without this the tree would be complete only once something had touched
/// each flavour — so `listns` could grow the tree with its own first call,
/// and an initial namespace nobody had used yet would be absent rather than
/// present-and-idle. The initial namespaces conceptually exist from boot;
/// the tree should say so.
///
/// Called from `wait_init`, immediately after the cross-crate hooks are
/// installed — the order matters, because a namespace materialised before
/// the hooks would not reach the tree at all.
///
/// Idempotent: re-registering an id is an insert on the same key, and the
/// `global_*` accessors return the existing object once it exists.
pub fn init_namespaces() {
    // Registration is stated HERE rather than left to each constructor.
    // The constructors memoise (`OnceLock` / a `static` slot), so a second
    // call hands back the existing object without re-registering — which
    // means after `__test_ns_tree_reset` the initial namespaces could never
    // come back. `ns_tree_add` is an idempotent insert keyed by id, so
    // re-stating them costs nothing and makes this function restore the
    // tree rather than merely populate it once.
    register_ns(&global_uts(), ns_type::UTS, 0);
    register_ns(&global_ipc(), ns_type::IPC, 0);
    register_ns(&global_user(), ns_type::USER, 0);
    // NET and PID materialise real initial objects, which register
    // themselves. Each is a `&'static Arc` that is never dropped — correct
    // rather than a leak, and the reason Linux's `init_*_ns` are static.
    register_ns(initial_net_ns(), ns_type::NET, 0);
    crate::pid_ns::register_initial();
    crate::time_ns::register_initial();
    // MNT's initial namespace lives in `narf-filesystem` (it borrows the
    // global mount registry rather than snapshotting it), but it registers
    // through the same hooks.
    narf_filesystem::register_initial_mount_ns();
}

/// Allocate an id and register it in one step.
///
/// Deliberately the only way a namespace gets an id: allocation and
/// registration cannot drift apart if there is no way to do one without the
/// other, and a flavour that allocated without registering would be invisible
/// to `listns` in a way nothing would notice until someone went looking for
/// it.
pub(crate) fn register_ns<T>(ns: &Arc<T>, ns_type: u32, owner_user_ns: NsId)
where
    T: narf_filesystem::NsObject + 'static,
{
    ns_tree_add(
        ns_type_id_of(ns),
        ns_type,
        owner_user_ns,
        Arc::downgrade(ns) as Weak<dyn narf_filesystem::NsObject>,
    );
}

fn ns_type_id_of<T: narf_filesystem::NsObject>(ns: &Arc<T>) -> NsId {
    narf_filesystem::NsObject::ns_id(&**ns)
}

/// Every namespace after `cursor` matching the filters, as entries.
///
/// Unbounded on purpose: `listns` must apply a per-entry PERMISSION check
/// before it counts towards the caller's buffer, so truncating here would
/// return short whenever an invisible namespace fell inside the window. The
/// tree holds only live namespaces, which is a small number.
pub fn ns_tree_entries_from(
    cursor: NsId,
    ns_type: u32,
    owner_user_ns: Option<NsId>,
) -> Vec<NsTreeEntry> {
    read_tree(|m| {
        let Some(m) = m else {
            return Vec::new();
        };
        m.range((
            core::ops::Bound::Excluded(cursor),
            core::ops::Bound::Unbounded,
        ))
        .filter(|(_, e)| ns_type == 0 || e.ns_type & ns_type != 0)
        .filter(|(_, e)| owner_user_ns.is_none_or(|o| e.owner_user_ns == o))
        // A stale entry — object dropped, `Drop` not yet through
        // `ns_tree_remove` — is skipped rather than listed. `listns` must
        // not name a namespace nothing can reach; this is the window Linux
        // closes with `ns_get_unless_inactive`.
        .filter(|(_, e)| e.object.strong_count() > 0)
        .map(|(_, e)| e.clone())
        .collect()
    })
}

/// `__ns_tree_adjoined_rcu` (`kernel/nstree.c:365`) — the next, or previous,
/// namespace of the SAME flavour in id order.
///
/// ```text
/// if (previous) list = list_bidir_prev_rcu(&ns->ns_tree_node.ns_list_entry);
/// else          list = list_next_rcu(&ns->ns_tree_node.ns_list_entry);
/// if (list_is_head(list, &ns_tree->ns_list_head)) return ERR_PTR(-ENOENT);
/// ```
///
/// Linux walks a per-type list, so "next" is implicitly "next of this
/// flavour"; NARF has one map, so the flavour is a filter. Same answer.
///
/// `from` need not itself be in the tree — a caller stepping away from a
/// namespace that has just been retired still gets the next live one,
/// which is what keeps a traversal from dead-ending on a race.
///
/// Dead entries are skipped. Linux leaves that to the caller
/// (`get_sequential_mnt_ns` loops on `ns_ref_get` failing), but an entry
/// whose object is gone is useless to every caller here — it cannot be
/// upgraded — so skipping it inside composes with the caller's own
/// permission loop rather than duplicating it.
pub fn ns_tree_adjoined(from: NsId, ns_type: u32, previous: bool) -> Option<NsTreeEntry> {
    use core::ops::Bound;
    read_tree(|m| {
        let m = m?;
        let matches = |e: &&NsTreeEntry| {
            (ns_type == 0 || e.ns_type & ns_type != 0) && e.object.strong_count() > 0
        };
        if previous {
            m.range((Bound::Unbounded, Bound::Excluded(from)))
                .rev()
                .map(|(_, e)| e)
                .find(matches)
                .cloned()
        } else {
            m.range((Bound::Excluded(from), Bound::Unbounded))
                .map(|(_, e)| e)
                .find(matches)
                .cloned()
        }
    })
}

/// `lookup_ns_id_at` / `lookup_ns_owner_at` (`kernel/nstree.c:624`, `:462`)
/// — the smallest id `>= at` that the SELECTED TREE holds.
///
/// Deliberately narrower than [`ns_tree_entries_from`]: it applies only the
/// constraint the tree being walked carries — a single type for
/// single-type global mode, an owner for owner mode, and NOTHING for the
/// unified tree — never the caller's full type mask and never the
/// visibility check. `listns` decides its cursor ENOENT on exactly this,
/// so the two must not be conflated: a cursor past the last element of a
/// FILTERED enumeration is an empty success, not an end-of-list error.
///
/// Both Linux functions end in `ns_get_unless_inactive`, hence the
/// liveness filter here.
pub fn ns_tree_first_at(at: NsId, ns_type: u32, owner_user_ns: Option<NsId>) -> Option<NsId> {
    read_tree(|m| {
        m?.range(at..)
            .find(|(_, e)| {
                (ns_type == 0 || e.ns_type & ns_type != 0)
                    && owner_user_ns.is_none_or(|o| e.owner_user_ns == o)
                    && e.object.strong_count() > 0
            })
            .map(|(&id, _)| id)
    })
}

/// How many namespaces the tree holds — diagnostics and tests.
#[doc(hidden)]
pub fn ns_tree_len() -> usize {
    read_tree(|m| m.map_or(0, |m| m.len()))
}

// ── `NsObject` for the userspace-owned namespace flavours ────────
//
// The tree stores `Weak<dyn NsObject>` rather than metadata alone, so a
// lookup can hand back the LIVE object and a namespace whose last owner is
// gone stops being listed. Linux gets the same property from
// `ns_get_unless_inactive` (`include/linux/ns_common.h:136`) under RCU:
// an entry found in the tree whose active count already hit zero is
// skipped, never reported. `Weak::upgrade` failing is the direct analogue.
//
// See `userspace/specification/namespace-tree.md` R6, R11.
macro_rules! impl_ns_object {
    ($ty:ty, $kind:expr) => {
        impl narf_filesystem::NsObject for $ty {
            fn as_any(&self) -> &dyn core::any::Any {
                self
            }
            fn into_any_arc(self: Arc<Self>) -> Arc<dyn core::any::Any + Send + Sync> {
                self
            }
            fn ns_id(&self) -> u64 {
                self.id
            }
            fn ns_type(&self) -> u32 {
                $kind
            }
        }
    };
}

impl_ns_object!(UtsNamespace, ns_type::UTS);
impl_ns_object!(NetNamespace, ns_type::NET);
impl_ns_object!(IpcNamespace, ns_type::IPC);
impl_ns_object!(UserNamespace, ns_type::USER);
impl_ns_object!(TimeNamespace, ns_type::TIME);

/// Test hook — empty the tree.
#[doc(hidden)]
pub fn __test_ns_tree_reset() {
    mutate_tree(|m| m.clear());
}

/// The reserved id of the initial PID namespace, for `pid_ns` to build its
/// singleton with. Stable across calls, like every other initial id.
pub fn initial_pid_ns_id() -> NsId {
    init_ns_id::PID
}

/// The reserved id of the initial NET namespace.
pub fn initial_net_ns_id() -> NsId {
    init_ns_id::NET
}

/// `init_net` — the initial network namespace object.
///
/// A real namespace rather than a bare reserved id: a tree entry whose
/// `Weak` cannot be upgraded is indistinguishable from a stale one, so
/// every flavour NARF implements needs an object behind its initial entry
/// (`userspace/specification/namespace-tree.md` R30). Created on first use
/// and never dropped, like every initial namespace.
static INITIAL_NET_NS: narf_lib::sync::OnceLock<Arc<NetNamespace>> =
    narf_lib::sync::OnceLock::new();

/// The initial network namespace. See [`INITIAL_NET_NS`].
pub fn initial_net_ns() -> &'static Arc<NetNamespace> {
    INITIAL_NET_NS.get_or_init(|| {
        let lo = NetIfaceStub {
            name: String::from("lo"),
            mac: [0u8; 6],
            ipv4: [127, 0, 0, 1],
            prefix_len: 8,
        };
        let ns = Arc::new(NetNamespace {
            id: init_ns_id::NET,
            owner: None,
            root: (0, 0),
            _memory: KernelCharge::default(),
            inner: IrqSafeSpinLock::new(NetInner {
                ifaces: alloc::vec![lo],
            }),
        });
        register_ns(&ns, ns_type::NET, 0);
        ns
    })
}

/// Linux ns-flavour tags used to render `readlink` text and to tag the
/// ns-fd so `setns(fd, nstype)` can sanity-check the flavour.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NsFlavour {
    Uts,
    Net,
    Ipc,
    Pid,
    Mnt,
    Cgroup,
    User,
    Time,
    /// `/proc/<pid>/ns/time_for_children`: a second way to a time namespace,
    /// the one that the task's next child gets. The fd is an ordinary one.
    TimeForChildren,
}

impl NsFlavour {
    /// The token Linux uses in `readlink` output (`uts:[…]`, `net:[…]`).
    pub fn tag(self) -> &'static str {
        match self {
            NsFlavour::Uts => "uts",
            NsFlavour::Net => "net",
            NsFlavour::Ipc => "ipc",
            NsFlavour::Pid => "pid",
            NsFlavour::Mnt => "mnt",
            NsFlavour::Cgroup => "cgroup",
            NsFlavour::User => "user",
            // `real_ns_name` of `timens_for_children_operations`.
            NsFlavour::Time | NsFlavour::TimeForChildren => "time",
        }
    }

    /// The `CLONE_NEW*` bit a `setns(fd, nstype)` would pass to select
    /// this flavour. `0` means "any nstype is accepted" (Linux allows
    /// `setns(fd, 0)` to join every namespace the fd names).
    /// `ns_common.ns_type` — the `CLONE_NEW*` bit as `enum ns_type` spells
    /// it. Same value as [`Self::clone_flag`], in the width the nsfs ABI
    /// and the tree both use.
    pub fn ns_type(self) -> u32 {
        self.clone_flag() as u32
    }

    pub fn clone_flag(self) -> u64 {
        match self {
            NsFlavour::Uts => CLONE_NEWUTS,
            NsFlavour::Net => CLONE_NEWNET,
            NsFlavour::Ipc => CLONE_NEWIPC,
            NsFlavour::Pid => CLONE_NEWPID,
            NsFlavour::Mnt => CLONE_NEWNS,
            NsFlavour::Cgroup => CLONE_NEWCGROUP,
            NsFlavour::User => CLONE_NEWUSER,
            NsFlavour::Time | NsFlavour::TimeForChildren => CLONE_NEWTIME,
        }
    }
}

// ── Linux clone(2) namespace flags we honour beyond CLONE_NEWNS ────

/// `CLONE_NEWNS` (Linux) — fresh mount namespace.
pub const CLONE_NEWNS: u64 = 0x0002_0000;

/// `CLONE_NEWCGROUP` (Linux) — fresh cgroup namespace.
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;

/// `CLONE_NEWUTS` (Linux) — fresh UTS namespace (hostname +
/// domainname).
pub const CLONE_NEWUTS: u64 = 0x0400_0000;

/// `CLONE_NEWIPC` (Linux) — fresh SysV/POSIX IPC namespace.
pub const CLONE_NEWIPC: u64 = 0x0800_0000;

/// `CLONE_NEWUSER` (Linux) — fresh user namespace (uid/gid maps).
pub const CLONE_NEWUSER: u64 = 0x1000_0000;

/// `CLONE_NEWPID` (Linux) — fresh PID namespace.
pub const CLONE_NEWPID: u64 = 0x2000_0000;

/// `CLONE_NEWNET` (Linux) — fresh network namespace.
pub const CLONE_NEWNET: u64 = 0x4000_0000;

/// Whether the memory cgroup of the current task has room for the namespaces that a clone(2)
/// or unshare(2) with `flags` makes: -ENOMEM if not. They are charged as they are made, with
/// locks held. The one of the network has a charge of its own ([`NetNamespace::memory`]).
pub fn room_for(flags: u64) -> bool {
    const OTHERS: u64 = CLONE_NEWCGROUP
        | CLONE_NEWUTS
        | CLONE_NEWIPC
        | CLONE_NEWUSER
        | CLONE_NEWPID
        | crate::time_ns::CLONE_NEWTIME;
    let mut size = 0;
    if flags & OTHERS != 0 {
        size += narf_memory::PAGE_SIZE;
    }
    if flags & CLONE_NEWNS != 0 {
        let from = crate::handlers::current_mount_namespace()
            .unwrap_or_else(narf_filesystem::initial_mount_ns);
        size += narf_memory::PAGE_SIZE + from.copy_bytes();
    }
    size == 0 || narf_memory::kmem::charge_first(size)
}

// ── UTS namespace ────────────────────────────────────────────────

/// Bound matches Linux's `__NEW_UTS_LEN = 64`. NARF's POSIX
/// HOST_NAME_MAX uses the same value, so the shared cap keeps the
/// global and per-ns paths in step.
pub const UTS_NAME_MAX: usize = 64;

/// Default hostname seeded into the boot/global UTS namespace and
/// every freshly-unshared namespace that does not get a
/// `sethostname` before its first `gethostname`.
pub const DEFAULT_HOSTNAME: &str = "narf";

/// Per-namespace UTS state. Holds the hostname + domainname behind
/// a single lock — both are short strings, contention is non-issue.
#[derive(Debug)]
pub struct UtsNamespace {
    id: NsId,
    /// Linux's `uts_ns->user_ns`: the user namespace of the task that created
    /// this one, fixed at creation. `sethostname` is gated on CAP_SYS_ADMIN
    /// *here*, not in the host namespace, which is what lets an unprivileged
    /// `unshare -Ur --uts` set its own hostname.
    ///
    /// `None` is the initial user namespace — every namespace existing before
    /// any `unshare(CLONE_NEWUSER)`. Keeping it an Option lets the boot-time
    /// constructors run before the initial user namespace is materialised.
    owner: Option<Arc<UserNamespace>>,
    /// `uts_ns_cache` is SLAB_ACCOUNT.
    _memory: KernelCharge,
    inner: IrqSafeSpinLock<UtsInner>,
}

#[derive(Debug)]
struct UtsInner {
    hostname: String,
    domainname: String,
}

impl UtsNamespace {
    /// Seed a fresh namespace with the boot defaults.
    pub fn new_default() -> Arc<Self> {
        Self::new_with_id(alloc_ns_id())
    }

    /// [`Self::new_default`] with an explicit id, so `global_uts` can claim
    /// the reserved `init_uts_ns` id while every other caller mints a fresh
    /// one. Only the INITIAL namespace of a flavour may use a reserved id
    /// (`userspace/specification/namespace-tree.md` R2).
    fn new_with_id(id: NsId) -> Arc<Self> {
        let ns = Arc::new(Self {
            id,
            owner: None,
            _memory: KernelCharge::NONE,
            inner: IrqSafeSpinLock::new(UtsInner {
                hostname: String::from(DEFAULT_HOSTNAME),
                domainname: String::from("(none)"),
            }),
        });
        register_ns(&ns, ns_type::UTS, 0);
        ns
    }

    /// Stable namespace id (nsfs inode in Linux).
    pub fn id(&self) -> NsId {
        self.id
    }

    /// Clone the current state into a new namespace — unshare(2)
    /// semantics for UTS are "copy on unshare", so the child sees
    /// the parent's hostname until it overwrites it.
    pub fn clone_from(other: &Self) -> Arc<Self> {
        Self::clone_from_in(other, None)
    }

    /// The user namespace this one belongs to (`uts_ns->user_ns`).
    pub fn owner_user_ns(&self) -> Arc<UserNamespace> {
        self.owner.clone().unwrap_or_else(global_user)
    }

    /// [`Self::clone_from`] recording the creating task's user namespace as
    /// the owner, per `create_uts_ns`'s `ns->user_ns = get_user_ns(user_ns)`.
    pub fn clone_from_in(other: &Self, owner: Option<Arc<UserNamespace>>) -> Arc<Self> {
        let g = other.inner.lock();
        let owner_id = owner.as_ref().map_or(0, |u| u.id());
        let ns = Arc::new(Self {
            id: alloc_ns_id(),
            owner,
            _memory: KernelCharge::current_anyway(size_of::<Self>() as u64),
            inner: IrqSafeSpinLock::new(UtsInner {
                hostname: g.hostname.clone(),
                domainname: g.domainname.clone(),
            }),
        });
        register_ns(&ns, ns_type::UTS, owner_id);
        ns
    }

    pub fn hostname(&self) -> String {
        self.inner.lock().hostname.clone()
    }

    pub fn domainname(&self) -> String {
        self.inner.lock().domainname.clone()
    }

    /// Replace the hostname. Caller enforces the 64-byte cap.
    pub fn set_hostname(&self, s: &str) {
        let mut g = self.inner.lock();
        g.hostname.clear();
        g.hostname.push_str(s);
    }

    /// Replace the domainname. Caller enforces the 64-byte cap.
    pub fn set_domainname(&self, s: &str) {
        let mut g = self.inner.lock();
        g.domainname.clear();
        g.domainname.push_str(s);
    }
}

// ── Net namespace ────────────────────────────────────────────────

/// Per-namespace interface view. Physical device ownership is authoritative
/// in `narf_net::iface`; this object owns the synthetic loopback description
/// and stable namespace identity used by sockets and network control planes.
#[derive(Debug)]
pub struct NetNamespace {
    id: NsId,
    /// The user namespace of the task that created this one — Linux's
    /// `ns->user_ns`. `setns` into it is gated on CAP_SYS_ADMIN *here* as
    /// well as in the caller's own namespace. `None` is the initial user
    /// namespace.
    owner: Option<Arc<UserNamespace>>,
    /// The host's ids of root in `owner` when this was made, or of the host's
    /// root while it had none: whose this one's proc files are
    /// (`proc_net_ns_init`).
    root: (u32, u32),
    /// `net_cachep` is SLAB_ACCOUNT. Given back last, with the namespace.
    _memory: KernelCharge,
    inner: IrqSafeSpinLock<NetInner>,
}

#[derive(Debug, Clone)]
pub struct NetIfaceStub {
    pub name: String,
    pub mac: [u8; 6],
    pub ipv4: [u8; 4],
    pub prefix_len: u8,
}

#[derive(Debug)]
struct NetInner {
    ifaces: Vec<NetIfaceStub>,
}

impl NetNamespace {
    /// Seed a fresh netns with the standard synthetic `lo` and
    /// nothing else — matches Linux `unshare(CLONE_NEWNET)` shape
    /// where every other device must be moved in explicitly.
    pub fn new_with_loopback() -> Arc<Self> {
        Self::new_with_loopback_in(None, KernelCharge::default())
    }

    /// Memory for one namespace more, charged to the cgroup of the current task.
    /// `None` when that has no room for it (`copy_net_ns`: -ENOMEM).
    pub fn memory() -> Option<KernelCharge> {
        KernelCharge::current((size_of::<Self>() + narf_net::NETWORK_NAMESPACE_MEMORY) as u64)
    }

    /// The user namespace this one belongs to (`net->user_ns`).
    pub fn owner_user_ns(&self) -> Arc<UserNamespace> {
        self.owner.clone().unwrap_or_else(global_user)
    }

    /// The host's user and group id that this namespace's own proc files
    /// belong to.
    pub fn root_ids(&self) -> (u32, u32) {
        self.root
    }

    /// [`Self::new_with_loopback`] recording the creating task's user
    /// namespace, per `copy_net_ns`'s `net->user_ns = get_user_ns(user_ns)`, with
    /// the memory that [`Self::memory`] gave.
    pub fn new_with_loopback_in(
        owner: Option<Arc<UserNamespace>>,
        memory: KernelCharge,
    ) -> Arc<Self> {
        let lo = NetIfaceStub {
            name: String::from("lo"),
            mac: [0u8; 6],
            ipv4: [127, 0, 0, 1],
            prefix_len: 8,
        };
        let owner_id = owner.as_ref().map_or(0, |u| u.id());
        let owns = owner
            .clone()
            .map(|owner| owner as Arc<dyn narf_filesystem::NsOwner>);
        let root = owns.as_ref().map_or((0, 0), |owner| owner.root_ids());
        let ns = Arc::new(Self {
            id: alloc_ns_id(),
            owner,
            root,
            _memory: memory,
            inner: IrqSafeSpinLock::new(NetInner {
                ifaces: alloc::vec![lo],
            }),
        });
        narf_filesystem::net_owner::register(ns.id, owns);
        // `copy_net_ns` → `setup_net`: the pernet inits, `loopback_net_init`
        // among them, run before the namespace is published. `Drop` runs
        // the matching `release_network_namespace`.
        let creator = current_net_ns(crate::handlers::current_task_id());
        narf_net::create_network_namespace_from(ns.id, creator.map_or(0, |net| net.id));
        register_ns(&ns, ns_type::NET, owner_id);
        ns
    }

    /// Stable namespace id (nsfs inode in Linux).
    pub fn id(&self) -> NsId {
        self.id
    }

    /// List interface names in this netns. Used by smoke tests and
    /// future `/proc/net/dev` plumbing.
    pub fn iface_names(&self) -> Vec<String> {
        let g = self.inner.lock();
        g.ifaces.iter().map(|i| i.name.clone()).collect()
    }

    /// Snapshot the per-iface stubs.
    pub fn ifaces(&self) -> Vec<NetIfaceStub> {
        self.inner.lock().ifaces.clone()
    }

    /// Add an iface to this netns. Returns `false` if a same-named
    /// iface already exists.
    pub fn add_iface(&self, iface: NetIfaceStub) -> bool {
        let mut g = self.inner.lock();
        if g.ifaces.iter().any(|i| i.name == iface.name) {
            return false;
        }
        g.ifaces.push(iface);
        true
    }
}

impl Drop for NetNamespace {
    fn drop(&mut self) {
        // Retire the tree entry first: an entry outliving its
        // namespace would answer a lookup with an id nothing can be
        // reached through.
        ns_tree_remove(self.id);
        narf_net::release_network_namespace(self.id);
        narf_filesystem::net_owner::unregister(self.id);
    }
}

// ── IPC namespace ────────────────────────────────────────────────

/// Per-namespace SysV IPC keyspace. Today this is a counter + key→id
/// BTreeMap; the SysV IPC subsystem itself is
/// largely stubbed in NARF so we mint distinct ids per-ns and
/// leave segment storage to the follow-up that lights up shm/sem/msg
/// for real.
#[derive(Debug)]
pub struct IpcNamespace {
    id: NsId,
    /// The user namespace of the task that created this one — Linux's
    /// `ns->user_ns`. `setns` into it is gated on CAP_SYS_ADMIN *here* as
    /// well as in the caller's own namespace. `None` is the initial user
    /// namespace.
    owner: Option<Arc<UserNamespace>>,
    next_shm_id: AtomicU32,
    next_sem_id: AtomicU32,
    next_msg_id: AtomicU32,
    /// `create_ipc_ns` allocates it with GFP_KERNEL_ACCOUNT.
    _memory: KernelCharge,
    inner: IrqSafeSpinLock<IpcInner>,
}

#[derive(Debug, Default)]
struct IpcInner {
    shm: BTreeMap<u32, u32>, // key → id
    sem: BTreeMap<u32, u32>,
    msg: BTreeMap<u32, u32>,
}

impl IpcNamespace {
    /// Fresh namespace — id counter starts at 1 so `0` (IPC_PRIVATE
    /// in Linux) never collides with a real id.
    pub fn new() -> Arc<Self> {
        Self::new_with_id(alloc_ns_id(), None)
    }

    /// [`Self::new`] recording the creating task's user namespace, per
    /// `copy_ipcs`'s `ns->user_ns = get_user_ns(user_ns)`.
    pub fn new_in(owner: Option<Arc<UserNamespace>>) -> Arc<Self> {
        Self::new_with_id(alloc_ns_id(), owner)
    }

    /// The user namespace this one belongs to (`ipc_ns->user_ns`).
    pub fn owner_user_ns(&self) -> Arc<UserNamespace> {
        self.owner.clone().unwrap_or_else(global_user)
    }

    fn new_with_id(id: NsId, owner: Option<Arc<UserNamespace>>) -> Arc<Self> {
        // Registered HERE rather than at each caller: `new_in` mints a fresh
        // id while the initial namespace reuses a cached one, and both must
        // land in the tree. Re-registering the same id is an idempotent
        // insert. Registration follows `Arc::new` because the tree stores a
        // weak handle and there is nothing to downgrade before then.
        let owner_id = owner.as_ref().map_or(0, |u| u.id());
        let ns = Arc::new(Self {
            id,
            owner,
            next_shm_id: AtomicU32::new(1),
            next_sem_id: AtomicU32::new(1),
            next_msg_id: AtomicU32::new(1),
            _memory: KernelCharge::current_anyway(size_of::<Self>() as u64),
            inner: IrqSafeSpinLock::new(IpcInner::default()),
        });
        register_ns(&ns, ns_type::IPC, owner_id);
        ns
    }

    /// Stable namespace id (nsfs inode in Linux).
    pub fn id(&self) -> NsId {
        self.id
    }

    pub(crate) fn alloc_shm_id(&self) -> u32 {
        self.next_shm_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn alloc_sem_id(&self) -> u32 {
        self.next_sem_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn alloc_msg_id(&self) -> u32 {
        self.next_msg_id.fetch_add(1, Ordering::Relaxed)
    }

    /// `shmget(key, …)` — return the id for `key`, allocating one
    /// the first time it is seen in this namespace.
    pub fn shmget(&self, key: u32) -> u32 {
        let mut g = self.inner.lock();
        if let Some(&id) = g.shm.get(&key) {
            return id;
        }
        let id = self.alloc_shm_id();
        g.shm.insert(key, id);
        id
    }

    pub fn semget(&self, key: u32) -> u32 {
        let mut g = self.inner.lock();
        if let Some(&id) = g.sem.get(&key) {
            return id;
        }
        let id = self.alloc_sem_id();
        g.sem.insert(key, id);
        id
    }

    pub fn msgget(&self, key: u32) -> u32 {
        let mut g = self.inner.lock();
        if let Some(&id) = g.msg.get(&key) {
            return id;
        }
        let id = self.alloc_msg_id();
        g.msg.insert(key, id);
        id
    }
}

impl Drop for IpcNamespace {
    fn drop(&mut self) {
        // Retire the tree entry first: an entry outliving its
        // namespace would answer a lookup with an id nothing can be
        // reached through.
        ns_tree_remove(self.id);
        // Linux removes an IPC namespace's public ids when the final task/nsfd
        // reference disappears. Existing SysV SHM VMAs retain their backing
        // until their final detach; semaphore/message waiters wake with EIDRM.
        {
            crate::handlers::shm_ipc_namespace_drop(self.id);
            crate::sysvipc::ipc_namespace_drop(self.id);
        }
    }
}

// ── Per-task NS tables ───────────────────────────────────────────
//
// Each namespace lives in its own BTreeMap keyed by task id. An
// absent entry means the task shares the global / default
// namespace for that flavour. Lookups are O(log n) under the lock;
// hot paths cache the Arc.

type UtsTable = BTreeMap<u64, Arc<UtsNamespace>>;
type NetTable = BTreeMap<u64, Arc<NetNamespace>>;
type IpcTable = BTreeMap<u64, Arc<IpcNamespace>>;

static UTS_BY_TASK: IrqSafeSpinLock<Option<UtsTable>> = IrqSafeSpinLock::new(None);
static NET_BY_TASK: IrqSafeSpinLock<Option<NetTable>> = IrqSafeSpinLock::new(None);
const IPC_TASK_SHARDS: usize = 32;

#[repr(align(64))]
struct IpcTaskShard {
    namespaces: IrqSafeSpinLock<Option<IpcTable>>,
}

impl IpcTaskShard {
    const fn new() -> Self {
        Self {
            namespaces: IrqSafeSpinLock::new(None),
        }
    }
}

/// Task-to-IPC-namespace overrides are read by every SysV IPC operation.
/// Sharding keeps unrelated tasks from bouncing one global lock cache line.
static IPC_BY_TASK: [IpcTaskShard; IPC_TASK_SHARDS] =
    [const { IpcTaskShard::new() }; IPC_TASK_SHARDS];

// Global / default namespaces. Tasks without a per-task override
// read/write these.
static GLOBAL_UTS: IrqSafeSpinLock<Option<Arc<UtsNamespace>>> = IrqSafeSpinLock::new(None);
static GLOBAL_IPC: IrqSafeSpinLock<Option<Arc<IpcNamespace>>> = IrqSafeSpinLock::new(None);

fn global_uts() -> Arc<UtsNamespace> {
    let mut g = GLOBAL_UTS.lock();
    if g.is_none() {
        *g = Some(UtsNamespace::new_with_id(init_ns_id::UTS));
    }
    g.as_ref().expect("just inserted").clone()
}

fn global_ipc() -> Arc<IpcNamespace> {
    let mut g = GLOBAL_IPC.lock();
    if g.is_none() {
        *g = Some(IpcNamespace::new_with_id(init_ns_id::IPC, None));
    }
    g.as_ref().expect("just inserted").clone()
}

fn ensure_net_table() {
    let mut g = NET_BY_TASK.lock();
    if g.is_none() {
        *g = Some(BTreeMap::new());
    }
}

#[inline]
fn ipc_task_shard(task: u64) -> &'static IpcTaskShard {
    &IPC_BY_TASK[task as usize & (IPC_TASK_SHARDS - 1)]
}

fn install_ipc_ns(task: u64, ns: Arc<IpcNamespace>) {
    // Dropped after the table's lock is released: with its last reference a namespace takes
    // the tables of semaphores and message queues, and with these locked a task's namespace
    // is looked up here.
    let old = ipc_task_shard(task)
        .namespaces
        .lock()
        .get_or_insert_with(BTreeMap::new)
        .insert(task, ns);
    drop(old);
}

/// Look up the calling task's UTS namespace. Returns the global
/// fallback when the task has not unshared.
pub fn current_uts_ns(task: u64) -> Arc<UtsNamespace> {
    let g = UTS_BY_TASK.lock();
    if let Some(map) = g.as_ref() {
        if let Some(arc) = map.get(&task) {
            return arc.clone();
        }
    }
    drop(g);
    global_uts()
}

/// Like `current_uts_ns` but returns `None` if the task has no
/// explicit UTS namespace. Used by `setns(2)` to refuse joining a
/// task that still shares the global default.
pub fn uts_ns_of(task: u64) -> Option<Arc<UtsNamespace>> {
    let g = UTS_BY_TASK.lock();
    g.as_ref().and_then(|m| m.get(&task).cloned())
}

/// Alias for `current_net_ns` matching the `*_ns_of` naming used by
/// setns(2) call sites.
pub fn net_ns_of(task: u64) -> Option<Arc<NetNamespace>> {
    current_net_ns(task)
}

/// Alias for `current_ipc_ns` matching the `*_ns_of` naming used by
/// setns(2) call sites.
pub fn ipc_ns_of(task: u64) -> Option<Arc<IpcNamespace>> {
    current_ipc_ns(task)
}

/// Look up the calling task's net namespace. `None` means "share
/// the global iface registry" — the caller routes through
/// `narf_net::iface::*` as before.
pub fn current_net_ns(task: u64) -> Option<Arc<NetNamespace>> {
    let g = NET_BY_TASK.lock();
    g.as_ref().and_then(|m| m.get(&task).cloned())
}

/// Look up the calling task's IPC namespace. `None` means "share
/// the global SysV keyspace" — today that path is itself a stub.
pub fn current_ipc_ns(task: u64) -> Option<Arc<IpcNamespace>> {
    let g = ipc_task_shard(task).namespaces.lock();
    g.as_ref().and_then(|m| m.get(&task).cloned())
}

/// Return only the stable IPC namespace identity needed by SysV IPC tables.
/// Tasks without an explicit override can use the initial id directly and do
/// not need to materialise or clone the global namespace object.
pub(crate) fn current_ipc_namespace_id(task: u64) -> NsId {
    let g = ipc_task_shard(task).namespaces.lock();
    g.as_ref()
        .and_then(|map| map.get(&task))
        .map_or_else(|| init_ns_id::IPC, |ns| ns.id())
}

/// Return the namespace every task actually sees. An absent per-task override
/// means the shared initial namespace, not a fresh private namespace.
pub fn current_ipc_namespace(task: u64) -> Arc<IpcNamespace> {
    current_ipc_ns(task).unwrap_or_else(global_ipc)
}

/// Install a per-task UTS namespace, cloned from whatever the task
/// currently sees. Called from `sys_unshare(CLONE_NEWUTS)`.
pub fn unshare_uts(task: u64) {
    let cur = current_uts_ns(task);
    // `copy_utsname` stamps the creating task's user namespace onto the new
    // one; that is what the later CAP_SYS_ADMIN check is measured against.
    let fresh = UtsNamespace::clone_from_in(&cur, user_ns_of(task));
    setns_uts(task, fresh);
}

/// Install a fresh per-task net namespace (just `lo`), with the memory that
/// [`NetNamespace::memory`] gave.
pub fn unshare_net(task: u64, memory: KernelCharge) {
    let parent = current_net_ns(task).map_or(0, |ns| ns.id());
    let fresh = NetNamespace::new_with_loopback_in(user_ns_of(task), memory);
    narf_net::alt_proto::vsock_net_init(parent, fresh.id());
    setns_net(task, fresh);
}

/// Install a fresh per-task IPC namespace.
pub fn unshare_ipc(task: u64) {
    crate::sysvipc::sem_undo_process_exit(
        crate::handlers::task_to_pid_raw(task).unwrap_or(task),
        task,
    );
    let fresh = IpcNamespace::new_in(user_ns_of(task));
    install_ipc_ns(task, fresh);
}

// ── setns(2) — join an existing namespace by Arc ─────────────────
//
// Linux `setns` takes an fd that names an existing namespace. Procfs and
// pidfd ioctls mint `NsFd`, then the syscall downcasts it and routes the held
// `Arc` through these shared install routines.

pub fn setns_uts(task: u64, ns: Arc<UtsNamespace>) {
    // Dropped after the table's lock is released, as in `setns_net`.
    let old = UTS_BY_TASK
        .lock()
        .get_or_insert_with(BTreeMap::new)
        .insert(task, ns);
    drop(old);
}

pub fn setns_net(task: u64, ns: Arc<NetNamespace>) {
    ensure_net_table();
    // Dropped after the table's lock is released: the last reference to a
    // namespace unregisters the devices that go with it.
    let old = NET_BY_TASK
        .lock()
        .as_mut()
        .and_then(|map| map.insert(task, ns));
    drop(old);
}

pub fn setns_ipc(task: u64, ns: Arc<IpcNamespace>) {
    install_ipc_ns(task, ns);
}

fn setns_initial_net(task: u64) {
    // Dropped after the table's lock is released, as in `setns_net`.
    let old = NET_BY_TASK
        .lock()
        .as_mut()
        .and_then(|map| map.remove(&task));
    drop(old);
}

fn setns_initial_ipc(task: u64) {
    // Dropped after the table's lock is released, as in `install_ipc_ns`.
    let old = ipc_task_shard(task)
        .namespaces
        .lock()
        .as_mut()
        .and_then(|map| map.remove(&task));
    drop(old);
}

fn setns_initial_uts(task: u64) {
    // Dropped after the table's lock is released, as in `setns_net`.
    let old = UTS_BY_TASK
        .lock()
        .as_mut()
        .and_then(|map| map.remove(&task));
    drop(old);
}

/// Drop the task-owned references to namespaces. Namespace fds and sockets
/// retain their own `Arc`, so final teardown occurs only after those close.
pub fn release_task(task: u64) {
    setns_initial_uts(task);
    setns_initial_net(task);
    setns_initial_ipc(task);
    crate::time_ns::release_task(task);
}

// ── fork(2)/clone(2) inheritance (UTS / NET / IPC / time) ─────────
//
// Mirrors Linux copy_*ns with no CLONE_NEW* flag: the child SHARES the
// parent's namespace (an extra Arc ref to the SAME ns), not a fresh
// copy. A parent still riding the global/default for a flavour has no
// per-task entry; the child is left without one too so it shares that
// same global default. CLONE_NEW* is layered on top by the caller.
// The user namespace is part of the credential, which `cred_fork` shares.
pub fn inherit_into_child(parent: u64, child: u64) {
    if let Some(ns) = uts_ns_of(parent) {
        setns_uts(child, ns);
    }
    if let Some(ns) = net_ns_of(parent) {
        setns_net(child, ns);
    }
    if let Some(ns) = ipc_ns_of(parent) {
        setns_ipc(child, ns);
    }
    crate::time_ns::inherit(parent, child);
}

// ── User namespace (CLONE_NEWUSER) ───────────────────────────────
//
// SECURITY-CRITICAL. A user namespace carries uid/gid id-maps and a
// parent pointer. The map translates an *inner* id (what the process
// inside the ns sees) to a *host-absolute* outer id (what the kernel
// uses for DAC). The DAC funnel `crate::handlers::current_accessor`
// MUST translate a task's in-ns fsuid/fsgid to host ids through this
// map before building the `Accessor` it hands to `posix_access_ok`,
// because that function treats uid==0 as omnipotent root — and inner-0
// is host-root ONLY if the map maps inner-0 → outer-0.

/// Linux "overflow" id returned for an unmapped translation
/// (`/proc/sys/kernel/overflowuid`, default 65534 = `nobody`).
pub const OVERFLOW_ID: u32 = 65534;

/// One line of a uid_map / gid_map: a contiguous run mapping
/// `[inner_start, inner_start+count)` ↔ `[outer_start, outer_start+count)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IdMapEntry {
    pub inner_start: u32,
    pub outer_start: u32,
    pub count: u32,
}

impl IdMapEntry {
    /// Translate an inner id to its outer id if it falls in this run.
    fn inner_to_outer(&self, id: u32) -> Option<u32> {
        if id >= self.inner_start && (id - self.inner_start) < self.count {
            Some(self.outer_start + (id - self.inner_start))
        } else {
            None
        }
    }
    /// Translate an outer id to its inner id if it falls in this run.
    fn outer_to_inner(&self, id: u32) -> Option<u32> {
        if id >= self.outer_start && (id - self.outer_start) < self.count {
            Some(self.inner_start + (id - self.outer_start))
        } else {
            None
        }
    }
}

#[derive(Debug, Default)]
struct UserInner {
    uid_map: Vec<IdMapEntry>,
    gid_map: Vec<IdMapEntry>,
    /// Project ids, which disk quotas are kept by. Written once too; empty
    /// means not written.
    projid_map: Vec<IdMapEntry>,
    /// Linux one-shot rule: uid_map/gid_map may be written exactly
    /// once. Tracked separately per map.
    uid_map_written: bool,
    gid_map_written: bool,
    /// Linux `USERNS_SETGROUPS_ALLOWED`. A new namespace inherits this bit
    /// from its parent; it may be disabled once, before its gid_map is set.
    setgroups_allowed: bool,
}

/// A user namespace. `parent` is `None` only for the initial (host)
/// namespace, which by convention maps every id to itself (identity).
#[derive(Debug)]
pub struct UserNamespace {
    id: NsId,
    /// Parent user namespace. Map writes normalize parent-visible IDs to
    /// kernel-global extents, so credential lookups do not chase this chain.
    parent: Option<Arc<UserNamespace>>,
    /// Host-absolute uid of the task that created this ns (the
    /// owner). Linux uses it for the `CAP_*`-in-owner checks.
    owner_uid: u32,
    /// Host-absolute primary gid of the creator. Map authorization uses
    /// the opener's credential snapshot, which may differ from this value.
    owner_gid: u32,
    /// Linux snapshots whether the parent had CAP_SETFCAP at creation. A
    /// descendant must not map parent uid 0 unless this was true.
    parent_could_setfcap: bool,
    /// The owner's counts in the parent namespace, and the owner's limits when
    /// the namespace was made.
    above: Option<Arc<crate::ucounts::Above>>,
    /// The owner's count of it (`ns->ucounts`), for what a task makes.
    _held: Option<crate::ucounts::Holding>,
    /// The keyrings that it keeps for its users.
    keyrings: crate::keyring::NsKeyrings,
    /// `user_ns_cachep` is SLAB_ACCOUNT.
    _memory: KernelCharge,
    inner: IrqSafeSpinLock<UserInner>,
}

/// Failure class from writing a user namespace id map.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IdMapWriteError {
    Invalid,
    Permission,
}

/// A user namespace can own a mount namespace. `narf-filesystem` holds the
/// owner opaquely (it sits below this layer); this is the downcast target.
impl narf_filesystem::NsOwner for UserNamespace {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn ns_id(&self) -> u64 {
        self.id
    }
    fn root_ids(&self) -> (u32, u32) {
        (
            self.translate_uid_range_to_host(0, 1).unwrap_or(0),
            self.translate_gid_range_to_host(0, 1).unwrap_or(0),
        )
    }
}

impl UserNamespace {
    /// The initial (host/root) user namespace: identity map for the
    /// full id range, no parent. Created lazily and shared.
    pub fn new_initial() -> Arc<Self> {
        Self::new_initial_with_id(alloc_ns_id())
    }

    /// [`Self::new_initial`] with an explicit id, so `global_user` can claim
    /// the reserved `init_user_ns` id while tests that want a host-like
    /// namespace mint a fresh one. See R2.
    fn new_initial_with_id(id: NsId) -> Arc<Self> {
        // The initial user namespace owns itself, which is what Linux's
        // `init_user_ns.ns.user_ns == &init_user_ns` says. Recorded as owner
        // 0 rather than as its own id, because 0 is already the tree's
        // spelling for "the initial user namespace" and a self-referential
        // id would make an `owner == X` filter return the namespace itself.
        let ns = Arc::new(Self {
            id,
            parent: None,
            owner_uid: 0,
            owner_gid: 0,
            parent_could_setfcap: true,
            above: None,
            _held: None,
            keyrings: crate::keyring::NsKeyrings::new(),
            _memory: KernelCharge::NONE,
            inner: IrqSafeSpinLock::new(UserInner {
                uid_map: alloc::vec![IdMapEntry {
                    inner_start: 0,
                    outer_start: 0,
                    count: u32::MAX,
                }],
                gid_map: alloc::vec![IdMapEntry {
                    inner_start: 0,
                    outer_start: 0,
                    count: u32::MAX,
                }],
                projid_map: alloc::vec![IdMapEntry {
                    inner_start: 0,
                    outer_start: 0,
                    count: u32::MAX,
                }],
                uid_map_written: true,
                gid_map_written: true,
                setgroups_allowed: true,
            }),
        });
        register_ns(&ns, ns_type::USER, 0);
        ns
    }

    /// `unshare(CLONE_NEWUSER)` — a fresh user namespace owned by
    /// `owner_uid` (the creator's host uid), child of `parent`. The
    /// maps start EMPTY: until uid_map/gid_map is written, every id
    /// translates to the overflow id, which is the Linux behaviour and
    /// is the safe default (an unconfigured ns has no host authority).
    pub fn new_child(parent: Arc<UserNamespace>, owner_uid: u32) -> Arc<Self> {
        let above = crate::ucounts::Above {
            owner: parent.ucounts_of(owner_uid),
            limits: crate::ucounts::NO_LIMITS,
        };
        Self::new_owned_child(parent, (owner_uid, owner_uid), false, above, None)
    }

    /// What the host uid `uid` has in this namespace.
    fn ucounts_of(&self, uid: u32) -> crate::ucounts::Ucounts {
        let key = if self.is_initial() { 0 } else { self.id };
        crate::ucounts::Ucounts::of(key, uid, self.above())
    }

    /// The end of `create_user_ns()`: the namespace, for the owner's host uid
    /// and gid.
    fn new_owned_child(
        parent: Arc<UserNamespace>,
        (owner_uid, owner_gid): (u32, u32),
        parent_could_setfcap: bool,
        above: crate::ucounts::Above,
        held: Option<crate::ucounts::Holding>,
    ) -> Arc<Self> {
        // A user namespace's owner is its PARENT (`user_ns->parent`), which
        // is what makes the ownership chain walkable.
        let parent_id = parent.id();
        let setgroups_allowed = parent.setgroups_allowed();
        let ns = Arc::new(Self {
            id: alloc_ns_id(),
            parent: Some(parent),
            owner_uid,
            owner_gid,
            parent_could_setfcap,
            above: Some(Arc::new(above)),
            _held: held,
            keyrings: crate::keyring::NsKeyrings::new(),
            _memory: KernelCharge::current_anyway(size_of::<Self>() as u64),
            inner: IrqSafeSpinLock::new(UserInner {
                setgroups_allowed,
                ..UserInner::default()
            }),
        });
        register_ns(&ns, ns_type::USER, parent_id);
        ns
    }

    pub fn id(&self) -> NsId {
        self.id
    }

    pub fn owner_uid(&self) -> u32 {
        self.owner_uid
    }

    pub fn owner_gid(&self) -> u32 {
        self.owner_gid
    }

    pub fn parent_could_setfcap(&self) -> bool {
        self.parent_could_setfcap
    }

    pub fn is_initial(&self) -> bool {
        self.parent.is_none()
    }

    pub(crate) fn keyrings(&self) -> &crate::keyring::NsKeyrings {
        &self.keyrings
    }

    pub(crate) fn above(&self) -> Option<&Arc<crate::ucounts::Above>> {
        self.above.as_ref()
    }

    /// Enclosing user namespace; `None` only for the initial one.
    pub fn parent(&self) -> Option<&Arc<UserNamespace>> {
        self.parent.as_ref()
    }

    /// Translate a complete range of ids in this namespace to the
    /// host-absolute space. A range must fit within one extent, as in Linux's
    /// `map_id_range_down()`; no gaps or partial translations are accepted.
    pub fn translate_uid_range_to_host(&self, start: u32, count: u32) -> Option<u32> {
        translate_range_to_host(&self.inner.lock().uid_map, start, count)
    }

    pub fn translate_gid_range_to_host(&self, start: u32, count: u32) -> Option<u32> {
        translate_range_to_host(&self.inner.lock().gid_map, start, count)
    }

    /// Nesting depth, initial namespace = 0 — Linux's `user_namespace.level`.
    ///
    /// `security/commoncap.c::cap_capable` compares it before granting the
    /// owner of a namespace authority over it:
    ///
    ///     if ((ns->level > cred->user_ns->level) && uid_eq(ns->owner, cred->euid))
    ///             return 0;
    ///
    /// Without the depth test a namespace on an UNRELATED branch that merely
    /// shares an owner uid would grant that owner capabilities inside it. The
    /// chain is shallow, so walking it beats storing a field that creation
    /// order could get wrong.
    pub fn level(&self) -> u32 {
        let mut level = 0;
        let mut cursor = self.parent.as_ref();
        while let Some(parent) = cursor {
            level += 1;
            cursor = parent.parent.as_ref();
        }
        level
    }

    /// Translate an inner uid to a host-absolute uid. Unmapped ids
    /// return [`OVERFLOW_ID`]. Committed extents are kernel-global, including
    /// nested namespaces. Permission checks and input validation must use
    /// the fallible range translation: overflow is also a valid host ID.
    pub fn translate_uid_to_host(&self, inner: u32) -> u32 {
        let g = self.inner.lock();
        for e in g.uid_map.iter() {
            if let Some(o) = e.inner_to_outer(inner) {
                return o;
            }
        }
        OVERFLOW_ID
    }

    /// Translate an inner gid to a host-absolute gid.
    pub fn translate_gid_to_host(&self, inner: u32) -> u32 {
        let g = self.inner.lock();
        for e in g.gid_map.iter() {
            if let Some(o) = e.inner_to_outer(inner) {
                return o;
            }
        }
        OVERFLOW_ID
    }

    /// The ID mapping of a mount made with this namespace
    /// (`alloc_mnt_idmap`), for a filesystem mounted from the namespace `fs`,
    /// or from the initial one. The filesystem's ids are read as ids in this
    /// namespace: `make_vfsuid` is `from_kuid(fs)`, then `map_id_down`.
    pub fn mount_idmap(&self, fs: Option<&UserNamespace>) -> Arc<narf_filesystem::idmap::IdMap> {
        // One after the other: `fs` may be this namespace's parent, and is
        // never locked together with it.
        let maps = |ns: &UserNamespace| {
            let inner = ns.inner.lock();
            (inner.uid_map.clone(), inner.gid_map.clone())
        };
        let (uid, gid) = maps(self);
        let (fs_uid, fs_gid) = fs.map(maps).unzip();
        narf_filesystem::idmap::IdMap::new(
            idmap_ranges(&uid, fs_uid.as_deref()),
            idmap_ranges(&gid, fs_gid.as_deref()),
        )
    }

    /// Translate a host uid to the id this ns sees, or `None` if the
    /// host uid isn't mapped into this ns.
    pub fn translate_uid_from_host(&self, host: u32) -> Option<u32> {
        let g = self.inner.lock();
        g.uid_map.iter().find_map(|e| e.outer_to_inner(host))
    }

    /// Translate a host gid to the id this ns sees, or `None` if the
    /// host gid isn't mapped into this ns.
    pub fn translate_gid_from_host(&self, host: u32) -> Option<u32> {
        let g = self.inner.lock();
        g.gid_map.iter().find_map(|e| e.outer_to_inner(host))
    }

    /// True if inner uid `id` is mapped (so e.g. setuid to it is OK).
    pub fn uid_is_mapped(&self, inner: u32) -> bool {
        let g = self.inner.lock();
        g.uid_map.iter().any(|e| e.inner_to_outer(inner).is_some())
    }

    pub fn gid_is_mapped(&self, inner: u32) -> bool {
        let g = self.inner.lock();
        g.gid_map.iter().any(|e| e.inner_to_outer(inner).is_some())
    }

    /// Write the uid_map (Linux one-shot rule). Returns Err if already
    /// written or the entries are malformed.
    pub fn write_uid_map(&self, entries: Vec<IdMapEntry>) -> Result<(), ()> {
        let mut g = self.inner.lock();
        if g.uid_map_written || !valid_idmap(&entries) {
            return Err(());
        }
        g.uid_map = entries;
        g.uid_map_written = true;
        Ok(())
    }

    pub fn write_gid_map(&self, entries: Vec<IdMapEntry>) -> Result<(), ()> {
        let mut g = self.inner.lock();
        if g.gid_map_written || !valid_idmap(&entries) {
            return Err(());
        }
        g.gid_map = entries;
        g.gid_map_written = true;
        Ok(())
    }

    /// Linux `map_write()` policy and commit for a uid_map. `entries` use
    /// the parent namespace's ids as their second column; committed entries
    /// are normalized to host ids for NARF's DAC and credential helpers.
    pub fn write_uid_map_authorized(
        &self,
        entries: Vec<IdMapEntry>,
        writer_ns: &UserNamespace,
        writer_uid_host: u32,
        writer_has_map_admin: bool,
        writer_has_parent_setuid: bool,
        writer_has_parent_setfcap: bool,
    ) -> Result<(), IdMapWriteError> {
        let parent = self.parent.as_ref().ok_or(IdMapWriteError::Permission)?;
        if !writer_has_map_admin || !same_or_parent(writer_ns, self, parent) {
            return Err(IdMapWriteError::Permission);
        }
        let normalized = normalize_idmap(&entries, |start, count| {
            parent.translate_uid_range_to_host(start, count)
        })?;
        let self_map = entries.len() == 1
            && entries[0].count == 1
            && normalized[0].outer_start == self.owner_uid
            && writer_uid_host == self.owner_uid;
        if !writer_has_parent_setuid && !self_map {
            return Err(IdMapWriteError::Permission);
        }
        let maps_parent_root = entries.iter().any(|entry| entry.outer_start == 0);
        let root_map_allowed = if writer_ns.id() == self.id {
            self.parent_could_setfcap
        } else {
            writer_has_parent_setfcap
        };
        if maps_parent_root && !root_map_allowed {
            return Err(IdMapWriteError::Permission);
        }

        let mut g = self.inner.lock();
        if g.uid_map_written {
            return Err(IdMapWriteError::Permission);
        }
        g.uid_map = normalized;
        g.uid_map_written = true;
        Ok(())
    }

    /// Linux `map_write()` policy and commit for a gid_map. An unprivileged
    /// one-id map is permitted only after `/proc/<pid>/setgroups` is denied.
    pub fn write_gid_map_authorized(
        &self,
        entries: Vec<IdMapEntry>,
        writer_ns: &UserNamespace,
        writer_ids_host: (u32, u32),
        writer_has_map_admin: bool,
        writer_has_parent_setgid: bool,
    ) -> Result<(), IdMapWriteError> {
        let parent = self.parent.as_ref().ok_or(IdMapWriteError::Permission)?;
        if !writer_has_map_admin || !same_or_parent(writer_ns, self, parent) {
            return Err(IdMapWriteError::Permission);
        }
        let (writer_uid_host, writer_gid_host) = writer_ids_host;
        let normalized = normalize_idmap(&entries, |start, count| {
            parent.translate_gid_range_to_host(start, count)
        })?;
        let mut g = self.inner.lock();
        let self_map = !g.setgroups_allowed
            && entries.len() == 1
            && entries[0].count == 1
            && normalized[0].outer_start == writer_gid_host
            && writer_uid_host == self.owner_uid;
        if !writer_has_parent_setgid && !self_map {
            return Err(IdMapWriteError::Permission);
        }
        if g.gid_map_written {
            return Err(IdMapWriteError::Permission);
        }
        g.gid_map = normalized;
        g.gid_map_written = true;
        Ok(())
    }

    /// `proc_projid_map_write`: "Anyone can set any valid project id no
    /// capability needed", from this namespace or its parent.
    pub fn write_projid_map(
        &self,
        entries: Vec<IdMapEntry>,
        writer_ns: &UserNamespace,
    ) -> Result<(), IdMapWriteError> {
        let parent = self.parent.as_ref().ok_or(IdMapWriteError::Permission)?;
        if !same_or_parent(writer_ns, self, parent) {
            return Err(IdMapWriteError::Permission);
        }
        let normalized = normalize_idmap(&entries, |start, count| {
            translate_range_to_host(&parent.inner.lock().projid_map, start, count)
        })?;
        let mut g = self.inner.lock();
        if !g.projid_map.is_empty() {
            return Err(IdMapWriteError::Permission);
        }
        g.projid_map = normalized;
        Ok(())
    }

    pub fn setgroups_allowed(&self) -> bool {
        self.inner.lock().setgroups_allowed
    }

    pub fn render_setgroups(&self) -> &'static str {
        if self.setgroups_allowed() {
            "allow\n"
        } else {
            "deny\n"
        }
    }

    pub fn write_setgroups(&self, allow: bool) -> Result<(), IdMapWriteError> {
        let mut g = self.inner.lock();
        if allow {
            // Linux never permits re-enabling the flag after it was denied.
            return if g.setgroups_allowed {
                Ok(())
            } else {
                Err(IdMapWriteError::Permission)
            };
        }
        if g.gid_map_written {
            return Err(IdMapWriteError::Permission);
        }
        g.setgroups_allowed = false;
        Ok(())
    }

    /// Disable supplementary-group changes permanently before gid_map is
    /// installed, matching `proc_setgroups_write("deny")`.
    pub fn deny_setgroups(&self) -> Result<(), IdMapWriteError> {
        self.write_setgroups(false)
    }

    /// Whether `setgroups(2)` is legal: Linux requires both a gid_map and
    /// the namespace's setgroups-allowed flag.
    pub fn may_setgroups(&self) -> bool {
        let g = self.inner.lock();
        g.gid_map_written && g.setgroups_allowed
    }

    /// Render the uid_map / gid_map as Linux does:
    /// `      0     1000          1\n`. `is_uid` selects which map. The second
    /// column is relative to the opener, or our parent for self-reads.
    pub fn render_map(&self, is_uid: bool, reader: &UserNamespace) -> String {
        if is_uid {
            self.render_extents(reader, |inner| &inner.uid_map)
        } else {
            self.render_extents(reader, |inner| &inner.gid_map)
        }
    }

    pub fn render_projid_map(&self, reader: &UserNamespace) -> String {
        self.render_extents(reader, |inner| &inner.projid_map)
    }

    fn render_extents(
        &self,
        reader: &UserNamespace,
        which: fn(&UserInner) -> &Vec<IdMapEntry>,
    ) -> String {
        use core::fmt::Write as _;
        let map = which(&self.inner.lock()).clone();
        let lower = if reader.id() == self.id {
            self.parent.as_deref().unwrap_or(reader)
        } else {
            reader
        };
        let lower = which(&lower.inner.lock()).clone();
        let mut s = String::new();
        for e in map.iter() {
            let outer = lower
                .iter()
                .find_map(|lower| lower.outer_to_inner(e.outer_start))
                .unwrap_or(u32::MAX);
            let _ = writeln!(s, "{:>10} {:>10} {:>10}", e.inner_start, outer, e.count);
        }
        s
    }
}

const IDMAP_MAX_EXTENTS: usize = 340;

fn valid_idmap(entries: &[IdMapEntry]) -> bool {
    if entries.is_empty() || entries.len() > IDMAP_MAX_EXTENTS {
        return false;
    }
    for (i, entry) in entries.iter().enumerate() {
        if entry.count == 0
            || entry.inner_start.checked_add(entry.count).is_none()
            || entry.outer_start.checked_add(entry.count).is_none()
        {
            return false;
        }
        let inner_end = entry.inner_start + entry.count;
        let outer_end = entry.outer_start + entry.count;
        for previous in &entries[..i] {
            let previous_inner_end = previous.inner_start + previous.count;
            let previous_outer_end = previous.outer_start + previous.count;
            if entry.inner_start < previous_inner_end && previous.inner_start < inner_end
                || entry.outer_start < previous_outer_end && previous.outer_start < outer_end
            {
                return false;
            }
        }
    }
    true
}

fn translate_range_to_host(map: &[IdMapEntry], start: u32, count: u32) -> Option<u32> {
    let end = start.checked_add(count)?;
    if count == 0 {
        return None;
    }
    map.iter().find_map(|entry| {
        let entry_end = entry.inner_start.checked_add(entry.count)?;
        if start >= entry.inner_start && end <= entry_end {
            entry.outer_start.checked_add(start - entry.inner_start)
        } else {
            None
        }
    })
}

/// Where a mount with the map `mount` shows the ids of a filesystem whose own
/// namespace has the map `fs`: an id in one is the same id in the other.
fn idmap_ranges(
    mount: &[IdMapEntry],
    fs: Option<&[IdMapEntry]>,
) -> Vec<narf_filesystem::idmap::IdRange> {
    // Without a namespace of its own, the filesystem's ids are the kernel's.
    let identity = [IdMapEntry {
        inner_start: 0,
        outer_start: 0,
        count: u32::MAX,
    }];
    let mut ranges = Vec::new();
    for shown in mount {
        for stored in fs.unwrap_or(&identity) {
            let start = shown.inner_start.max(stored.inner_start);
            let end = |run: &IdMapEntry| run.inner_start.saturating_add(run.count);
            let end = end(shown).min(end(stored));
            if start < end {
                ranges.push(narf_filesystem::idmap::IdRange {
                    fs: stored.outer_start + (start - stored.inner_start),
                    mount: shown.outer_start + (start - shown.inner_start),
                    count: end - start,
                });
            }
        }
    }
    ranges
}

/// `translate` is the parent's `map_id_range_down`.
fn normalize_idmap(
    entries: &[IdMapEntry],
    translate: impl Fn(u32, u32) -> Option<u32>,
) -> Result<Vec<IdMapEntry>, IdMapWriteError> {
    if !valid_idmap(entries) {
        return Err(IdMapWriteError::Invalid);
    }
    let mut normalized = Vec::with_capacity(entries.len());
    for entry in entries {
        let host_start =
            translate(entry.outer_start, entry.count).ok_or(IdMapWriteError::Permission)?;
        if host_start.checked_add(entry.count).is_none() {
            return Err(IdMapWriteError::Invalid);
        }
        normalized.push(IdMapEntry {
            inner_start: entry.inner_start,
            outer_start: host_start,
            count: entry.count,
        });
    }
    Ok(normalized)
}

fn same_or_parent(writer: &UserNamespace, target: &UserNamespace, parent: &UserNamespace) -> bool {
    writer.id() == target.id() || writer.id() == parent.id()
}

static GLOBAL_USER: IrqSafeSpinLock<Option<Arc<UserNamespace>>> = IrqSafeSpinLock::new(None);

pub(crate) fn global_user() -> Arc<UserNamespace> {
    let mut g = GLOBAL_USER.lock();
    if g.is_none() {
        *g = Some(UserNamespace::new_initial_with_id(init_ns_id::USER));
    }
    g.as_ref().expect("just inserted").clone()
}

/// The user namespace the task belongs to (initial/host if none).
pub fn current_user_ns(task: u64) -> Arc<UserNamespace> {
    user_ns_of(task).unwrap_or_else(global_user)
}

/// The task's explicit user-ns, or None when it rides the host ns.
pub fn user_ns_of(task: u64) -> Option<Arc<UserNamespace>> {
    crate::cred::read(task, |cred| cred.user_ns.clone())
}

/// `create_user_ns` — a child of `task`'s user namespace, owned by its effective
/// ids. Joining it is the caller's `set_cred_user_ns`.
///
/// ```text
/// ret = -ENOSPC;
/// if (parent_ns->level > 32)                       goto fail;
/// ucounts = inc_user_namespaces(parent_ns, owner);
/// if (!ucounts)                                    goto fail;
/// ret = -EPERM;
/// if (current_chrooted())                          goto fail_dec;
/// ret = -EPERM;
/// if (!kuid_has_mapping(parent_ns, owner) ||
///     !kgid_has_mapping(parent_ns, group))         goto fail_dec;
/// ```
///
/// The errno is positive.
pub(crate) fn new_child_user_ns(task: u64) -> Result<Arc<UserNamespace>, i64> {
    let parent = current_user_ns(task);
    if !userns_depth_admissible(parent.level()) {
        return Err(crate::errno::ENOSPC);
    }
    let ids = crate::cred::read(task, |cred| cred.ids);
    let owner = parent.ucounts_of(ids.euid);
    let held = owner
        .hold(crate::ucounts::Held::UserNamespaces)
        .ok_or(crate::errno::ENOSPC)?;
    // The new namespace gives capabilities over the root directory, so that has
    // to be the one which shows all of the mount namespace.
    if crate::handlers::task_chrooted(task) {
        return Err(crate::errno::EPERM);
    }
    if parent.translate_uid_from_host(ids.euid).is_none()
        || parent.translate_gid_from_host(ids.egid).is_none()
    {
        return Err(crate::errno::EPERM);
    }
    let parent_could_setfcap =
        crate::handlers::task_ns_capable(task, &parent, crate::handlers::CAP_SETFCAP);
    let above = crate::ucounts::Above {
        owner,
        limits: crate::handlers::user_ns_limits(task),
    };
    let ids = (ids.euid, ids.egid);
    Ok(UserNamespace::new_owned_child(
        parent,
        ids,
        parent_could_setfcap,
        above,
        Some(held),
    ))
}

/// Put `task` in `ns` and leave its capabilities alone, which no system call
/// does: test hook. The system calls use `set_cred_user_ns`.
#[doc(hidden)]
pub fn __test_setns_user(task: u64, ns: Arc<UserNamespace>) {
    crate::cred::update(task, |cred| cred.user_ns = Some(ns));
}

// ── ns-fd: a FileOps that HOLDS a namespace Arc ──────────────────
//
// Opening `/proc/<pid>/ns/<flavour>` mints one of these. Holding the
// namespace `Arc` keeps the namespace alive after the originating
// task exits (Linux: an open ns-fd pins the namespace). `setns(fd,
// nstype)` downcasts the fd's FileOps via `FileOps::as_any` and
// installs the held namespace.

/// The namespace an [`NsFd`] holds. One variant per flavour; each
/// keeps the flavour's `Arc` so the namespace outlives its creator.
#[derive(Clone, Debug)]
pub enum HeldNs {
    Uts(Arc<UtsNamespace>),
    Net(Arc<NetNamespace>),
    Ipc(Arc<IpcNamespace>),
    Pid(Arc<crate::pid_ns::PidNamespace>),
    Mnt(Arc<narf_filesystem::MountNamespace>),
    #[cfg(feature = "cgroup")]
    Cgroup(Arc<narf_filesystem::cgroupfs::CgroupNamespace>),
    User(Arc<UserNamespace>),
    Time(Arc<TimeNamespace>),
}

impl HeldNs {
    pub fn flavour(&self) -> NsFlavour {
        match self {
            HeldNs::Uts(_) => NsFlavour::Uts,
            HeldNs::Net(_) => NsFlavour::Net,
            HeldNs::Ipc(_) => NsFlavour::Ipc,
            HeldNs::Pid(_) => NsFlavour::Pid,
            HeldNs::Mnt(_) => NsFlavour::Mnt,
            #[cfg(feature = "cgroup")]
            HeldNs::Cgroup(_) => NsFlavour::Cgroup,
            HeldNs::User(_) => NsFlavour::User,
            HeldNs::Time(_) => NsFlavour::Time,
        }
    }
    pub fn id(&self) -> NsId {
        match self {
            HeldNs::Uts(n) => n.id(),
            HeldNs::Net(n) => n.id(),
            HeldNs::Ipc(n) => n.id(),
            HeldNs::Pid(n) => n.id(),
            HeldNs::Mnt(n) => n.id(),
            #[cfg(feature = "cgroup")]
            HeldNs::Cgroup(n) => n.id(),
            HeldNs::User(n) => n.id(),
            HeldNs::Time(n) => n.id(),
        }
    }
}

impl Drop for UtsNamespace {
    fn drop(&mut self) {
        // Retire the tree entry: an entry outliving its namespace would
        // answer a lookup with an id nothing can be reached through.
        ns_tree_remove(self.id);
    }
}

impl Drop for UserNamespace {
    fn drop(&mut self) {
        ns_tree_remove(self.id);
    }
}

/// A namespace file descriptor. `TcbArc<NsFd>` is installed in the fd
/// table; `setns` recovers it through `FileOps::as_any`.
#[derive(Debug)]
pub struct NsFd {
    held: HeldNs,
}

impl NsFd {
    pub fn new(held: HeldNs) -> TcbArc<Self> {
        TcbArc::new(Self { held })
    }
    pub fn held(&self) -> &HeldNs {
        &self.held
    }
    /// `readlink` text Linux renders for `/proc/<pid>/ns/<flavour>`:
    /// e.g. `uts:[4026531838]`. The number is the nsfs inode number
    /// (`fs/nsfs.c::ns_get_name` prints `ns->inum`), the same `st_ino` an
    /// `fstat` of the ns fd reports.
    pub fn link_text(&self) -> String {
        let mut s = String::new();
        use core::fmt::Write as _;
        let _ = write!(
            s,
            "{}:[{}]",
            self.held.flavour().tag(),
            ns_inum(self.held.id())
        );
        s
    }
}

impl narf_filesystem::FileOps for NsFd {
    /// Explicit FRAME declaration: namespace state is shared FRAME core; NS_GET_* ioctls are syscall-layer FRAME arms. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    /// `fs/nsfs.c::nsfs_init_inode`: `inode->i_ino = ns->inum`, on the one
    /// `nsfs` superblock. Two fds naming one namespace `fstat` equal, which
    /// is how `ns_match` / `ip netns identify` compare namespaces.
    fn ino(&self) -> u64 {
        u64::from(ns_inum(self.held.id()))
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::InodeAttrs {
            dev: narf_filesystem::inode_id::PseudoFs::Ns.dev(),
            ..Default::default()
        }
    }

    fn read<'a>(
        &'a self,
        _offset: u64,
        _buf: &'a mut [u8],
    ) -> narf_filesystem::FsFuture<'a, usize> {
        // An ns-fd is not a readable byte stream — it exists only to be
        // passed to setns(2). Linux read() on it returns EINVAL.
        Box::pin(async move { Err(narf_filesystem::FsError::Unsupported) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        Box::pin(async move { Err(narf_filesystem::FsError::ReadOnly) })
    }
    fn stat(&self) -> narf_filesystem::Stat {
        // The identity is `ino()`; an nsfs inode has no size.
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode {
                file_type: narf_filesystem::FileType::Special,
                perms: 0o444,
            },
            mtime_cycles: 0,
        }
    }
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

/// Recover the owning `Arc<UserNamespace>` for a user-namespace id.
///
/// `None` for an id that names nothing, or names something of another
/// flavour — the same "resolve before you trust it" rule `listns`'s owner
/// filter follows.
pub fn user_ns_by_id(id: NsId) -> Option<Arc<UserNamespace>> {
    let live = ns_tree_lookup_object(id)?;
    if live.ns_type != ns_type::USER {
        return None;
    }
    live.object.into_any_arc().downcast::<UserNamespace>().ok()
}

/// The user namespace that the network namespace `net_ns_id` belongs to; `None`
/// for one that ended.
pub(crate) fn net_ns_owner(net_ns_id: NsId) -> Option<Arc<UserNamespace>> {
    // Not the namespace itself: its end is not for one who asks here.
    let owner = match net_ns_id {
        0 => 0,
        _ => ns_tree_lookup(net_ns_id)?.owner_user_ns,
    };
    match owner {
        0 => Some(initial_net_ns().owner_user_ns()),
        owner => user_ns_by_id(owner),
    }
}

/// `ns->ops->owner(ns)` — the user namespace a namespace belongs to.
///
/// `None` only for the initial user namespace, whose owner is its own
/// absent parent; Linux says the same thing with `userns_owner`'s
/// `to_user_ns(ns)->parent` and reports it as -EPERM at the one caller that
/// asks (`ns_get_owner`). Every other flavour falls back to the initial
/// user namespace, which is what `owner_user_ns()` already spells.
pub fn owner_user_ns_of(held: &HeldNs) -> Option<Arc<UserNamespace>> {
    match held {
        HeldNs::Uts(n) => Some(n.owner_user_ns()),
        HeldNs::Net(n) => Some(n.owner_user_ns()),
        HeldNs::Ipc(n) => Some(n.owner_user_ns()),
        HeldNs::Pid(n) => Some(n.owner_user_ns()),
        HeldNs::Mnt(n) => Some(owner_by_ns_id(n.owner().map(|o| o.ns_id()))),
        #[cfg(feature = "cgroup")]
        HeldNs::Cgroup(n) => Some(owner_by_ns_id(n.owner().map(|o| o.ns_id()))),
        HeldNs::User(n) => n.parent().cloned(),
        HeldNs::Time(n) => Some(n.owner_user_ns()),
    }
}

/// The filesystem-side namespaces record their owner as an id (the crate
/// sits below `UserNamespace` and cannot name the type), so resolving one
/// goes through the tree. An absent or unresolvable owner is the initial
/// user namespace — the tree's `0` already means exactly that.
fn owner_by_ns_id(id: Option<NsId>) -> Arc<UserNamespace> {
    id.filter(|&i| i != 0)
        .and_then(user_ns_by_id)
        .unwrap_or_else(global_user)
}

/// Rebuild a [`HeldNs`] from a live tree object.
///
/// The tree stores one uniform handle; an ns-fd needs the concrete
/// namespace, and needs to OWN it. `None` for a flavour this kernel does
/// not model, which is `nsfs_fh_to_dentry`'s `-EOPNOTSUPP` arm.
pub fn held_from_ns_object(
    object: &Arc<dyn narf_filesystem::NsObject>,
    ns_type: u32,
) -> Option<HeldNs> {
    let any = object.clone().into_any_arc();
    match ns_type {
        t if t == ns_type::UTS => any.downcast::<UtsNamespace>().ok().map(HeldNs::Uts),
        t if t == ns_type::NET => any.downcast::<NetNamespace>().ok().map(HeldNs::Net),
        t if t == ns_type::IPC => any.downcast::<IpcNamespace>().ok().map(HeldNs::Ipc),
        t if t == ns_type::USER => any.downcast::<UserNamespace>().ok().map(HeldNs::User),
        t if t == ns_type::TIME => any.downcast::<TimeNamespace>().ok().map(HeldNs::Time),
        t if t == ns_type::PID => any
            .downcast::<crate::pid_ns::PidNamespace>()
            .ok()
            .map(HeldNs::Pid),
        t if t == ns_type::MNT => any
            .downcast::<narf_filesystem::MountNamespace>()
            .ok()
            .map(HeldNs::Mnt),
        #[cfg(feature = "cgroup")]
        t if t == ns_type::CGROUP => any
            .downcast::<narf_filesystem::cgroupfs::CgroupNamespace>()
            .ok()
            .map(HeldNs::Cgroup),
        _ => None,
    }
}

/// `is_current_namespace` (`fs/nsfs.c:479`) — is `task` IN this namespace?
///
/// Linux dispatches on the flavour to `current_in_namespace(ns)`, which is
/// a pointer comparison against the matching slot of `current->nsproxy`
/// (with `task_active_pid_ns` for PID and `current_user_ns()` for USER).
/// Ids are globally unique, so comparing them says the same thing.
pub fn task_is_in_namespace(task: u64, held: &HeldNs) -> bool {
    let mine = match held.flavour() {
        NsFlavour::Uts => current_uts_ns(task).id(),
        NsFlavour::Net => current_net_ns(task).map_or(init_ns_id::NET, |n| n.id()),
        NsFlavour::Ipc => current_ipc_ns(task).map_or(init_ns_id::IPC, |n| n.id()),
        NsFlavour::Pid => crate::pid_ns::ns_of(task).map_or(init_ns_id::PID, |n| n.id()),
        NsFlavour::User => current_user_ns(task).id(),
        NsFlavour::Time | NsFlavour::TimeForChildren => crate::time_ns::ns_of(task).id(),
        NsFlavour::Mnt | NsFlavour::Cgroup => {
            // Both live in `narf-filesystem` and are bridged by the
            // handlers layer, which owns the per-task tables for them.
            return crate::handlers::task_is_in_fs_namespace(task, held);
        }
    };
    mine == held.id()
}

/// Mint an ns-fd for `task`'s current namespace of `flavour`. Returns
/// `None` for flavours NARF doesn't track per-task yet for `task`
/// (e.g. a mount-ns the task hasn't unshared). Used by the
/// `/proc/<pid>/ns/<flavour>` open path.
pub fn ns_fd_for(task: u64, flavour: NsFlavour) -> Option<TcbArc<NsFd>> {
    let held = match flavour {
        NsFlavour::Uts => HeldNs::Uts(current_uts_ns(task)),
        // A task that has not unshared IS in the initial namespace, so the
        // fd names that object — not a bare id. Every flavour's initial
        // namespace is a real object now, which is what lets the four
        // `*Global(NsId)` variants go away.
        NsFlavour::Net => {
            HeldNs::Net(current_net_ns(task).unwrap_or_else(|| initial_net_ns().clone()))
        }
        NsFlavour::Ipc => HeldNs::Ipc(current_ipc_ns(task).unwrap_or_else(global_ipc)),
        NsFlavour::Pid => HeldNs::Pid(
            crate::pid_ns::ns_of(task).unwrap_or_else(|| crate::pid_ns::initial_pid_ns().clone()),
        ),
        NsFlavour::User => HeldNs::User(current_user_ns(task)),
        NsFlavour::Time => HeldNs::Time(crate::time_ns::ns_of(task)),
        NsFlavour::TimeForChildren => HeldNs::Time(crate::time_ns::ns_for_children_of(task)),
        // Mount and cgroup namespace ownership spans the handlers/filesystem
        // layers; the handlers' namespace_fd_for_task bridge mints those.
        NsFlavour::Mnt | NsFlavour::Cgroup => return None,
    };
    Some(NsFd::new(held))
}

/// Install the namespace an ns-fd holds onto `caller`. The bridge
/// from `setns(fd, nstype)` once the fd has been downcast to `NsFd`.
/// `outer_pid` is the caller's outer pid (needed to bind into a PID
/// namespace). Returns `false` if `nstype` is non-zero and doesn't
/// match the held flavour.
pub fn install_held_ns(caller: u64, outer_pid: u64, held: &HeldNs, nstype: u64) -> bool {
    if nstype != 0 && (nstype & held.flavour().clone_flag()) == 0 {
        return false;
    }
    match held {
        HeldNs::Uts(n) => setns_uts(caller, n.clone()),
        // Joining the INITIAL namespace of a flavour means dropping the
        // per-task override, not installing one: NARF spells "in the initial
        // namespace" as "no entry in the per-task table", so installing the
        // initial object would leave a task that is in the initial namespace
        // disagreeing with a task that never left it.
        HeldNs::Net(n) => {
            if n.id() == init_ns_id::NET {
                setns_initial_net(caller);
            } else {
                setns_net(caller, n.clone());
            }
        }
        HeldNs::Ipc(n) => {
            crate::sysvipc::sem_undo_process_exit(
                crate::handlers::task_to_pid_raw(caller).unwrap_or(caller),
                caller,
            );
            if n.id() == init_ns_id::IPC {
                setns_initial_ipc(caller);
            } else {
                setns_ipc(caller, n.clone());
            }
        }
        HeldNs::User(n) => crate::handlers::set_cred_user_ns(caller, n.clone()),
        HeldNs::Pid(n) => {
            if n.id() == init_ns_id::PID {
                crate::pid_ns::clear_ns(caller);
            } else {
                let _ = crate::pid_ns::attach_to_ns(caller, outer_pid, n.clone());
            }
        }
        HeldNs::Mnt(_) => {
            // Mount-ns install lives in the handlers layer
            // (install_mount_namespace); the caller handles it.
            return false;
        }
        HeldNs::Time(_) => {
            // `time_ns::join` can fail; the caller handles it too.
            return false;
        }
        #[cfg(feature = "cgroup")]
        HeldNs::Cgroup(n) => {
            narf_filesystem::cgroupfs::install_cgroup_namespace(outer_pid, n.clone());
        }
    }
    true
}

// ── Test hooks ───────────────────────────────────────────────────

#[doc(hidden)]
pub fn __test_reset_all() {
    // What a namespace takes with it goes with no lock of these tables held.
    fn clear<T>(slot: &IrqSafeSpinLock<Option<T>>) {
        let old = slot.lock().take();
        drop(old);
    }
    clear(&UTS_BY_TASK);
    clear(&NET_BY_TASK);
    for shard in &IPC_BY_TASK {
        clear(&shard.namespaces);
    }
    crate::time_ns::__test_reset();
    crate::cred::update_all(|cred| cred.user_ns = None);
    clear(&GLOBAL_UTS);
    clear(&GLOBAL_IPC);
    clear(&GLOBAL_USER);
}

/// Namespace ucount limit domains (#4120; Linux kernel/ucount.c +
/// kernel/sysctl.c `max_*_namespaces`): each namespace type has a
/// per-real-uid count and a `max_*_namespaces` sysctl. Linux
/// defaults are large (INT_MAX for most, derived from the user
/// namespace nesting rules); writing 0 disables creation for
/// unprivileged users, and the count check is `count >= max` at
/// creation time in the creating user namespace's ucount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceKind {
    User,
    Pid,
    Net,
    Uts,
    Ipc,
    Mnt,
    Cgroup,
    Time,
}

pub const NAMESPACE_KINDS: &[NamespaceKind] = &[
    NamespaceKind::User,
    NamespaceKind::Pid,
    NamespaceKind::Net,
    NamespaceKind::Uts,
    NamespaceKind::Ipc,
    NamespaceKind::Mnt,
    NamespaceKind::Cgroup,
    NamespaceKind::Time,
];

/// `/proc/sys/user/max_<kind>_namespaces` sysctl name per kind.
pub const fn namespace_max_sysctl_name(kind: NamespaceKind) -> &'static str {
    match kind {
        NamespaceKind::User => "max_user_namespaces",
        NamespaceKind::Pid => "max_pid_namespaces",
        NamespaceKind::Net => "max_net_namespaces",
        NamespaceKind::Uts => "max_uts_namespaces",
        NamespaceKind::Ipc => "max_ipc_namespaces",
        NamespaceKind::Mnt => "max_mnt_namespaces",
        NamespaceKind::Cgroup => "max_cgroup_namespaces",
        NamespaceKind::Time => "max_time_namespaces",
    }
}

/// CLONE_NEW* flag per kind (linux/sched.h).
pub const fn namespace_clone_flag(kind: NamespaceKind) -> u64 {
    match kind {
        NamespaceKind::User => 0x1000_0000,
        NamespaceKind::Pid => 0x2000_0000,
        NamespaceKind::Net => 0x4000_0000,
        NamespaceKind::Uts => 0x0400_0000,
        NamespaceKind::Ipc => 0x0800_0000,
        NamespaceKind::Mnt => 0x0002_0000,
        NamespaceKind::Cgroup => 0x0200_0000,
        NamespaceKind::Time => 0x0000_0080,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UcountVerdict {
    Admit,
    /// Count at limit: `-ENOSPC` in Linux `inc_ucount`.
    RefuseAtLimit,
    /// Limit is 0: creation disabled for this uid.
    RefuseDisabled,
}

pub fn ucount_creation_verdict(
    _kind: NamespaceKind,
    current_count: u64,
    max: u64,
    privileged: bool,
) -> UcountVerdict {
    if max == 0 && !privileged {
        return UcountVerdict::RefuseDisabled;
    }
    if current_count >= max && !privileged {
        return UcountVerdict::RefuseAtLimit;
    }
    UcountVerdict::Admit
}

/// Sysctl write domain: 0..=INT_MAX, root-only. A non-container
/// build publishes 0 read-only (namespaces unavailable); a container
/// build publishes INT_MAX writable. Publishing 0 in a container
/// build would claim namespaces are disabled, so the published
/// default is decided here, once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaxNamespacesSysctl {
    pub value: u64,
    pub writable: bool,
}

pub const fn max_namespaces_default(container_build: bool) -> MaxNamespacesSysctl {
    if container_build {
        MaxNamespacesSysctl {
            value: i32::MAX as u64,
            writable: true,
        }
    } else {
        MaxNamespacesSysctl {
            value: 0,
            writable: false,
        }
    }
}

pub fn max_namespaces_write_verdict(
    sysctl: MaxNamespacesSysctl,
    new_value: i64,
    is_root: bool,
) -> Option<u64> {
    if !sysctl.writable || !is_root {
        return None;
    }
    if (0..=i64::from(i32::MAX)).contains(&new_value) {
        Some(new_value as u64)
    } else {
        None
    }
}

/// The level of the deepest user namespace that may have children
/// (`create_user_ns`: `if (parent_ns->level > 32)`, -ENOSPC).
pub const USERNS_MAX_DEPTH: u32 = 32;

pub const fn userns_depth_admissible(parent_depth: u32) -> bool {
    parent_depth <= USERNS_MAX_DEPTH
}

#[cfg(test)]
mod wave3_ns_ucount_tests {
    use super::*;

    #[test]
    fn sysctl_names_and_flags() {
        assert_eq!(
            namespace_max_sysctl_name(NamespaceKind::User),
            "max_user_namespaces"
        );
        assert_eq!(
            namespace_max_sysctl_name(NamespaceKind::Time),
            "max_time_namespaces"
        );
        assert_eq!(namespace_clone_flag(NamespaceKind::User), 0x1000_0000);
        assert_eq!(namespace_clone_flag(NamespaceKind::Time), 0x80);
        assert_eq!(NAMESPACE_KINDS.len(), 8);
    }

    #[test]
    fn creation_matrix() {
        assert_eq!(
            ucount_creation_verdict(NamespaceKind::Net, 5, 10, false),
            UcountVerdict::Admit
        );
        assert_eq!(
            ucount_creation_verdict(NamespaceKind::Net, 10, 10, false),
            UcountVerdict::RefuseAtLimit
        );
        assert_eq!(
            ucount_creation_verdict(NamespaceKind::User, 0, 0, false),
            UcountVerdict::RefuseDisabled
        );
        assert_eq!(
            ucount_creation_verdict(NamespaceKind::User, 0, 0, true),
            UcountVerdict::Admit
        );
        assert_eq!(
            ucount_creation_verdict(NamespaceKind::Time, 0, i32::MAX as u64, true),
            UcountVerdict::Admit
        );
    }

    #[test]
    fn sysctl_defaults_and_writes() {
        let container = max_namespaces_default(true);
        assert!(container.writable);
        assert_eq!(container.value, i32::MAX as u64);
        let plain = max_namespaces_default(false);
        assert!(!plain.writable);
        assert_eq!(
            max_namespaces_write_verdict(container, 100, true),
            Some(100)
        );
        assert_eq!(max_namespaces_write_verdict(container, 100, false), None);
        assert_eq!(max_namespaces_write_verdict(container, -1, true), None);
        assert_eq!(max_namespaces_write_verdict(plain, 100, true), None);
    }

    #[test]
    fn depth_limit() {
        assert!(userns_depth_admissible(32));
        assert!(!userns_depth_admissible(33));
    }
}
