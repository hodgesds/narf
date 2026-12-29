// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! System V IPC — semaphores (`sem*`) and message queues (`msg*`).
//!
//! Self-contained side-table implementations (independent of the container
//! IPC-namespace infrastructure, which provides only the id-by-key `*get`
//! surface). Shared memory (`shm*`) lives separately since it needs
//! address-space frame mapping.
//!
//! Blocking semaphore operations and message receives use the userspace
//! executor's interruptible I/O park/re-execute bridge.  `IPC_NOWAIT`
//! retains Linux's immediate `EAGAIN`/`ENOMSG` behavior.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(feature = "kernel-test")]
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use core::task::Waker;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbQueue;
use narf_memory::kmem::{charge_first, KernelItem};
use narf_memory::KernelCharge;

use crate::syscall::{SyscallReturn, TrapContext};

use crate::errno::{to_ret as err, *};

type IpcObjectKey = (u64, u64); // (IPC namespace id, namespace-local object id)
type IpcLookupKey = (u64, u32); // (IPC namespace id, user-supplied key)

// Linux's default SysV IPC identifier layout (`ipc/util.h`): bits 0..14
// select an IDR slot and bits 15..30 carry a sequence number. Keeping the
// sequence in the public id makes a removed id fail with EINVAL after its slot
// is reused instead of silently naming the replacement object.
const IPCMNI_SHIFT: u32 = 15;
const IPCMNI: u32 = 1 << IPCMNI_SHIFT;
const IPCMNI_IDX_MASK: u32 = IPCMNI - 1;
const IPCID_SEQ_MAX: u32 = i32::MAX as u32 >> IPCMNI_SHIFT;

#[derive(Default)]
struct IpcIdTable {
    /// Full sequence-bearing id by Linux-visible slot index.
    slots: BTreeMap<u32, u64>,
    /// Removed holes below `next_unused`; tail holes are collapsed instead.
    free: BTreeSet<u32>,
    next_unused: u32,
    last_idx: Option<u32>,
    sequence: u32,
}

impl IpcIdTable {
    fn allocate(&mut self, limit: usize) -> Result<u64, i64> {
        let limit = u32::try_from(limit.min(IPCMNI as usize)).unwrap_or(IPCMNI);
        let idx = if self.next_unused < limit {
            let idx = self.next_unused;
            self.next_unused += 1;
            idx
        } else {
            let idx = self.free.range(..limit).next().copied().ok_or(ENOSPC)?;
            assert!(self.free.remove(&idx), "missing free SysV IPC slot");
            idx
        };

        // This is Linux's sequence rule: advance only when allocation cycles
        // to an index no greater than the previous allocation.
        if self.last_idx.is_some_and(|last_idx| idx <= last_idx) {
            self.sequence += 1;
            if self.sequence >= IPCID_SEQ_MAX {
                self.sequence = 0;
            }
        }
        self.last_idx = Some(idx);
        let id = u64::from((self.sequence << IPCMNI_SHIFT) | idx);
        assert!(
            self.slots.insert(idx, id).is_none(),
            "occupied SysV IPC slot"
        );
        Ok(id)
    }

    fn release(&mut self, id: u64) {
        let idx = id as u32 & IPCMNI_IDX_MASK;
        assert_eq!(
            self.slots.remove(&idx),
            Some(id),
            "SysV IPC id table diverged"
        );
        assert!(self.free.insert(idx), "duplicate free SysV IPC slot");

        // Avoid retaining one BTree node for every formerly occupied tail
        // slot. Each slot is collapsed at most once between allocations.
        while self.next_unused != 0 {
            let tail = self.next_unused - 1;
            if self.slots.contains_key(&tail) {
                break;
            }
            self.free.remove(&tail);
            self.next_unused = tail;
        }
    }

    fn full_id_at(&self, index: u64) -> Option<u64> {
        self.slots.get(&(index as u32 & IPCMNI_IDX_MASK)).copied()
    }

    fn max_index(&self) -> u64 {
        self.slots.keys().next_back().copied().map_or(0, u64::from)
    }
}

#[cfg(feature = "container")]
pub(crate) fn current_ipc_namespace_id() -> u64 {
    crate::namespaces::current_ipc_namespace_id(crate::handlers::current_task_id())
}

#[cfg(not(feature = "container"))]
pub(crate) fn current_ipc_namespace_id() -> u64 {
    0
}

const IPC_CREAT: u64 = 0o1000;
const IPC_EXCL: u64 = 0o2000;
const IPC_NOWAIT: i16 = 0o4000;
const IPC_PRIVATE: u64 = 0;
const IPC_PERM_MASK: u32 = 0o777;
const SEM_UNDO: i16 = 0o10000;
/// Linux treats every other `sem_flg` bit as an ignored extension bit.
/// Masking at import makes it explicit that unknown bits neither reject the
/// operation nor accidentally acquire behavior in later bit tests.
const SEM_BEHAVIOR_FLAGS: i16 = IPC_NOWAIT | SEM_UNDO;
// The constants below are the COMPILED DEFAULTS of the per-namespace limits
// (`ipc/ipc_sysctl.c`'s `sem_ctls`, `msg_ctl*`, `shm_ctl*`). The live values
// are [`IpcLimits`], which `/proc/sys/kernel/{sem,msgmax,msgmnb,msgmni,
// shmmax,shmall,shmmni,shm_rmid_forced}` read and write.
const SEMVMX: i32 = 32767;
const SEMMNI: usize = 32_000;
const SEMMSL: usize = 32_000;
const SEMMNS: usize = SEMMNI * SEMMSL;
const SEMOPM: usize = 500;
/// Match Linux's `SEMOPM_FAST`: ordinary small vectors stay on the kernel
/// stack, while larger imports allocate only after the observable argument
/// checks have completed.
const SEMOPM_FAST: usize = 64;
const SEMUME: i32 = SEMOPM as i32;
const SEMUSZ: i32 = 20;

// ipc control cmds (low bits; libc ORs IPC_64 = 0x100 which we mask off).
const IPC_RMID: u64 = 0;
const IPC_SET: u64 = 1;
const IPC_STAT: u64 = 2;
const IPC_INFO: u64 = 3;

// semctl cmds.
const GETPID: u64 = 11;
const GETVAL: u64 = 12;
const GETALL: u64 = 13;
const GETNCNT: u64 = 14;
const GETZCNT: u64 = 15;
const SETVAL: u64 = 16;
const SETALL: u64 = 17;
const SEM_STAT: u64 = 18;
const SEM_INFO: u64 = 19;
const SEM_STAT_ANY: u64 = 20;

// msgctl cmds.
const MSG_STAT: u64 = 11;
const MSG_INFO: u64 = 12;
const MSG_STAT_ANY: u64 = 13;

#[cfg(target_arch = "x86_64")]
const SEMID64_SIZE: usize = 104;
#[cfg(target_arch = "x86_64")]
const SEM_OTIME_OFFSET: usize = 48;
#[cfg(target_arch = "x86_64")]
const SEM_CTIME_OFFSET: usize = 64;
#[cfg(target_arch = "x86_64")]
const SEM_NSEMS_OFFSET: usize = 80;
#[cfg(target_arch = "aarch64")]
const SEMID64_SIZE: usize = 88;
#[cfg(target_arch = "aarch64")]
const SEM_OTIME_OFFSET: usize = 48;
#[cfg(target_arch = "aarch64")]
const SEM_CTIME_OFFSET: usize = 56;
#[cfg(target_arch = "aarch64")]
const SEM_NSEMS_OFFSET: usize = 64;
const MSQID64_SIZE: usize = 120;
const MSGINFO_SIZE: usize = 32;
const SEMINFO_SIZE: usize = 40;

/// A System V IPC control structure an `IPC_STAT`/`IPC_SET`-style command
/// copies, for the i386 conversion in `compat32::ipc`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum IpcDs {
    /// `struct semid64_ds`.
    Sem,
    /// `struct msqid64_ds`.
    Msg,
    /// `struct shmid64_ds`.
    Shm,
    /// `struct shminfo64` (`shmctl(IPC_INFO)`).
    ShmInfo,
    /// `struct shm_info` (`shmctl(SHM_INFO)`).
    ShmUsage,
}

/// Copy the native-layout `kind` structure `native` out to `uptr`. An i386
/// call (`in_ia32_syscall()`) gets its `struct compat_*` form, as Linux's
/// `copy_compat_semid_to_user` and friends write it.
pub(crate) fn ipc_ds_to_user(
    ctx: &dyn TrapContext,
    uptr: u64,
    native: &[u8],
    kind: IpcDs,
) -> Result<(), ()> {
    #[cfg(target_arch = "x86_64")]
    if ctx.in_ia32_syscall() {
        return crate::compat32::ipc::ds_to_user(kind, uptr, native);
    }
    let _ = (ctx, kind);
    // SAFETY: copy_to_user range-validates and SMAP-brackets the whole copy.
    unsafe { crate::handlers::copy_to_user(uptr, native) }.map_err(|_| ())
}

/// Copy the `kind` structure at `uptr` in, in its native layout
/// (`native_len` bytes): an i386 call's compat form is read and widened.
pub(crate) fn ipc_ds_from_user(
    ctx: &dyn TrapContext,
    uptr: u64,
    native_len: usize,
    kind: IpcDs,
) -> Result<Vec<u8>, ()> {
    #[cfg(target_arch = "x86_64")]
    if ctx.in_ia32_syscall() {
        return crate::compat32::ipc::ds_from_user(kind, uptr);
    }
    let _ = (ctx, kind);
    // SAFETY: copy_from_user_vec validates the complete range.
    unsafe { crate::handlers::copy_from_user_vec(uptr, native_len) }.map_err(|_| ())
}

/// Bytes of `struct msgbuf`'s `long mtype`: 4 in an i386 caller's
/// `struct compat_msgbuf` (`compat_long_t`), 8 natively.
fn msg_long_bytes(ctx: &dyn TrapContext) -> usize {
    if ctx.in_ia32_syscall() {
        4
    } else {
        8
    }
}

/// The `mtype` held in the first `long_bytes` of `hdr`, sign-extended.
fn msg_long_from(hdr: &[u8; 8], long_bytes: usize) -> i64 {
    if long_bytes == 4 {
        i64::from(i32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]))
    } else {
        i64::from_le_bytes(*hdr)
    }
}

fn put_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}

fn put_u16(out: &mut [u8], offset: usize, value: u16) {
    out[offset..offset + 2].copy_from_slice(&value.to_ne_bytes());
}

fn put_i32(out: &mut [u8], offset: usize, value: i32) {
    out[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}

fn put_u64(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
}

fn put_i64(out: &mut [u8], offset: usize, value: i64) {
    out[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
}

fn get_u32(input: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(input[offset..offset + 4].try_into().unwrap())
}

fn get_u64(input: &[u8], offset: usize) -> u64 {
    u64::from_ne_bytes(input[offset..offset + 8].try_into().unwrap())
}

fn encode_perm(out: &mut [u8], key: u32, uid: u32, gid: u32, cuid: u32, cgid: u32, mode: u32) {
    put_u32(out, 0, key);
    put_u32(out, 4, uid);
    put_u32(out, 8, gid);
    put_u32(out, 12, cuid);
    put_u32(out, 16, cgid);
    put_u32(out, 20, mode & IPC_PERM_MASK);
}

// ════════════════════════════════════════════════════════════════════
// Semaphores
// ════════════════════════════════════════════════════════════════════

struct SemSet {
    /// Set once IPC_RMID has detached this object from the namespace registry.
    /// References obtained before removal remain valid long enough to observe
    /// Linux's EIDRM result under the per-set lock.
    removed: bool,
    key: u32,
    sems: Vec<i32>,
    /// Outer process id of the last successful operator for each semaphore.
    /// It is translated into the reader's pid namespace by GETPID, just as
    /// Linux retains `struct pid` and calls `pid_vnr()` at query time.
    pids: Vec<u64>,
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    mode: u32,
    otime: i64,
    ctime: i64,
    /// Intrusive FIFO of blocked tasks, linked through `SemWait`.  Linux puts
    /// each `sem_queue` directly on a per-array/per-semaphore list so timeout
    /// and signal cancellation can unlink without searching the whole queue.
    /// As on Linux, an older unsatisfiable operation does not block a younger
    /// satisfiable operation.
    pending_head: Option<u64>,
    pending_tail: Option<u64>,
    /// Exact linked-waiter counts. Linux routes simple operations through a
    /// per-semaphore list and keeps complex operations on the array-wide list;
    /// these counters let the common all-simple/same-semaphore case make the
    /// same early-stop decision without walking every remaining waiter.
    pending_count: usize,
    complex_count: usize,
    ncnt: Vec<usize>,
    zcnt: Vec<usize>,
    /// SEM_UNDO adjustments are owned by the semaphore array in Linux.  Keep
    /// them under the same per-set lock so unrelated arrays never contend.
    undos: SemUndoTable,
    /// `sem_alloc`: the memory cgroup of the task that made it.
    _memory: KernelCharge,
}

/// What a memory cgroup is charged for a set of `nsems` semaphores.
fn sem_set_bytes(nsems: usize) -> u64 {
    let each = size_of::<i32>() + size_of::<u64>() + 2 * size_of::<usize>();
    (size_of::<SemSet>() + nsems * each) as u64
}

type SemSetRef = Arc<IrqSafeSpinLock<SemSet>>;

struct SemUndo {
    owner: u64,
    /// Linux stores one dense `semadj[]` per undo owner and semaphore set.
    /// Keeping the same shape makes the per-operation member lookup O(1).
    adjustments: Vec<i32>,
    /// `find_alloc_undo`: the memory cgroup of its owner.
    _memory: KernelCharge,
}

type SemUndoTable = Vec<SemUndo>;

type SemWaitBlocker = (usize, bool); // (sem_num, waits-for-zero)
type SemOpFailure = (i64, bool, Option<SemWaitBlocker>); // (errno, terminal, blocker)
/// (nsops, timeout, linked, terminal result)
type SemStagedSnapshot = (usize, Option<(i64, i64)>, bool, Option<i64>);
/// (task id, installed waker, successful semaphore handoff)
type SemWake = (u64, Waker, bool);

struct SemWait {
    task: u64,
    /// Production waiters retain their set across IPC_RMID.  Synthetic ABI
    /// race tests may intentionally stage a waiter for an already-missing id.
    set: Option<SemSetRef>,
    ipc_ns: u64,
    id: u64,
    sops: SemOps,
    nsops: usize,
    timeout: Option<(i64, i64)>,
    blocking: Option<SemWaitBlocker>,
    pid: u64,
    undo_owner: Option<u64>,
    /// `None` while linked; otherwise the positive errno (zero is success).
    result: Option<i64>,
    /// Intrusive membership in the owning semaphore set's pending FIFO.
    pending_prev: Option<u64>,
    pending_next: Option<u64>,
    /// Replaced on every scheduler poll and taken exactly once on completion.
    waker: Option<Waker>,
    /// Intrusive membership in the global ready-to-wake queue. Task ids are
    /// stable for the lifetime of a wait record and avoid wake-path allocation.
    wake_prev: Option<u64>,
    wake_next: Option<u64>,
}

/// Retained semaphore operations. Linux keeps the common one-operation wait
/// descriptor on the blocked task's kernel stack; keep the same six-byte case
/// inline so a P/V handoff does not allocate and free on every context switch.
enum SemOps {
    Empty,
    One([u8; 6]),
    Many(Vec<u8>),
}

impl SemOps {
    fn try_copy_from(bytes: &[u8]) -> Result<Self, ()> {
        match bytes.len() {
            0 => Ok(Self::Empty),
            6 => Ok(Self::One(bytes.try_into().expect("six-byte sembuf"))),
            len => {
                let mut owned = Vec::new();
                owned.try_reserve_exact(len).map_err(|_| ())?;
                owned.extend_from_slice(bytes);
                Ok(Self::Many(owned))
            }
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::One(bytes) => bytes,
            Self::Many(bytes) => bytes,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct SemUsage {
    set_count: usize,
    sem_count: usize,
}

#[derive(Default)]
struct SemState {
    /// Namespace registry only.  Semaphore values and metadata live behind
    /// each set's own lock, matching Linux's `sem_array` locking boundary.
    sets: BTreeMap<IpcObjectKey, SemSetRef>,
    ids: BTreeMap<u64, IpcIdTable>,
    /// Linux keeps a per-namespace key index rather than walking every set.
    /// IPC_PRIVATE is deliberately absent because it never names an object.
    key_ids: BTreeMap<IpcLookupKey, u64>,
    /// Exact per-namespace limit/SEM_INFO counters, updated in the same
    /// critical section as `sets`.
    usage: BTreeMap<u64, SemUsage>,
}

#[derive(Default)]
struct SemWaitState {
    /// Sorted by task id: O(log N) registration and cancellation. Waiters for
    /// unrelated semaphore arrays live in different shards and never share a
    /// mutation lock.
    waits: Vec<SemWait>,
    /// Completed waits with an installed waker, linked through `SemWait`.
    /// This mirrors Linux's deduplicated wake_q.
    wake_head: Option<u64>,
    wake_tail: Option<u64>,
}

static SEMS: IrqSafeSpinLock<Option<SemState>> = IrqSafeSpinLock::new(None);

const SEM_WAIT_SHARD_COUNT: usize = 256;

#[repr(C, align(64))]
struct SemWaitShard(IrqSafeSpinLock<Option<SemWaitState>>);

static SEM_WAIT_SHARDS: [SemWaitShard; SEM_WAIT_SHARD_COUNT] =
    [const { SemWaitShard(IrqSafeSpinLock::new(None)) }; SEM_WAIT_SHARD_COUNT];

// A kernel that checks its lock orders keeps a few words more in each lock.
const _: () = assert!(narf_lib::lockdep::CHECKED || core::mem::size_of::<SemWaitShard>() == 64);

struct SemLookupCacheEntry {
    object: IpcObjectKey,
    set: SemSetRef,
}

/// Linux resolves semids under RCU and then locks only the addressed array.
/// Cache-line-isolated per-CPU direct slots give NARF the same uncontended
/// lookup shape for the common repeated-semop case while the namespace BTree
/// remains the source of truth for creation, removal, and cache misses. A
/// global slot would put an otherwise unrelated lock acquisition on the same
/// cache line before every contended semaphore-array lock.
#[repr(C, align(64))]
struct SemLookupCacheSlot(IrqSafeSpinLock<Option<SemLookupCacheEntry>>);

const SEM_LOOKUP_CACHE_WAYS: usize = 8;

static SEM_LOOKUP_CACHE: [[SemLookupCacheSlot; SEM_LOOKUP_CACHE_WAYS]; narf_lib::percpu::MAX_CPUS] =
    [const { [const { SemLookupCacheSlot(IrqSafeSpinLock::new(None)) }; SEM_LOOKUP_CACHE_WAYS] };
        narf_lib::percpu::MAX_CPUS];

const _: () = assert!(core::mem::size_of::<SemLookupCacheSlot>() == 64);

static FAIL_NEXT_SEM_UNDO_RESERVE: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "kernel-test")]
static TEST_SEMMNI: AtomicUsize = AtomicUsize::new(0);
#[derive(Default)]
struct SemUndoSharing {
    owner_of: BTreeMap<u64, u64>,
    refs: BTreeMap<u64, usize>,
}
static SEM_UNDO_SHARING: IrqSafeSpinLock<Option<SemUndoSharing>> = IrqSafeSpinLock::new(None);
/// Sticky once any live process relationship has requested CLONE_SYSVSEM.
/// Ordinary forked processes own their undo vector directly by pid and avoid
/// contending on the sharing map in every SEM_UNDO operation.
static SEM_UNDO_SHARED: AtomicBool = AtomicBool::new(false);
static SEM_UNDO_OBSERVER_INSTALLED: AtomicBool = AtomicBool::new(false);

/// `sem_ctls[3]`, with the kernel-test override that lets a case drive the
/// ENOSPC arm without allocating 32000 sets.
fn semmni() -> usize {
    #[cfg(feature = "kernel-test")]
    {
        let override_limit = TEST_SEMMNI.load(Ordering::Acquire);
        if override_limit != 0 {
            return override_limit;
        }
    }
    current_limits().semmni
}

// ════════════════════════════════════════════════════════════════════
// Per-namespace tunable limits (`ipc/ipc_sysctl.c`)
// ════════════════════════════════════════════════════════════════════
//
// Linux keeps these on `struct ipc_namespace` and exposes each at mode 0644
// under `/proc/sys/kernel/`, so `sysctl -w kernel.msgmni=…` and an
// `/etc/sysctl.d` drop-in change what the syscalls then enforce. NARF had
// them as compile-time constants with no files at all: every such write got
// ENOENT (systemd-sysctl logs the failure and carries on) and no deployment
// could tighten or raise a limit.
//
// `create_ipc_ns` starts a new namespace from the compiled defaults rather
// than inheriting the parent's, so an absent row IS the defaults and only a
// namespace that has been tuned costs a map entry.

/// One IPC namespace's tunable limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpcLimits {
    /// `sem_ctls[0]` — max semaphores per set (`semget`'s `nsems`).
    pub semmsl: usize,
    /// `sem_ctls[1]` — max semaphores system-wide in this namespace.
    pub semmns: usize,
    /// `sem_ctls[2]` — max operations per `semop` call.
    pub semopm: usize,
    /// `sem_ctls[3]` — max semaphore sets.
    pub semmni: usize,
    /// `msg_ctlmax` — max bytes in one message.
    pub msgmax: usize,
    /// `msg_ctlmnb` — default/maximum bytes a queue holds.
    pub msgmnb: usize,
    /// `msg_ctlmni` — max message queues.
    pub msgmni: usize,
    /// `shm_ctlmax` — max bytes in one segment. `None` is "whatever the
    /// shmem backing can hold", which is the bound NARF enforced before the
    /// knob existed and the only one it can promise.
    pub shmmax: Option<u64>,
    /// `shm_ctlall` — max total shared pages. `None` derives Linux's
    /// `shmmni * shmmax / PAGE_SIZE`.
    pub shmall: Option<u64>,
    /// `shm_ctlmni` — max segments.
    pub shmmni: usize,
    /// `shm_rmid_forced`.
    pub shm_rmid_forced: bool,
    /// POSIX message queues (`/proc/sys/fs/mqueue/*`), which Linux keeps on
    /// the same `ipc_namespace`.
    pub mq: narf_filesystem::mqueuefs::MqueueLimits,
}

impl Default for IpcLimits {
    fn default() -> Self {
        Self {
            semmsl: SEMMSL,
            semmns: SEMMNS,
            semopm: SEMOPM,
            semmni: SEMMNI,
            msgmax: MSG_MAX_BYTES,
            msgmnb: MSG_DEFAULT_QUEUE_BYTES,
            msgmni: MSG_MAX_QUEUES,
            shmmax: None,
            shmall: None,
            shmmni: SHMMNI,
            shm_rmid_forced: false,
            mq: narf_filesystem::mqueuefs::MqueueLimits::default(),
        }
    }
}

/// `shm_ctlmni`'s default (`ipc/shm.c`: `SHMMNI`).
pub const SHMMNI: usize = 4096;

static IPC_LIMITS: IrqSafeSpinLock<Option<BTreeMap<u64, IpcLimits>>> = IrqSafeSpinLock::new(None);

/// This namespace's live limits.
pub fn limits_of(ns: u64) -> IpcLimits {
    IPC_LIMITS
        .lock()
        .as_ref()
        .and_then(|map| map.get(&ns).copied())
        .unwrap_or_default()
}

/// The calling task's namespace limits — what every enforcement site asks.
pub fn current_limits() -> IpcLimits {
    limits_of(current_ipc_namespace_id())
}

fn with_limits_mut<R>(ns: u64, f: impl FnOnce(&mut IpcLimits) -> R) -> R {
    let mut guard = IPC_LIMITS.lock();
    let map = guard.get_or_insert_with(BTreeMap::new);
    f(map.entry(ns).or_default())
}

/// Reset every namespace's limits to the compiled defaults — test hook.
/// Ungated like the other `__test_*` resets: it only clears a map.
#[doc(hidden)]
pub fn __test_reset_limits() {
    *IPC_LIMITS.lock() = None;
}

/// The `/proc/sys/kernel/*` keys, in the order the procfs side numbers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcSysctl {
    Sem,
    Msgmax,
    Msgmnb,
    Msgmni,
    Shmmax,
    Shmall,
    Shmmni,
    ShmRmidForced,
    /// `/proc/sys/fs/mqueue/queues_max`.
    MqQueuesMax,
    MqMsgMax,
    MqMsgsizeMax,
    MqMsgDefault,
    MqMsgsizeDefault,
}

impl IpcSysctl {
    /// The procfs hook passes a key index rather than eight hook pairs.
    pub fn from_index(index: u8) -> Option<Self> {
        Some(match index {
            0 => Self::Sem,
            1 => Self::Msgmax,
            2 => Self::Msgmnb,
            3 => Self::Msgmni,
            4 => Self::Shmmax,
            5 => Self::Shmall,
            6 => Self::Shmmni,
            7 => Self::ShmRmidForced,
            8 => Self::MqQueuesMax,
            9 => Self::MqMsgMax,
            10 => Self::MqMsgsizeMax,
            11 => Self::MqMsgDefault,
            12 => Self::MqMsgsizeDefault,
            _ => return None,
        })
    }
}

/// Render one key for `/proc/sys/kernel/<key>`.
///
/// `kernel/sem` is four values on one line (`proc_ipc_sem_dointvec` over a
/// `4*sizeof(int)` vector); every other key is one.
pub fn sysctl_read(key: IpcSysctl) -> alloc::string::String {
    use alloc::string::ToString as _;
    let l = current_limits();
    match key {
        IpcSysctl::Sem => {
            alloc::format!("{}\t{}\t{}\t{}\n", l.semmsl, l.semmns, l.semopm, l.semmni)
        }
        IpcSysctl::Msgmax => alloc::format!("{}\n", l.msgmax),
        IpcSysctl::Msgmnb => alloc::format!("{}\n", l.msgmnb),
        IpcSysctl::Msgmni => alloc::format!("{}\n", l.msgmni),
        IpcSysctl::Shmmax => alloc::format!("{}\n", effective_shmmax(&l)),
        IpcSysctl::Shmall => alloc::format!("{}\n", effective_shmall(&l)),
        IpcSysctl::Shmmni => alloc::format!("{}\n", l.shmmni),
        IpcSysctl::ShmRmidForced => u8::from(l.shm_rmid_forced).to_string() + "\n",
        IpcSysctl::MqQueuesMax => alloc::format!("{}\n", l.mq.queues_max),
        IpcSysctl::MqMsgMax => alloc::format!("{}\n", l.mq.msg_max),
        IpcSysctl::MqMsgsizeMax => alloc::format!("{}\n", l.mq.msgsize_max),
        IpcSysctl::MqMsgDefault => alloc::format!("{}\n", l.mq.msg_default),
        IpcSysctl::MqMsgsizeDefault => alloc::format!("{}\n", l.mq.msgsize_default),
    }
}

/// Apply a write to one key. Returns the positive errno Linux's handler
/// would report: a value that is not a number, or outside the range the
/// `ctl_table` entry declares, is EINVAL.
///
/// Linux's `proc_dointvec_minmax` bounds `shmmni` and `msgmni` by `ipc_mni`
/// (the IDR width) and `shm_rmid_forced` to 0..=1; `shmmax`/`shmall` are
/// `proc_doulongvec_minmax` with no bound; `sem` takes exactly four values.
pub fn sysctl_write(key: IpcSysctl, value: &str) -> Result<(), i64> {
    let ns = current_ipc_namespace_id();
    let fields: Vec<&str> = value.split_ascii_whitespace().collect();
    let one = |fields: &[&str]| -> Result<u64, i64> {
        match fields {
            [single] => parse_sysctl_u64(single),
            _ => Err(EINVAL),
        }
    };
    match key {
        IpcSysctl::Sem => {
            // `proc_ipc_sem_dointvec` writes the whole vector or none of it.
            if fields.len() != 4 {
                return Err(EINVAL);
            }
            let mut parsed = [0usize; 4];
            for (slot, field) in parsed.iter_mut().zip(fields.iter()) {
                *slot = usize::try_from(parse_sysctl_u64(field)?).map_err(|_| EINVAL)?;
            }
            with_limits_mut(ns, |l| {
                l.semmsl = parsed[0];
                l.semmns = parsed[1];
                l.semopm = parsed[2];
                l.semmni = parsed[3];
            });
        }
        IpcSysctl::Msgmax => {
            let v = usize::try_from(one(&fields)?).map_err(|_| EINVAL)?;
            with_limits_mut(ns, |l| l.msgmax = v);
        }
        IpcSysctl::Msgmnb => {
            let v = usize::try_from(one(&fields)?).map_err(|_| EINVAL)?;
            with_limits_mut(ns, |l| l.msgmnb = v);
        }
        IpcSysctl::Msgmni => {
            let v = usize::try_from(one(&fields)?).map_err(|_| EINVAL)?;
            // `.extra2 = &ipc_mni`.
            if v > IPCMNI as usize {
                return Err(EINVAL);
            }
            with_limits_mut(ns, |l| l.msgmni = v);
        }
        IpcSysctl::Shmmax => {
            let v = one(&fields)?;
            with_limits_mut(ns, |l| l.shmmax = Some(v));
        }
        IpcSysctl::Shmall => {
            let v = one(&fields)?;
            with_limits_mut(ns, |l| l.shmall = Some(v));
        }
        IpcSysctl::Shmmni => {
            let v = usize::try_from(one(&fields)?).map_err(|_| EINVAL)?;
            if v > IPCMNI as usize {
                return Err(EINVAL);
            }
            with_limits_mut(ns, |l| l.shmmni = v);
        }
        IpcSysctl::ShmRmidForced => {
            let v = one(&fields)?;
            if v > 1 {
                return Err(EINVAL);
            }
            with_limits_mut(ns, |l| l.shm_rmid_forced = v == 1);
            if v == 1 {
                // `proc_ipc_dointvec_minmax_orphans` runs
                // `shm_destroy_orphaned` on the write itself, so segments
                // that are already unattached go away now rather than at a
                // detach that will never come.
                crate::handlers::shm_destroy_orphaned(ns);
            }
        }
        // `mq_sysctls`: `queues_max` is a plain `proc_dointvec`, while the
        // other four are `proc_dointvec_minmax` over the ranges
        // `mq_sysctls`'s `extra1`/`extra2` declare — a value outside one is
        // EINVAL, not a clamp.
        IpcSysctl::MqQueuesMax => {
            let v = usize::try_from(one(&fields)?).map_err(|_| EINVAL)?;
            with_limits_mut(ns, |l| l.mq.queues_max = v);
        }
        IpcSysctl::MqMsgMax | IpcSysctl::MqMsgDefault => {
            let v = i64::try_from(one(&fields)?).map_err(|_| EINVAL)?;
            // `msg_max_limit_min` = 1, `msg_max_limit_max` = HARD_MSGMAX.
            if !(1..=narf_filesystem::mqueuefs::MQ_HARD_MAXMSG).contains(&v) {
                return Err(EINVAL);
            }
            with_limits_mut(ns, |l| {
                if key == IpcSysctl::MqMsgMax {
                    l.mq.msg_max = v;
                } else {
                    l.mq.msg_default = v;
                }
            });
        }
        IpcSysctl::MqMsgsizeMax | IpcSysctl::MqMsgsizeDefault => {
            let v = i64::try_from(one(&fields)?).map_err(|_| EINVAL)?;
            // `msg_maxsize_limit_min` = 128, `..._max` = HARD_MSGSIZEMAX.
            if !(128..=narf_filesystem::mqueuefs::MQ_HARD_MSGSIZE).contains(&v) {
                return Err(EINVAL);
            }
            with_limits_mut(ns, |l| {
                if key == IpcSysctl::MqMsgsizeMax {
                    l.mq.msgsize_max = v;
                } else {
                    l.mq.msgsize_default = v;
                }
            });
        }
    }
    Ok(())
}

/// `proc_dointvec`'s value syntax: optional sign, decimal digits, and the
/// trailing newline `echo` adds.
fn parse_sysctl_u64(text: &str) -> Result<u64, i64> {
    let text = text.trim_matches(|c: char| c == '\n' || c == '\r' || c == ' ' || c == '\t');
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EINVAL);
    }
    text.parse::<u64>().map_err(|_| EINVAL)
}

/// `shm_ctlmax`: the tuned value, or the largest segment the shmem backing
/// can hold.
pub fn effective_shmmax(limits: &IpcLimits) -> u64 {
    limits
        .shmmax
        .unwrap_or_else(crate::handlers::shm_backing_max_len)
}

/// `shm_ctlall`: the tuned value, or Linux's `shmmni * shmmax / PAGE_SIZE`.
pub fn effective_shmall(limits: &IpcLimits) -> u64 {
    limits
        .shmall
        .unwrap_or_else(|| (limits.shmmni as u64).saturating_mul(effective_shmmax(limits) / 4096))
}

fn with_sem_state<R>(f: impl FnOnce(&mut SemState) -> R) -> R {
    let mut g = SEMS.lock();
    f(g.get_or_insert_with(SemState::default))
}

#[inline]
fn sem_wait_shard(object: IpcObjectKey) -> usize {
    let mixed = object
        .0
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(object.1);
    mixed as usize & (SEM_WAIT_SHARD_COUNT - 1)
}

fn with_sem_wait_state<R>(object: IpcObjectKey, f: impl FnOnce(&mut SemWaitState) -> R) -> R {
    let mut shard = SEM_WAIT_SHARDS[sem_wait_shard(object)].0.lock();
    f(shard.get_or_insert_with(SemWaitState::default))
}

#[inline]
fn sem_lookup_cache_way(object: IpcObjectKey) -> usize {
    let mixed = object
        .0
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(object.1);
    mixed as usize & (SEM_LOOKUP_CACHE_WAYS - 1)
}

#[inline]
fn local_sem_lookup_cache_slot(object: IpcObjectKey) -> &'static SemLookupCacheSlot {
    let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    &SEM_LOOKUP_CACHE[cpu][sem_lookup_cache_way(object)]
}

/// Drop every CPU's cached reference to `object`.
///
/// Called from both places a set leaves `state.sets`: `IPC_RMID` and
/// `ipc_namespace_drop`. The cache is per-CPU, so the removing CPU has to
/// reach across to slots it does not otherwise touch — a set removed on one
/// CPU while another has it cached is exactly the case that breaks.
///
/// Only the one way this object hashes to is examined, so the sweep is
/// `MAX_CPUS` lock acquisitions rather than the whole table.
///
/// Called with no set lock held: a slot's lock is taken first and a set's under
/// it ([`with_cached_sem_set`]), so the other order could deadlock with a
/// `semop` of the same set. The caller marks the set removed before it calls
/// this, so no slot takes the set up again ([`cache_sem_set`]), and gives the id
/// back after it, so no slot answers for a later set with the same id.
fn invalidate_sem_lookup_cache(object: IpcObjectKey) {
    let way = sem_lookup_cache_way(object);
    for cpu in SEM_LOOKUP_CACHE.iter() {
        let stale = {
            let mut slot = cpu[way].0.lock();
            if slot.as_ref().is_some_and(|entry| entry.object == object) {
                slot.take()
            } else {
                None
            }
        };
        // Arc destruction can cascade; keep it outside the IRQ-safe lock.
        drop(stale);
    }
}

fn lookup_sem_set(object: IpcObjectKey) -> Option<SemSetRef> {
    let slot = local_sem_lookup_cache_slot(object);
    if let Some(set) = {
        let cached = slot.0.lock();
        cached
            .as_ref()
            .filter(|entry| entry.object == object)
            .map(|entry| Arc::clone(&entry.set))
    } {
        return Some(set);
    }

    let set = with_sem_state(|state| state.sets.get(&object).cloned())?;
    let old = cache_sem_set(&mut slot.0.lock(), object, &set);
    // Arc destruction can cascade; keep it outside the IRQ-safe slot lock.
    drop(old);
    Some(set)
}

/// Put `set` in the slot whose lock the caller holds, unless it is removed.
///
/// The set's lock is taken under the slot's, which is the order of
/// [`with_cached_sem_set`]. A removal marks the set under the set's lock and
/// then clears every slot, so either this sees the mark or the removal finds
/// the entry made here.
///
/// Returns the entry that was replaced, for the caller to drop once the slot is
/// unlocked.
fn cache_sem_set(
    slot: &mut Option<SemLookupCacheEntry>,
    object: IpcObjectKey,
    set: &SemSetRef,
) -> Option<SemLookupCacheEntry> {
    if set.lock().removed {
        return None;
    }
    slot.replace(SemLookupCacheEntry {
        object,
        set: Arc::clone(set),
    })
}

/// Run a short set-local operation while the calling CPU's cache entry keeps
/// the `Arc` alive. The common semop path therefore avoids incrementing and
/// decrementing one shared Arc refcount on every syscall; Linux's RCU lookup
/// likewise reaches the array without a per-operation object reference bump.
///
/// Removal DOES invalidate every CPU's slot — see
/// [`invalidate_sem_lookup_cache`], called from both paths that drop a set
/// out of `state.sets`, before its id can be given out again. This comment
/// used to claim the opposite, on the argument that "the complete sequence-bearing id cannot alias a
/// replacement object, and `SemSet::removed` is checked under the set lock
/// before every operation". That does not hold: an id IS reused once its
/// set is gone, and a stale slot then answers a lookup for the NEW set with
/// the old, removed one — whose `removed` flag makes every subsequent
/// operation fail. Restoring the invalidation took the sysvipc suite from
/// 27 failures to none.
///
/// The slot stays locked across `f`, which takes the set's lock: slot first,
/// then set, everywhere. Another CPU waits for it only while it clears the
/// slot of a removed set, or when the task that chose the slot moved to
/// another CPU before it locked it.
fn with_cached_sem_set<R>(object: IpcObjectKey, f: impl FnOnce(&SemSetRef) -> R) -> Option<R> {
    let slot = local_sem_lookup_cache_slot(object);
    let cached = slot.0.lock();
    if cached.as_ref().is_some_and(|entry| entry.object == object) {
        return Some(f(&cached.as_ref().expect("matching cache entry").set));
    }

    drop(cached);
    let set = with_sem_state(|state| state.sets.get(&object).cloned())?;
    let mut cached = slot.0.lock();
    let old = cache_sem_set(&mut cached, object, &set);
    // `set` keeps the array alive here, also when it was removed meanwhile and
    // `f` finds its mark.
    let result = f(&set);
    drop(cached);
    // Arc destruction can cascade; keep it outside the IRQ-safe cache lock.
    drop(old);
    Some(result)
}

fn with_sem_set<R>(
    object: IpcObjectKey,
    f: impl FnOnce(&mut SemSet) -> Result<R, i64>,
) -> Result<R, i64> {
    let set_ref = lookup_sem_set(object).ok_or(EINVAL)?;
    let mut set = set_ref.lock();
    if set.removed {
        return Err(EIDRM);
    }
    f(&mut set)
}

fn sem_wait_index(waits: &[SemWait], task: u64) -> Result<usize, usize> {
    waits.binary_search_by_key(&task, |wait| wait.task)
}

fn sem_pending_is_linked(set: &SemSet, wait: &SemWait) -> bool {
    wait.pending_prev.is_some()
        || wait.pending_next.is_some()
        || set.pending_head == Some(wait.task)
}

fn queue_sem_pending(set: &mut SemSet, state: &mut SemWaitState, index: usize) {
    assert!(
        !sem_pending_is_linked(set, &state.waits[index]),
        "SysV semaphore wait queued twice"
    );
    let task = state.waits[index].task;
    let previous = set.pending_tail;
    if let Some(previous) = previous {
        let previous_index = sem_wait_index(&state.waits, previous)
            .expect("SysV semaphore pending predecessor disappeared");
        state.waits[previous_index].pending_next = Some(task);
    } else {
        set.pending_head = Some(task);
    }
    state.waits[index].pending_prev = previous;
    state.waits[index].pending_next = None;
    set.pending_tail = Some(task);
    set.pending_count += 1;
    set.complex_count += usize::from(state.waits[index].nsops > 1);
}

fn unlink_sem_pending(set: &mut SemSet, state: &mut SemWaitState, index: usize) -> bool {
    if !sem_pending_is_linked(set, &state.waits[index]) {
        return false;
    }
    let task = state.waits[index].task;
    let previous = state.waits[index].pending_prev;
    let next = state.waits[index].pending_next;
    if let Some(previous) = previous {
        let previous_index = sem_wait_index(&state.waits, previous)
            .expect("SysV semaphore pending predecessor disappeared");
        state.waits[previous_index].pending_next = next;
    } else {
        assert_eq!(set.pending_head, Some(task));
        set.pending_head = next;
    }
    if let Some(next) = next {
        let next_index = sem_wait_index(&state.waits, next)
            .expect("SysV semaphore pending successor disappeared");
        state.waits[next_index].pending_prev = previous;
    } else {
        assert_eq!(set.pending_tail, Some(task));
        set.pending_tail = previous;
    }
    state.waits[index].pending_prev = None;
    state.waits[index].pending_next = None;
    set.pending_count = set
        .pending_count
        .checked_sub(1)
        .expect("SysV semaphore pending count underflow");
    if state.waits[index].nsops > 1 {
        set.complex_count = set
            .complex_count
            .checked_sub(1)
            .expect("SysV semaphore complex count underflow");
    }
    true
}

fn sem_wake_is_queued(state: &SemWaitState, index: usize) -> bool {
    let wait = &state.waits[index];
    wait.wake_prev.is_some() || wait.wake_next.is_some() || state.wake_head == Some(wait.task)
}

fn queue_sem_wake(state: &mut SemWaitState, index: usize) {
    if state.waits[index].waker.is_none() || sem_wake_is_queued(state, index) {
        return;
    }
    let task = state.waits[index].task;
    let previous = state.wake_tail;
    if let Some(previous) = previous {
        let previous_index = sem_wait_index(&state.waits, previous)
            .expect("queued SysV semaphore wake predecessor disappeared");
        state.waits[previous_index].wake_next = Some(task);
    } else {
        state.wake_head = Some(task);
    }
    state.waits[index].wake_prev = previous;
    state.waits[index].wake_next = None;
    state.wake_tail = Some(task);
}

fn unlink_sem_wake(state: &mut SemWaitState, index: usize) {
    if !sem_wake_is_queued(state, index) {
        return;
    }
    let task = state.waits[index].task;
    let previous = state.waits[index].wake_prev;
    let next = state.waits[index].wake_next;
    if let Some(previous) = previous {
        let previous_index = sem_wait_index(&state.waits, previous)
            .expect("queued SysV semaphore wake predecessor disappeared");
        state.waits[previous_index].wake_next = next;
    } else {
        assert_eq!(state.wake_head, Some(task));
        state.wake_head = next;
    }
    if let Some(next) = next {
        let next_index = sem_wait_index(&state.waits, next)
            .expect("queued SysV semaphore wake successor disappeared");
        state.waits[next_index].wake_prev = previous;
    } else {
        assert_eq!(state.wake_tail, Some(task));
        state.wake_tail = previous;
    }
    state.waits[index].wake_prev = None;
    state.waits[index].wake_next = None;
}

fn take_sem_wake(state: &mut SemWaitState) -> Option<SemWake> {
    let task = state.wake_head?;
    let index =
        sem_wait_index(&state.waits, task).expect("queued SysV semaphore waker disappeared");
    let successful_handoff = state.waits[index].result == Some(0);
    unlink_sem_wake(state, index);
    Some((
        task,
        state.waits[index]
            .waker
            .take()
            .expect("queued SysV semaphore wait lost its waker"),
        successful_handoff,
    ))
}

fn dispatch_sem_wake((task, waker, successful_handoff): SemWake) {
    if successful_handoff {
        narf_scheduler::wake_urgent_task(&waker, task);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        narf_scheduler::stackful::note_urgent_wake_preempt(task);
    } else {
        waker.wake();
    }
}

fn sem_undo_index(undos: &SemUndoTable, owner: u64) -> Result<usize, usize> {
    undos.binary_search_by_key(&owner, |undo| undo.owner)
}

fn ensure_sem_undo_set(set: &mut SemSet, owner: u64) -> Result<usize, i64> {
    let insert_at = match sem_undo_index(&set.undos, owner) {
        Ok(index) => return Ok(index),
        Err(index) => index,
    };
    if FAIL_NEXT_SEM_UNDO_RESERVE.swap(false, Ordering::AcqRel) {
        return Err(ENOMEM);
    }
    set.undos.try_reserve(1).map_err(|_| ENOMEM)?;
    let mut adjustments = Vec::new();
    adjustments
        .try_reserve_exact(set.sems.len())
        .map_err(|_| ENOMEM)?;
    adjustments.resize(set.sems.len(), 0);
    let bytes = size_of::<SemUndo>() + adjustments.len() * size_of::<i32>();
    set.undos.insert(
        insert_at,
        SemUndo {
            owner,
            adjustments,
            _memory: KernelCharge::current_anyway(bytes as u64),
        },
    );
    Ok(insert_at)
}

#[doc(hidden)]
pub(crate) fn __test_fail_next_sem_undo_reserve() {
    FAIL_NEXT_SEM_UNDO_RESERVE.store(true, Ordering::Release);
}

#[cfg(feature = "kernel-test")]
pub(crate) fn __test_set_semmni(limit: usize) {
    TEST_SEMMNI.store(limit, Ordering::Release);
}

#[cfg(feature = "kernel-test")]
pub(crate) fn __test_sem_set_count() -> usize {
    let ipc_ns = current_ipc_namespace_id();
    with_sem_state(|state| {
        state
            .usage
            .get(&ipc_ns)
            .copied()
            .unwrap_or_default()
            .set_count
    })
}

#[cfg(feature = "kernel-test")]
pub(crate) fn __test_set_sem_otime(id: u64, otime: i64) -> bool {
    let Some(set_ref) = lookup_sem_set((current_ipc_namespace_id(), id)) else {
        return false;
    };
    set_ref.lock().otime = otime;
    true
}

/// Prove distinct semaphore arrays have independently acquirable mutation
/// locks after both references have been resolved from the namespace index.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_sem_sets_lock_independently(first: u64, second: u64) -> Option<bool> {
    let ipc_ns = current_ipc_namespace_id();
    let (first, second) = with_sem_state(|state| {
        Some((
            Arc::clone(state.sets.get(&(ipc_ns, first))?),
            Arc::clone(state.sets.get(&(ipc_ns, second))?),
        ))
    })?;
    let _first_guard = first.lock();
    let independent = second.try_lock().is_some();
    Some(independent)
}

fn now_seconds() -> i64 {
    narf_scheduler::narf_time::now_wall().secs
}

fn current_identity() -> (u64, u32, u32, Vec<u32>) {
    let cred = crate::handlers::current_ucred();
    // Unconditionally, as Linux's `in_group_p` consults the cred's
    // `group_info` unconditionally. The old fast path skipped the copy for
    // uid 0 — safe only while uid 0 short-circuited `ipc_allowed`, which is
    // exactly the bypass that was wrong (Linux's is CAP_IPC_OWNER).
    let groups = crate::handlers::current_groups();
    (u64::from(cred.pid), cred.uid, cred.gid, groups)
}

#[allow(clippy::too_many_arguments)] // Mirrors all five ipc64_perm identity fields explicitly.
fn ipc_allowed(
    caller_uid: u32,
    caller_gid: u32,
    caller_groups: &[u32],
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    mode: u32,
    request: u32,
) -> bool {
    let granted = if caller_uid == uid || caller_uid == cuid {
        (mode >> 6) & 0o7
    } else if caller_gid == gid
        || caller_gid == cgid
        || caller_groups.contains(&gid)
        || caller_groups.contains(&cgid)
    {
        (mode >> 3) & 0o7
    } else {
        mode & 0o7
    };
    // `ipcperms`:
    //
    //     if ((requested_mode & ~granted_mode & 0007) &&
    //         !ns_capable(ns->user_ns, CAP_IPC_OWNER))
    //             return -1;
    //
    // The capability is consulted only when the mode check fails — so the
    // common path never looks one up — and it is CAP_IPC_OWNER, where this
    // admitted uid 0 outright. A root task that dropped the capability kept
    // the bypass; a task granted it without being root never got one.
    granted & request == request || crate::handlers::ipc_ns_capable(crate::handlers::CAP_IPC_OWNER)
}

/// `ipc/util.c::ipcctl_obtain_check`'s ownership test, which IPC_SET,
/// IPC_RMID and SHM_LOCK go through:
///
/// ```text
/// if (uid_eq(euid, ipcp->cuid) || uid_eq(euid, ipcp->uid) ||
///     ns_capable(ns->user_ns, CAP_SYS_ADMIN))
///         return ipcp;
/// err = -EPERM;
/// ```
///
/// The bypass is CAP_SYS_ADMIN, which this read as uid 0.
fn ipc_owner(caller_uid: u32, uid: u32, cuid: u32) -> bool {
    caller_uid == uid
        || caller_uid == cuid
        || crate::handlers::ipc_ns_capable(crate::handlers::CAP_SYS_ADMIN)
}

type SemStatSnapshot = (u32, u32, u32, u32, u32, u32, i64, i64, usize);

fn sem_stat_snapshot(set: &SemSet) -> SemStatSnapshot {
    (
        set.key,
        set.uid,
        set.gid,
        set.cuid,
        set.cgid,
        set.mode,
        set.otime,
        set.ctime,
        set.sems.len(),
    )
}

fn encode_sem_stat(snapshot: SemStatSnapshot) -> Vec<u8> {
    let (key, uid, gid, cuid, cgid, mode, otime, ctime, nsems) = snapshot;
    let (uid, gid) = ipc_ids_to_user(uid, gid);
    let (cuid, cgid) = ipc_ids_to_user(cuid, cgid);
    let mut out = alloc::vec![0u8; SEMID64_SIZE];
    encode_perm(&mut out, key, uid, gid, cuid, cgid, mode);
    put_i64(&mut out, SEM_OTIME_OFFSET, otime);
    put_i64(&mut out, SEM_CTIME_OFFSET, ctime);
    put_u64(&mut out, SEM_NSEMS_OFFSET, nsems as u64);
    out
}

fn ipc_ids_to_user(uid: u32, gid: u32) -> (u32, u32) {
    #[cfg(feature = "container")]
    {
        let ns = crate::namespaces::current_user_ns(crate::handlers::current_task_id());
        (
            ns.translate_uid_from_host(uid)
                .unwrap_or(crate::namespaces::OVERFLOW_ID),
            ns.translate_gid_from_host(gid)
                .unwrap_or(crate::namespaces::OVERFLOW_ID),
        )
    }
    #[cfg(not(feature = "container"))]
    (uid, gid)
}

fn ipc_ids_from_user(uid: u32, gid: u32) -> Result<(u32, u32), i64> {
    #[cfg(feature = "container")]
    {
        let ns = crate::namespaces::current_user_ns(crate::handlers::current_task_id());
        if !ns.uid_is_mapped(uid) || !ns.gid_is_mapped(gid) {
            return Err(EINVAL);
        }
        Ok((ns.translate_uid_to_host(uid), ns.translate_gid_to_host(gid)))
    }
    #[cfg(not(feature = "container"))]
    Ok((uid, gid))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitKind {
    Sem,
    MsgSend,
    MsgRecv,
}

enum WaitData {
    None,
    MsgSend {
        mtype: i64,
        /// Owned by the wait record while parked and temporarily taken by the
        /// re-executing syscall. Queue notifications skip that in-flight
        /// sender until it either commits or restores the same buffer, without
        /// allocating or copying under the IRQ-safe state lock.
        payload: Option<Vec<u8>>,
        msgflg: u64,
    },
}

struct IpcWait {
    kind: WaitKind,
    ipc_ns: u64,
    id: u64,
    errno: i64,
    /// A queue transition made this operation worth re-evaluating.  This is
    /// retained until the syscall re-executes, closing notify-before-waker-
    /// registration without a polling deadline.
    ready: bool,
    /// The task's current scheduler waker. Replaced on repeated polls and
    /// always fired after dropping the owning queue's lock.
    waker: Option<Waker>,
    data: WaitData,
}

struct MsgWaitNode {
    task: u64,
    queue: MsgQueueRef,
    wait: IpcWait,
    hash_prev: Option<MsgWaitId>,
    hash_next: Option<MsgWaitId>,
    list_prev: Option<MsgWaitId>,
    list_next: Option<MsgWaitId>,
    wake_prev: Option<MsgWaitId>,
    wake_next: Option<MsgWaitId>,
}

enum MsgWaitSlot {
    Free,
    Occupied(MsgWaitNode),
}

#[derive(Clone)]
struct MsgWaitHandle {
    slot: MsgWaitId,
    task: u64,
    queue: MsgQueueRef,
}

/// One wait record's storage. Cells come from a pool that grows by one cell
/// whenever a blocking operation finds it empty — outside every queue lock,
/// so the IRQ-safe state lock never allocates — and are recycled, never
/// freed. The pool is therefore as large as the most waiters ever blocked
/// at once, with no fixed capacity (Linux links each blocked sender's and
/// receiver's record from its own stack), and a stale [`MsgWaitId`] always
/// names a live cell, which the `task`/`queue` identity checks then reject.
struct MsgWaitCell {
    slot: IrqSafeSpinLock<MsgWaitSlot>,
    /// Next free cell; read and written only under [`MSG_WAIT_FREE`].
    next_free: core::sync::atomic::AtomicPtr<MsgWaitCell>,
}

/// A wait record's cell: stable for the kernel's lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MsgWaitId(core::ptr::NonNull<MsgWaitCell>);

// SAFETY: cells are leaked, never freed, and internally locked.
unsafe impl Send for MsgWaitId {}
// SAFETY: as above.
unsafe impl Sync for MsgWaitId {}

impl MsgWaitId {
    fn slot(self) -> &'static IrqSafeSpinLock<MsgWaitSlot> {
        // SAFETY: every `MsgWaitId` names a leaked, never-freed cell.
        unsafe { &(*self.0.as_ptr()).slot }
    }
}

/// Head of the free-cell list.
static MSG_WAIT_FREE: IrqSafeSpinLock<Option<MsgWaitId>> = IrqSafeSpinLock::new(None);

/// A free cell owned by one blocking operation until `insert_msg_wait` links
/// it; returned to the pool if it is not used.
struct SpareMsgWait(Option<MsgWaitId>);

impl SpareMsgWait {
    /// Take a recycled cell or allocate one. Call with no queue lock held.
    fn take() -> Self {
        let recycled = {
            let mut head = MSG_WAIT_FREE.lock();
            let cell = *head;
            if let Some(cell) = cell {
                // SAFETY: a listed cell is live; `next_free` is guarded by
                // the free-list lock held here.
                let next = unsafe { (*cell.0.as_ptr()).next_free.load(Ordering::Relaxed) };
                *head = core::ptr::NonNull::new(next).map(MsgWaitId);
            }
            cell
        };
        Self(Some(recycled.unwrap_or_else(|| {
            let cell = alloc::boxed::Box::leak(alloc::boxed::Box::new(MsgWaitCell {
                slot: IrqSafeSpinLock::new(MsgWaitSlot::Free),
                next_free: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            }));
            MsgWaitId(core::ptr::NonNull::from(cell))
        })))
    }
}

impl Drop for SpareMsgWait {
    fn drop(&mut self) {
        if let Some(cell) = self.0.take() {
            release_msg_wait_cell(cell);
        }
    }
}

/// Put a free cell back on the pool. Never allocates; callable under the
/// queue and bucket locks.
fn release_msg_wait_cell(cell: MsgWaitId) {
    let mut head = MSG_WAIT_FREE.lock();
    let next = head.map_or(core::ptr::null_mut(), |next| next.0.as_ptr());
    // SAFETY: the cell is live and off every list; `next_free` is guarded by
    // the free-list lock held here.
    unsafe { (*cell.0.as_ptr()).next_free.store(next, Ordering::Relaxed) };
    *head = Some(cell);
}

const MSG_WAIT_BUCKET_COUNT: usize = 256;
static MSG_WAIT_BUCKETS: [IrqSafeSpinLock<Option<MsgWaitId>>; MSG_WAIT_BUCKET_COUNT] =
    [const { IrqSafeSpinLock::new(None) }; MSG_WAIT_BUCKET_COUNT];

#[inline]
fn msg_wait_hash(task: u64) -> usize {
    debug_assert!(MSG_WAIT_BUCKET_COUNT.is_power_of_two());
    (task as usize).wrapping_mul(0x9e37_79b9_7f4a_7c15usize) & (MSG_WAIT_BUCKET_COUNT - 1)
}

fn msg_wait_handle(task: u64) -> Option<MsgWaitHandle> {
    let bucket = MSG_WAIT_BUCKETS[msg_wait_hash(task)].lock();
    let mut current = *bucket;
    while let Some(index) = current {
        let slot = index.slot().lock();
        match &*slot {
            MsgWaitSlot::Occupied(node) if node.task == task => {
                return Some(MsgWaitHandle {
                    slot: index,
                    task,
                    queue: Arc::clone(&node.queue),
                });
            }
            MsgWaitSlot::Occupied(node) => current = node.hash_next,
            MsgWaitSlot::Free => panic!("free SysV message wait linked from hash bucket"),
        }
    }
    None
}

fn wait_list_ends(queue: &MsgQueue, kind: WaitKind) -> (Option<MsgWaitId>, Option<MsgWaitId>) {
    match kind {
        WaitKind::MsgSend => (queue.send_wait_head, queue.send_wait_tail),
        WaitKind::MsgRecv => (queue.recv_wait_head, queue.recv_wait_tail),
        WaitKind::Sem => panic!("semaphore wait linked into message queue"),
    }
}

fn set_wait_list_head(queue: &mut MsgQueue, kind: WaitKind, head: Option<MsgWaitId>) {
    match kind {
        WaitKind::MsgSend => queue.send_wait_head = head,
        WaitKind::MsgRecv => queue.recv_wait_head = head,
        WaitKind::Sem => panic!("semaphore wait linked into message queue"),
    }
}

fn set_wait_list_tail(queue: &mut MsgQueue, kind: WaitKind, tail: Option<MsgWaitId>) {
    match kind {
        WaitKind::MsgSend => queue.send_wait_tail = tail,
        WaitKind::MsgRecv => queue.recv_wait_tail = tail,
        WaitKind::Sem => panic!("semaphore wait linked into message queue"),
    }
}

fn link_msg_wait(queue: &mut MsgQueue, index: MsgWaitId, kind: WaitKind) {
    let (_, tail) = wait_list_ends(queue, kind);
    {
        let mut slot = index.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("new SysV message wait slot disappeared");
        };
        node.list_prev = tail;
        node.list_next = None;
    }
    if let Some(tail) = tail {
        let mut slot = tail.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("SysV message wait-list tail disappeared");
        };
        node.list_next = Some(index);
    } else {
        set_wait_list_head(queue, kind, Some(index));
    }
    set_wait_list_tail(queue, kind, Some(index));
}

fn insert_msg_wait(
    queue_ref: &MsgQueueRef,
    queue: &mut MsgQueue,
    task: u64,
    wait: IpcWait,
    spare: &mut SpareMsgWait,
) -> MsgWaitHandle {
    assert!(
        msg_wait_handle(task).is_none(),
        "task linked to two SysV message waits"
    );
    let kind = wait.kind;
    let index = spare
        .0
        .take()
        .expect("SysV message wait without a spare cell");
    {
        let mut slot = index.slot().lock();
        assert!(
            matches!(*slot, MsgWaitSlot::Free),
            "occupied SysV message wait cell was spare"
        );
        *slot = MsgWaitSlot::Occupied(MsgWaitNode {
            task,
            queue: Arc::clone(queue_ref),
            wait,
            hash_prev: None,
            hash_next: None,
            list_prev: None,
            list_next: None,
            wake_prev: None,
            wake_next: None,
        });
    }

    let mut bucket = MSG_WAIT_BUCKETS[msg_wait_hash(task)].lock();
    let old_head = *bucket;
    {
        let mut slot = index.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("new SysV message wait slot disappeared");
        };
        node.hash_next = old_head;
    }
    if let Some(old_head) = old_head {
        let mut slot = old_head.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("SysV message wait hash head disappeared");
        };
        node.hash_prev = Some(index);
    }
    *bucket = Some(index);
    drop(bucket);

    link_msg_wait(queue, index, kind);
    MsgWaitHandle {
        slot: index,
        task,
        queue: Arc::clone(queue_ref),
    }
}

fn queue_msg_wake(queue: &mut MsgQueue, index: MsgWaitId) {
    let tail = queue.wake_tail;
    {
        let mut slot = index.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("ready SysV message wait disappeared");
        };
        if node.wake_prev.is_some() || node.wake_next.is_some() || queue.wake_head == Some(index) {
            return;
        }
        node.wake_prev = tail;
        node.wake_next = None;
    }
    if let Some(tail) = tail {
        let mut slot = tail.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("SysV message wake-list tail disappeared");
        };
        node.wake_next = Some(index);
    } else {
        queue.wake_head = Some(index);
    }
    queue.wake_tail = Some(index);
}

fn unlink_msg_wake(
    queue: &mut MsgQueue,
    index: MsgWaitId,
    prev: Option<MsgWaitId>,
    next: Option<MsgWaitId>,
) {
    if queue.wake_head != Some(index) && prev.is_none() && next.is_none() {
        return;
    }
    if let Some(prev) = prev {
        let mut slot = prev.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("SysV message wake predecessor disappeared");
        };
        node.wake_next = next;
    } else {
        queue.wake_head = next;
    }
    if let Some(next) = next {
        let mut slot = next.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("SysV message wake successor disappeared");
        };
        node.wake_prev = prev;
    } else {
        queue.wake_tail = prev;
    }
}

fn remove_msg_wait(queue: &mut MsgQueue, handle: &MsgWaitHandle) -> Option<MsgWaitNode> {
    let (kind, hash_prev, hash_next, list_prev, list_next, wake_prev, wake_next) = {
        let slot = handle.slot.slot().lock();
        let MsgWaitSlot::Occupied(node) = &*slot else {
            return None;
        };
        if node.task != handle.task || !Arc::ptr_eq(&node.queue, &handle.queue) {
            return None;
        }
        (
            node.wait.kind,
            node.hash_prev,
            node.hash_next,
            node.list_prev,
            node.list_next,
            node.wake_prev,
            node.wake_next,
        )
    };

    if let Some(prev) = list_prev {
        let mut slot = prev.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("SysV message wait predecessor disappeared");
        };
        node.list_next = list_next;
    } else {
        set_wait_list_head(queue, kind, list_next);
    }
    if let Some(next) = list_next {
        let mut slot = next.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("SysV message wait successor disappeared");
        };
        node.list_prev = list_prev;
    } else {
        set_wait_list_tail(queue, kind, list_prev);
    }
    unlink_msg_wake(queue, handle.slot, wake_prev, wake_next);

    let mut bucket = MSG_WAIT_BUCKETS[msg_wait_hash(handle.task)].lock();
    if let Some(prev) = hash_prev {
        let mut slot = prev.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("SysV message wait hash predecessor disappeared");
        };
        node.hash_next = hash_next;
    } else {
        assert_eq!(
            *bucket,
            Some(handle.slot),
            "SysV message wait hash head diverged"
        );
        *bucket = hash_next;
    }
    if let Some(next) = hash_next {
        let mut slot = next.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("SysV message wait hash successor disappeared");
        };
        node.hash_prev = hash_prev;
    }
    let mut slot = handle.slot.slot().lock();
    let old = core::mem::replace(&mut *slot, MsgWaitSlot::Free);
    let MsgWaitSlot::Occupied(node) = old else {
        panic!("SysV message wait disappeared during unlink");
    };
    drop(slot);
    drop(bucket);
    release_msg_wait_cell(handle.slot);
    Some(node)
}

fn msg_wait_matches(wait: &IpcWait, kind: WaitKind, ipc_ns: u64, id: u64) -> bool {
    wait.kind == kind && wait.ipc_ns == ipc_ns && wait.id == id
}

fn begin_wait(task: u64, kind: WaitKind, ipc_ns: u64, id: u64) {
    let Some(queue) = lookup_msg_queue((ipc_ns, id)) else {
        return;
    };
    let mut spare = SpareMsgWait::take();
    {
        let mut q = queue.lock();
        if msg_wait_handle(task).is_none() {
            insert_msg_wait(
                &queue,
                &mut q,
                task,
                IpcWait {
                    kind,
                    ipc_ns,
                    id,
                    errno: 0,
                    ready: false,
                    waker: None,
                    data: WaitData::None,
                },
                &mut spare,
            );
        }
    }
}

fn begin_msg_send_wait(task: u64, ipc_ns: u64, id: u64, mtype: i64, payload: Vec<u8>, msgflg: u64) {
    let Some(queue) = lookup_msg_queue((ipc_ns, id)) else {
        return;
    };
    let mut spare = SpareMsgWait::take();
    {
        let mut q = queue.lock();
        if msg_wait_handle(task).is_none() {
            insert_msg_wait(
                &queue,
                &mut q,
                task,
                IpcWait {
                    kind: WaitKind::MsgSend,
                    ipc_ns,
                    id,
                    errno: 0,
                    ready: false,
                    waker: None,
                    data: WaitData::MsgSend {
                        mtype,
                        payload: Some(payload),
                        msgflg,
                    },
                },
                &mut spare,
            );
        }
    }
}

fn staged_sem_wait_snapshot(task: u64, ipc_ns: u64, id: u64) -> Option<SemStagedSnapshot> {
    with_sem_wait_state((ipc_ns, id), |state| {
        let wait = &state.waits[sem_wait_index(&state.waits, task).ok()?];
        if wait.ipc_ns != ipc_ns || wait.id != id {
            return None;
        }
        Some((
            wait.nsops,
            wait.timeout,
            wait.blocking.is_some(),
            wait.result,
        ))
    })
}

fn copy_staged_sem_wait_ops(task: u64, ipc_ns: u64, id: u64, out: &mut [u8]) -> bool {
    with_sem_wait_state((ipc_ns, id), |state| {
        let Ok(index) = sem_wait_index(&state.waits, task) else {
            return false;
        };
        let wait = &state.waits[index];
        if wait.ipc_ns != ipc_ns || wait.id != id || wait.sops.as_slice().len() != out.len() {
            return false;
        }
        out.copy_from_slice(wait.sops.as_slice());
        true
    })
}

enum MsgSendResume {
    Fresh,
    Staged(i64, Vec<u8>, u64),
    Error(i64),
}

fn take_msg_send_resume(task: u64, ipc_ns: u64, id: u64) -> MsgSendResume {
    let Some(handle) = msg_wait_handle(task) else {
        return MsgSendResume::Fresh;
    };
    let mut q = handle.queue.lock();
    let (resume, remove) = {
        let mut slot = handle.slot.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            return MsgSendResume::Fresh;
        };
        if node.task != task || !Arc::ptr_eq(&node.queue, &handle.queue) {
            return MsgSendResume::Fresh;
        }
        let wait = &mut node.wait;
        if !msg_wait_matches(wait, WaitKind::MsgSend, ipc_ns, id) {
            (MsgSendResume::Fresh, true)
        } else if wait.errno != 0 {
            (MsgSendResume::Error(wait.errno), true)
        } else {
            wait.ready = false;
            let WaitData::MsgSend {
                mtype,
                payload,
                msgflg,
            } = &mut wait.data
            else {
                panic!("staged SysV sender lost its payload state");
            };
            (
                MsgSendResume::Staged(
                    *mtype,
                    payload
                        .take()
                        .expect("staged SysV sender payload already taken"),
                    *msgflg,
                ),
                false,
            )
        }
    };
    let removed = remove.then(|| remove_msg_wait(&mut q, &handle)).flatten();
    drop(q);
    // A stale or terminal wait can own a waker/payload whose drop reaches
    // scheduler or allocator state; release it after restoring IRQ state.
    drop(removed);
    resume
}

#[allow(clippy::too_many_arguments)] // One complete retained msgsnd operation.
fn restore_msg_send_wait(
    queue_ref: &MsgQueueRef,
    queue: &mut MsgQueue,
    task: u64,
    ipc_ns: u64,
    id: u64,
    mtype: i64,
    payload: Vec<u8>,
    msgflg: u64,
    spare: &mut SpareMsgWait,
) {
    if let Some(handle) = msg_wait_handle(task) {
        assert!(
            Arc::ptr_eq(&handle.queue, queue_ref),
            "staged SysV sender changed queues while rechecking"
        );
        let mut slot = handle.slot.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("staged SysV sender wait disappeared");
        };
        assert_eq!(node.task, task, "staged SysV sender slot was reused");
        let wait = &mut node.wait;
        assert!(
            msg_wait_matches(wait, WaitKind::MsgSend, ipc_ns, id) && wait.errno == 0,
            "staged SysV sender changed while rechecking"
        );
        wait.ready = false;
        let WaitData::MsgSend {
            mtype: retained_type,
            payload: retained_payload,
            msgflg: retained_flags,
        } = &mut wait.data
        else {
            panic!("staged SysV sender lost its payload state");
        };
        debug_assert_eq!(*retained_type, mtype);
        debug_assert_eq!(*retained_flags, msgflg);
        assert!(
            retained_payload.replace(payload).is_none(),
            "staged SysV sender payload restored twice"
        );
    } else {
        insert_msg_wait(
            queue_ref,
            queue,
            task,
            IpcWait {
                kind: WaitKind::MsgSend,
                ipc_ns,
                id,
                errno: 0,
                ready: false,
                waker: None,
                data: WaitData::MsgSend {
                    mtype,
                    payload: Some(payload),
                    msgflg,
                },
            },
            spare,
        );
    }
}

fn restore_msg_recv_wait(
    queue_ref: &MsgQueueRef,
    queue: &mut MsgQueue,
    task: u64,
    ipc_ns: u64,
    id: u64,
    spare: &mut SpareMsgWait,
) {
    if let Some(handle) = msg_wait_handle(task) {
        assert!(
            Arc::ptr_eq(&handle.queue, queue_ref),
            "blocked SysV receiver changed queues while rechecking"
        );
        let mut slot = handle.slot.slot().lock();
        let MsgWaitSlot::Occupied(node) = &mut *slot else {
            panic!("blocked SysV receiver wait disappeared");
        };
        assert_eq!(node.task, task, "blocked SysV receiver slot was reused");
        assert!(
            msg_wait_matches(&node.wait, WaitKind::MsgRecv, ipc_ns, id) && node.wait.errno == 0,
            "blocked SysV receiver changed while rechecking"
        );
        node.wait.ready = false;
    } else {
        insert_msg_wait(
            queue_ref,
            queue,
            task,
            IpcWait {
                kind: WaitKind::MsgRecv,
                ipc_ns,
                id,
                errno: 0,
                ready: false,
                waker: None,
                data: WaitData::None,
            },
            spare,
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MsgParkState {
    NotWaiting,
    Pending,
    Ready,
}

/// Install one durable scheduler waker for a blocked message operation. A
/// queue transition or terminal error that won before registration is returned
/// as `Ready`, so the caller re-executes instead of sleeping for a timer poll.
pub(crate) fn register_msg_wait_waker(task: u64, waker: Waker) -> MsgParkState {
    let Some(handle) = msg_wait_handle(task) else {
        return MsgParkState::NotWaiting;
    };
    let mut incoming = Some(waker);
    let q = handle.queue.lock();
    let (state, replaced) =
        {
            let mut slot = handle.slot.slot().lock();
            match &mut *slot {
                MsgWaitSlot::Occupied(node)
                    if node.task == task && Arc::ptr_eq(&node.queue, &handle.queue) =>
                {
                    let wait = &mut node.wait;
                    if wait.errno != 0 || wait.ready {
                        (MsgParkState::Ready, None)
                    } else if wait.waker.as_ref().is_some_and(|old| {
                        old.will_wake(incoming.as_ref().expect("incoming waker"))
                    }) {
                        (MsgParkState::Pending, None)
                    } else {
                        (
                            MsgParkState::Pending,
                            core::mem::replace(&mut wait.waker, incoming.take()),
                        )
                    }
                }
                MsgWaitSlot::Free | MsgWaitSlot::Occupied(_) => (MsgParkState::NotWaiting, None),
            }
        };
    drop(q);
    // Waker drops may release the final scheduler Arc; never do so under the
    // IRQ-safe per-queue lock.
    drop(replaced);
    drop(incoming);
    state
}

fn notify_msg_waiters(queue: &mut MsgQueue, kind: WaitKind) {
    let (mut current, _) = wait_list_ends(queue, kind);
    while let Some(index) = current {
        let (next, should_queue) = {
            let mut slot = index.slot().lock();
            let MsgWaitSlot::Occupied(node) = &mut *slot else {
                panic!("SysV message wait disappeared during notification");
            };
            let next = node.list_next;
            let condition_changed = match kind {
                WaitKind::MsgRecv => true,
                WaitKind::MsgSend => {
                    let WaitData::MsgSend { payload, .. } = &node.wait.data else {
                        panic!("SysV sender wait lost its payload state");
                    };
                    // A woken sender takes ownership of its retained payload
                    // before dropping this queue lock and rechecking the
                    // queue. It deliberately remains linked in that window so
                    // IPC_RMID can still publish EIDRM. A concurrent receive
                    // therefore may encounter `None`; that sender is already
                    // runnable and must not be queued for a duplicate wake.
                    payload.as_ref().is_some_and(|payload| {
                        payload.len().saturating_add(queue.current_bytes) <= queue.max_bytes
                            && queue.msgs.len().saturating_add(1) <= queue.max_bytes
                    })
                }
                WaitKind::Sem => panic!("semaphore wait notified through message queue"),
            };
            if node.wait.errno == 0 && condition_changed {
                node.wait.ready = true;
            }
            let queued = node.wake_prev.is_some()
                || node.wake_next.is_some()
                || queue.wake_head == Some(index);
            (
                next,
                node.wait.ready && node.wait.waker.is_some() && !queued,
            )
        };
        if should_queue {
            queue_msg_wake(queue, index);
        }
        current = next;
    }
}

fn retire_msg_waiters(queue: &mut MsgQueue) {
    for kind in [WaitKind::MsgSend, WaitKind::MsgRecv] {
        let (mut current, _) = wait_list_ends(queue, kind);
        while let Some(index) = current {
            let (next, should_queue) = {
                let mut slot = index.slot().lock();
                let MsgWaitSlot::Occupied(node) = &mut *slot else {
                    panic!("SysV message wait disappeared during queue removal");
                };
                let next = node.list_next;
                node.wait.errno = EIDRM;
                let queued = node.wake_prev.is_some()
                    || node.wake_next.is_some()
                    || queue.wake_head == Some(index);
                (next, node.wait.waker.is_some() && !queued)
            };
            if should_queue {
                queue_msg_wake(queue, index);
            }
            current = next;
        }
    }
}

/// Error observed when a blocked message operation loses the queue lookup
/// race against IPC_RMID.  The queue and terminal wait record live under the
/// same lock, so checking both in one transaction preserves EIDRM even when
/// removal occurs after the syscall's initial fast-path error check.
fn missing_msg_queue_errno(task: u64, kind: WaitKind, object: IpcObjectKey) -> i64 {
    let Some(handle) = msg_wait_handle(task) else {
        return EINVAL;
    };
    let _q = handle.queue.lock();
    let slot = handle.slot.slot().lock();
    let MsgWaitSlot::Occupied(node) = &*slot else {
        return EINVAL;
    };
    if node.task == task
        && Arc::ptr_eq(&node.queue, &handle.queue)
        && msg_wait_matches(&node.wait, kind, object.0, object.1)
        && node.wait.errno != 0
    {
        node.wait.errno
    } else {
        EINVAL
    }
}

/// Fire all message wakers whose condition changed. Taking one waker per lock
/// acquisition keeps wake/drop paths outside the IRQ-disabled critical section
/// without allocating a temporary wake vector or rescanning unrelated waits.
fn drain_msg_wakes(queue: &MsgQueueRef) {
    loop {
        let waker = {
            let mut q = queue.lock();
            let Some(index) = q.wake_head else {
                break;
            };
            let (next, waker) = {
                let mut slot = index.slot().lock();
                let MsgWaitSlot::Occupied(node) = &mut *slot else {
                    panic!("queued SysV message waker disappeared");
                };
                let next = node.wake_next;
                node.wake_prev = None;
                node.wake_next = None;
                (
                    next,
                    node.wait
                        .waker
                        .take()
                        .expect("queued SysV message wait lost its waker"),
                )
            };
            q.wake_head = next;
            if let Some(next) = next {
                let mut slot = next.slot().lock();
                let MsgWaitSlot::Occupied(node) = &mut *slot else {
                    panic!("SysV message wake successor disappeared");
                };
                node.wake_prev = None;
            } else {
                q.wake_tail = None;
            }
            waker
        };
        waker.wake();
    }
}

fn clear_wait(task: u64, kind: WaitKind, ipc_ns: u64, id: u64) {
    let Some(handle) = msg_wait_handle(task) else {
        return;
    };
    let mut q = handle.queue.lock();
    let matches = {
        let slot = handle.slot.slot().lock();
        matches!(&*slot, MsgWaitSlot::Occupied(node) if node.task == task
            && Arc::ptr_eq(&node.queue, &handle.queue)
            && msg_wait_matches(&node.wait, kind, ipc_ns, id))
    };
    let removed = matches.then(|| remove_msg_wait(&mut q, &handle)).flatten();
    drop(q);
    drop(removed);
}

fn take_wait_error(task: u64, kind: WaitKind, ipc_ns: u64, id: u64) -> Option<i64> {
    let handle = msg_wait_handle(task)?;
    let mut q = handle.queue.lock();
    let (errno, remove) = {
        let slot = handle.slot.slot().lock();
        let MsgWaitSlot::Occupied(node) = &*slot else {
            return None;
        };
        if node.task != task || !Arc::ptr_eq(&node.queue, &handle.queue) {
            return None;
        }
        if msg_wait_matches(&node.wait, kind, ipc_ns, id) && node.wait.errno != 0 {
            (Some(node.wait.errno), true)
        } else if !msg_wait_matches(&node.wait, kind, ipc_ns, id) {
            (None, true)
        } else {
            (None, false)
        }
    };
    let removed = remove.then(|| remove_msg_wait(&mut q, &handle)).flatten();
    drop(q);
    drop(removed);
    errno
}

/// The operation and queue of `task`'s message wait record, if it has one.
fn msg_wait_key(task: u64) -> Option<(WaitKind, u64, u64)> {
    let handle = msg_wait_handle(task)?;
    let _q = handle.queue.lock();
    let slot = handle.slot.slot().lock();
    match &*slot {
        MsgWaitSlot::Occupied(node)
            if node.task == task && Arc::ptr_eq(&node.queue, &handle.queue) =>
        {
            Some((node.wait.kind, node.wait.ipc_ns, node.wait.id))
        }
        MsgWaitSlot::Free | MsgWaitSlot::Occupied(_) => None,
    }
}

/// Retire an interrupted message wait in the same transaction that observes
/// its terminal RMID status.  Linux tests a deleted queue before a pending
/// signal after wakeup; whichever state mutation acquires this lock first is
/// therefore the observable winner (`EIDRM` or `EINTR`).
fn finish_interrupted_msg_wait(task: u64, kind: WaitKind, ipc_ns: u64, id: u64) -> Option<i64> {
    let handle = msg_wait_handle(task)?;
    let mut q = handle.queue.lock();
    let result = {
        let slot = handle.slot.slot().lock();
        let MsgWaitSlot::Occupied(node) = &*slot else {
            return None;
        };
        if node.task != task
            || !Arc::ptr_eq(&node.queue, &handle.queue)
            || !msg_wait_matches(&node.wait, kind, ipc_ns, id)
        {
            return None;
        }
        if node.wait.errno != 0 {
            node.wait.errno
        } else {
            EINTR
        }
    };
    let removed = remove_msg_wait(&mut q, &handle);
    drop(q);
    drop(removed);
    Some(result)
}

#[doc(hidden)]
pub(crate) fn __test_begin_removed_wait(kind: u8, id: u64) {
    let kind = match kind {
        0 => WaitKind::Sem,
        1 => WaitKind::MsgSend,
        _ => WaitKind::MsgRecv,
    };
    let task = crate::handlers::current_task_id();
    let ipc_ns = current_ipc_namespace_id();
    if kind == WaitKind::Sem {
        with_sem_wait_state((ipc_ns, id), |state| {
            if state.waits.try_reserve(1).is_ok() {
                let index = sem_wait_index(&state.waits, task).unwrap_or_else(|index| index);
                state.waits.insert(
                    index,
                    SemWait {
                        task,
                        set: None,
                        ipc_ns,
                        id,
                        sops: SemOps::Empty,
                        nsops: 0,
                        timeout: None,
                        blocking: None,
                        pid: task,
                        undo_owner: None,
                        result: None,
                        pending_prev: None,
                        pending_next: None,
                        waker: None,
                        wake_prev: None,
                        wake_next: None,
                    },
                );
            }
        });
    } else {
        begin_wait(task, kind, ipc_ns, id);
    }
}

#[doc(hidden)]
pub(crate) fn __test_stage_sem_wait(id: u64, sops: &[u8]) {
    let task = crate::handlers::current_task_id();
    let ipc_ns = current_ipc_namespace_id();
    let set_ref = lookup_sem_set((ipc_ns, id));
    let Ok(sops) = SemOps::try_copy_from(sops) else {
        return;
    };
    with_sem_wait_state((ipc_ns, id), |state| {
        if state.waits.try_reserve(1).is_ok() {
            let index = sem_wait_index(&state.waits, task).unwrap_or_else(|index| index);
            state.waits.insert(
                index,
                SemWait {
                    task,
                    set: set_ref,
                    ipc_ns,
                    id,
                    nsops: sops.as_slice().len() / 6,
                    sops,
                    timeout: None,
                    blocking: None,
                    pid: task,
                    undo_owner: None,
                    result: None,
                    pending_prev: None,
                    pending_next: None,
                    waker: None,
                    wake_prev: None,
                    wake_next: None,
                },
            );
        }
    });
}

#[doc(hidden)]
pub(crate) fn __test_stage_msg_send(id: u64, mtype: i64, payload: &[u8], msgflg: u64) {
    begin_msg_send_wait(
        crate::handlers::current_task_id(),
        current_ipc_namespace_id(),
        id,
        mtype,
        payload.to_vec(),
        msgflg,
    );
}

#[doc(hidden)]
pub(crate) fn __test_reblock_staged_msg_send(id: u64) -> bool {
    let task = crate::handlers::current_task_id();
    let ipc_ns = current_ipc_namespace_id();
    let MsgSendResume::Staged(mtype, payload, msgflg) = take_msg_send_resume(task, ipc_ns, id)
    else {
        return false;
    };
    let Some(handle) = msg_wait_handle(task) else {
        return false;
    };
    let mut spare = SpareMsgWait::take();
    {
        let mut q = handle.queue.lock();
        restore_msg_send_wait(
            &handle.queue,
            &mut q,
            task,
            ipc_ns,
            id,
            mtype,
            payload,
            msgflg,
            &mut spare,
        );
    }
    true
}

#[doc(hidden)]
pub(crate) fn __test_notify_while_msg_send_rechecks(id: u64) -> bool {
    let task = crate::handlers::current_task_id();
    let ipc_ns = current_ipc_namespace_id();
    let MsgSendResume::Staged(mtype, payload, msgflg) = take_msg_send_resume(task, ipc_ns, id)
    else {
        return false;
    };
    let Some(handle) = msg_wait_handle(task) else {
        return false;
    };
    let mut spare = SpareMsgWait::take();
    {
        let mut q = handle.queue.lock();
        notify_msg_waiters(&mut q, WaitKind::MsgSend);
        restore_msg_send_wait(
            &handle.queue,
            &mut q,
            task,
            ipc_ns,
            id,
            mtype,
            payload,
            msgflg,
            &mut spare,
        );
    }
    true
}

fn ensure_sem_undo_observer() {
    if !SEM_UNDO_OBSERVER_INSTALLED.load(Ordering::Acquire)
        && SEM_UNDO_OBSERVER_INSTALLED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        crate::user_task::register_thread_exit_observer(ipc_thread_exit);
        crate::user_task::register_process_exit_observer(sem_undo_process_exit);
    }
}

fn ipc_thread_exit(_pid: u64, tid: u64) {
    if let Some(handle) = msg_wait_handle(tid) {
        let mut q = handle.queue.lock();
        let removed = remove_msg_wait(&mut q, &handle);
        drop(q);
        drop(removed);
    }
    drop(unlink_sem_wait_any(tid));
}

pub(crate) fn sem_undo_process_exit(pid: u64, _tid: u64) {
    let undo_owner = {
        let mut sharing = SEM_UNDO_SHARING.lock();
        let sharing = sharing.get_or_insert_with(SemUndoSharing::default);
        let owner = sharing.owner_of.remove(&pid).unwrap_or(pid);
        if let Some(refs) = sharing.refs.get_mut(&owner) {
            *refs -= 1;
            if *refs != 0 {
                return;
            }
            sharing.refs.remove(&owner);
        }
        owner
    };
    let mut after = None;
    loop {
        let next = with_sem_state(|state| match after {
            Some(object) => state
                .sets
                .range((
                    core::ops::Bound::Excluded(object),
                    core::ops::Bound::Unbounded,
                ))
                .next()
                .map(|(&object, set)| (object, Arc::clone(set))),
            None => state
                .sets
                .iter()
                .next()
                .map(|(&object, set)| (object, Arc::clone(set))),
        });
        let Some((object, set_ref)) = next else {
            break;
        };
        after = Some(object);
        let mut set = set_ref.lock();
        if set.removed {
            continue;
        }
        let mut changed = false;
        // Linux owns one semadj vector per process and semaphore array, then
        // applies the whole vector under the array lock at final process exit.
        // Remove this owner's dense row, retaining every other process's undo
        // vector unchanged. Drop its allocation after releasing the set lock.
        let undo = sem_undo_index(&set.undos, undo_owner)
            .ok()
            .map(|index| set.undos.remove(index));
        if let Some(undo) = undo.as_ref() {
            for (semnum, adjustment) in undo.adjustments.iter().copied().enumerate() {
                if adjustment != 0 {
                    if let Some(sem) = set.sems.get_mut(semnum) {
                        *sem = sem.saturating_add(adjustment).clamp(0, SEMVMX);
                        set.pids[semnum] = pid;
                        changed = true;
                    }
                }
            }
        }
        if changed && set.pending_head.is_some() {
            let _ = with_sem_wait_state(object, |state| scan_sem_waiters(&mut set, state));
        }
        if undo.is_some() {
            // Linux passes otime=1 to do_smart_update() for every process-exit
            // undo row, including an all-zero vector with no queued waiter.
            set.otime = now_seconds();
        }
        drop(set);
        drop(undo);
        drain_sem_wakes(object);
    }
}

/// Install Linux's `copy_semundo()` relationship for a newly-created process.
/// Threads already share by process id; a separate process shares only when
/// `CLONE_SYSVSEM` was requested, and the final member applies the adjustments.
pub(crate) fn clone_sem_undo(parent_pid: u64, child_pid: u64, share: bool) {
    if !share || parent_pid == child_pid {
        return;
    }
    let mut sharing = SEM_UNDO_SHARING.lock();
    // Publish while holding the map lock. A racing reader that observes true
    // blocks here until the owner mapping below is complete.
    SEM_UNDO_SHARED.store(true, Ordering::Release);
    let sharing = sharing.get_or_insert_with(SemUndoSharing::default);
    let owner = sharing
        .owner_of
        .get(&parent_pid)
        .copied()
        .unwrap_or(parent_pid);
    sharing.owner_of.insert(child_pid, owner);
    match sharing.refs.get_mut(&owner) {
        Some(refs) => *refs += 1,
        None => {
            sharing.refs.insert(owner, 2);
        }
    }
}

fn sem_undo_owner(pid: u64) -> u64 {
    if !SEM_UNDO_SHARED.load(Ordering::Acquire) {
        return pid;
    }
    let mut sharing = SEM_UNDO_SHARING.lock();
    sharing
        .get_or_insert_with(SemUndoSharing::default)
        .owner_of
        .get(&pid)
        .copied()
        .unwrap_or(pid)
}

#[inline]
fn parse_sem_op(sops: &[u8], i: usize) -> (usize, i16, i16) {
    let o = i * 6;
    (
        u16::from_le_bytes(sops[o..o + 2].try_into().unwrap()) as usize,
        i16::from_le_bytes(sops[o + 2..o + 4].try_into().unwrap()),
        i16::from_le_bytes(sops[o + 4..o + 6].try_into().unwrap()) & SEM_BEHAVIOR_FLAGS,
    )
}

#[allow(clippy::too_many_arguments)]
fn perform_sem_ops(
    set: &mut SemSet,
    sops: &[u8],
    nsops: usize,
    pid: u64,
    undo_index: Option<usize>,
) -> Result<(), SemOpFailure> {
    let mut applied = 0usize;
    let mut fail = None;
    for i in 0..nsops {
        let (num, op, flg) = parse_sem_op(sops, i);
        let cur = set.sems[num];
        let next = cur + i32::from(op);
        if op == 0 {
            if cur != 0 {
                fail = Some((EAGAIN, flg & IPC_NOWAIT != 0, Some((num, true))));
                break;
            }
        } else if next > SEMVMX {
            fail = Some((ERANGE, true, None));
            break;
        } else if next < 0 {
            fail = Some((EAGAIN, flg & IPC_NOWAIT != 0, Some((num, false))));
            break;
        }
        if flg & SEM_UNDO != 0 && op != 0 {
            let index = undo_index.expect("SEM_UNDO owner");
            let next_undo = set.undos[index].adjustments[num] - i32::from(op);
            if !((-SEMVMX - 1)..=SEMVMX).contains(&next_undo) {
                fail = Some((ERANGE, true, None));
                break;
            }
            set.undos[index].adjustments[num] = next_undo;
        }
        if op != 0 {
            set.sems[num] = next;
        }
        applied = i + 1;
    }
    if let Some(failure) = fail {
        for i in (0..applied).rev() {
            let (num, op, flg) = parse_sem_op(sops, i);
            if op != 0 {
                set.sems[num] -= i32::from(op);
                if flg & SEM_UNDO != 0 {
                    let index = undo_index.expect("SEM_UNDO owner");
                    set.undos[index].adjustments[num] += i32::from(op);
                }
            }
        }
        return Err(failure);
    }
    for i in 0..nsops {
        let (num, _, _) = parse_sem_op(sops, i);
        set.pids[num] = pid;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn perform_semop_locked(
    set: &mut SemSet,
    object: IpcObjectKey,
    sops: &[u8],
    nsops: usize,
    pid: u64,
    undo_index: Option<usize>,
    caller_uid: u32,
    caller_gid: u32,
    caller_groups: &[u32],
    first_wake: &mut Option<SemWake>,
    more_wakes: &mut bool,
) -> Result<(), SemOpFailure> {
    let needs_write = (0..nsops).any(|i| parse_sem_op(sops, i).1 != 0);
    let request = if needs_write { 0o2 } else { 0o4 };
    // Linux reports EFBIG for an imported sem_num outside this set, and
    // performs this check before ipcperms.
    for i in 0..nsops {
        let (num, _, _) = parse_sem_op(sops, i);
        if num >= set.sems.len() {
            return Err((EFBIG, true, None));
        }
    }
    if !ipc_allowed(
        caller_uid,
        caller_gid,
        caller_groups,
        set.uid,
        set.gid,
        set.cuid,
        set.cgid,
        set.mode,
        request,
    ) {
        return Err((EACCES, true, None));
    }
    let result = perform_sem_ops(set, sops, nsops, pid, undo_index);
    if result.is_ok() {
        if set.pending_head.is_some() {
            let (wake, more) = with_sem_wait_state(object, |state| {
                let _ = scan_sem_waiters(set, state);
                let wake = take_sem_wake(state);
                (wake, state.wake_head.is_some())
            });
            *first_wake = wake;
            *more_wakes = more;
        }
        // Linux's do_smart_update() timestamps the complete atomic update
        // once, after it has consumed every newly-satisfiable waiter.  A
        // waiter completed by this operation is part of the same update, not
        // a second clock observation.
        set.otime = now_seconds();
    }
    result
}

fn adjust_wait_count(set: &mut SemSet, blocker: SemWaitBlocker, add: bool) {
    let (num, zero) = blocker;
    let count = if zero {
        &mut set.zcnt[num]
    } else {
        &mut set.ncnt[num]
    };
    if add {
        *count += 1;
    } else {
        *count = count.saturating_sub(1);
    }
}

/// Link a newly blocked operation while the semaphore-set lock from its first
/// evaluation is still held. Linux does the same in `__do_semtimedop`: the
/// initial `perform_atomic_semop()` and pending-list insertion are one locked
/// transaction, so there is no unlock/relock retry window in which the set can
/// change or be removed.
#[allow(clippy::too_many_arguments)]
fn queue_new_sem_wait_locked(
    set: &mut SemSet,
    set_ref: &SemSetRef,
    object: IpcObjectKey,
    task: u64,
    sops: SemOps,
    nsops: usize,
    timeout: Option<(i64, i64)>,
    blocking: Option<SemWaitBlocker>,
    pid: u64,
    undo_owner: Option<u64>,
) -> Result<(), i64> {
    with_sem_wait_state(object, |state| {
        state.waits.try_reserve(1).map_err(|_| ENOMEM)?;
        if let Some(blocker) = blocking {
            adjust_wait_count(set, blocker, true);
        }
        let wait_index = sem_wait_index(&state.waits, task).unwrap_or_else(|index| index);
        state.waits.insert(
            wait_index,
            SemWait {
                task,
                set: Some(Arc::clone(set_ref)),
                ipc_ns: object.0,
                id: object.1,
                sops,
                nsops,
                timeout,
                blocking,
                pid,
                undo_owner,
                result: None,
                pending_prev: None,
                pending_next: None,
                waker: None,
                wake_prev: None,
                wake_next: None,
            },
        );
        if let Some(user_task) = crate::user_task::current_user_task() {
            // SAFETY: current_user_task returns the live context for this
            // semop. Publish before releasing the wait-state lock, so no
            // completion can expose the record while the guard is false.
            unsafe {
                (*user_task)
                    .sem_wait_ipc_ns
                    .store(object.0, Ordering::Relaxed);
                (*user_task).sem_wait_id.store(object.1, Ordering::Relaxed);
                (*user_task).sem_wait_record.store(true, Ordering::Release);
            }
        }
        queue_sem_pending(set, state, wait_index);
        Ok(())
    })
}

fn drain_sem_wakes(object: IpcObjectKey) {
    loop {
        let wake = with_sem_wait_state(object, take_sem_wake);
        match wake {
            Some(wake) => dispatch_sem_wake(wake),
            None => break,
        }
    }
}

/// Complete every currently eligible waiter before exposing the mutation.
/// The queue is scanned in insertion order, but an unsatisfied entry is
/// skipped, matching Linux rather than imposing head-of-line blocking.
fn scan_sem_waiters(set: &mut SemSet, state: &mut SemWaitState) -> bool {
    let mut completed = false;
    loop {
        let mut altered = false;
        let mut pending_complex = false;
        let mut completed_complex = false;
        let mut restart_for_zero = false;
        let mut simple_queue_exhausted = false;
        let mut current = set.pending_head;
        while let Some(task) = current {
            let wait_index = sem_wait_index(&state.waits, task)
                .expect("SysV semaphore pending waiter disappeared");
            // Save the intrusive successor before a terminal result unlinks
            // this record. Unsatisfied operations stay in their original
            // position, matching Linux's list walk and avoiding unlink/relink
            // churn under the two contended semaphore locks.
            let next = state.waits[wait_index].pending_next;
            let wait = &state.waits[wait_index];
            if wait.result.is_some() {
                assert!(unlink_sem_pending(set, state, wait_index));
                current = next;
                continue;
            }
            let nsops = wait.nsops;
            let pid = wait.pid;
            let undo_owner = wait.undo_owner;
            let old_blocker = wait.blocking;
            // A wait retains the first operation that blocked its last atomic
            // evaluation. If that exact condition is still impossible, none of
            // the later operations can matter yet. Linux gets the same O(1)
            // rejection from its per-semaphore pending lists.
            let blocker_still_closed = old_blocker.is_some_and(|(num, waits_for_zero)| {
                if waits_for_zero {
                    set.sems[num] != 0
                } else {
                    set.sems[num] == 0
                }
            });
            if blocker_still_closed {
                pending_complex |= nsops > 1;
                current = next;
                continue;
            }
            let changes_value = (0..nsops).any(|i| parse_sem_op(wait.sops.as_slice(), i).1 != 0);
            let undo_index = undo_owner
                .map(|owner| sem_undo_index(&set.undos, owner).expect("SEM_UNDO row preallocated"));
            let result = perform_sem_ops(set, wait.sops.as_slice(), nsops, pid, undo_index);
            match result {
                Ok(()) => {
                    let simple_decrement_to_zero = if nsops == 1 {
                        let (num, op, _) = parse_sem_op(wait.sops.as_slice(), 0);
                        (op < 0 && set.sems[num] == 0).then_some(num)
                    } else {
                        None
                    };
                    assert!(unlink_sem_pending(set, state, wait_index));
                    completed = true;
                    if let Some(blocker) = old_blocker {
                        adjust_wait_count(set, blocker, false);
                    }
                    if let Ok(index) = sem_wait_index(&state.waits, task) {
                        state.waits[index].result = Some(0);
                        queue_sem_wake(state, index);
                    }
                    altered |= changes_value;
                    completed_complex |= nsops > 1;
                    if let Some(num) = simple_decrement_to_zero {
                        restart_for_zero |= set.zcnt[num] != 0;
                        // Linux stops its per-semaphore simple-op scan as soon
                        // as the value reaches zero. When every remaining wait
                        // is a simple decrement blocked on this member, our
                        // array-wide queue can make the identical decision.
                        simple_queue_exhausted =
                            set.complex_count == 0 && set.pending_count == set.ncnt[num];
                    }
                }
                Err((errno, true, _)) => {
                    assert!(unlink_sem_pending(set, state, wait_index));
                    if let Some(blocker) = old_blocker {
                        adjust_wait_count(set, blocker, false);
                    }
                    if let Ok(index) = sem_wait_index(&state.waits, task) {
                        state.waits[index].result = Some(errno);
                        queue_sem_wake(state, index);
                    }
                }
                Err((EAGAIN, false, blocker)) => {
                    if blocker != old_blocker {
                        if let Some(old) = old_blocker {
                            adjust_wait_count(set, old, false);
                        }
                        if let Some(new) = blocker {
                            adjust_wait_count(set, new, true);
                        }
                        if let Ok(index) = sem_wait_index(&state.waits, task) {
                            state.waits[index].blocking = blocker;
                        }
                    }
                    pending_complex |= nsops > 1;
                }
                Err((errno, _, _)) => {
                    assert!(unlink_sem_pending(set, state, wait_index));
                    if let Some(blocker) = old_blocker {
                        adjust_wait_count(set, blocker, false);
                    }
                    if let Ok(index) = sem_wait_index(&state.waits, task) {
                        state.waits[index].result = Some(errno);
                        queue_sem_wake(state, index);
                    }
                }
            }
            if simple_queue_exhausted {
                break;
            }
            current = next;
        }
        // Linux's check_restart avoids the O(N^2) rescan after a simple
        // sleeping decrement succeeds: older decrements could not run before
        // and cannot run after the value fell. Complex operations need another
        // pass because a multi-member update can satisfy an earlier blocker.
        if simple_queue_exhausted
            || !altered
            || (!pending_complex && !completed_complex && !restart_for_zero)
        {
            break;
        }
    }
    completed
}

fn complete_sem_set_waits(
    set: &mut SemSet,
    state: &mut SemWaitState,
    object: IpcObjectKey,
    errno: i64,
) {
    let mut current = set.pending_head;
    while let Some(task) = current {
        let index = sem_wait_index(&state.waits, task)
            .expect("SysV semaphore pending waiter disappeared during removal");
        let wait = &state.waits[index];
        assert_eq!((wait.ipc_ns, wait.id), object);
        current = wait.pending_next;
        state.waits[index].pending_prev = None;
        state.waits[index].pending_next = None;
        if state.waits[index].result.is_none() {
            state.waits[index].result = Some(errno);
            queue_sem_wake(state, index);
        }
    }
    set.pending_head = None;
    set.pending_tail = None;
    set.pending_count = 0;
    set.complex_count = 0;

    // Synthetic ABI race fixtures can stage an unlinked wait record. Real
    // blocked operations are always members of the per-set FIFO above.
    #[cfg(feature = "kernel-test")]
    for index in 0..state.waits.len() {
        let wait = &state.waits[index];
        if wait.set.is_none()
            && (wait.ipc_ns, wait.id) == object
            && state.waits[index].result.is_none()
        {
            state.waits[index].result = Some(errno);
            queue_sem_wake(state, index);
        }
    }
}

fn unlink_sem_wait(object: IpcObjectKey, task: u64) -> Option<SemWait> {
    let set_ref = with_sem_wait_state(object, |state| {
        sem_wait_index(&state.waits, task)
            .ok()
            .and_then(|index| state.waits[index].set.as_ref().map(Arc::clone))
    });
    let Some(set_ref) = set_ref else {
        let wait = with_sem_wait_state(object, |state| {
            let index = sem_wait_index(&state.waits, task).ok()?;
            unlink_sem_wake(state, index);
            Some(state.waits.remove(index))
        });
        if wait.is_some() {
            clear_current_sem_wait_record(task);
        }
        return wait;
    };
    let mut set = set_ref.lock();
    let wait = with_sem_wait_state(object, |state| {
        let index = sem_wait_index(&state.waits, task).ok()?;
        unlink_sem_pending(&mut set, state, index);
        unlink_sem_wake(state, index);
        Some(state.waits.remove(index))
    })?;
    if wait.result.is_some() {
        clear_current_sem_wait_record(task);
        return Some(wait);
    }
    if let Some(blocker) = wait.blocking {
        adjust_wait_count(&mut set, blocker, false);
    }
    clear_current_sem_wait_record(task);
    Some(wait)
}

/// The set that a wait record of `task` names, whichever shard has it.
fn find_sem_wait_object(task: u64) -> Option<IpcObjectKey> {
    SEM_WAIT_SHARDS.iter().find_map(|shard| {
        let state = shard.0.lock();
        let state = state.as_ref()?;
        let index = sem_wait_index(&state.waits, task).ok()?;
        let wait = &state.waits[index];
        Some((wait.ipc_ns, wait.id))
    })
}

/// [`find_sem_wait_object`] for the running thread, whose context names it.
fn current_sem_wait_object(task: u64) -> Option<IpcObjectKey> {
    let Some(user_task) = crate::user_task::current_user_task() else {
        return find_sem_wait_object(task);
    };
    // SAFETY: current_user_task returns this live task's context.
    let user = unsafe { &*user_task };
    user.sem_wait_record.load(Ordering::Acquire).then(|| {
        (
            user.sem_wait_ipc_ns.load(Ordering::Relaxed),
            user.sem_wait_id.load(Ordering::Relaxed),
        )
    })
}

fn unlink_sem_wait_any(task: u64) -> Option<SemWait> {
    unlink_sem_wait(find_sem_wait_object(task)?, task)
}

#[inline]
fn unlink_sem_wait_if_present(object: IpcObjectKey, task: u64, may_have_wait: bool) {
    if may_have_wait {
        drop(unlink_sem_wait(object, task));
    }
}

fn clear_current_sem_wait_record(task: u64) {
    if crate::handlers::current_task_id() != task {
        return;
    }
    if let Some(user_task) = crate::user_task::current_user_task() {
        // SAFETY: current_user_task returns this live task's context.
        unsafe {
            (*user_task).sem_wait_record.store(false, Ordering::Release);
        }
    }
}

fn finish_pending_sem_wait(object: IpcObjectKey, task: u64, errno: i64) -> i64 {
    let set_ref = with_sem_wait_state(object, |state| {
        sem_wait_index(&state.waits, task)
            .ok()
            .and_then(|index| state.waits[index].set.as_ref().map(Arc::clone))
    });
    let Some(set_ref) = set_ref else {
        let (result, waker) = with_sem_wait_state(object, |state| {
            let Ok(index) = sem_wait_index(&state.waits, task) else {
                return (errno, None);
            };
            unlink_sem_wake(state, index);
            let wait = &mut state.waits[index];
            let result = wait.result.unwrap_or(errno);
            wait.result = Some(result);
            (result, wait.waker.take())
        });
        if let Some(waker) = waker {
            waker.wake();
        }
        return result;
    };
    let mut set = set_ref.lock();
    let (result, waker) = with_sem_wait_state(object, |state| {
        let Ok(index) = sem_wait_index(&state.waits, task) else {
            return (errno, None);
        };
        if let Some(result) = state.waits[index].result {
            return (result, None);
        }
        unlink_sem_pending(&mut set, state, index);
        if let Some(blocker) = state.waits[index].blocking {
            adjust_wait_count(&mut set, blocker, false);
        }
        let wait = &mut state.waits[index];
        wait.result = Some(errno);
        let waker = wait.waker.take();
        (errno, waker)
    });
    if let Some(waker) = waker {
        waker.wake();
    }
    result
}

fn take_sem_wait_result(task: u64, ipc_ns: u64, id: u64) -> Option<i64> {
    let (result, wait) = with_sem_wait_state((ipc_ns, id), |state| {
        let index = sem_wait_index(&state.waits, task).ok()?;
        let result = state.waits.get(index).and_then(|wait| {
            (wait.ipc_ns == ipc_ns && wait.id == id)
                .then_some(wait.result)
                .flatten()
        })?;
        unlink_sem_wake(state, index);
        Some((result, state.waits.remove(index)))
    })?;
    // SemWait owns a retained operation and possibly the final task-waker Arc.
    // Drop both only after the IRQ-safe waiter-registry lock is released.
    drop(wait);
    clear_current_sem_wait_record(task);
    Some(result)
}

/// The running thread is about to enter a signal handler from a parked call:
/// end the semaphore or message wait it is in, if any. Neither call is run
/// again after a handler, so its record leaves the queue now, as Linux unlinks
/// it before the call returns.
///
/// `Some` is what the call returns when its operation ended before the signal
/// got here: that outcome stands (`do_semtimedop` reads `queue.status` before
/// it tests for a signal). `None` leaves the call to return `-EINTR`.
#[inline(never)]
pub(crate) fn settle_interrupted_wait(task: u64) -> Option<SyscallReturn> {
    let result = if let Some(object) = current_sem_wait_object(task) {
        let winner = finish_pending_sem_wait(object, task, EINTR);
        take_sem_wait_result(task, object.0, object.1).unwrap_or(winner)
    } else {
        let (kind, ipc_ns, id) = msg_wait_key(task)?;
        finish_interrupted_msg_wait(task, kind, ipc_ns, id)?
    };
    if let Some(user_task) = crate::user_task::current_user_task() {
        // SAFETY: current_user_task returns this live task's context.
        let user = unsafe { &*user_task };
        user.sem_wait_pending.store(false, Ordering::Release);
        user.msg_wait_pending.store(false, Ordering::Release);
    }
    match result {
        EINTR => None,
        0 => Some(SyscallReturn::ok(0)),
        errno => Some(err(errno)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SemParkState {
    NotWaiting,
    Pending,
    Ready,
}

/// Install the current scheduler waker in the task's single durable wait
/// record.  Replacing it deduplicates repeated polls.  A completion that won
/// before registration is observed as `Ready`, closing the lost-wake window.
fn register_sem_wait_waker_in(
    state: &mut SemWaitState,
    task: u64,
    incoming: &mut Option<Waker>,
) -> (SemParkState, Option<Waker>) {
    match sem_wait_index(&state.waits, task) {
        Ok(index) if state.waits[index].result.is_none() => {
            let wait = &mut state.waits[index];
            if wait
                .waker
                .as_ref()
                .is_some_and(|old| old.will_wake(incoming.as_ref().expect("incoming waker")))
            {
                (SemParkState::Pending, None)
            } else {
                (
                    SemParkState::Pending,
                    core::mem::replace(&mut wait.waker, incoming.take()),
                )
            }
        }
        Ok(_) => (SemParkState::Ready, None),
        Err(_) => (SemParkState::NotWaiting, None),
    }
}

pub(crate) fn register_sem_wait_waker_at(
    task: u64,
    ipc_ns: u64,
    id: u64,
    waker: Waker,
) -> SemParkState {
    let mut incoming = Some(waker);
    let (park_state, replaced) = with_sem_wait_state((ipc_ns, id), |state| {
        register_sem_wait_waker_in(state, task, &mut incoming)
    });
    // Waker drops may release the final Arc; never do that under an IRQ-safe
    // semaphore-wait shard lock.
    drop(replaced);
    drop(incoming);
    park_state
}

/// Wake an infinite semaphore wait through its durable queue-local waker.
/// Signal delivery uses this instead of duplicating the same scheduler waker
/// in the generic signal registry.  Cloning under the wait-state lock closes
/// the completion race; the actual wake remains outside the IRQ-safe lock.
pub(crate) fn wake_sem_waiter_for_signal(task: u64, ipc_ns: u64, id: u64) {
    let waker = with_sem_wait_state((ipc_ns, id), |state| {
        sem_wait_index(&state.waits, task)
            .ok()
            .and_then(|index| state.waits[index].waker.as_ref().cloned())
    });
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// Test/cleanup fallback when no live UserTaskCtx supplies the semid shard.
pub(crate) fn register_sem_wait_waker(task: u64, waker: Waker) -> SemParkState {
    let mut incoming = Some(waker);
    let mut answer = (SemParkState::NotWaiting, None);
    for shard in &SEM_WAIT_SHARDS {
        let mut state = shard.0.lock();
        let Some(state) = state.as_mut() else {
            continue;
        };
        if sem_wait_index(&state.waits, task).is_ok() {
            answer = register_sem_wait_waker_in(state, task, &mut incoming);
            break;
        }
    }
    drop(answer.1);
    drop(incoming);
    answer.0
}

fn finish_semtimedop_wait(timed: bool) {
    if let Some(user_task) = crate::user_task::current_user_task() {
        // SAFETY: current_user_task returns the live context for this trap.
        unsafe {
            if timed {
                (*user_task)
                    .blocking_deadline_ns
                    .store(0, Ordering::Release);
            }
            // Both timed and infinite semaphore waits publish a scheduler
            // sleep marker; clear it after either kind completes.
            (*user_task).sleep_deadline_ns.store(0, Ordering::Release);
        }
    }
}

fn semtimedop_expired(timeout: Option<(i64, i64)>) -> bool {
    let Some((sec, nsec)) = timeout else {
        return false;
    };
    if sec == 0 && nsec == 0 {
        return true;
    }
    let Some(user_task) = crate::user_task::current_user_task() else {
        return false;
    };
    // SAFETY: current_user_task returns the live context for this trap.
    let deadline = unsafe { (*user_task).blocking_deadline_ns.load(Ordering::Acquire) };
    deadline != 0 && narf_scheduler::narf_time::monotonic_ns() >= deadline
}

/// Park a semaphore waiter and re-execute the syscall.  A timed operation's
/// absolute deadline is persisted in UserTaskCtx because its API supplies a
/// relative duration that must not restart after every wake/re-execution.
enum SemParkResult {
    Parked,
    Completed(i64),
    Expired,
    Unavailable,
}

fn park_sem_wait(
    ctx: &mut dyn TrapContext,
    object: IpcObjectKey,
    task: u64,
    timeout: Option<(i64, i64)>,
) -> SemParkResult {
    if let (Some(user_task), Some(hook)) = (
        crate::user_task::current_user_task(),
        crate::user_task::yield_hook(),
    ) {
        // SAFETY: current_user_task returns the live context for this trap.
        let user = unsafe { &*user_task };
        let real_deadline = if let Some((sec, nsec)) = timeout {
            let now = narf_scheduler::narf_time::monotonic_ns();
            let persisted = user.blocking_deadline_ns.load(Ordering::Acquire);
            let deadline = if persisted != 0 {
                persisted
            } else {
                let duration = (sec as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(nsec as u64);
                let deadline = now.saturating_add(duration);
                user.blocking_deadline_ns.store(deadline, Ordering::Release);
                deadline
            };
            if now >= deadline {
                return SemParkResult::Expired;
            }
            deadline
        } else {
            u64::MAX
        };

        #[cfg(target_arch = "x86_64")]
        const SYSCALL_INSN_LEN: u64 = 2;
        #[cfg(target_arch = "aarch64")]
        const SYSCALL_INSN_LEN: u64 = 4;
        let resume_rip = ctx.rip();
        ctx.set_rip(resume_rip.wrapping_sub(SYSCALL_INSN_LEN));
        // The scheduler installs a durable waker in the semaphore queue and
        // rechecks terminal status after registration. Infinite waits need no
        // polling deadline; finite waits arm only at their real timeout.
        user.sleep_deadline_ns
            .store(real_deadline, Ordering::Release);
        user.futex_uaddr.store(0, Ordering::Release);
        user.net_io_wait.store(false, Ordering::Release);
        user.sem_wait_pending.store(true, Ordering::Release);
        // SAFETY: the live UserTaskCtx is exclusively being prepared for the
        // scheduler handoff, exactly as the shared I/O park bridge does.
        unsafe {
            ctx.save_user_state(user.state.get() as *mut u8);
            *user.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
            if narf_scheduler::stackful::user_own_stack_enabled() {
                crate::handlers::own_stack_block(ctx);
                // The own-stack switch resumes this original syscall frame.
                // If the queue scanner completed the operation, consume its
                // terminal result here and restore the post-syscall RIP rather
                // than returning to userspace only to take a second trap.
                if let Some(result) = take_sem_wait_result(task, object.0, object.1) {
                    ctx.set_rip(resume_rip);
                    return SemParkResult::Completed(result);
                }
                return SemParkResult::Parked;
            }
            hook(user_task);
        }
    }
    SemParkResult::Unavailable
}

fn set_sem_wait_return(ctx: &mut dyn TrapContext, timed: bool, result: i64) {
    if let Some(user_task) = crate::user_task::current_user_task() {
        // SAFETY: current_user_task returns this live trap's context.
        unsafe {
            (*user_task)
                .sem_wait_pending
                .store(false, Ordering::Release);
        }
    }
    finish_semtimedop_wait(timed);
    ctx.set_return(if result == 0 {
        SyscallReturn::ok(0)
    } else {
        err(result)
    });
}

/// Park a System V message sender/receiver on its durable wait record and
/// re-execute the syscall after a targeted queue transition. Unlike the legacy
/// generic I/O bridge this has no 1 ms polling deadline: registration rechecks
/// `ready`/`errno` under the same lock that publishes queue mutations.
fn park_msg_wait(ctx: &mut dyn TrapContext) -> bool {
    if let (Some(user_task), Some(hook)) = (
        crate::user_task::current_user_task(),
        crate::user_task::yield_hook(),
    ) {
        #[cfg(target_arch = "x86_64")]
        const SYSCALL_INSN_LEN: u64 = 2;
        #[cfg(target_arch = "aarch64")]
        const SYSCALL_INSN_LEN: u64 = 4;
        ctx.set_rip(ctx.rip().wrapping_sub(SYSCALL_INSN_LEN));
        // SAFETY: current_user_task returns the live context for this trap.
        let user = unsafe { &*user_task };
        user.sleep_deadline_ns.store(u64::MAX, Ordering::Release);
        user.futex_uaddr.store(0, Ordering::Release);
        user.net_io_wait.store(false, Ordering::Release);
        user.sem_wait_pending.store(false, Ordering::Release);
        user.msg_wait_pending.store(true, Ordering::Release);
        // SAFETY: the live UserTaskCtx is exclusively prepared for the same
        // scheduler handoff used by semaphore waits and generic I/O waits.
        unsafe {
            ctx.save_user_state(user.state.get() as *mut u8);
            *user.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
            if narf_scheduler::stackful::user_own_stack_enabled() {
                crate::handlers::own_stack_block(ctx);
                return true;
            }
            hook(user_task);
        }
    }
    false
}

/// `semget(key, nsems, semflg)`.
pub fn sys_semget(ctx: &mut dyn TrapContext) {
    ensure_sem_undo_observer();
    let a = *ctx.args();
    let key = a.arg0 as u32;
    let nsems_raw = a.arg1 as i32;
    let limits = current_limits();
    if nsems_raw < 0 || nsems_raw as usize > limits.semmsl {
        ctx.set_return(err(EINVAL));
        return;
    }
    let nsems = nsems_raw as usize;
    let flg = a.arg2;
    let ipc_ns = current_ipc_namespace_id();
    let (_, uid, gid, groups) = current_identity();
    let id = loop {
        if key as u64 != IPC_PRIVATE {
            let existing = with_sem_state(|state| {
                state.key_ids.get(&(ipc_ns, key)).map(|&id| {
                    let set = state
                        .sets
                        .get(&(ipc_ns, id))
                        .expect("indexed SysV semaphore set missing");
                    (id, Arc::clone(set))
                })
            });
            if let Some((id, set_ref)) = existing {
                let set = set_ref.lock();
                if set.removed {
                    continue;
                }
                if flg & IPC_CREAT != 0 && flg & IPC_EXCL != 0 {
                    break Err(EEXIST);
                }
                if nsems > set.sems.len() {
                    break Err(EINVAL);
                }
                let requested_bits = (flg as u32) & IPC_PERM_MASK;
                let requested =
                    ((requested_bits >> 6) | (requested_bits >> 3) | requested_bits) & 0o7;
                if requested != 0
                    && !ipc_allowed(
                        uid, gid, &groups, set.uid, set.gid, set.cuid, set.cgid, set.mode,
                        requested,
                    )
                {
                    break Err(EACCES);
                }
                break Ok(id);
            }
            if flg & IPC_CREAT == 0 {
                break Err(ENOENT);
            }
        }
        if nsems == 0 {
            break Err(EINVAL);
        }
        if !charge_first(sem_set_bytes(nsems)) {
            break Err(ENOMEM);
        }
        let created = with_sem_state(|state| {
            // Another creator may have published this key while we inspected
            // the old object. Retry so its permissions and size are checked.
            if key as u64 != IPC_PRIVATE && state.key_ids.contains_key(&(ipc_ns, key)) {
                return Ok(None);
            }
            let usage = state.usage.get(&ipc_ns).copied().unwrap_or_default();
            if usage.sem_count.saturating_add(nsems) > limits.semmns || usage.set_count >= semmni()
            {
                return Err(ENOSPC);
            }
            let mut sems = Vec::new();
            let mut pids = Vec::new();
            let mut ncnt = Vec::new();
            let mut zcnt = Vec::new();
            if sems.try_reserve_exact(nsems).is_err()
                || pids.try_reserve_exact(nsems).is_err()
                || ncnt.try_reserve_exact(nsems).is_err()
                || zcnt.try_reserve_exact(nsems).is_err()
            {
                return Err(ENOMEM);
            }
            sems.resize(nsems, 0);
            pids.resize(nsems, 0);
            ncnt.resize(nsems, 0);
            zcnt.resize(nsems, 0);
            let set = Arc::try_new(IrqSafeSpinLock::new(SemSet {
                removed: false,
                key,
                sems,
                pids,
                uid,
                gid,
                cuid: uid,
                cgid: gid,
                mode: (flg as u32) & IPC_PERM_MASK,
                otime: 0,
                ctime: now_seconds(),
                pending_head: None,
                pending_tail: None,
                pending_count: 0,
                complex_count: 0,
                ncnt,
                zcnt,
                undos: Vec::new(),
                _memory: KernelCharge::current_anyway(sem_set_bytes(nsems)),
            }))
            .map_err(|_| ENOMEM)?;
            let id = state.ids.entry(ipc_ns).or_default().allocate(semmni())?;
            state.sets.insert((ipc_ns, id), set);
            if key as u64 != IPC_PRIVATE {
                assert!(
                    state.key_ids.insert((ipc_ns, key), id).is_none(),
                    "duplicate SysV semaphore key index"
                );
            }
            let usage = state.usage.entry(ipc_ns).or_default();
            usage.set_count += 1;
            usage.sem_count += nsems;
            Ok(Some(id))
        });
        match created {
            Ok(Some(id)) => break Ok(id),
            Ok(None) => continue,
            Err(errno) => break Err(errno),
        }
    };
    match id {
        Ok(id) => ctx.set_return(SyscallReturn::ok(id)),
        Err(e) => ctx.set_return(err(e)),
    }
}

/// `semop(semid, sops, nsops)` — all-or-nothing.
pub fn sys_semop(ctx: &mut dyn TrapContext) {
    semop_common(ctx, false);
}

/// `semtimedop(semid, sops, nsops, timeout)`.
pub fn sys_semtimedop(ctx: &mut dyn TrapContext) {
    semop_common(ctx, true);
}

fn semop_common(ctx: &mut dyn TrapContext, timed: bool) {
    ensure_sem_undo_observer();
    let a = *ctx.args();
    let semid_raw = a.arg0 as i32;
    let semid = semid_raw as u32 as u64;
    let sops_ptr = a.arg1;
    let task = crate::handlers::current_task_id();
    let ipc_ns = current_ipc_namespace_id();
    let object = (ipc_ns, semid);
    let user_task = crate::user_task::current_user_task();
    let may_have_wait = user_task.is_none_or(|user_task| {
        // SAFETY: current_user_task returns this live trap's context. The bit
        // is cleared only after the retained record itself has been removed.
        unsafe { (*user_task).sem_wait_record.load(Ordering::Acquire) }
    });
    if may_have_wait {
        if let Some(result) = take_sem_wait_result(task, ipc_ns, semid) {
            if let Some(user_task) = user_task {
                // SAFETY: current_user_task returns this live trap's context.
                unsafe {
                    (*user_task)
                        .sem_wait_pending
                        .store(false, Ordering::Release);
                }
            }
            finish_semtimedop_wait(timed);
            ctx.set_return(if result == 0 {
                SyscallReturn::ok(0)
            } else {
                err(result)
            });
            return;
        }
    }
    let staged = if may_have_wait {
        staged_sem_wait_snapshot(task, ipc_ns, semid)
    } else {
        None
    };
    // A thread waits in one semaphore call at a time. If it left one for this
    // call without running it again (its tracer moved it), that wait is over.
    if may_have_wait && staged.is_none() {
        if let Some(left) = current_sem_wait_object(task) {
            drop(unlink_sem_wait(left, task));
            finish_semtimedop_wait(true);
        }
    }
    if let Some((_, _, _, Some(observed))) = staged {
        let result = take_sem_wait_result(task, ipc_ns, semid).unwrap_or(observed);
        set_sem_wait_return(ctx, timed, result);
        return;
    }
    let nsops = staged.map_or(a.arg2 as u32 as usize, |(nsops, _, _, _)| nsops);

    // ksys_semtimedop imports the timeout before do_semtimedop performs any
    // nsops or sops validation.  Preserve that externally visible ordering.
    let timeout = if let Some((_, timeout, _, _)) = staged {
        timeout
    } else if timed && a.arg3 != 0 {
        // The i386 `ipc(SEMTIMEDOP)` passes an `old_timespec32`
        // (`compat_ksys_semtimedop`); every other caller a `__kernel_timespec`.
        let time32 = ctx.ia32_abi().time32;
        let len = if time32 { 8 } else { 16 };
        let mut raw = [0u8; 16];
        // SAFETY: copy_from_user validates the complete timespec.
        if unsafe { crate::handlers::copy_from_user(&mut raw[..len], a.arg3) }.is_err() {
            finish_semtimedop_wait(timed);
            unlink_sem_wait_if_present(object, task, may_have_wait);
            ctx.set_return(err(EFAULT));
            return;
        }
        if time32 {
            Some((
                i64::from(i32::from_ne_bytes(raw[..4].try_into().unwrap())),
                i64::from(i32::from_ne_bytes(raw[4..8].try_into().unwrap())),
            ))
        } else {
            Some((
                i64::from_ne_bytes(raw[..8].try_into().unwrap()),
                i64::from_ne_bytes(raw[8..].try_into().unwrap()),
            ))
        }
    } else {
        None
    };

    // `semop`'s E2BIG boundary is the namespace's live `semopm`. The import
    // below keeps SEMOPM_FAST entries on the stack and heap-allocates beyond
    // that, so a raised limit needs no fixed buffer to grow.
    if nsops > current_limits().semopm {
        finish_semtimedop_wait(timed);
        unlink_sem_wait_if_present(object, task, may_have_wait);
        ctx.set_return(err(E2BIG));
        return;
    }
    if nsops == 0 {
        finish_semtimedop_wait(timed);
        unlink_sem_wait_if_present(object, task, may_have_wait);
        ctx.set_return(err(EINVAL));
        return;
    }
    // struct sembuf { unsigned short sem_num; short sem_op; short sem_flg; } — 6 B.
    // Linux keeps SEMOPM_FAST entries on-stack and allocates only for a larger
    // import. The stress-ng P/V path uses one entry, so avoid zeroing the old
    // SEMOPM-sized 3 KiB array on every syscall while retaining Linux's ENOMEM
    // before EFAULT ordering for large vectors.
    let nbytes = nsops * 6;
    let mut fast_buf = [0u8; SEMOPM_FAST * 6];
    let mut slow_buf = Vec::new();
    let buf = if nbytes <= fast_buf.len() {
        &mut fast_buf[..nbytes]
    } else {
        if slow_buf.try_reserve_exact(nbytes).is_err() {
            finish_semtimedop_wait(timed);
            unlink_sem_wait_if_present(object, task, may_have_wait);
            ctx.set_return(err(ENOMEM));
            return;
        }
        slow_buf.resize(nbytes, 0);
        slow_buf.as_mut_slice()
    };
    if staged.is_some() {
        assert!(
            copy_staged_sem_wait_ops(task, ipc_ns, semid, buf),
            "retained SysV semaphore operation disappeared"
        );
    } else {
        // SAFETY: this is the first execution; copy_from_user range-validates
        // and snapshots the complete operation array before any possible park.
        if unsafe { crate::handlers::copy_from_user(buf, sops_ptr) }.is_err() {
            finish_semtimedop_wait(timed);
            unlink_sem_wait_if_present(object, task, may_have_wait);
            ctx.set_return(err(EFAULT));
            return;
        }
    }
    // do_semtimedop imports the entire array before __do_semtimedop validates
    // the signed id.  The id check then precedes timespec field validation.
    if semid_raw < 0 {
        finish_semtimedop_wait(timed);
        unlink_sem_wait_if_present(object, task, may_have_wait);
        ctx.set_return(err(EINVAL));
        return;
    }
    // Linux validates the imported timeout in __do_semtimedop before looking
    // up the semaphore set.
    if let Some((sec, nsec)) = timeout {
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            finish_semtimedop_wait(timed);
            unlink_sem_wait_if_present(object, task, may_have_wait);
            ctx.set_return(err(EINVAL));
            return;
        }
    }
    // A linked waiter is completed only by the queue scanner. A timeout or
    // signal can win only while its cached status is still pending.
    if staged.is_some_and(|(_, _, linked, _)| linked) {
        let reason = if semtimedop_expired(timeout) {
            Some(EAGAIN)
        } else if crate::handlers::has_interrupting_signal(task) {
            Some(EINTR)
        } else {
            None
        };
        if let Some(errno) = reason {
            let winner = finish_pending_sem_wait(object, task, errno);
            let result = take_sem_wait_result(task, ipc_ns, semid).unwrap_or(winner);
            set_sem_wait_return(ctx, timed, result);
        } else {
            match park_sem_wait(ctx, object, task, timeout) {
                SemParkResult::Completed(result) => set_sem_wait_return(ctx, timed, result),
                SemParkResult::Expired => {
                    let winner = finish_pending_sem_wait(object, task, EAGAIN);
                    let result = take_sem_wait_result(task, ipc_ns, semid).unwrap_or(winner);
                    set_sem_wait_return(ctx, timed, result);
                }
                SemParkResult::Parked | SemParkResult::Unavailable => {}
            }
        }
        return;
    }

    let (pid, caller_uid, caller_gid, caller_groups) = current_identity();
    let has_undo = (0..nsops).any(|i| parse_sem_op(buf, i).2 & SEM_UNDO != 0);
    let undo_owner = has_undo.then(|| sem_undo_owner(pid));
    let mut first_wake = None;
    let mut more_wakes = false;
    enum SemopStart {
        Complete(Result<(), SemOpFailure>),
        Queued,
    }
    let start = with_cached_sem_set(object, |set_ref| {
        {
            let mut set = set_ref.lock();
            if set.removed {
                SemopStart::Complete(Err((EIDRM, true, None)))
            } else {
                // Linux find_alloc_undo() creates one dense per-set adjustment array
                // before EFBIG and permission validation.  Do the same, including for
                // a zero operation carrying SEM_UNDO, so ENOMEM has Linux precedence.
                let undo_index = undo_owner
                    .map(|owner| ensure_sem_undo_set(&mut set, owner))
                    .transpose();
                let result = match undo_index {
                    Err(errno) => Err((errno, true, None)),
                    Ok(undo_index) => perform_semop_locked(
                        &mut set,
                        object,
                        buf,
                        nsops,
                        pid,
                        undo_index,
                        caller_uid,
                        caller_gid,
                        &caller_groups,
                        &mut first_wake,
                        &mut more_wakes,
                    ),
                };
                match result {
                    Err((EAGAIN, false, blocking)) => match SemOps::try_copy_from(buf) {
                        Err(()) => SemopStart::Complete(Err((ENOMEM, true, None))),
                        Ok(retained) => match queue_new_sem_wait_locked(
                            &mut set, set_ref, object, task, retained, nsops, timeout, blocking,
                            pid, undo_owner,
                        ) {
                            Ok(()) => SemopStart::Queued,
                            Err(errno) => SemopStart::Complete(Err((errno, true, None))),
                        },
                    },
                    result => SemopStart::Complete(result),
                }
            }
        }
    })
    .unwrap_or(SemopStart::Complete(Err((EINVAL, true, None))));
    let result = match start {
        SemopStart::Complete(result) => result,
        SemopStart::Queued => {
            let reason = if semtimedop_expired(timeout) {
                Some(EAGAIN)
            } else if crate::handlers::has_interrupting_signal(task) {
                Some(EINTR)
            } else {
                None
            };
            if let Some(errno) = reason {
                let winner = finish_pending_sem_wait(object, task, errno);
                let result = take_sem_wait_result(task, ipc_ns, semid).unwrap_or(winner);
                set_sem_wait_return(ctx, timed, result);
            } else {
                match park_sem_wait(ctx, object, task, timeout) {
                    SemParkResult::Completed(result) => set_sem_wait_return(ctx, timed, result),
                    SemParkResult::Expired => {
                        let winner = finish_pending_sem_wait(object, task, EAGAIN);
                        let result = take_sem_wait_result(task, ipc_ns, semid).unwrap_or(winner);
                        set_sem_wait_return(ctx, timed, result);
                    }
                    SemParkResult::Parked | SemParkResult::Unavailable => {}
                }
            }
            return;
        }
    };
    if let Some(wake) = first_wake {
        dispatch_sem_wake(wake);
    }
    if more_wakes {
        drain_sem_wakes(object);
    }
    match result {
        Ok(()) => {
            unlink_sem_wait_if_present(object, task, may_have_wait);
            if may_have_wait {
                finish_semtimedop_wait(timed);
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        Err((e, true, _)) => {
            unlink_sem_wait_if_present(object, task, may_have_wait);
            finish_semtimedop_wait(timed);
            ctx.set_return(err(e));
        }
        Err((e, _, _)) => {
            unlink_sem_wait_if_present(object, task, may_have_wait);
            finish_semtimedop_wait(timed);
            ctx.set_return(err(e));
        }
    }
}

/// `semctl(semid, semnum, cmd, arg)`.
pub fn sys_semctl(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let semid_raw = a.arg0 as i32;
    let semnum_raw = a.arg1 as i32;
    let cmd_raw = a.arg2 as i32;
    if semid_raw < 0 || cmd_raw < 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    let semid = semid_raw as u64;
    let ipc_ns = current_ipc_namespace_id();
    let object = (ipc_ns, semid);
    let semnum = semnum_raw as usize;
    let cmd = cmd_raw as u64;
    let arg = a.arg3;
    let (_, caller_uid, caller_gid, caller_groups) = current_identity();
    match cmd {
        IPC_INFO | SEM_INFO => {
            let (usage, max_index) = with_sem_state(|state| {
                let usage = state.usage.get(&ipc_ns).copied().unwrap_or_default();
                let max_index = state.ids.get(&ipc_ns).map_or(0, IpcIdTable::max_index);
                (usage, max_index)
            });
            let clamp_i32 = |value: usize| i32::try_from(value).unwrap_or(i32::MAX);
            let mut out = [0u8; SEMINFO_SIZE];
            let l = current_limits();
            put_i32(&mut out, 0, l.semmns as i32); // semmap (legacy)
            put_i32(&mut out, 4, semmni() as i32);
            put_i32(&mut out, 8, l.semmns as i32);
            put_i32(&mut out, 12, l.semmns as i32); // semmnu (legacy)
            put_i32(&mut out, 16, l.semmsl as i32);
            put_i32(&mut out, 20, l.semopm as i32);
            put_i32(&mut out, 24, SEMUME);
            if cmd == SEM_INFO {
                put_i32(&mut out, 28, clamp_i32(usage.set_count));
                put_i32(&mut out, 36, clamp_i32(usage.sem_count));
            } else {
                put_i32(&mut out, 28, SEMUSZ);
                put_i32(&mut out, 36, SEMVMX);
            }
            put_i32(&mut out, 32, SEMVMX);
            // SAFETY: Linux takes the namespace snapshot before validating
            // the output range; copy_to_user performs that final validation.
            if unsafe { crate::handlers::copy_to_user(arg, &out) }.is_err() {
                ctx.set_return(err(EFAULT));
            } else {
                ctx.set_return(SyscallReturn::ok(max_index));
            }
        }
        IPC_RMID => {
            let removed = match lookup_sem_set(object) {
                None => Err(EINVAL),
                Some(set_ref) => {
                    let mut set = set_ref.lock();
                    if set.removed {
                        Err(EIDRM)
                    } else if !ipc_owner(caller_uid, set.uid, set.cuid) {
                        Err(EPERM)
                    } else {
                        let removed = with_sem_state(|state| {
                            let Some(current) = state.sets.get(&object) else {
                                return Err(EIDRM);
                            };
                            if !Arc::ptr_eq(current, &set_ref) {
                                return Err(EIDRM);
                            }
                            state.sets.remove(&object);
                            if set.key as u64 != IPC_PRIVATE {
                                assert_eq!(
                                    state.key_ids.remove(&(ipc_ns, set.key)),
                                    Some(semid),
                                    "SysV semaphore key index diverged"
                                );
                            }
                            let remove_usage = {
                                let usage = state
                                    .usage
                                    .get_mut(&ipc_ns)
                                    .expect("SysV semaphore usage missing");
                                usage.set_count = usage
                                    .set_count
                                    .checked_sub(1)
                                    .expect("SysV semaphore set count underflow");
                                usage.sem_count = usage
                                    .sem_count
                                    .checked_sub(set.sems.len())
                                    .expect("SysV semaphore member count underflow");
                                usage.set_count == 0
                            };
                            if remove_usage {
                                state.usage.remove(&ipc_ns);
                            }
                            Ok(())
                        });
                        if removed.is_ok() {
                            with_sem_wait_state(object, |state| {
                                complete_sem_set_waits(&mut set, state, object, EIDRM)
                            });
                            set.removed = true;
                            set.ncnt.fill(0);
                            set.zcnt.fill(0);
                            set.undos.clear();
                        }
                        removed
                    }
                }
            };
            match removed {
                Ok(()) => {
                    // The set is marked removed and unlocked. Its id goes back
                    // only once no CPU's slot answers for it any more.
                    invalidate_sem_lookup_cache(object);
                    with_sem_state(|state| {
                        state
                            .ids
                            .get_mut(&ipc_ns)
                            .expect("SysV semaphore id table missing")
                            .release(semid);
                    });
                    drain_sem_wakes(object);
                    ctx.set_return(SyscallReturn::ok(0));
                }
                Err(e) => ctx.set_return(err(e)),
            }
        }
        IPC_STAT | SEM_STAT | SEM_STAT_ANY => {
            let resolved = with_sem_state(|state| {
                let returned_id = if cmd == IPC_STAT {
                    semid
                } else {
                    state
                        .ids
                        .get(&ipc_ns)
                        .and_then(|ids| ids.full_id_at(semid))?
                };
                state
                    .sets
                    .get(&(ipc_ns, returned_id))
                    .map(|set| (returned_id, Arc::clone(set)))
            });
            let snapshot = resolved.ok_or(EINVAL).and_then(|(returned_id, set_ref)| {
                let set = set_ref.lock();
                if set.removed {
                    return Err(EIDRM);
                }
                if cmd != SEM_STAT_ANY
                    && !ipc_allowed(
                        caller_uid,
                        caller_gid,
                        &caller_groups,
                        set.uid,
                        set.gid,
                        set.cuid,
                        set.cgid,
                        set.mode,
                        0o4,
                    )
                {
                    return Err(EACCES);
                }
                Ok((returned_id, sem_stat_snapshot(&set)))
            });
            let (returned_id, snapshot) = match snapshot {
                Ok(snapshot) => snapshot,
                Err(e) => {
                    ctx.set_return(err(e));
                    return;
                }
            };
            let out = encode_sem_stat(snapshot);
            // The complete architecture-specific semid64_ds (an i386 caller's
            // compat_semid64_ds) after the object snapshot is taken.
            if ipc_ds_to_user(ctx, arg, &out, IpcDs::Sem).is_err() {
                ctx.set_return(err(EFAULT));
            } else {
                ctx.set_return(SyscallReturn::ok(if cmd == IPC_STAT {
                    0
                } else {
                    returned_id
                }));
            }
        }
        IPC_SET => {
            // The full semid64_ds (an i386 caller's compat_semid64_ds). Linux
            // imports it before lookup; ignored/padding fields remain required.
            let input = match ipc_ds_from_user(ctx, arg, SEMID64_SIZE, IpcDs::Sem) {
                Ok(input) => input,
                Err(_) => {
                    ctx.set_return(err(EFAULT));
                    return;
                }
            };
            let new_uid = get_u32(&input, 4);
            let new_gid = get_u32(&input, 8);
            let new_mode = get_u32(&input, 20) & IPC_PERM_MASK;
            let authorized = with_sem_set(object, |set| {
                if !ipc_owner(caller_uid, set.uid, set.cuid) {
                    return Err(EPERM);
                }
                Ok(())
            });
            if let Err(e) = authorized {
                ctx.set_return(err(e));
                return;
            }
            let (new_uid, new_gid) = match ipc_ids_from_user(new_uid, new_gid) {
                Ok(ids) => ids,
                Err(e) => {
                    ctx.set_return(err(e));
                    return;
                }
            };
            let result = with_sem_set(object, |set| {
                if !ipc_owner(caller_uid, set.uid, set.cuid) {
                    return Err(EPERM);
                }
                set.uid = new_uid;
                set.gid = new_gid;
                set.mode = new_mode;
                set.ctime = now_seconds();
                Ok(())
            });
            ctx.set_return(match result {
                Ok(()) => SyscallReturn::ok(0),
                Err(e) => err(e),
            });
        }
        SETVAL => {
            // Linux validates the immediate SETVAL value before set lookup,
            // sem_num bounds, or permissions.
            let value = arg as i32;
            if !(0..=SEMVMX).contains(&value) {
                ctx.set_return(err(ERANGE));
                return;
            }
            let pid = current_identity().0;
            let r = with_sem_set(object, |set| {
                if semnum_raw < 0 || semnum >= set.sems.len() {
                    return Err(EINVAL);
                }
                if !ipc_allowed(
                    caller_uid,
                    caller_gid,
                    &caller_groups,
                    set.uid,
                    set.gid,
                    set.cuid,
                    set.cgid,
                    set.mode,
                    0o2,
                ) {
                    return Err(EACCES);
                }
                set.sems[semnum] = value;
                set.pids[semnum] = pid;
                set.ctime = now_seconds();
                for undo in &mut set.undos {
                    undo.adjustments[semnum] = 0;
                }
                if set.pending_head.is_some()
                    && with_sem_wait_state(object, |state| scan_sem_waiters(set, state))
                {
                    // SETVAL changes sem_ctime. sem_otime changes only if the
                    // new value lets a queued operation complete.
                    set.otime = now_seconds();
                }
                Ok(())
            });
            ctx.set_return(match r {
                Ok(()) => {
                    drain_sem_wakes(object);
                    SyscallReturn::ok(0)
                }
                Err(e) => err(e),
            });
        }
        GETVAL | GETPID | GETNCNT | GETZCNT => {
            let r = with_sem_set(object, |set| {
                // semctl_main performs read permission before validating the
                // semaphore number for all four per-semaphore read commands.
                if !ipc_allowed(
                    caller_uid,
                    caller_gid,
                    &caller_groups,
                    set.uid,
                    set.gid,
                    set.cuid,
                    set.cgid,
                    set.mode,
                    0o4,
                ) {
                    return Err(EACCES);
                }
                if semnum_raw < 0 || semnum >= set.sems.len() {
                    return Err(EINVAL);
                }
                let value = match cmd {
                    GETVAL => set.sems[semnum] as u64,
                    GETPID => {
                        let outer = set.pids[semnum];
                        if outer == 0 {
                            0
                        } else {
                            crate::handlers::report_pid_to(
                                crate::handlers::current_task_id(),
                                outer,
                            )
                        }
                    }
                    GETNCNT => set.ncnt[semnum] as u64,
                    GETZCNT => set.zcnt[semnum] as u64,
                    _ => unreachable!(),
                };
                Ok(value)
            });
            ctx.set_return(match r {
                Ok(v) => SyscallReturn::ok(v),
                Err(e) => err(e),
            });
        }
        SETALL => {
            let set_ref = match lookup_sem_set(object) {
                Some(set_ref) => set_ref,
                None => {
                    ctx.set_return(err(EINVAL));
                    return;
                }
            };
            let set_size = {
                let set = set_ref.lock();
                if set.removed {
                    Err(EIDRM)
                } else if !ipc_allowed(
                    caller_uid,
                    caller_gid,
                    &caller_groups,
                    set.uid,
                    set.gid,
                    set.cuid,
                    set.cgid,
                    set.mode,
                    0o2,
                ) {
                    Err(EACCES)
                } else {
                    Ok(set.sems.len())
                }
            };
            let n = match set_size {
                Ok(n) => n,
                Err(e) => {
                    ctx.set_return(err(e));
                    return;
                }
            };
            // SAFETY: copy_from_user_vec validates and imports the complete
            // ushort array after set lookup/permission, matching semctl_main.
            let bytes = match unsafe { crate::handlers::copy_from_user_vec(arg, n * 2) } {
                Ok(bytes) => bytes,
                Err(_) => {
                    ctx.set_return(err(EFAULT));
                    return;
                }
            };
            let mut values = Vec::with_capacity(n);
            for i in 0..n {
                let value = u16::from_ne_bytes(bytes[i * 2..i * 2 + 2].try_into().unwrap());
                if i32::from(value) > SEMVMX {
                    ctx.set_return(err(ERANGE));
                    return;
                }
                values.push(i32::from(value));
            }
            let pid = current_identity().0;
            let r = {
                let mut set = set_ref.lock();
                if set.removed || set.sems.len() != values.len() {
                    Err(EIDRM)
                } else {
                    set.sems.copy_from_slice(&values);
                    set.pids.fill(pid);
                    set.ctime = now_seconds();
                    for undo in &mut set.undos {
                        undo.adjustments.fill(0);
                    }
                    if set.pending_head.is_some()
                        && with_sem_wait_state(object, |state| scan_sem_waiters(&mut set, state))
                    {
                        // As in Linux do_smart_update(..., otime=0), SETALL
                        // advances sem_otime only for a completed waiter.
                        set.otime = now_seconds();
                    }
                    Ok(())
                }
            };
            ctx.set_return(match r {
                Ok(()) => {
                    drain_sem_wakes(object);
                    SyscallReturn::ok(0)
                }
                Err(e) => err(e),
            });
        }
        GETALL => {
            let r = with_sem_set(object, |set| {
                if !ipc_allowed(
                    caller_uid,
                    caller_gid,
                    &caller_groups,
                    set.uid,
                    set.gid,
                    set.cuid,
                    set.cgid,
                    set.mode,
                    0o4,
                ) {
                    return Err(EACCES);
                }
                let mut out = Vec::with_capacity(set.sems.len() * 2);
                for &v in &set.sems {
                    out.extend_from_slice(&(v as u16).to_le_bytes());
                }
                Ok(out)
            });
            match r {
                Ok(out) => {
                    // SAFETY: `arg` is the user GETALL buffer; copy_to_user validates it.
                    if unsafe { crate::handlers::copy_to_user(arg, &out) }.is_err() {
                        ctx.set_return(err(EFAULT));
                    } else {
                        ctx.set_return(SyscallReturn::ok(0));
                    }
                }
                Err(e) => ctx.set_return(err(e)),
            }
        }
        _ => ctx.set_return(err(EINVAL)),
    }
}

// ════════════════════════════════════════════════════════════════════
// Message queues
// ════════════════════════════════════════════════════════════════════

struct MsgQueue {
    removed: bool,
    key: u32,
    msgs: TcbQueue<QueuedMessage>,
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    mode: u32,
    stime: i64,
    rtime: i64,
    ctime: i64,
    current_bytes: usize,
    max_bytes: usize,
    /// Outer PID retained for translation into each observer's PID namespace.
    last_send_pid: u64,
    /// Outer PID retained for translation into each observer's PID namespace.
    last_recv_pid: u64,
    /// Blocked operations belong to the queue whose condition they observe.
    /// Keeping them under the same per-queue lock closes check-to-park and
    /// IPC_RMID races without serializing unrelated queues.
    send_wait_head: Option<MsgWaitId>,
    send_wait_tail: Option<MsgWaitId>,
    recv_wait_head: Option<MsgWaitId>,
    recv_wait_tail: Option<MsgWaitId>,
    wake_head: Option<MsgWaitId>,
    wake_tail: Option<MsgWaitId>,
    counters: Arc<MsgNamespaceCounters>,
    /// `newque`: the memory cgroup of the task that made it.
    _memory: KernelCharge,
}

type MsgQueueRef = Arc<IrqSafeSpinLock<MsgQueue>>;

struct QueuedMessage {
    mtype: i64,
    payload: Vec<u8>,
    /// `alloc_msg`: the memory cgroup of the task that sent it.
    _memory: KernelCharge,
}

/// What a memory cgroup is charged for a message with `len` bytes.
fn message_bytes(len: usize) -> u64 {
    (size_of::<QueuedMessage>() + len) as u64
}

#[repr(align(64))]
struct MsgCounterCell {
    message_count: AtomicIsize,
    byte_count: AtomicIsize,
}

struct MsgNamespaceCounters {
    /// One cell per possible CPU id, on the heap: a cache line each, 64 KiB
    /// at `MAX_CPUS` = 1024, too large to build on a kernel stack.
    cells: Box<[MsgCounterCell]>,
}

impl MsgNamespaceCounters {
    /// `None` when memory ran out.
    fn try_new() -> Option<Self> {
        let mut cells = Vec::new();
        cells.try_reserve_exact(narf_lib::percpu::MAX_CPUS).ok()?;
        cells.resize_with(narf_lib::percpu::MAX_CPUS, || MsgCounterCell {
            message_count: AtomicIsize::new(0),
            byte_count: AtomicIsize::new(0),
        });
        Some(Self {
            cells: cells.into_boxed_slice(),
        })
    }

    fn add_message(&self, bytes: usize) {
        let cpu = narf_lib::percpu::current_cpu();
        self.cells[cpu]
            .message_count
            .fetch_add(1, Ordering::Relaxed);
        self.cells[cpu]
            .byte_count
            .fetch_add(bytes as isize, Ordering::Relaxed);
    }

    fn remove_messages(&self, messages: usize, bytes: usize) {
        let cpu = narf_lib::percpu::current_cpu();
        self.cells[cpu]
            .message_count
            .fetch_sub(messages as isize, Ordering::Relaxed);
        self.cells[cpu]
            .byte_count
            .fetch_sub(bytes as isize, Ordering::Relaxed);
    }

    fn snapshot(&self) -> (usize, usize) {
        (
            self.cells
                .iter()
                .map(|cell| cell.message_count.load(Ordering::Relaxed))
                .sum::<isize>()
                .max(0) as usize,
            self.cells
                .iter()
                .map(|cell| cell.byte_count.load(Ordering::Relaxed))
                .sum::<isize>()
                .max(0) as usize,
        )
    }
}

struct MsgUsage {
    queue_count: usize,
    counters: Arc<MsgNamespaceCounters>,
}

#[derive(Default)]
struct MsgState {
    queues: BTreeMap<IpcObjectKey, MsgQueueRef>,
    ids: BTreeMap<u64, IpcIdTable>,
    /// Per-namespace key lookup; IPC_PRIVATE queues are intentionally absent.
    key_ids: BTreeMap<IpcLookupKey, u64>,
    /// Exact per-namespace limit/MSG_INFO counters.
    usage: BTreeMap<u64, MsgUsage>,
}

static MSG_STATE: IrqSafeSpinLock<Option<MsgState>> = IrqSafeSpinLock::new(None);
const MSG_QUEUE_SHARDS: usize = 32;

#[repr(align(64))]
struct MsgQueueMapShard {
    queues: IrqSafeSpinLock<Option<BTreeMap<IpcObjectKey, MsgQueueRef>>>,
}

impl MsgQueueMapShard {
    const fn new() -> Self {
        Self {
            queues: IrqSafeSpinLock::new(None),
        }
    }
}

/// Queue-only lookup index for the `msgsnd`/`msgrcv` hot path.
///
/// `MSG_STATE` remains the canonical transaction for allocation, key lookup,
/// limits, and removal. Keeping point lookups in object-id shards means
/// traffic on independent queues does not serialize on that cold metadata.
static MSG_QUEUE_INDEX: [MsgQueueMapShard; MSG_QUEUE_SHARDS] =
    [const { MsgQueueMapShard::new() }; MSG_QUEUE_SHARDS];

#[inline]
fn msg_queue_shard(object: IpcObjectKey) -> usize {
    (object.0.wrapping_mul(0x9E37_79B9) as usize ^ object.1 as usize) & (MSG_QUEUE_SHARDS - 1)
}

fn index_msg_queue(object: IpcObjectKey, queue: &MsgQueueRef) {
    let old = MSG_QUEUE_INDEX[msg_queue_shard(object)]
        .queues
        .lock()
        .get_or_insert_with(BTreeMap::new)
        .insert(object, Arc::clone(queue));
    assert!(old.is_none(), "duplicate SysV message queue index");
}

fn unindex_msg_queue(object: IpcObjectKey, queue: &MsgQueueRef) {
    let removed = MSG_QUEUE_INDEX[msg_queue_shard(object)]
        .queues
        .lock()
        .as_mut()
        .and_then(|queues| queues.remove(&object));
    assert!(
        removed
            .as_ref()
            .is_some_and(|removed| Arc::ptr_eq(removed, queue)),
        "SysV message queue hot index diverged"
    );
}
/// Task-to-queue index for the scheduler's waker registration path. Only
/// blocked operations touch this lock; successful queue traffic does not.
const MSG_MAX_BYTES: usize = 8192;
const MSG_DEFAULT_QUEUE_BYTES: usize = 16384;
const MSG_MAX_QUEUES: usize = 32_000;
const MSG_POOL_KIB: i32 = (MSG_MAX_QUEUES * MSG_DEFAULT_QUEUE_BYTES / 1024) as i32;
const MSG_MAP: i32 = MSG_DEFAULT_QUEUE_BYTES as i32;
const MSG_TQL: i32 = MSG_DEFAULT_QUEUE_BYTES as i32;
const MSG_SEGMENT_BYTES: i32 = 16;
const MSG_SEGMENTS: u16 = u16::MAX;
const MSG_NOERROR: i64 = 0o10000;
const MSG_EXCEPT: i64 = 0o20000;
const MSG_COPY: i64 = 0o40000;

#[cfg(feature = "kernel-test")]
static TEST_MSG_MAX_QUEUES: AtomicUsize = AtomicUsize::new(0);

fn msg_max_queues() -> usize {
    #[cfg(feature = "kernel-test")]
    {
        let override_limit = TEST_MSG_MAX_QUEUES.load(Ordering::Acquire);
        if override_limit != 0 {
            return override_limit;
        }
    }
    current_limits().msgmni
}

fn with_msg_state<R>(f: impl FnOnce(&mut MsgState) -> R) -> R {
    let mut state = MSG_STATE.lock();
    f(state.get_or_insert_with(MsgState::default))
}

fn lookup_msg_queue(object: IpcObjectKey) -> Option<MsgQueueRef> {
    MSG_QUEUE_INDEX[msg_queue_shard(object)]
        .queues
        .lock()
        .as_ref()
        .and_then(|queues| queues.get(&object).cloned())
}

#[cfg(feature = "kernel-test")]
pub(crate) fn __test_set_msg_max_queues(limit: usize) {
    TEST_MSG_MAX_QUEUES.store(limit, Ordering::Release);
}

#[cfg(feature = "kernel-test")]
pub(crate) fn __test_msg_queue_count() -> usize {
    let ipc_ns = current_ipc_namespace_id();
    with_msg_state(|state| {
        state
            .usage
            .get(&ipc_ns)
            .map_or(0, |usage| usage.queue_count)
    })
}

/// Prove two registry entries own distinct, independently acquirable object
/// locks. Both references are resolved before either object lock is taken, so
/// the test follows the production registry-before-object lock hierarchy.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_msg_queues_lock_independently(first: u64, second: u64) -> Option<bool> {
    let ipc_ns = current_ipc_namespace_id();
    let (first, second) = with_msg_state(|state| {
        Some((
            state.queues.get(&(ipc_ns, first))?.clone(),
            state.queues.get(&(ipc_ns, second))?.clone(),
        ))
    })?;
    let _first_guard = first.lock();
    let independent = second.try_lock().is_some();
    Some(independent)
}

/// Prove point lookups for two independent queues take distinct registry
/// shards. The hot path must remain available while another shard is held.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_msg_queue_indexes_lock_independently(first: u64, second: u64) -> Option<bool> {
    let ipc_ns = current_ipc_namespace_id();
    let first = (ipc_ns, first);
    let second = (ipc_ns, second);
    let first_shard = msg_queue_shard(first);
    let second_shard = msg_queue_shard(second);
    if first_shard == second_shard {
        return Some(false);
    }
    let _first_guard = MSG_QUEUE_INDEX[first_shard].queues.lock();
    Some(MSG_QUEUE_INDEX[second_shard].queues.try_lock().is_some())
}

/// `msgget(key, msgflg)`.
pub fn sys_msgget(ctx: &mut dyn TrapContext) {
    ensure_sem_undo_observer();
    let a = *ctx.args();
    let key = a.arg0 as u32;
    let flg = a.arg1;
    let ipc_ns = current_ipc_namespace_id();
    let (_, uid, gid, groups) = current_identity();
    // `newque` allocates before `ipc_addid` takes a lock. Here a queue is only known to be
    // missing under the lock, so it is let go of once for that.
    let mut memory: Option<KernelCharge> = None;
    let id = loop {
        let made = with_msg_state(|state| {
            if key as u64 != IPC_PRIVATE {
                if let Some(&id) = state.key_ids.get(&(ipc_ns, key)) {
                    let queue = state
                        .queues
                        .get(&(ipc_ns, id))
                        .expect("indexed SysV message queue missing");
                    let q = queue.lock();
                    if flg & IPC_CREAT != 0 && flg & IPC_EXCL != 0 {
                        return Err(EEXIST);
                    }
                    let requested_bits = (flg as u32) & IPC_PERM_MASK;
                    let requested =
                        ((requested_bits >> 6) | (requested_bits >> 3) | requested_bits) & 0o7;
                    if requested != 0
                        && !ipc_allowed(
                            uid, gid, &groups, q.uid, q.gid, q.cuid, q.cgid, q.mode, requested,
                        )
                    {
                        return Err(EACCES);
                    }
                    return Ok(Some(id));
                }
                if flg & IPC_CREAT == 0 {
                    return Err(ENOENT);
                }
            }
            if state
                .usage
                .get(&ipc_ns)
                .is_some_and(|usage| usage.queue_count >= msg_max_queues())
            {
                return Err(ENOSPC);
            }
            let Some(memory) = memory.take() else {
                return Ok(None);
            };
            // Allocate the comparatively large per-CPU counter block and queue
            // object before reserving an ID or publishing any registry indexes.
            // Linux likewise allocates the queue before ipc_addid(); allocation
            // failure must return ENOMEM without leaving a half-created object.
            let counters = match state.usage.get(&ipc_ns) {
                Some(usage) => Arc::clone(&usage.counters),
                None => MsgNamespaceCounters::try_new()
                    .and_then(|counters| Arc::try_new(counters).ok())
                    .ok_or(ENOMEM)?,
            };
            let queue = Arc::try_new(IrqSafeSpinLock::new(MsgQueue {
                removed: false,
                key,
                msgs: TcbQueue::new(),
                uid,
                gid,
                cuid: uid,
                cgid: gid,
                mode: (flg as u32) & IPC_PERM_MASK,
                stime: 0,
                rtime: 0,
                ctime: now_seconds(),
                current_bytes: 0,
                max_bytes: current_limits().msgmnb,
                last_send_pid: 0,
                last_recv_pid: 0,
                send_wait_head: None,
                send_wait_tail: None,
                recv_wait_head: None,
                recv_wait_tail: None,
                wake_head: None,
                wake_tail: None,
                counters: Arc::clone(&counters),
                _memory: memory,
            }))
            .map_err(|_| ENOMEM)?;
            let id = state
                .ids
                .entry(ipc_ns)
                .or_default()
                .allocate(msg_max_queues())?;
            assert!(
                state
                    .queues
                    .insert((ipc_ns, id), Arc::clone(&queue))
                    .is_none(),
                "duplicate SysV message queue"
            );
            index_msg_queue((ipc_ns, id), &queue);
            if key as u64 != IPC_PRIVATE {
                assert!(
                    state.key_ids.insert((ipc_ns, key), id).is_none(),
                    "duplicate SysV message key index"
                );
            }
            match state.usage.entry(ipc_ns) {
                alloc::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(MsgUsage {
                        queue_count: 1,
                        counters,
                    });
                }
                alloc::collections::btree_map::Entry::Occupied(mut entry) => {
                    entry.get_mut().queue_count += 1;
                }
            }
            Ok(Some(id))
        });
        match made {
            Ok(Some(id)) => break Ok(id),
            Ok(None) => {
                let bytes = size_of::<MsgQueue>() as u64;
                memory = KernelCharge::waiting(KernelItem::SlabUnreclaimable, bytes);
                if memory.is_none() {
                    break Err(ENOMEM);
                }
            }
            Err(errno) => break Err(errno),
        }
    };
    match id {
        Ok(id) => ctx.set_return(SyscallReturn::ok(id)),
        Err(e) => ctx.set_return(err(e)),
    }
}

/// `msgsnd(msqid, msgp, msgsz, msgflg)` — msgp = `{ long mtype; char mtext[]; }`.
pub fn sys_msgsnd(ctx: &mut dyn TrapContext) {
    ensure_sem_undo_observer();
    let a = *ctx.args();
    let msqid_raw = a.arg0 as i32;
    let msqid = msqid_raw as u32 as u64;
    let msgp = a.arg1;
    let task = crate::handlers::current_task_id();
    let ipc_ns = current_ipc_namespace_id();
    let object = (ipc_ns, msqid);
    let (pid, caller_uid, caller_gid, caller_groups) = current_identity();
    let resumed = match take_msg_send_resume(task, ipc_ns, msqid) {
        MsgSendResume::Fresh => None,
        MsgSendResume::Staged(mtype, payload, msgflg) => Some((mtype, payload, msgflg)),
        MsgSendResume::Error(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    if resumed.is_some() && crate::handlers::has_interrupting_signal(task) {
        let errno =
            finish_interrupted_msg_wait(task, WaitKind::MsgSend, ipc_ns, msqid).unwrap_or(EINTR);
        ctx.set_return(err(errno));
        return;
    }
    let (mtype, payload, msgflg) = if let Some(resumed) = resumed {
        resumed
    } else {
        let msgsz = a.arg2 as usize;
        let msgflg = a.arg3;
        // ksys_msgsnd imports mtype before do_msgsnd validates size, id, or type.
        // An i386 caller's `struct compat_msgbuf` has a 4-byte `mtype`
        // (`compat_ksys_msgsnd`), so its text starts 4 bytes in.
        let long_bytes = msg_long_bytes(ctx);
        let mut hdr = [0u8; 8];
        // SAFETY: copy_from_user validates and brackets the complete mtype read.
        if unsafe { crate::handlers::copy_from_user(&mut hdr[..long_bytes], msgp) }.is_err() {
            clear_wait(task, WaitKind::MsgSend, ipc_ns, msqid);
            ctx.set_return(err(EFAULT));
            return;
        }
        let mtype = msg_long_from(&hdr, long_bytes);
        if msgsz > current_limits().msgmax || msqid_raw < 0 || mtype <= 0 {
            clear_wait(task, WaitKind::MsgSend, ipc_ns, msqid);
            ctx.set_return(err(EINVAL));
            return;
        }
        let mut payload = Vec::new();
        if !charge_first(message_bytes(msgsz)) || payload.try_reserve_exact(msgsz).is_err() {
            clear_wait(task, WaitKind::MsgSend, ipc_ns, msqid);
            ctx.set_return(err(ENOMEM));
            return;
        }
        payload.resize(msgsz, 0);
        if msgsz != 0 {
            let Some(payload_ptr) = msgp.checked_add(long_bytes as u64) else {
                clear_wait(task, WaitKind::MsgSend, ipc_ns, msqid);
                ctx.set_return(err(EFAULT));
                return;
            };
            // SAFETY: copy_from_user validates the complete payload range and
            // snapshots it before any possible park.
            if unsafe { crate::handlers::copy_from_user(&mut payload, payload_ptr) }.is_err() {
                clear_wait(task, WaitKind::MsgSend, ipc_ns, msqid);
                ctx.set_return(err(EFAULT));
                return;
            }
        }
        (mtype, payload, msgflg)
    };
    let msgsz = payload.len();
    let mut pending_payload = Some(payload);
    let Some(queue) = lookup_msg_queue(object) else {
        ctx.set_return(err(missing_msg_queue_errno(
            task,
            WaitKind::MsgSend,
            object,
        )));
        return;
    };
    // A blocking send may need a wait record: take its cell before the
    // IRQ-safe queue lock, which never allocates.
    let mut spare = if msgflg & IPC_NOWAIT as u64 == 0 {
        SpareMsgWait::take()
    } else {
        SpareMsgWait(None)
    };
    let r: Result<bool, i64> = {
        let mut q = queue.lock();
        if !ipc_allowed(
            caller_uid,
            caller_gid,
            &caller_groups,
            q.uid,
            q.gid,
            q.cuid,
            q.cgid,
            q.mode,
            0o2,
        ) {
            Err(EACCES)
        } else if q.removed {
            // Linux checks ipcperms() before ipc_valid_object() after taking
            // the queue lock. Initial lookup failure remains EINVAL, while a
            // removal race after a successful lookup is EIDRM.
            Err(EIDRM)
        } else {
            let fits = msgsz.saturating_add(q.current_bytes) <= q.max_bytes
                && q.msgs.len().saturating_add(1) <= q.max_bytes;
            if !fits {
                if msgflg & IPC_NOWAIT as u64 == 0 {
                    restore_msg_send_wait(
                        &queue,
                        &mut q,
                        task,
                        ipc_ns,
                        msqid,
                        mtype,
                        pending_payload.take().expect("blocked SysV message"),
                        msgflg,
                        &mut spare,
                    );
                }
                Ok(false)
            } else if q.msgs.try_reserve_one().is_err() {
                Err(ENOMEM)
            } else {
                q.msgs.push_back(QueuedMessage {
                    mtype,
                    payload: pending_payload.take().expect("pending SysV message"),
                    _memory: KernelCharge::current_anyway(message_bytes(msgsz)),
                });
                q.current_bytes += msgsz;
                q.stime = now_seconds();
                q.last_send_pid = pid;
                q.counters.add_message(msgsz);
                notify_msg_waiters(&mut q, WaitKind::MsgRecv);
                Ok(true)
            }
        }
    };
    match r {
        Ok(true) => {
            clear_wait(task, WaitKind::MsgSend, ipc_ns, msqid);
            drain_msg_wakes(&queue);
            ctx.set_return(SyscallReturn::ok(0));
        }
        Ok(false) if msgflg & IPC_NOWAIT as u64 != 0 => {
            clear_wait(task, WaitKind::MsgSend, ipc_ns, msqid);
            ctx.set_return(err(EAGAIN));
        }
        Ok(false) => {
            if crate::handlers::has_interrupting_signal(task) {
                let errno = finish_interrupted_msg_wait(task, WaitKind::MsgSend, ipc_ns, msqid)
                    .unwrap_or(EINTR);
                ctx.set_return(err(errno));
            } else if let Some(errno) = take_wait_error(task, WaitKind::MsgSend, ipc_ns, msqid) {
                ctx.set_return(err(errno));
            } else if !park_msg_wait(ctx) {
                clear_wait(task, WaitKind::MsgSend, ipc_ns, msqid);
                ctx.set_return(err(EAGAIN));
            }
        }
        Err(e) => {
            clear_wait(task, WaitKind::MsgSend, ipc_ns, msqid);
            ctx.set_return(err(e));
        }
    }
}

/// `msgrcv(msqid, msgp, msgsz, msgtyp, msgflg)`.
pub fn sys_msgrcv(ctx: &mut dyn TrapContext) {
    ensure_sem_undo_observer();
    let a = *ctx.args();
    let msqid_raw = a.arg0 as i32;
    let msqid = msqid_raw as u32 as u64;
    let msgp = a.arg1;
    let msgsz = a.arg2 as usize;
    let msgtyp = a.arg3 as i64;
    let flg = a.arg4 as i64;
    let task = crate::handlers::current_task_id();
    let ipc_ns = current_ipc_namespace_id();
    let object = (ipc_ns, msqid);
    let (pid, caller_uid, caller_gid, caller_groups) = current_identity();
    if let Some(errno) = take_wait_error(task, WaitKind::MsgRecv, ipc_ns, msqid) {
        ctx.set_return(err(errno));
        return;
    }
    if (a.arg2 as i64) < 0 || msqid_raw < 0 {
        clear_wait(task, WaitKind::MsgRecv, ipc_ns, msqid);
        ctx.set_return(err(EINVAL));
        return;
    }
    if flg & MSG_COPY != 0 && (flg & (IPC_NOWAIT as i64) == 0 || flg & MSG_EXCEPT != 0) {
        clear_wait(task, WaitKind::MsgRecv, ipc_ns, msqid);
        ctx.set_return(err(EINVAL));
        return;
    }
    // Linux prepares MSG_COPY scratch before looking up the queue.  Reserve
    // the same bounded capacity here, both preserving ENOMEM precedence and
    // keeping allocation out of the global queue lock below.
    let mut copy_payload = Vec::new();
    if flg & MSG_COPY != 0 {
        let copy_capacity = core::cmp::min(msgsz, current_limits().msgmax);
        if copy_payload.try_reserve_exact(copy_capacity).is_err() {
            clear_wait(task, WaitKind::MsgRecv, ipc_ns, msqid);
            ctx.set_return(err(ENOMEM));
            return;
        }
        copy_payload.resize(copy_capacity, 0);
        // Linux prepare_copy() uses load_msg() on the output buffer before
        // queue lookup.  Although the bytes are only scratch, this makes an
        // unreadable output pointer report EFAULT ahead of id/permission and
        // selection errors.
        // SAFETY: copy_from_user validates the complete MSG_COPY scratch read.
        if unsafe { crate::handlers::copy_from_user(&mut copy_payload, msgp) }.is_err() {
            clear_wait(task, WaitKind::MsgRecv, ipc_ns, msqid);
            ctx.set_return(err(EFAULT));
            return;
        }
    }

    // Linux unlinks an ordinary selected message and updates queue metadata
    // under the queue lock before copying it to userspace.  Consequently an
    // EFAULT from either output copy still consumes the message.  Take
    // ownership of the payload here so ordinary receives need no heap copy.
    // MSG_COPY is deliberately non-destructive and therefore retains one
    // fallibly allocated snapshot outside the queue lock.
    let Some(queue) = lookup_msg_queue(object) else {
        ctx.set_return(err(missing_msg_queue_errno(
            task,
            WaitKind::MsgRecv,
            object,
        )));
        return;
    };
    // A blocking receive may need a wait record: take its cell before the
    // IRQ-safe queue lock, which never allocates.
    let mut spare = if flg & IPC_NOWAIT as i64 == 0 {
        SpareMsgWait::take()
    } else {
        SpareMsgWait(None)
    };
    let picked = {
        let mut q = queue.lock();
        if !ipc_allowed(
            caller_uid,
            caller_gid,
            &caller_groups,
            q.uid,
            q.gid,
            q.cuid,
            q.cgid,
            q.mode,
            0o4,
        ) {
            Err(EACCES)
        } else if q.removed {
            Err(EIDRM)
        } else {
            'select: {
                let idx = if flg & MSG_COPY != 0 {
                    usize::try_from(msgtyp).ok().and_then(|ordinal| {
                        q.msgs.iter().enumerate().nth(ordinal).map(|(idx, _)| idx)
                    })
                } else if msgtyp < 0 {
                    let limit = if msgtyp == i64::MIN {
                        i64::MAX
                    } else {
                        -msgtyp
                    };
                    q.msgs
                        .iter()
                        .enumerate()
                        .filter(|(_, msg)| msg.mtype <= limit)
                        .min_by_key(|(_, msg)| msg.mtype)
                        .map(|(idx, _)| idx)
                } else {
                    q.msgs.iter().position(|msg| {
                        msgtyp == 0
                            || if flg & MSG_EXCEPT != 0 {
                                msg.mtype != msgtyp
                            } else {
                                msg.mtype == msgtyp
                            }
                    })
                };
                let mut removed_bytes = None;
                let selected: Option<(i64, Vec<u8>)> = match idx {
                    Some(i) => {
                        let msg = &q.msgs[i];
                        if msg.payload.len() > msgsz && flg & MSG_NOERROR == 0 {
                            break 'select Err(E2BIG);
                        }
                        if flg & MSG_COPY != 0 && msg.payload.len() > msgsz {
                            // copy_msg() rejects a source larger than its prepared
                            // destination even when MSG_NOERROR bypassed E2BIG.
                            break 'select Err(EINVAL);
                        }
                        let copied_len = core::cmp::min(msg.payload.len(), msgsz);
                        if flg & MSG_COPY != 0 {
                            copy_payload[..copied_len].copy_from_slice(&msg.payload[..copied_len]);
                            copy_payload.truncate(copied_len);
                            break 'select Ok(Some((
                                msg.mtype,
                                core::mem::take(&mut copy_payload),
                            )));
                        }
                        let msg = q.msgs.remove(i).expect("selected SysV message");
                        q.current_bytes = q.current_bytes.saturating_sub(msg.payload.len());
                        q.rtime = now_seconds();
                        q.last_recv_pid = pid;
                        removed_bytes = Some(msg.payload.len());
                        Some((msg.mtype, msg.payload))
                    }
                    None => None,
                };
                if let Some(bytes) = removed_bytes {
                    q.counters.remove_messages(1, bytes);
                }
                if selected.is_some() {
                    if flg & MSG_COPY == 0 {
                        notify_msg_waiters(&mut q, WaitKind::MsgSend);
                    }
                } else if flg & IPC_NOWAIT as i64 == 0 {
                    restore_msg_recv_wait(&queue, &mut q, task, ipc_ns, msqid, &mut spare);
                }
                Ok(selected)
            }
        }
    };
    let (mtype, payload) = match picked {
        Ok(Some(msg)) => msg,
        Ok(None) => {
            if flg & IPC_NOWAIT as i64 != 0 {
                clear_wait(task, WaitKind::MsgRecv, ipc_ns, msqid);
                ctx.set_return(err(ENOMSG));
            } else if crate::handlers::has_interrupting_signal(task) {
                let errno = finish_interrupted_msg_wait(task, WaitKind::MsgRecv, ipc_ns, msqid)
                    .unwrap_or(EINTR);
                ctx.set_return(err(errno));
            } else if let Some(errno) = take_wait_error(task, WaitKind::MsgRecv, ipc_ns, msqid) {
                ctx.set_return(err(errno));
            } else {
                // Kernel-test contexts cannot sleep. Leave the receive staged
                // rather than returning IPC_NOWAIT's ENOMSG; a later invocation
                // retries after a sender publishes.
                let _ = park_msg_wait(ctx);
            }
            return;
        }
        Err(e) => {
            clear_wait(task, WaitKind::MsgRecv, ipc_ns, msqid);
            ctx.set_return(err(e));
            return;
        }
    };
    if flg & MSG_COPY == 0 {
        // As in Linux, publish freed queue capacity after unlocking and before
        // the potentially faulting userspace copy.
        drain_msg_wakes(&queue);
    }
    let copied_len = core::cmp::min(payload.len(), msgsz);
    // `compat_do_msg_fill` writes an i386 caller's 4-byte `compat_long_t`
    // mtype, its text 4 bytes in.
    let long_bytes = msg_long_bytes(ctx);
    let mtype_bytes = mtype.to_le_bytes();
    // Linux's do_msg_fill publishes mtype first, then mtext.  Either copy may
    // fault after an ordinary message has already been unlinked.
    // SAFETY: copy_to_user range-validates and SMAP-brackets each output.
    let copy_result = unsafe { crate::handlers::copy_to_user(msgp, &mtype_bytes[..long_bytes]) }
        .and_then(|()| {
            if copied_len == 0 {
                return Ok(());
            }
            let payload_ptr = msgp.checked_add(long_bytes as u64).ok_or(EFAULT as u64)?;
            // SAFETY: payload_ptr was checked above; copy_to_user validates
            // the complete destination range.
            unsafe { crate::handlers::copy_to_user(payload_ptr, &payload[..copied_len]) }
        });
    if copy_result.is_err() {
        clear_wait(task, WaitKind::MsgRecv, ipc_ns, msqid);
        ctx.set_return(err(EFAULT));
        return;
    }
    clear_wait(task, WaitKind::MsgRecv, ipc_ns, msqid);
    ctx.set_return(SyscallReturn::ok(copied_len as u64));
}

/// `msgctl(msqid, cmd, buf)`.
pub fn sys_msgctl(ctx: &mut dyn TrapContext) {
    ensure_sem_undo_observer();
    let a = *ctx.args();
    let msqid_raw = a.arg0 as i32;
    let cmd_raw = a.arg1 as i32;
    if msqid_raw < 0 || cmd_raw < 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    let msqid = msqid_raw as u64;
    let ipc_ns = current_ipc_namespace_id();
    let object = (ipc_ns, msqid);
    let cmd = cmd_raw as u64;
    let buf = a.arg2;
    let (_, caller_uid, caller_gid, caller_groups) = current_identity();
    match cmd {
        IPC_INFO | MSG_INFO => {
            let (queue_count, counters, max_index) = with_msg_state(|state| {
                let (queue_count, counters) = state.usage.get(&ipc_ns).map_or((0, None), |usage| {
                    (usage.queue_count, Some(Arc::clone(&usage.counters)))
                });
                let max_index = state.ids.get(&ipc_ns).map_or(0, IpcIdTable::max_index);
                (queue_count, counters, max_index)
            });
            let (message_count, byte_count) = counters.map_or((0, 0), |c| c.snapshot());
            let clamp_i32 = |value: usize| i32::try_from(value).unwrap_or(i32::MAX);
            let mut out = [0u8; MSGINFO_SIZE];
            if cmd == MSG_INFO {
                put_i32(&mut out, 0, clamp_i32(queue_count));
                put_i32(&mut out, 4, clamp_i32(message_count));
                put_i32(&mut out, 24, clamp_i32(byte_count));
            } else {
                put_i32(&mut out, 0, MSG_POOL_KIB);
                put_i32(&mut out, 4, MSG_MAP);
                put_i32(&mut out, 24, MSG_TQL);
            }
            let l = current_limits();
            put_i32(&mut out, 8, l.msgmax as i32);
            put_i32(&mut out, 12, l.msgmnb as i32);
            put_i32(&mut out, 16, msg_max_queues().min(i32::MAX as usize) as i32);
            put_i32(&mut out, 20, MSG_SEGMENT_BYTES);
            put_u16(&mut out, 28, MSG_SEGMENTS);
            // SAFETY: Linux computes the namespace snapshot before validating
            // the output range; copy_to_user performs that final validation.
            if unsafe { crate::handlers::copy_to_user(buf, &out) }.is_err() {
                ctx.set_return(err(EFAULT));
            } else {
                ctx.set_return(SyscallReturn::ok(max_index));
            }
        }
        IPC_RMID => {
            let removed = with_msg_state(|state| {
                let queue = state.queues.get(&object).cloned().ok_or(EINVAL)?;
                let mut q = queue.lock();
                if q.removed {
                    return Err(EINVAL);
                }
                if !ipc_owner(caller_uid, q.uid, q.cuid) {
                    return Err(EPERM);
                }
                let removed_queue = state.queues.remove(&object).ok_or(EINVAL)?;
                assert!(Arc::ptr_eq(&removed_queue, &queue));
                unindex_msg_queue(object, &queue);
                q.removed = true;
                state
                    .ids
                    .get_mut(&ipc_ns)
                    .expect("SysV message id table missing")
                    .release(msqid);
                if q.key as u64 != IPC_PRIVATE {
                    assert_eq!(
                        state.key_ids.remove(&(ipc_ns, q.key)),
                        Some(msqid),
                        "SysV message key index diverged"
                    );
                }
                let remove_usage = {
                    let usage = state
                        .usage
                        .get_mut(&ipc_ns)
                        .expect("SysV message usage missing");
                    usage.queue_count = usage
                        .queue_count
                        .checked_sub(1)
                        .expect("SysV message queue count underflow");
                    usage.queue_count == 0
                };
                if remove_usage {
                    state.usage.remove(&ipc_ns);
                }
                retire_msg_waiters(&mut q);
                q.counters.remove_messages(q.msgs.len(), q.current_bytes);
                let messages = core::mem::take(&mut q.msgs);
                q.current_bytes = 0;
                drop(q);
                Ok((queue, messages))
            });
            match removed {
                Ok((queue, messages)) => {
                    // Queue payload destruction and task wakeups can release
                    // allocator/scheduler state; perform both after unlocking.
                    drop(messages);
                    drain_msg_wakes(&queue);
                    ctx.set_return(SyscallReturn::ok(0));
                }
                Err(e) => ctx.set_return(err(e)),
            }
        }
        IPC_STAT | MSG_STAT | MSG_STAT_ANY => {
            let target = with_msg_state(|state| {
                let returned_id = if cmd == IPC_STAT {
                    msqid
                } else {
                    state
                        .ids
                        .get(&ipc_ns)
                        .and_then(|ids| ids.full_id_at(msqid))
                        .ok_or(EINVAL)?
                };
                let queue = state
                    .queues
                    .get(&(ipc_ns, returned_id))
                    .cloned()
                    .ok_or(EINVAL)?;
                Ok((returned_id, queue))
            });
            let snapshot = target.and_then(|(returned_id, queue)| {
                let q = queue.lock();
                if cmd != MSG_STAT_ANY
                    && !ipc_allowed(
                        caller_uid,
                        caller_gid,
                        &caller_groups,
                        q.uid,
                        q.gid,
                        q.cuid,
                        q.cgid,
                        q.mode,
                        0o4,
                    )
                {
                    return Err(EACCES);
                }
                if q.removed {
                    return Err(EIDRM);
                }
                Ok((
                    returned_id,
                    q.key,
                    q.uid,
                    q.gid,
                    q.cuid,
                    q.cgid,
                    q.mode,
                    q.stime,
                    q.rtime,
                    q.ctime,
                    q.current_bytes,
                    q.msgs.len(),
                    q.max_bytes,
                    q.last_send_pid,
                    q.last_recv_pid,
                ))
            });
            let (
                returned_id,
                key,
                uid,
                gid,
                cuid,
                cgid,
                mode,
                stime,
                rtime,
                ctime,
                current_bytes,
                qnum,
                max_bytes,
                last_send_pid,
                last_recv_pid,
            ) = match snapshot {
                Ok(snapshot) => snapshot,
                Err(e) => {
                    ctx.set_return(err(e));
                    return;
                }
            };
            let (uid, gid) = ipc_ids_to_user(uid, gid);
            let (cuid, cgid) = ipc_ids_to_user(cuid, cgid);
            let observer = crate::handlers::current_task_id();
            let last_send_pid =
                i32::try_from(crate::handlers::report_pid_to(observer, last_send_pid)).unwrap_or(0);
            let last_recv_pid =
                i32::try_from(crate::handlers::report_pid_to(observer, last_recv_pid)).unwrap_or(0);
            let mut out = [0u8; MSQID64_SIZE];
            encode_perm(&mut out, key, uid, gid, cuid, cgid, mode);
            put_i64(&mut out, 48, stime);
            put_i64(&mut out, 56, rtime);
            put_i64(&mut out, 64, ctime);
            put_u64(&mut out, 72, current_bytes as u64);
            put_u64(&mut out, 80, qnum as u64);
            put_u64(&mut out, 88, max_bytes as u64);
            put_i32(&mut out, 96, last_send_pid);
            put_i32(&mut out, 100, last_recv_pid);
            // The full msqid64_ds (an i386 caller's compat_msqid64_ds) after
            // the readable queue has been snapshotted.
            if ipc_ds_to_user(ctx, buf, &out, IpcDs::Msg).is_err() {
                ctx.set_return(err(EFAULT));
            } else {
                ctx.set_return(SyscallReturn::ok(if cmd == IPC_STAT {
                    0
                } else {
                    returned_id
                }));
            }
        }
        IPC_SET => {
            // Linux imports the complete msqid64_ds (compat_msqid64_ds for an
            // i386 caller) before queue lookup or owner checks, including all
            // ignored and padding fields.
            let input = match ipc_ds_from_user(ctx, buf, MSQID64_SIZE, IpcDs::Msg) {
                Ok(input) => input,
                Err(_) => {
                    ctx.set_return(err(EFAULT));
                    return;
                }
            };
            let new_uid = get_u32(&input, 4);
            let new_gid = get_u32(&input, 8);
            let new_mode = get_u32(&input, 20) & IPC_PERM_MASK;
            let new_max = get_u64(&input, 88);
            let queue = match lookup_msg_queue(object) {
                Some(queue) => queue,
                None => {
                    ctx.set_return(err(EINVAL));
                    return;
                }
            };
            let authorized = {
                let q = queue.lock();
                if q.removed {
                    Err(EINVAL)
                } else if !ipc_owner(caller_uid, q.uid, q.cuid)
                    // `msgctl_down`: `if (msg_qbytes > ns->msg_ctlmnb &&
                    // !capable(CAP_SYS_RESOURCE)) goto out_unlock0;` — the
                    // capability, where this asked `caller_uid != 0`, and the
                    // namespace's live `msgmnb` rather than its default.
                    || new_max > current_limits().msgmnb as u64
                        && !crate::handlers::capable(crate::handlers::CAP_SYS_RESOURCE)
                {
                    Err(EPERM)
                } else {
                    Ok(())
                }
            };
            if let Err(e) = authorized {
                ctx.set_return(err(e));
                return;
            }
            let (new_uid, new_gid) = match ipc_ids_from_user(new_uid, new_gid) {
                Ok(ids) => ids,
                Err(e) => {
                    ctx.set_return(err(e));
                    return;
                }
            };
            let max_bytes = match usize::try_from(new_max) {
                Ok(max_bytes) => max_bytes,
                Err(_) => {
                    ctx.set_return(err(EINVAL));
                    return;
                }
            };
            let result = {
                let mut q = queue.lock();
                if q.removed {
                    Err(EINVAL)
                } else if !ipc_owner(caller_uid, q.uid, q.cuid)
                    // `msgctl_down`: `if (msg_qbytes > ns->msg_ctlmnb &&
                    // !capable(CAP_SYS_RESOURCE)) goto out_unlock0;` — the
                    // capability, where this asked `caller_uid != 0`, and the
                    // namespace's live `msgmnb` rather than its default.
                    || new_max > current_limits().msgmnb as u64
                        && !crate::handlers::capable(crate::handlers::CAP_SYS_RESOURCE)
                {
                    Err(EPERM)
                } else {
                    q.uid = new_uid;
                    q.gid = new_gid;
                    q.mode = new_mode;
                    q.max_bytes = max_bytes;
                    q.ctime = now_seconds();
                    notify_msg_waiters(&mut q, WaitKind::MsgRecv);
                    notify_msg_waiters(&mut q, WaitKind::MsgSend);
                    Ok(())
                }
            };
            match result {
                Ok(()) => {
                    // Linux uses its internal -EAGAIN receiver sentinel to
                    // wake and recheck after IPC_SET; it does not return that
                    // sentinel to userspace. Targeted queue-local wakes retry
                    // both receivers (including stricter permissions) and
                    // senders that may now fit under a larger qbytes.
                    drain_msg_wakes(&queue);
                    ctx.set_return(SyscallReturn::ok(0));
                }
                Err(e) => ctx.set_return(err(e)),
            }
        }
        _ => ctx.set_return(err(EINVAL)),
    }
}

/// Tear down the SysV semaphore/message tables owned by a dying IPC
/// namespace. IDs in other namespaces may have the same numeric value and are
/// deliberately untouched. Blocked operations in the removed namespace wake
/// with EIDRM, matching Linux free_ipcs().
#[cfg(feature = "container")]
pub(crate) fn ipc_namespace_drop(ipc_ns: u64) {
    // Detach and retire one set at a time.  Namespace-registry code never
    // waits for an object lock; all paths use object -> registry ordering.
    while let Some((object, set_ref)) = with_sem_state(|state| {
        let object = state
            .sets
            .keys()
            .find(|(namespace, _)| *namespace == ipc_ns)
            .copied()?;
        Some((object, Arc::clone(state.sets.get(&object)?)))
    }) {
        let mut set = set_ref.lock();
        with_sem_state(|state| {
            if state
                .sets
                .get(&object)
                .is_some_and(|current| Arc::ptr_eq(current, &set_ref))
            {
                state.sets.remove(&object);
            }
        });
        with_sem_wait_state(object, |state| {
            complete_sem_set_waits(&mut set, state, object, EIDRM)
        });
        set.removed = true;
        set.ncnt.fill(0);
        set.zcnt.fill(0);
        set.undos.clear();
        drop(set);
        invalidate_sem_lookup_cache(object);
        drain_sem_wakes(object);
    }
    with_sem_state(|state| {
        state.ids.remove(&ipc_ns);
        state
            .key_ids
            .retain(|(namespace, _), _| *namespace != ipc_ns);
        state.usage.remove(&ipc_ns);
    });
    // Retire one queue at a time so dropping queued payloads and firing wakers
    // happens outside all IRQ-safe locks without requiring a fallible staging
    // allocation during namespace teardown.
    while let Some((queue, messages)) = with_msg_state(|state| {
        let object = state
            .queues
            .keys()
            .find(|(namespace, _)| *namespace == ipc_ns)
            .copied()?;
        let queue = state
            .queues
            .remove(&object)
            .expect("indexed SysV message queue missing during namespace drop");
        unindex_msg_queue(object, &queue);
        let mut q = queue.lock();
        q.removed = true;
        retire_msg_waiters(&mut q);
        q.counters.remove_messages(q.msgs.len(), q.current_bytes);
        let messages = core::mem::take(&mut q.msgs);
        q.current_bytes = 0;
        state
            .ids
            .get_mut(&ipc_ns)
            .expect("SysV message id table missing during namespace drop")
            .release(object.1);
        if q.key as u64 != IPC_PRIVATE {
            assert_eq!(
                state.key_ids.remove(&(ipc_ns, q.key)),
                Some(object.1),
                "SysV message key index diverged during namespace drop"
            );
        }
        let usage = state
            .usage
            .get_mut(&ipc_ns)
            .expect("SysV message usage missing during namespace drop");
        usage.queue_count = usage
            .queue_count
            .checked_sub(1)
            .expect("SysV message queue count underflow during namespace drop");
        drop(q);
        Some((queue, messages))
    }) {
        drop(messages);
        drain_msg_wakes(&queue);
    }
    with_msg_state(|state| {
        state.ids.remove(&ipc_ns);
        state
            .key_ids
            .retain(|(namespace, _), _| *namespace != ipc_ns);
        state.usage.remove(&ipc_ns);
    });
}

// ════════════════════════════════════════════════════════════════════
// /proc/sysvipc/{sem,msg,shm}
// ════════════════════════════════════════════════════════════════════
//
// `ipc_init_proc_interface("sysvipc/sem", ...)` and its two siblings: one
// row per object in the READER's IPC namespace, in the exact column widths
// `sysvipc_{sem,msg,shm}_proc_show` print. `ipcs(1)` and `lsipc(1)` read
// these in preference to the `*ctl(IPC_STAT)` walk, and the whole tree was
// absent — so a tool that only reads procfs saw a machine with no IPC
// objects at all, no matter how many were live.
//
// The ids and times come from the same per-object state IPC_STAT reports;
// pids are translated into the reader's PID namespace, as `pid_nr_ns` does
// at print time.

/// `sysvipc_sem_proc_show`: `"%10d %10d  %4o %10u %5u %5u %5u %5u %10llu %10llu"`.
pub fn proc_sysvipc_sem() -> alloc::string::String {
    use core::fmt::Write as _;
    let ns = current_ipc_namespace_id();
    let mut out = alloc::string::String::new();
    let sets: Vec<(u64, SemSetRef)> = with_sem_state(|state| {
        state
            .sets
            .iter()
            .filter(|((set_ns, _), _)| *set_ns == ns)
            .map(|((_, id), set)| (*id, set.clone()))
            .collect()
    });
    for (id, set) in sets {
        let set = set.lock();
        if set.removed {
            continue;
        }
        let _ = writeln!(
            out,
            "{:10} {:10}  {:4o} {:10} {:5} {:5} {:5} {:5} {:10} {:10}",
            set.key as i32,
            id as i32,
            set.mode & 0o7777,
            set.sems.len(),
            set.uid,
            set.gid,
            set.cuid,
            set.cgid,
            set.otime,
            set.ctime
        );
    }
    out
}

/// `sysvipc_msg_proc_show`:
/// `"%10d %10d  %4o  %10lu %10lu %5u %5u %5u %5u %5u %5u %10llu %10llu %10llu"`.
pub fn proc_sysvipc_msg() -> alloc::string::String {
    use core::fmt::Write as _;
    let ns = current_ipc_namespace_id();
    let reader = crate::handlers::current_task_id();
    let mut out = alloc::string::String::new();
    let queues: Vec<(u64, MsgQueueRef)> = with_msg_state(|state| {
        state
            .queues
            .iter()
            .filter(|((queue_ns, _), _)| *queue_ns == ns)
            .map(|((_, id), queue)| (*id, queue.clone()))
            .collect()
    });
    for (id, queue) in queues {
        let queue = queue.lock();
        if queue.removed {
            continue;
        }
        let _ = writeln!(
            out,
            "{:10} {:10}  {:4o}  {:10} {:10} {:5} {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10}",
            queue.key as i32,
            id as i32,
            queue.mode & 0o7777,
            queue.current_bytes,
            queue.msgs.len(),
            crate::handlers::report_pid_to(reader, queue.last_send_pid),
            crate::handlers::report_pid_to(reader, queue.last_recv_pid),
            queue.uid,
            queue.gid,
            queue.cuid,
            queue.cgid,
            queue.stime,
            queue.rtime,
            queue.ctime
        );
    }
    out
}
