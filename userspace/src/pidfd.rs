// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `pidfd_open(2)` — file-descriptor handles on a process exit signal.
//!
//! Wave-61. Linux `pidfd_open(pid, flags)` returns an fd whose
//! `poll(POLLIN)` becomes ready once the target task exits. Use cases
//! today are limited to the readiness query (`poll` / `select` /
//! `epoll`) and `read` (which returns EOF / 0 bytes). The signal-
//! sending sibling `pidfd_send_signal` and the `waitid(P_PIDFD, ...)`
//! variant are explicit Wave-62 follow-ups.
//!
//! Backing store: a global `BTreeMap<pid, Arc<PidFdState>>`. Each
//! `PidFdFile` holds an `Arc<PidFdState>`; multiple open pidfds for
//! the same pid share state. On `on_child_exit(pid)`, the entry's
//! `exited` flag flips and the stored `Waker` (if any, parked by a
//! pending `epoll_wait` / `poll`) is fired.
//!
//! No backwards-compat shim path — this is the only way to observe
//! exit-as-fd from userspace.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_filesystem::{FileOps, FsError, FsFuture, Mode, Stat, POLL_IN};
use narf_lib::sync::IrqSafeSpinLock;

/// Shared state behind a pidfd. Outlives the original `pidfd_open`
/// caller — `on_child_exit` may run after the opener is gone.
#[derive(Debug)]
pub struct PidFdState {
    /// Target ProcessId.raw(). Keys the `PIDFD_TABLE` (reusable name).
    pub pid: u64,
    /// Target leader TaskId (globally unique, never recycled), or 0 if not yet
    /// known / unresolvable. Atomic because `clone3` mints the state BEFORE the
    /// child task exists (a deliberate race guard), then publishes the tid once
    /// the child is spawned via [`set_tid`]. This is what makes
    /// `poll_readiness` authoritative and pid-reuse-safe: even if the `exited`
    /// cache is missed (the pid was released before the exit observer fired),
    /// the fallback consults this task's real state via `task::task_has_exited`.
    pub tid: AtomicU64,
    /// Set once `on_child_exit(pid)` fires; never cleared. A pidfd
    /// minted *after* the target has already exited starts with this
    /// already true.
    pub exited: AtomicBool,
    /// Durable per-fd wake cell (see `narf_lib::readiness`) — the migration
    /// target that gives a `poll`/`epoll` parked on this pidfd a TARGETED wake
    /// on target-exit instead of the coarse ~10ms lost-wake backstop / the
    /// `notify(0)` herd. A pidfd is a ONE-WAY LATCH: `POLL_IN` goes true when
    /// the target exits and never clears (the process stays exited; a pidfd
    /// read does not consume readiness), and it is never writable —
    /// `poll_readiness` never reports `POLLOUT` — so `POLL_OUT` is kept out of
    /// the mask entirely. The legacy `notify(0)` in `notify_exit` stays
    /// belt-and-suspenders during the migration; this cell is ADDITIVE.
    pub readiness: narf_lib::readiness::Readiness,
    /// The process's pidfs inode number. Linux (6.9+) gives each `struct
    /// pid` one pidfs inode, numbered at `alloc_pid` time by
    /// `fs/pidfs.c::pidfs_add_pid` -> `pidfs_alloc_ino` (a 64-bit counter
    /// that is never reused), so every pidfd of one process `fstat`s equal
    /// and a recycled pid number gets a new inode. One `PidFdState` is
    /// exactly that lifetime: `mint_for` shares it between pidfds of a live
    /// process and mints a fresh one once the number is recycled.
    pub ino: u64,
}

/// `pidfs_alloc_ino` on 64-bit: `gen_cookie_next`, starting at 1.
fn pidfs_alloc_ino() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl PidFdState {
    fn new(pid: u64, tid: u64, exited: bool) -> Arc<Self> {
        Arc::new(PidFdState {
            pid,
            tid: AtomicU64::new(tid),
            exited: AtomicBool::new(exited),
            // Seed the cell from `exited`: a live target is not readable (0),
            // but a pidfd minted AFTER the target already exited must be born
            // readable in the cell too — its rising edge (`notify_exit`) has
            // already fired, so without the seed a poller arming on the cell
            // would park for an edge that never re-fires. Matches the `exited`
            // flag and `poll_readiness` for the already-zombie mint.
            readiness: narf_lib::readiness::Readiness::new(if exited { POLL_IN } else { 0 }),
            ino: pidfs_alloc_ino(),
        })
    }

    /// Publish the target leader TaskId after a deferred (`clone3`) mint. A
    /// no-op if already set to the same value; only ever goes 0 → real.
    pub fn set_tid(&self, tid: u64) {
        self.tid.store(tid, Ordering::Release);
    }
}

/// pid → shared state. Lazily inserted by `mint_for` on first
/// `pidfd_open(pid)`. Drained when no `Arc` remains and the pid has
/// been released back to the pool, but for simplicity we don't GC
/// eagerly — the entry stays until `__test_reset_pidfd`.
static PIDFD_TABLE: IrqSafeSpinLock<Option<BTreeMap<u64, Arc<PidFdState>>>> =
    IrqSafeSpinLock::new(None);

/// One-time init. Called from `handlers::wait_init` so the table
/// exists before any task can fork.
pub fn init() {
    *PIDFD_TABLE.lock() = Some(BTreeMap::new());
}

/// Test-only reset.
#[doc(hidden)]
pub fn __test_reset() {
    *PIDFD_TABLE.lock() = Some(BTreeMap::new());
}

/// Look up or create the shared state for `pid`. The caller's
/// `Arc<PidFdState>` is what becomes the new fd's backing object.
///
/// `tid`: the target's leader TaskId (globally unique) for the authoritative
/// exit fallback, or 0 if the caller cannot resolve one (then only the cached
/// `exited` flag drives readiness, the pre-existing behaviour).
///
/// `assume_alive`: if the caller has no way to verify the pid maps
/// to a live task (no PID→TaskId mapping registered), set this false
/// so a poll on the fd returns POLLIN immediately — Linux's behaviour
/// when `pidfd_open` is called against an already-zombie pid.
pub fn mint_for(pid: u64, tid: u64, assume_alive: bool) -> Arc<PidFdState> {
    let mut g = PIDFD_TABLE.lock();
    if g.is_none() {
        *g = Some(BTreeMap::new());
    }
    let map = g.as_mut().expect("table inited");
    if let Some(existing) = map.get(&pid) {
        // Belt-and-suspenders on top of `forget_pid`: a row that has cached
        // `exited = true` for a pid the caller is minting as ALIVE cannot be
        // THIS process's — it is the previous occupant's state, left behind
        // because the recycled pid returned to the pool via a path that
        // skipped `forget_pid` (thread-group teardown, an unreaped child, a
        // reap that never called `release_pid`). Handing that stale row to the
        // new, live process makes its pidfd born POLLIN-readable, and Qt
        // forkfd's `waitid(P_PIDFD, ., WEXITED)` — armed on POLLIN, NO WNOHANG
        // — then blocks the caller's main thread forever on a live child. That
        // is the kwin freeze: its thread sat in `waitid` on a live
        // `plasma-keyboard`, never returned to the Wayland event loop, and
        // every client's `connect()` to wayland-0 went unaccepted (black
        // screen). Orphan the stale row (its existing `Arc` holders — pidfds
        // opened against the OLD process — keep reporting that process's exit)
        // and fall through to mint a fresh, un-signalled row.
        // An exited row recorded for THIS process (its leader TaskId, which
        // is never recycled) is not stale: the process is a zombie and a
        // pidfd opened on it now must be born readable.
        let same_process = tid != 0 && existing.tid.load(Ordering::Acquire) == tid;
        if !(assume_alive && existing.exited.load(Ordering::Acquire)) || same_process {
            return existing.clone();
        }
        // else: stale `exited=true` row for a recycled pid now assigned to a
        // LIVE process — fall through to mint a fresh row.
    }
    let st = PidFdState::new(pid, tid, !assume_alive);
    map.insert(pid, st.clone());
    st
}

/// The state with the pidfs inode number `ino`, `None` once its process is reaped.
pub(crate) fn state_by_ino(ino: u64) -> Option<Arc<PidFdState>> {
    let table = PIDFD_TABLE.lock();
    let mut states = table.as_ref()?.values();
    states.find(|state| state.ino == ino).cloned()
}

/// Drop the pid→state row so a FUTURE `mint_for` on this pid number
/// starts fresh. Called from `release_pid`, i.e. the moment the number
/// goes back to the allocation pool.
///
/// The table is a cache keyed by a REUSABLE name. Without this
/// invalidation it hands a recycled pid the previous occupant's
/// `PidFdState` — already `exited = true` — so the new process's pidfd is
/// born readable. NARF hands out the LOWEST free pid, so the recycled
/// number is the one most recently freed and the stale row is the one
/// most likely to still be there.
///
/// What that cost: Qt's `forkfd` watches a child through its pidfd and,
/// on POLLIN, calls `waitid(P_PIDFD, ., WEXITED)` with NO `WNOHANG` to
/// collect the status. A pidfd that is readable while the child is alive
/// turns that collection into an unbounded block — kwin's main thread sat
/// in `wait4` on a live `plasma-keyboard`, never reached its Wayland
/// event loop, and every client's `connect()` to wayland-0 went
/// unaccepted.
///
/// Existing `Arc` holders are deliberately untouched: a pidfd opened
/// against the OLD process must keep reporting that process's exit. Only
/// the lookup path for new mints is invalidated.
pub fn forget_pid(pid: u64) {
    let mut g = PIDFD_TABLE.lock();
    if let Some(m) = g.as_mut() {
        m.remove(&pid);
    }
}

/// Called by `on_child_exit(pid)` — flip the exited flag on any
/// minted state so future `poll_readiness` returns POLLIN.
///
/// Linux: `kernel/fork.c::do_notify_pidfd` walks the pid's waiter
/// list. Our table is shallow: every pidfd for the pid shares one
/// `PidFdState`, so a single store is sufficient.
/// A non-leader thread whose outer tid is `tid` exited: a `PIDFD_THREAD`
/// pidfd opened on it becomes readable, and the tid is dropped from the table
/// so a later process or thread reusing the number gets a fresh state. A
/// no-op (no global wake) when nobody holds a pidfd on the thread, which is
/// the common case on every thread exit.
pub fn notify_thread_exit(tid: u64) {
    let st = {
        let mut g = PIDFD_TABLE.lock();
        g.as_mut().and_then(|m| m.remove(&tid))
    };
    if let Some(st) = st {
        st.exited.store(true, Ordering::Release);
        // The pidfd's own wait queue is the whole wake (`do_notify_pidfd`
        // wakes `pid->wait_pidfd`), not a wake-all of every parked poller.
        st.readiness.set(POLL_IN, 0);
    }
}

/// A parented process exited and its reap entry is published: flip every
/// pidfd minted on it, and, when none exists yet, record the exit so a
/// `pidfd_open` that races it is born readable.
///
/// That race is how udev hung: systemd's `pidref_safe_fork` forks a RUN
/// program and only then calls `pidfd_open(pid)`. `udevadm trigger` with no
/// matches exits within milliseconds, so on SMP it can exit before the
/// parent opens the pidfd. The pidfd was minted `exited = false` for a
/// zombie, its EPOLLIN never fired, and the udev worker waited out its
/// 180 s spawn timeout with the device's database still carrying
/// `ID_PROCESSING=1`. systemd treats such a device as not ready, so the
/// root's `/dev/disk/by-uuid` unit timed out and the boot fell back to
/// emergency mode. Linux keeps the pid's exit state in `struct pid`, so its
/// pidfd is readable however late it is opened.
///
/// `leader_tid` is the exiting process's leader TaskId; it is what
/// `pidfd_open` matches the recorded row against. The row goes when the pid
/// is released (`forget_pid`).
pub fn notify_process_exit(pid: u64, leader_tid: u64) -> bool {
    let record = (leader_tid != 0).then(|| PidFdState::new(pid, leader_tid, true));
    {
        let mut g = PIDFD_TABLE.lock();
        let map = g.get_or_insert_with(BTreeMap::new);
        if let alloc::collections::btree_map::Entry::Vacant(slot) = map.entry(pid) {
            if let Some(record) = record {
                slot.insert(record);
            }
            drop(g);
            // No pidfd exists yet, so nobody can be waiting on one; a pidfd
            // minted later starts from the recorded exit.
            return false;
        }
    }
    notify_exit(pid)
}

pub fn notify_exit(pid: u64) -> bool {
    let st = {
        let g = PIDFD_TABLE.lock();
        g.as_ref().and_then(|m| m.get(&pid).cloned())
    };
    let found = st.is_some();
    if let Some(st) = st {
        st.exited.store(true, Ordering::Release);
        // Latch POLL_IN into the durable readiness cell beside the store above.
        // A poll/epoll armed on this pidfd's cell is woken by this TARGETED set
        // (rising edge → fires exactly the parked waiters, under one lock,
        // drop-free/IRQ-safe) rather than relying on the coarse `notify(0)` herd
        // below. Since a pidfd is a one-way latch, "sync" is just set(POLL_IN, 0)
        // — it never clears (the process stays exited, and a pidfd read does not
        // consume readiness). The store happened first, so any waiter arriving
        // between this set and its own arm still observes POLL_IN via the level.
        st.readiness.set(POLL_IN, 0);
    }
    // systemd 257 tracks every service child by epolling its pidfd for
    // POLLIN-on-exit. The `set` above wakes exactly the poll/epoll waiters
    // armed on this pidfd (poll and epoll both arm the cell), which is Linux's
    // `wake_up_all(&pid->wait_pidfd)`. The wake-all `notify(0)` that used to
    // follow re-ran every parked poller in the system on every process exit.
    found
}

/// `FileOps` impl for the fd handed back by `sys_pidfd_open`.
#[derive(Debug)]
pub struct PidFdFile {
    pub state: Arc<PidFdState>,
}

impl PidFdFile {
    pub fn new(state: Arc<PidFdState>) -> Self {
        Self { state }
    }
}

/// `PIDFD_THREAD` (`O_EXCL`), a status flag of the open pidfd: it stands for the
/// thread, and not for the process.
pub(crate) const PIDFD_THREAD: u32 = 0o200;

/// `pidfd_pid(file)`: what the open file `ops` refers to, if it is a pidfd.
pub(crate) fn state_of(ops: &dyn FileOps) -> Option<Arc<PidFdState>> {
    Some(ops.as_any()?.downcast_ref::<PidFdFile>()?.state.clone())
}

impl FileOps for PidFdFile {
    /// Explicit FRAME declaration: pidfd/namespace ioctls are syscall-layer FRAME arms over shared task state. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn ino(&self) -> u64 {
        self.state.ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        Some("[pidfd]")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::InodeAttrs {
            dev: narf_filesystem::inode_id::PseudoFs::Pid.dev(),
            ..Default::default()
        }
    }

    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // Linux: read() on a pidfd returns EOPNOTSUPP. We use EIO
        // shape (`FsError::Unsupported` → ENOTTY at the syscall
        // layer, close enough) — the readiness signal is the
        // documented use surface. Return 0 bytes (EOF) so naive
        // read loops terminate instead of spinning.
        Box::pin(async move { Ok(0usize) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        // pidfd is read-only by spec.
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    fn poll_readiness(&self) -> u32 {
        // Readiness is driven SOLELY by the `exited` flag, which `notify_exit`
        // sets only AFTER `on_child_exit` has published the child's PENDING_EXITS
        // reap entry (see `on_child_exit`'s ordering note). This is load-bearing
        // for correctness, not just a cache: an EPOLLONESHOT supervisor (systemd
        // pidfd_spawn) gets exactly ONE readiness delivery, which disarms the
        // interest. If the pidfd reported readable before the reap entry existed,
        // that single delivery would fire against an empty queue —
        // `waitid(P_PIDFD)` returns nothing, the oneshot never re-fires, and the
        // child is a permanent unreaped zombie (the whole boot then hangs behind
        // that service's start job).
        //
        // A PRIOR version added a `task_has_exited(tid)` fallback here so a pidfd
        // still signalled if `notify_exit`'s store was ever missed. But
        // `task_has_exited` goes true at `mark_zombie`, which runs BEFORE the reap
        // entry is published — so the fallback made the pidfd readable in exactly
        // the pre-entry window, causing the premature EPOLLONESHOT disarm above.
        // `notify_exit` now runs reliably on every exit path (both branches of
        // `on_child_exit`, after the push), so the flag alone is authoritative and
        // the fallback is both redundant and actively harmful.
        if self.state.exited.load(Ordering::Acquire) {
            POLL_IN
        } else {
            0
        }
    }

    fn pidfd_target_pid(&self) -> Option<u64> {
        Some(self.state.pid)
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        // Durable per-fd wake: the shared cell latches POLL_IN on target exit
        // (`notify_exit` → `set(POLL_IN, 0)`), so a poll/epoll waiter armed on it
        // is fired directly instead of through the ~10ms lost-wake backstop. The
        // cell is reachable straight through the Arc field, so the default
        // `arm_readiness`/`disarm_readiness` (which delegate here) suffice — no
        // override needed, unlike the lock-guarded AF_UNIX ring. One-way latch,
        // so there is no consume-side sync: a pidfd read leaves the process
        // exited, and `poll_readiness` above stays the belt-and-suspenders scan.
        f(&self.state.readiness);
        true
    }
}
