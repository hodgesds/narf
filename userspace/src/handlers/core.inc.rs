// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Cold pressure diagnostics preserve fs/namei.c::path_openat lookup errors,
// Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad; no Linux C copied.

// ── Signal wakers ───────────────────────────────────────────────────

const SIGNAL_WAKE_SHARDS: usize = 64;

#[repr(align(64))]
struct SignalWakerBucket {
    values: narf_lib::sync::IrqSafeSpinLock<
        Option<alloc::collections::BTreeMap<u64, core::task::Waker>>,
    >,
}

impl SignalWakerBucket {
    const fn new() -> Self {
        Self {
            values: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

static SIGNAL_WAKERS: [SignalWakerBucket; SIGNAL_WAKE_SHARDS] =
    [const { SignalWakerBucket::new() }; SIGNAL_WAKE_SHARDS];

#[inline]
fn signal_waker_shard(task_id: u64) -> usize {
    task_id as usize & (SIGNAL_WAKE_SHARDS - 1)
}

#[doc(hidden)]
pub fn __test_signal_waker_bucket_index(task_id: u64) -> usize {
    signal_waker_shard(task_id)
}

pub fn signal_waker_init() {
    for bucket in &SIGNAL_WAKERS {
        *bucket.values.lock() = Some(alloc::collections::BTreeMap::new());
    }
    for tid in crate::task::task_ids() {
        crate::user_task::with_user_task_ctx(tid, |ctx| {
            ctx.signal_waker.lock().take();
        });
    }
}

pub fn register_signal_waker(task_id: u64, waker: core::task::Waker) {
    let mut waker = Some(waker);
    if crate::task::with_task_local(task_id, |task| {
        *task.uctx.signal_waker.lock() = waker.take();
    })
    .is_some()
    {
        return;
    }
    // Early/no-task callers retain the registry fallback. Ordinary user
    // parks use their already-owned task and never allocate a map entry.
    let mut g = SIGNAL_WAKERS[signal_waker_shard(task_id)].values.lock();
    if let Some(m) = g.as_mut() {
        m.insert(task_id, waker.expect("unresolved signal waiter"));
    }
}

/// Does a signal wake end a park with this `deadline` / `sigwait_set` now?
/// A deliverable signal ends any interruptible sleep. Any wake ends an
/// infinite wait (its park re-checks and re-parks if nothing is due) and a
/// sigwait park (a just-queued in-set signal completes rt_sigtimedwait
/// whatever its timeout). A non-deliverable wake leaves a timed sleep to
/// run to its deadline.
#[inline]
fn signal_wake_cuts_deadline(deadline: u64, sigwait_set: u64, deliverable: bool) -> bool {
    deliverable || deadline == u64::MAX || sigwait_set != 0
}

#[doc(hidden)]
pub fn __test_signal_wake_cuts_deadline(
    deadline: u64,
    sigwait_set: u64,
    deliverable: bool,
) -> bool {
    signal_wake_cuts_deadline(deadline, sigwait_set, deliverable)
}

/// Wake `task_id` for a signal-state change that is NOT known to be a signal
/// it can take: a thread-directed raise it blocks, a job-control stop or
/// continue, a ptrace resume, a vfork release. See [`signal_wake_up`].
pub fn wake_signal(task_id: u64) {
    signal_wake_up(task_id, false);
}

/// Linux `signal_wake_up`: fire `task_id`'s signal waker so its park loop
/// re-checks its wait condition now.
///
/// `deliverable` says the wake is for a signal the thread can take
/// (`wants_signal`: not blocked, or in its sigwait set; an ignored signal was
/// already discarded at generation). Only such a wake reaches Linux's
/// `signal_wake_up`, and it ends ANY `TASK_INTERRUPTIBLE` sleep, a timed
/// one included — the syscall then returns its -EINTR / -ERESTART* as it
/// defines. So it clears the park deadline outright, as the io-waiter wake
/// `wake_one` does. Every other wake leaves a finite deadline alone: the
/// park loop re-parks on a blocked signal, and a timed sleep runs to its
/// deadline. Every sleeper keeps its absolute deadline outside
/// `sleep_deadline_ns` (`blocking_deadline_ns`, its own restart record, a
/// local), so a cleared deadline never re-arms a fresh full timeout.
pub(crate) fn signal_wake_up(task_id: u64, deliverable: bool) {
    // The lookup retains the task while its wait state is accessed.
    let task_state = crate::user_task::with_user_task_ctx(task_id, |uctx| {
        if deliverable {
            uctx.signal_delivery_notified.store(true, Ordering::Release);
        }
        let deadline = uctx.sleep_deadline_ns.load(Ordering::Acquire);
        let sigwait_set = uctx.sigwait_set.load(Ordering::Acquire);
        if signal_wake_cuts_deadline(deadline, sigwait_set, deliverable) {
            uctx.sleep_deadline_ns.store(0, Ordering::Release);
        }
        let precise = uctx.signal_waker.lock().take();
        let fallback = if precise.is_none() {
            uctx.scheduler_waker()
        } else {
            None
        };
        (
            uctx.sem_wait_pending.load(Ordering::Acquire).then(|| {
                (
                    uctx.sem_wait_ipc_ns.load(Ordering::Relaxed),
                    uctx.sem_wait_id.load(Ordering::Relaxed),
                )
            }),
            fallback,
            precise,
        )
    });
    let mut task_state = task_state;
    let waker = task_state
        .as_mut()
        .and_then(|(_, _, waker)| waker.take())
        .or_else(|| {
            let mut g = SIGNAL_WAKERS[signal_waker_shard(task_id)].values.lock();
            g.as_mut().and_then(|m| m.remove(&task_id))
        });
    let had_wait_waker = waker.is_some();
    if let Some(w) = waker {
        w.wake();
    }
    // A wait-specific signal waker exists only while a park site is fully
    // armed. SIGKILL can land after one wake was consumed but before the next
    // park registers, leaving an off-CPU slot asleep despite its pending bit.
    // The task-lifetime scheduler handle is NARF's `try_to_wake_up` fallback:
    // use it only when the precise waiter was absent, avoiding a duplicate
    // wake/refcount round-trip on the normal path.
    if !had_wait_waker {
        if let Some(w) = task_state
            .as_ref()
            .and_then(|(_, scheduler_waker, _)| scheduler_waker.as_ref())
        {
            w.wake_by_ref();
        }
    }
    let sem_wait = task_state.and_then(|(sem_wait, _, _)| sem_wait);
    if let Some((ipc_ns, id)) = sem_wait {
        crate::sysvipc::wake_sem_waiter_for_signal(task_id, ipc_ns, id);
    }
}

pub fn drop_signal_waker(task_id: u64) {
    if crate::task::with_task_local(task_id, |task| {
        task.uctx.signal_waker.lock().take();
    })
    .is_some()
    {
        return;
    }
    let mut g = SIGNAL_WAKERS[signal_waker_shard(task_id)].values.lock();
    if let Some(m) = g.as_mut() {
        m.remove(&task_id);
    }
}

/// Diagnostic (stall-watchdog): does `task_id` currently have a registered
/// signal waker? A task parked with a pending, deliverable signal but NO
/// signal waker cannot be roused by `wake_signal` — it strands until an
/// unrelated wake (backstop IPI, timer) happens to re-poll it. Distinguishing
/// that from an ordinary interruptible park is the whole question for the
/// SMP signal-wake lost-wakeup.
pub fn dbg_has_signal_waker(task_id: u64) -> bool {
    if let Some(present) =
        crate::task::with_task_local(task_id, |task| task.uctx.signal_waker.lock().is_some())
    {
        return present;
    }
    let g = SIGNAL_WAKERS[signal_waker_shard(task_id)].values.lock();
    g.as_ref().is_some_and(|m| m.contains_key(&task_id))
}

// ── Net I/O readiness wakers (epoll/poll) ───────────────────────────
//
// Tasks parked in `epoll_wait`/`poll` register their waker here while
// blocked. When inbound TCP data lands, the net stack calls
// `crate::readiness::notify` → `wake_io_waiters` (installed at boot),
// which clears each waiter's sleep deadline and fires its waker so it
// re-polls readiness immediately. Without this, a parked epoll task
// only re-checks at its next wheel deadline — redis's ~100 ms
// serverCron tick — turning a sub-ms round-trip into ~80 ms.

/// Number of wake-path shards (power of two). `IO_WAKERS` is touched on the
/// RX forwarder per inbound segment (targeted wake of the owning task) AND
/// by every worker that parks/unparks in epoll — a single global lock there
/// serialized the forwarder against all workers. `TCB_OWNER` likewise. Both
/// are keyed by id (task id / tcb id), so sharding decouples the forwarder's
/// per-segment touch (the owner's shard) from unrelated workers' park shards.
const WAKE_SHARDS: usize = 32;

#[inline]
fn io_waker_shard(task_id: u64) -> usize {
    (task_id as usize) & (WAKE_SHARDS - 1)
}

#[inline]
fn tcb_owner_shard(tcb_id: u32) -> usize {
    (tcb_id as usize) & (WAKE_SHARDS - 1)
}

/// Per-shard io-waker state: the parked wakers keyed by task id, plus a
/// pending-wake LATCH. A targeted wake (`wake_io_owner`) for a task with no
/// registered waiter — one still between its readiness check and
/// `register_io_waiter`, or simply not parked — records the task id in `pending`
/// instead of dropping the wake. The next `register_io_waiter` consumes the
/// latch and re-executes instead of parking, closing the scan→register lost-wake
/// race precisely (no periodic backstop, no global-generation spurious re-exec).
/// `wake_all_io_waiters` (the untargeted broadcast fallback) does NOT latch — it
/// has no single target; that rarer race is closed instead by the non-epoll
/// `net_io_wait` park's authoritative per-fd re-check after registering
/// (`poll::installed_poll_files_ready` re-scans the waiter's own installed poll
/// files; epoll parks use `epoll_fd_has_ready`). No coarse global-generation
/// re-exec, no periodic backstop.
struct WakerShard {
    wakers: alloc::collections::BTreeMap<u64, core::task::Waker>,
    pending: alloc::collections::BTreeSet<u64>,
}

static IO_WAKERS: [narf_lib::sync::IrqSafeSpinLock<Option<WakerShard>>; WAKE_SHARDS] =
    [const { narf_lib::sync::IrqSafeSpinLock::new(None) }; WAKE_SHARDS];

pub fn io_waker_init() {
    for shard in IO_WAKERS.iter() {
        let mut g = shard.lock();
        if let Some(old) = g.as_ref() {
            IO_WAITERS_REGISTERED.fetch_sub(old.wakers.len(), core::sync::atomic::Ordering::SeqCst);
        }
        *g = Some(WakerShard {
            wakers: alloc::collections::BTreeMap::new(),
            pending: alloc::collections::BTreeSet::new(),
        });
    }
}

/// How many wakers the I/O waiter registry holds, over all shards. Changed
/// under the shard lock that changes the map.
static IO_WAITERS_REGISTERED: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Whether any task is parked on the I/O waiter registry.
///
/// A provider whose waiters sleep on its own readiness cell uses this to
/// skip the registry wake when nobody is parked there. Read it after the
/// state change has been published under the provider's lock: a task that
/// registers afterwards re-checks its descriptors under that same lock
/// (`poll::installed_poll_files_ready`, `epoll_fd_has_ready`) and sees the
/// change, and one that registered before is counted here.
pub(crate) fn io_waiters_registered() -> bool {
    IO_WAITERS_REGISTERED.load(core::sync::atomic::Ordering::SeqCst) != 0
}

// ── Targeted-wake ownership: TCB id → owning task ───────────────────
//
// Each kernel TCP socket (a listener, set at `listen`; a connection, set
// at `accept`) is owned by the task that created it — which, for the
// servers we run (SO_REUSEPORT workers, redis, netserve), is also the
// task that `epoll_wait`s on it. The net stack notifies readiness keyed
// by TCB id, so `wake_io_waiters` can wake ONLY that owner instead of
// every parked waiter — killing the thundering herd (and, under SMP, the
// cross-core IPI storm of waking workers on other cores). An untracked
// key falls back to wake-all; the lost-wakeup gen guard
// (`epoll_park_gen`) covers the check→park race, so targeting can't
// strand a parked task.
#[allow(clippy::type_complexity)]
static TCB_OWNER: [narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u32, u64>>,
>; WAKE_SHARDS] = [const { narf_lib::sync::IrqSafeSpinLock::new(None) }; WAKE_SHARDS];

/// Record that `task_id` owns the socket backed by kernel `tcb_id`.
pub fn set_tcb_owner(tcb_id: u32, task_id: u64) {
    let mut g = TCB_OWNER[tcb_owner_shard(tcb_id)].lock();
    g.get_or_insert_with(alloc::collections::BTreeMap::new)
        .insert(tcb_id, task_id);
}

/// tcb_id → (`sk_uid`, socket inode) of the socket a kernel TCB backs, for
/// the uid/inode columns of `/proc/net/tcp{,6}` (Linux `sock_i_uid` /
/// `sock_i_ino`). Recorded whenever a socket is wired to a TCB (listen,
/// accept, connect) and dropped with [`clear_tcb_owner`] on close, so a TCB
/// that outlives its socket (FIN_WAIT, TIME_WAIT) reports 0/0 as on Linux.
#[allow(clippy::type_complexity)]
static TCB_SOCKET: [narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u32, (u32, u64)>>,
>; WAKE_SHARDS] = [const { narf_lib::sync::IrqSafeSpinLock::new(None) }; WAKE_SHARDS];

/// Record the socket identity `(uid, inode)` backed by kernel `tcb_id`.
pub fn set_tcb_socket(tcb_id: u32, uid: u32, inode: u64) {
    TCB_SOCKET[tcb_owner_shard(tcb_id)]
        .lock()
        .get_or_insert_with(alloc::collections::BTreeMap::new)
        .insert(tcb_id, (uid, inode));
}

/// `(uid, inode)` of the socket still attached to `tcb_id`, if any.
pub fn tcb_socket(tcb_id: u32) -> Option<(u32, u64)> {
    TCB_SOCKET[tcb_owner_shard(tcb_id)]
        .lock()
        .as_ref()
        .and_then(|m| m.get(&tcb_id).copied())
}

/// Drop the ownership record for `tcb_id` (socket closed / TCB gone).
pub fn clear_tcb_owner(tcb_id: u32) {
    {
        let mut g = TCB_OWNER[tcb_owner_shard(tcb_id)].lock();
        if let Some(m) = g.as_mut() {
            m.remove(&tcb_id);
        }
    }
    if let Some(m) = TCB_SOCKET[tcb_owner_shard(tcb_id)].lock().as_mut() {
        m.remove(&tcb_id);
    }
    // Tear down the durable readiness cell too. Latch POLL_IN|POLL_HUP first so
    // any waiter still armed on it wakes (a closed socket is readable → EOF).
    let mut g = TCB_CELL[tcb_owner_shard(tcb_id)].lock();
    if let Some(m) = g.as_mut() {
        if let Some(cell) = m.remove(&tcb_id) {
            let closed =
                narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP | crate::epoll::EPOLLRDHUP;
            cell.set(closed, 0);
            // Linux wait-queue: fire the close/EOF edge unconditionally.
            cell.notify(closed);
        }
    }
}

fn tcb_owner(tcb_id: u32) -> Option<u64> {
    let g = TCB_OWNER[tcb_owner_shard(tcb_id)].lock();
    g.as_ref().and_then(|m| m.get(&tcb_id).copied())
}

/// tcb_id → durable readiness cell for `InetWired` (kernel-TCP-over-NIC)
/// sockets. Parallels [`TCB_OWNER`]: the TCP RX / close wake path sets edges
/// here so an epoll/poll waiter armed on the cell wakes event-driven (Linux
/// wait-queue + `ep_poll_callback`) instead of forcing an O(N) interest rescan.
/// Populated lazily by [`tcb_cell`] the first time a socket arms/polls; dropped
/// by [`clear_tcb_owner`].
#[allow(clippy::type_complexity)]
static TCB_CELL: [narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u32, alloc::sync::Arc<narf_lib::readiness::Readiness>>>,
>; WAKE_SHARDS] = [const { narf_lib::sync::IrqSafeSpinLock::new(None) }; WAKE_SHARDS];

/// Get-or-create the durable readiness cell for `tcb_id`. Its initial
/// `POLL_OUT` level follows the live TCP send-buffer capacity; a full buffer
/// must let a blocking writer park until an ACK frees space.
pub fn tcb_cell(tcb_id: u32) -> alloc::sync::Arc<narf_lib::readiness::Readiness> {
    let initial = if narf_net::tcp_stack::writable(tcb_id) {
        narf_filesystem::POLL_OUT
    } else {
        0
    };
    let mut g = TCB_CELL[tcb_owner_shard(tcb_id)].lock();
    g.get_or_insert_with(alloc::collections::BTreeMap::new)
        .entry(tcb_id)
        .or_insert_with(|| alloc::sync::Arc::new(narf_lib::readiness::Readiness::new(initial)))
        .clone()
}

/// Associate an existing file-owned readiness cell with a kernel TCP key.
///
/// Connected `InetWired` sockets use [`tcb_cell`] lazily. A listening socket
/// instead owns a `SocketFile::listener_readiness` cell because that same cell
/// also represents loopback connections. Registering the existing cell under
/// the listener TCB id lets `narf_net::readiness::notify(listener_id)` wake
/// blocking `accept()` and epoll waiters through the identical durable path.
/// The caller registers this before publishing the TCB owner; removal is
/// paired with [`clear_tcb_owner`].
pub fn register_tcb_readiness(tcb_id: u32, cell: alloc::sync::Arc<narf_lib::readiness::Readiness>) {
    let mut g = TCB_CELL[tcb_owner_shard(tcb_id)].lock();
    g.get_or_insert_with(alloc::collections::BTreeMap::new)
        .insert(tcb_id, cell);
}

/// Look up an existing cell without creating one (the wake / poll hot path).
pub fn tcb_cell_lookup(tcb_id: u32) -> Option<alloc::sync::Arc<narf_lib::readiness::Readiness>> {
    let g = TCB_CELL[tcb_owner_shard(tcb_id)].lock();
    g.as_ref().and_then(|m| m.get(&tcb_id).cloned())
}

/// Remove `task_id`'s waiter from `tcb_id`'s cell, if the cell exists. No-op
/// otherwise. Called by the socket's `disarm_readiness` for `InetWired`.
pub fn tcb_cell_disarm(tcb_id: u32, task_id: u64) {
    if let Some(cell) = tcb_cell_lookup(tcb_id) {
        cell.disarm(task_id);
    }
}

/// Register `task_id`'s waker as parked on net I/O readiness, and report whether
/// a targeted wake was already latched for it: `true` means a `wake_io_owner`
/// landed in the scan→register window, so the caller must NOT park — re-execute
/// the syscall instead (it re-scans and finds the readiness). Called from the
/// user-task poll routine while a task blocks in epoll/poll.
pub fn register_io_waiter(task_id: u64, waker: core::task::Waker) -> bool {
    let mut g = IO_WAKERS[io_waker_shard(task_id)].lock();
    if let Some(s) = g.as_mut() {
        if s.pending.remove(&task_id) {
            // A targeted wake raced us and was latched — consume it, do not park.
            return true;
        }
        if s.wakers.insert(task_id, waker).is_none() {
            IO_WAITERS_REGISTERED.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        }
    }
    false
}

/// Remove `task_id`'s I/O waker without firing it (the task woke for
/// another reason / is returning from the syscall). Also clears any latched
/// pending wake so a stale latch can't spuriously skip the task's next park.
pub fn drop_io_waiter(task_id: u64) {
    let mut g = IO_WAKERS[io_waker_shard(task_id)].lock();
    if let Some(s) = g.as_mut() {
        if s.wakers.remove(&task_id).is_some() {
            IO_WAITERS_REGISTERED.fetch_sub(1, core::sync::atomic::Ordering::SeqCst);
        }
        s.pending.remove(&task_id);
    }
}

/// Wake every task parked on net I/O readiness. Installed as the
/// `narf_net::readiness` hook at boot; invoked from the TCP receive
/// path when a socket becomes readable. Clears each task's finite
/// sleep deadline so its re-poll falls through to re-check readiness
/// instead of re-parking on the stale deadline.
/// Clear a task's finite sleep deadline (so its re-poll re-checks
/// readiness) and fire its waker.
fn wake_one_inner(task_id: u64, w: core::task::Waker, urgent_handoff: bool) {
    // Deref under the registry lock (see `with_user_task_ctx`) so a concurrent
    // task-exit + box-drop can't free the ctx mid-deref.
    crate::user_task::with_user_task_ctx(task_id, |uctx| {
        uctx.sleep_deadline_ns.store(0, Ordering::Release);
    });
    // Wake-preemption (Linux `wakeup_preempt`): this readiness/futex/IPC wake
    // just made `task_id` runnable, so ask the running task to cede at its next
    // syscall exit and let the wakee run promptly instead of after a fair
    // quantum. Gated by the `wake_preempt` feature and self-wake-filtered inside;
    // a no-op (one gated atomic load) when the feature is off.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if urgent_handoff {
        narf_scheduler::wake_preempt_task(w, task_id);
    } else {
        w.wake();
        narf_scheduler::stackful::note_wake_preempt(task_id);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    w.wake();
}

pub(crate) fn wake_one(task_id: u64, w: core::task::Waker) {
    wake_one_inner(task_id, w, false);
}

/// Wake a task as the direct consumer of the current syscall's successful
/// synchronous handoff. The scheduler may bypass its ordinary batching window
/// when local work is runnable; a remote wakee does not force an empty yield.
pub(crate) fn wake_one_urgent(task_id: u64, w: core::task::Waker) {
    wake_one_inner(task_id, w, true);
}

/// The net readiness hook. `key` is the kernel TCB id of the socket that
/// became ready (a connection's id for data, the listener's id for an
/// accept), or 0 for "unknown". When the key has a known owner task that
/// is currently parked, wake ONLY it (no thundering herd / cross-core
/// wake storm). If the owner is known but not parked it needs no wake —
/// it will re-scan readiness on its next `epoll_wait` (the gen guard
/// covers the race). Untracked keys fall back to waking everyone.
pub fn wake_io_waiters(key: u64) {
    if key != 0 {
        // Reconcile both directions with the live TCP level. RX data and
        // accept-queue events publish POLL_IN; ACKs that release send-buffer
        // space publish POLL_OUT. Keeping POLL_OUT latched while the buffer is
        // full makes a blocking write re-execute in a tight loop and prevents
        // pthread cancellation from reaching userspace.
        if let Some(cell) = tcb_cell_lookup(key as u32) {
            let poll = narf_net::tcp_stack::poll_state(key as u32);
            let readable = poll.readable || narf_net::tcp_stack::listen_has_pending(key as u32);
            // A FIN/RST must also publish RDHUP/ERR/HUP on the cell: an
            // epoll armed for EPOLLRDHUP alone (or relying on the always-on
            // ERR/HUP) otherwise never takes this wake and finds the
            // half-close only on a rescan.
            let live = (if readable {
                narf_filesystem::POLL_IN
            } else {
                0
            }) | (if poll.writable {
                narf_filesystem::POLL_OUT
            } else {
                0
            }) | (if poll.err {
                narf_filesystem::POLL_ERR
            } else {
                0
            }) | (if poll.hup {
                narf_filesystem::POLL_HUP
            } else {
                0
            }) | (if poll.rdhup {
                crate::epoll::EPOLLRDHUP
            } else {
                0
            });
            let directions = narf_filesystem::POLL_IN
                | narf_filesystem::POLL_OUT
                | narf_filesystem::POLL_ERR
                | narf_filesystem::POLL_HUP
                | crate::epoll::EPOLLRDHUP;
            cell.set(live, directions & !live);
            // Linux wait-queue: fire on every RX event, even more data at the
            // same readable level (the token used to cover this edge).
            let event = live
                & (narf_filesystem::POLL_IN
                    | narf_filesystem::POLL_ERR
                    | narf_filesystem::POLL_HUP
                    | crate::epoll::EPOLLRDHUP);
            if event != 0 {
                cell.notify(event);
            }
        }
        if let Some(owner) = tcb_owner(key as u32) {
            // Owner known: targeted wake iff it's parked.
            wake_io_owner(owner);
            return;
        }
        // Untracked key → fall through to wake-all (safety net).
    }
    wake_all_io_waiters();
}

/// Wake ONLY `owner`'s parked I/O waker, if it is parked. The targeted-wake
/// primitive: used by the TCB-keyed net path AND directly by AF_UNIX sends,
/// which are point-to-point and know their peer's reader (the `RingBuf` owner),
/// so they must wake that one task — never the whole parked-poller herd. The
/// waker lives in the owner's shard (keyed by task id). A wrong/absent owner is
/// safe: the readiness generation guard makes the real reader re-poll.
pub(crate) fn wake_io_owner(owner: u64) {
    let waker = {
        let mut g = IO_WAKERS[io_waker_shard(owner)].lock();
        if let Some(s) = g.as_mut() {
            match s.wakers.remove(&owner) {
                w @ Some(_) => {
                    IO_WAITERS_REGISTERED.fetch_sub(1, core::sync::atomic::Ordering::SeqCst);
                    w
                }
                None => {
                    // Owner not parked yet (still between its readiness check and
                    // `register_io_waiter`, or simply running): LATCH the wake so
                    // its next register consumes it instead of dropping it — this
                    // is what closes the scan→register lost-wake race. Idempotent
                    // (a set); a stale latch on a running owner costs at most one
                    // spurious re-exec (re-scan → nothing → re-park).
                    s.pending.insert(owner);
                    None
                }
            }
        } else {
            None
        }
    };
    if let Some(w) = waker {
        // Narrow directed wake (boot flag `io_next`, default off): name this
        // just-woken I/O owner its CPU's next-buddy so the executor dispatches
        // it ahead of the maintenance tasks queued in front of it, cutting the
        // non-halted round-robin ordering tail. Scoped to the targeted I/O wake
        // — never the generic every-wake path that thrashes the executor.
        narf_scheduler::hint_io_next(owner);
        wake_one(owner, w);
    }
}

/// Wake every task parked on net I/O readiness (the conservative
/// fallback for untracked keys — loopback / unix / not-yet-owned).
fn wake_all_io_waiters() {
    // Snapshot + clear EVERY shard under its own lock, then wake outside the
    // locks (wake() may re-enter scheduling / drop an Arc).
    let mut wakers: alloc::vec::Vec<(u64, core::task::Waker)> = alloc::vec::Vec::new();
    for shard in IO_WAKERS.iter() {
        let mut g = shard.lock();
        if let Some(s) = g.as_mut() {
            let taken = core::mem::take(&mut s.wakers);
            IO_WAITERS_REGISTERED.fetch_sub(taken.len(), core::sync::atomic::Ordering::SeqCst);
            wakers.extend(taken);
        }
    }
    for (task_id, w) in wakers {
        wake_one(task_id, w);
    }
}

// ── Current-task lookup shim ───────────────────────────────────────
//
// Same shape as `AS_LOOKUP` — wired in by the kernel boot to
// resolve "what task is running this syscall" without a direct
// `narf_userspace → narf_scheduler` dep cycle.

type TaskIdLookupFn = fn() -> u64;

// Installed during boot and only replaced by sequential kernel tests. An
// atomic callback slot keeps the syscall hot path to one acquire load; the old
// global IRQ-safe lock bounced one cache line between every CPU and masked
// local interrupts around every current-task lookup.
static TASK_LOOKUP: AtomicUsize = AtomicUsize::new(0);

/// Install the function that returns the current task's raw id.
/// Boot wires `|| scheduler::current_task_id().raw()` here.
pub fn install_task_id_lookup(lookup: TaskIdLookupFn) {
    TASK_LOOKUP.store(lookup as usize, Ordering::Release);
    // Filesystem lock waits on a syscall's behalf end on SIGKILL.
    narf_filesystem::killable::install_kill_hooks(&KILL_HOOKS);
    // A synchronous filesystem entry point's wait parks the user task.
    narf_filesystem::sync_wait::install_sync_wait_hooks(&SYNC_WAIT_HOOKS);
    narf_block::stats::install_submitter(|| {
        let tid = current_task_id();
        if tid == 0 {
            return None;
        }
        crate::task::with_task_local(tid, |task| task.storage_io.clone())
    });
    // What an I/O scheduler goes by (`bio_set_ioprio`).
    narf_block::dispatch::install_ioprio(current_ioprio);
    // Disks whose queue has `add_random` on feed completion timings to
    // the CSPRNG pool (`add_disk_randomness`).
    narf_block::knobs::install_disk_randomness(Some(
        narf_filesystem::csprng::add_device_randomness,
    ));
    // dm-crypt table keys given as `:<size>:logon:<desc>` (cryptsetup's
    // default for LUKS2) come from the keyring `add_key` fills.
    narf_block::dm_crypt::install_keyring_lookup(Some(crate::keyring::kernel_key_payload));
    crate::keyring::init();
    narf_block::dm::verity::install_restart(narf_power::system::reboot);
}

static SYNC_WAIT_HOOKS: narf_filesystem::sync_wait::SyncWaitHooks =
    narf_filesystem::sync_wait::SyncWaitHooks {
        in_user_task: || crate::user_task::current_user_task().is_some(),
        park: park_pending_future,
    };

static KILL_HOOKS: narf_filesystem::killable::KillHooks = narf_filesystem::killable::KillHooks {
    current: crate::killable_wait::hook_current,
    pending: crate::killable_wait::hook_pending,
    interrupted: has_interrupting_signal,
    interruptible: |task| {
        let _ = crate::task::with_task_ref(task, |t| {
            t.uctx
                .sleeps_interruptible
                .store(true, core::sync::atomic::Ordering::Relaxed);
        });
    },
    arm: register_signal_waker,
    disarm: drop_signal_waker,
    owner: crate::killable_wait::hook_owner,
};

/// Test hook: drop any installed current-task lookup so
/// `current_task_id()` falls back to 0. The in-kernel smoke tests
/// share one boot, and `TASK_LOOKUP` is a process-global — without a
/// reset, a test that installs a fixed-id lookup leaks it into later
/// tests that assume the default (e.g. signalfd / per-tty pgrp tests).
pub fn __test_reset_task_id_lookup() {
    TASK_LOOKUP.store(0, Ordering::Release);
}

// Only caller is the resctrl kernel test, and `mod resctrl` is
// `#[cfg(target_arch = "x86_64")]`; without the arch gate this helper
// is dead code on aarch64 `kernel-test` builds.
#[cfg(all(any(test, feature = "kernel-test"), target_arch = "x86_64"))]
pub(crate) fn with_test_task_id<R>(lookup: fn() -> u64, f: impl FnOnce() -> R) -> R {
    let previous = TASK_LOOKUP.swap(lookup as usize, Ordering::AcqRel);
    let result = f();
    TASK_LOOKUP.store(previous, Ordering::Release);
    result
}

#[inline]
pub fn current_task_id() -> u64 {
    let raw = TASK_LOOKUP.load(Ordering::Acquire);
    if raw == 0 {
        return 0;
    }
    // SAFETY: the only non-zero values stored in TASK_LOOKUP are complete
    // TaskIdLookupFn pointers. Acquire pairs with the installing release.
    let lookup: TaskIdLookupFn = unsafe { core::mem::transmute(raw) };
    lookup()
}

// ── Sync poll-once helper ──────────────────────────────────────────
//
// Stage-4 syscall handlers run in trap context — they can't `.await`.
// Every Stage-3 in-memory FS (initramfs) returns `Ready` on the
// first poll, so we use a no-op waker + a single `poll`. Disk-backed
// FSes that yield will need a different shape; this is the
// quick-path Stage-4 needs to hook real reads from initramfs.

#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    // SAFETY: vtable holds null-pointer-clean stubs; the waker is
    // never woken (poll_once expects Ready on the first poll).
    // SAFETY: Valid memory or trusted environment
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut ctx = Context::from_waker(&waker);
    // SAFETY: we own `fut` by value; pinning to a stack temporary
    // is the standard "block_on of a !Unpin future".
    // SAFETY: Valid memory or trusted environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut ctx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn raw_waker() -> RawWaker {
    unsafe fn no_clone(_: *const ()) -> RawWaker {
        raw_waker()
    }
    unsafe fn no_op(_: *const ()) {}
    const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
    RawWaker::new(core::ptr::null(), &VTAB)
}

/// Sleep the current stackful syscall task after its future reports `Pending`.
///
/// The future was polled with this task's executor waker, so its completion
/// source is responsible for making the task runnable again. The executor's
/// durable `awake` bit closes the classic register-waker -> sleep race: a wake
/// between `poll()` and `yield_current_stackful()` remains set and causes an
/// immediate re-poll. This is the same waitqueue shape Linux uses for
/// synchronous filesystem I/O, rather than a busy-poll or repeated self-yield.
///
/// Returns `false` only outside a stackful user task (principally kernel-test
/// contexts and architectures which have not enabled own-stack user tasks).
#[inline]
fn park_pending_future(caller: &'static core::panic::Location<'static>) -> bool {
    sleep_pumps::run();
    let Some(uctx) = crate::user_task::current_user_task() else {
        return false;
    };
    if narf_scheduler::stackful::current_stackful_waker().is_none() {
        return false;
    }

    // SAFETY: this is the in-flight task's poller-pinned UserTaskCtx. The
    // continuation stays on this task's private kernel stack while asleep.
    let uc = unsafe { &*uctx };
    let task = current_task_id();
    // What this task waits on, for `/proc/<pid>/stack`: the lock, if a lock
    // is what this poll is waiting for, and otherwise the kernel code that
    // parked it (the `poll_blocking` caller).
    // Which of the lock's waiters this task is (a state dump names the
    // waiter a lock was handed to; this says which task that is).
    let waiter = narf_lib::mutex::take_wait_waiter();
    let site = match narf_lib::mutex::take_wait_site() {
        Some(lock) => {
            PARKED_WAITER.lock().insert(task, waiter);
            lock as *const _ as usize | PARK_SITE_LOCK
        }
        None => caller as *const _ as usize,
    };
    // A synchronous kernel wait: only the future's completion ends it, never
    // a signal — Linux's TASK_UNINTERRUPTIBLE (see `PARK_SITE_UNINTERRUPTIBLE`).
    // Counting it gives the hung-task detector its switch count; this task
    // is the only writer, so a plain load + store is enough. A future that
    // signals do end says so before it returns
    // (`narf_filesystem::killable::KillHooks::interruptible`).
    let interruptible = uc
        .sleeps_interruptible
        .swap(false, core::sync::atomic::Ordering::Relaxed);
    let kind = if interruptible {
        0
    } else {
        let parks = uc
            .uninterruptible_parks
            .load(core::sync::atomic::Ordering::Relaxed);
        uc.uninterruptible_parks
            .store(parks.wrapping_add(1), core::sync::atomic::Ordering::Relaxed);
        PARK_SITE_UNINTERRUPTIBLE
    };
    uc.park_site
        .store(site | kind, core::sync::atomic::Ordering::Relaxed);
    uc.parked_in_syscall
        .store(true, core::sync::atomic::Ordering::Release);
    // SAFETY: a current stackful task and its executor context were verified
    // above; the future's waker is the only path which makes it runnable.
    unsafe { narf_scheduler::stackful::yield_current_stackful() };

    // A stackful resume continues here without re-entering UserTaskFuture::poll,
    // so restore the publication another task may have replaced while we slept.
    crate::user_task::install_current(uctx);
    // Running again: parked on nothing, whatever the syscall does next.
    uc.parked_in_syscall
        .store(false, core::sync::atomic::Ordering::Release);
    uc.park_site.store(0, core::sync::atomic::Ordering::Relaxed);
    PARKED_WAITER.lock().remove(&task);
    true
}

/// `UserTaskCtx::park_site` bit 0: the site is a lock's `lock()` call.
/// `Location` is word-aligned, so the bit is free.
const PARK_SITE_LOCK: usize = 1;

/// `UserTaskCtx::park_site` bit 1: the park is uninterruptible — a
/// synchronous kernel wait (`park_pending_future`: filesystem I/O, a
/// kernel lock) that only the awaited future's completion ends. Every other
/// park (`own_stack_park_until`, the wait4/waitid loop) registers the
/// task's signal waker and is interruptible. This is NARF's
/// TASK_UNINTERRUPTIBLE, which the hung-task detector watches.
pub const PARK_SITE_UNINTERRUPTIBLE: usize = 2;

/// Flag bits of a `park_site` value; the rest is a `&'static Location`.
const PARK_SITE_FLAGS: usize = PARK_SITE_LOCK | PARK_SITE_UNINTERRUPTIBLE;

fn location_text(addr: usize) -> Option<alloc::string::String> {
    if addr == 0 {
        return None;
    }
    // SAFETY: only `&'static Location` addresses are stored in these fields
    // (the flag bits masked off here).
    let site = unsafe { &*((addr & !PARK_SITE_FLAGS) as *const core::panic::Location<'static>) };
    Some(alloc::format!("{}:{}", site.file(), site.line()))
}

fn park_site_of(task: u64) -> usize {
    crate::task::task_get(task).map_or(0, |t| {
        t.uctx.park_site.load(core::sync::atomic::Ordering::Relaxed)
    })
}

/// The mutex waiter id of each task parked on a lock, so a dump that names
/// the waiter a lock was handed to also names the task.
static PARKED_WAITER: narf_lib::sync::IrqSafeSpinLock<BTreeMap<u64, u64>> =
    narf_lib::sync::IrqSafeSpinLock::new(BTreeMap::new());

/// Where task `task` is parked, if it parked waiting for a lock, with the
/// lock waiter id it holds.
pub(crate) fn parked_wait_site(task: u64) -> Option<alloc::string::String> {
    let site = park_site_of(task);
    if site & PARK_SITE_LOCK == 0 {
        return None;
    }
    let text = location_text(site)?;
    Some(match PARKED_WAITER.lock().get(&task).copied() {
        Some(w) if w != 0 => alloc::format!("{text} waiter {w}"),
        _ => text,
    })
}

/// The kernel site that parked task `task`, if it parked on something other
/// than a lock.
pub(crate) fn parked_park_site(task: u64) -> Option<alloc::string::String> {
    let site = park_site_of(task);
    if site & PARK_SITE_LOCK != 0 {
        return None;
    }
    location_text(site)
}

/// The scheduling point task `task` yielded at inside a syscall and is
/// runnable from, if it is there now.
pub(crate) fn yielded_site(task: u64) -> Option<alloc::string::String> {
    location_text(crate::task::task_get(task).map_or(0, |t| {
        t.uctx
            .yield_site
            .load(core::sync::atomic::Ordering::Relaxed)
    }))
}

/// Linux `cond_resched()`: a scheduling point for kernel code with a long
/// way still to go.
///
/// [`poll_blocking`] and [`poll_io_to_completion`] give up the CPU only when
/// a future reports `Pending`. A filesystem operation that completes inside
/// one poll — every btrfs write on a polled block device does — never
/// reports it, so a loop of such operations runs from its first to its last
/// with no scheduling point at all, and every task queued on that CPU waits
/// for the whole loop while other CPUs sit idle. A loop like that calls
/// this between operations, holding no lock.
///
/// Returns `true` when the caller is a task running on its own kernel stack
/// (a syscall): it has yielded to a runnable peer on this CPU, or had none
/// (`sched_yield` semantics — `yield_task_fair`). `false` means there is no
/// such task; an `async` caller then yields through the executor instead.
///
/// Either way this CPU reports an RCU quiescent state, as Linux
/// `cond_resched()` does (`rcu_all_qs`). The executor reports one at every
/// cooperative poll boundary, but a long syscall with nothing else to run
/// on its CPU never gets back there — the yield finds no peer and does not
/// switch — and without a report of its own that CPU would hold every grace
/// period open for the length of the loop while retired memory piled up.
/// The caller is at a point where it could equally have parked, which is
/// the executor's own condition for reporting: no RCU reference is held
/// across it.
///
/// While the task is off its CPU here, `/proc/<pid>/stack` names the caller.
#[track_caller]
pub(crate) fn cond_resched() -> bool {
    {
        // The report is per CPU: stay on this one while it is made.
        let _on_this_cpu = narf_scheduler::stackful::preempt_disable();
        narf_rcu::report_quiescent();
    }
    if narf_scheduler::stackful::current_stackful_waker().is_none() {
        return false;
    }
    let caller = core::panic::Location::caller();
    let uctx = crate::user_task::current_user_task();
    if let Some(uctx) = uctx {
        // SAFETY: as in `park_pending_future`: the in-flight task's
        // poller-pinned context.
        let uc = unsafe { &*uctx };
        uc.yield_site.store(
            caller as *const _ as usize,
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    let yielded = narf_scheduler::stackful::sched_yield_current();
    if let Some(uctx) = uctx {
        // The continuation resumes here without re-entering
        // `UserTaskFuture::poll`: restore the publication a peer replaced.
        crate::user_task::install_current(uctx);
        // SAFETY: as above.
        let uc = unsafe { &*uctx };
        uc.yield_site
            .store(0, core::sync::atomic::Ordering::Relaxed);
    }
    yielded
}

/// Waits that found no task to park and fell back to polling in place.
///
/// With a user task alive this is a CPU held hostage: the caller is the
/// executor thread (or an interrupt-time path), the future can only
/// complete through work other tasks do, and nothing else runs on this CPU
/// until it does. The fallback still finishes the operation — abandoning a
/// polled filesystem future would drop it with a lock held and an update
/// half made — but no production path is supposed to reach it. Kernel
/// tests assert that the paths which used to (address-space teardown,
/// `munmap`) leave this counter alone.
static FALLBACK_WAITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// See [`FALLBACK_WAITS`]. Read by the x86_64 `sys_mmap` tests and the
/// writeback kernel tests only.
#[cfg(any(target_arch = "x86_64", feature = "kernel-test"))]
pub(crate) fn fallback_waits() -> u64 {
    FALLBACK_WAITS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Record one fallback wait and, when a user task could be starved by it,
/// say who is doing it. Rate-limited: the first few, then every 1024th.
#[cold]
fn note_fallback_wait(caller: &core::panic::Location<'_>) {
    let count = FALLBACK_WAITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    if narf_scheduler::live_user_task_count() == 0 {
        // Boot, shutdown and the in-kernel test harness: nobody to starve.
        return;
    }
    if count > 8 && count % 1024 != 0 {
        return;
    }
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "ERROR: filesystem wait with no task to park (cpu held until it completes): {}:{} \
         [occurrence {}]",
        caller.file(),
        caller.line(),
        count
    );
}

/// Drive a filesystem Future to completion inside a synchronous syscall.
/// `Pending` parks a stackful user task until the future's registered waker
/// fires. Outside that execution model, retain a bounded spin-pump solely for
/// kernel tests and early fallback contexts.
#[track_caller]
pub(crate) fn poll_blocking<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    let task_waker = narf_scheduler::stackful::current_stackful_waker();
    // SAFETY: fallback only; the no-op raw waker obeys the RawWaker lifetime
    // contract and never escapes this function.
    let fallback_waker = unsafe { Waker::from_raw(raw_waker()) };
    let waker = task_waker.as_ref().unwrap_or(&fallback_waker);
    let mut ctx = Context::from_waker(waker);
    // SAFETY: we own `fut` by value; pin to the stack temporary.
    let mut pinned = unsafe { Pin::new_unchecked(&mut fut) };
    let mut fallback_polls = 0u64;
    loop {
        // A site noted by whatever this CPU polled before is not ours.
        let _ = narf_lib::mutex::take_wait_site();
        match pinned.as_mut().poll(&mut ctx) {
            Poll::Ready(v) => return Some(v),
            Poll::Pending if task_waker.is_some() => {
                if !park_pending_future(core::panic::Location::caller()) {
                    return None;
                }
            }
            Poll::Pending => {
                if fallback_polls == 0 {
                    note_fallback_wait(core::panic::Location::caller());
                }
                sleep_pumps::run();
                core::hint::spin_loop();
                fallback_polls += 1;
                if fallback_polls == 4_000_000 {
                    return None;
                }
            }
        }
    }
}

/// Drive block-backed filesystem I/O to completion while keeping the same
/// future (and therefore its DMA ownership) alive for the whole sleep. The
/// runtime path has no polling ceiling: completion or cancellation must wake
/// it. Only the non-stackful test fallback retains a finite wedge detector.
#[track_caller]
pub(crate) fn poll_io_to_completion<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    let task_waker = narf_scheduler::stackful::current_stackful_waker();
    // SAFETY: fallback only; see poll_blocking.
    let fallback_waker = unsafe { Waker::from_raw(raw_waker()) };
    let waker = task_waker.as_ref().unwrap_or(&fallback_waker);
    let mut ctx = Context::from_waker(waker);
    // SAFETY: we own `fut` by value; pin to the stack temporary.
    let mut pinned = unsafe { Pin::new_unchecked(&mut fut) };
    let mut fallback_polls = 0u64;
    loop {
        // A site noted by whatever this CPU polled before is not ours.
        let _ = narf_lib::mutex::take_wait_site();
        match pinned.as_mut().poll(&mut ctx) {
            Poll::Ready(v) => return Some(v),
            Poll::Pending if task_waker.is_some() => {
                if !park_pending_future(core::panic::Location::caller()) {
                    return None;
                }
            }
            Poll::Pending => {
                if fallback_polls == 0 {
                    note_fallback_wait(core::panic::Location::caller());
                }
                sleep_pumps::run();
                core::hint::spin_loop();
                fallback_polls += 1;
                if fallback_polls == 2_000_000_000 {
                    return None;
                }
            }
        }
    }
}

// ── Per-task AS lookup shim ────────────────────────────────────────
//
// Handlers need the current task's AddressSpace. `scheduler` is
// a peer crate (we can't depend on it directly — creates a cycle
// via narf-userspace → narf-scheduler → userspace for the AS).
// The kernel wires a lookup function at boot via
// `install_address_space_lookup`.

type AsLookupFn = fn() -> Option<Arc<AddressSpace>>;
type AllAsLookupFn = fn() -> alloc::vec::Vec<Arc<AddressSpace>>;
/// Resolve an ARBITRARY task's address space, not just the caller's.
///
/// `AsLookupFn` answers only "the currently-polling task's", which is all
/// most syscalls need. `process_mrelease(2)` acts on a target named by a
/// pidfd, and Linux's `move_pages(2)` likewise addresses a foreign mm — both
/// were unreachable without this. The scheduler already exposes
/// `address_space_of(id)`; this is the bridge for it, in the same
/// install-at-boot shape as the two above (a direct dependency would close
/// a narf-userspace -> narf-scheduler -> narf-userspace cycle).
type AsForTaskLookupFn = fn(u64) -> Option<Arc<AddressSpace>>;

// Like TASK_LOOKUP, this callback is immutable after boot outside sequential
// tests. Keep address-space-heavy syscalls and private futex operations off a
// global IRQ-disabling callback lock.
static AS_LOOKUP: AtomicUsize = AtomicUsize::new(0);
static AS_FOR_TASK_LOOKUP: AtomicUsize = AtomicUsize::new(0);
static ALL_AS_LOOKUP: narf_lib::sync::IrqSafeSpinLock<Option<AllAsLookupFn>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install the function that resolves "what's the currently-
/// polling task's address space?". The kernel boot code registers
/// `|| scheduler::address_space_of(scheduler::current_task_id())`
/// here; handlers below call through. Absent registration,
/// `current_address_space()` returns `None` and AS-dependent
/// handlers return `InvalidOp`.
pub fn install_address_space_lookup(lookup: AsLookupFn) {
    AS_LOOKUP.store(lookup as usize, Ordering::Release);
}

/// Install the scheduler bridge used by shared-page migration to snapshot all
/// live aliases without introducing a userspace↔scheduler crate cycle.
pub fn install_all_address_spaces_lookup(lookup: AllAsLookupFn) {
    *ALL_AS_LOOKUP.lock() = Some(lookup);
}

/// Install the by-task-id address-space resolver. See [`AsForTaskLookupFn`].
pub fn install_address_space_for_task_lookup(lookup: AsForTaskLookupFn) {
    AS_FOR_TASK_LOOKUP.store(lookup as usize, Ordering::Release);
}

/// The address space of `task`, or `None` when the task has none (a kernel
/// task, or one that has already torn its down) or no resolver is installed.
pub fn address_space_of_task(task: u64) -> Option<Arc<AddressSpace>> {
    let raw = AS_FOR_TASK_LOOKUP.load(Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    // SAFETY: every non-zero AS_FOR_TASK_LOOKUP value was stored from an
    // `AsForTaskLookupFn` by `install_address_space_for_task_lookup`.
    let f: AsForTaskLookupFn = unsafe { core::mem::transmute::<usize, AsForTaskLookupFn>(raw) };
    f(task)
}

/// Test hook — swap the by-task resolver, returning the previous one.
#[doc(hidden)]
pub fn __test_swap_as_for_task_lookup(
    lookup: Option<AsForTaskLookupFn>,
) -> Option<AsForTaskLookupFn> {
    let prev = AS_FOR_TASK_LOOKUP.swap(lookup.map(|f| f as usize).unwrap_or(0), Ordering::AcqRel);
    if prev == 0 {
        None
    } else {
        // SAFETY: as in `address_space_of_task`.
        Some(unsafe { core::mem::transmute::<usize, AsForTaskLookupFn>(prev) })
    }
}

/// Test hook: swap the all-spaces lookup, returning the previous one.
#[doc(hidden)]
pub fn __test_swap_all_address_spaces_lookup(
    lookup: Option<AllAsLookupFn>,
) -> Option<AllAsLookupFn> {
    core::mem::replace(&mut *ALL_AS_LOOKUP.lock(), lookup)
}

pub(crate) fn all_address_spaces() -> alloc::vec::Vec<Arc<AddressSpace>> {
    (*ALL_AS_LOOKUP.lock())
        .map(|lookup| lookup())
        .unwrap_or_default()
}

/// Snapshot the currently-installed AS lookup (for save/restore around a
/// test that temporarily swaps in its own). `None` if none is installed.
pub fn address_space_lookup() -> Option<AsLookupFn> {
    let raw = AS_LOOKUP.load(Ordering::Acquire);
    if raw == 0 {
        None
    } else {
        // SAFETY: every non-zero AS_LOOKUP value was stored from AsLookupFn.
        Some(unsafe { core::mem::transmute::<usize, AsLookupFn>(raw) })
    }
}

/// Restore (or clear) the AS lookup — the counterpart to
/// `install_address_space_lookup` that also accepts `None`.
pub fn restore_address_space_lookup(lookup: Option<AsLookupFn>) {
    AS_LOOKUP.store(lookup.map(|f| f as usize).unwrap_or(0), Ordering::Release);
}

pub(crate) fn current_address_space() -> Option<Arc<AddressSpace>> {
    address_space_lookup().and_then(|lookup| lookup())
}

/// Public re-export of the per-task AS lookup. Used by external
/// subsystems (currently `narf_compat_win`) that need to bound-check
/// user pointers handed to thunks before dereferencing them.
pub fn active_user_as() -> Option<Arc<AddressSpace>> {
    current_address_space()
}

/// Snapshot of the registered kernel-side `(rip, rsp)` exit landing
/// — the same pair `set_exit_landing` writes and `sys_exit_task`
/// reads. Returns `None` when no landing has been registered.
///
/// Win32 `ExitProcess` (now a userspace `compat-win-rt` thunk) calls
/// the native `Syscall::ExitTask` directly — there is no Win32-
/// specific exit path needing to consult this; the helper is left
/// as a public read-only accessor for any future kernel-side
/// component that wants to know the registered landing.
pub fn exit_landing() -> Option<(u64, u64)> {
    let rip = EXIT_LANDING_RIP.load(Ordering::Acquire);
    let rsp = EXIT_LANDING_RSP.load(Ordering::Acquire);
    if rip == 0 {
        None
    } else {
        Some((rip, rsp))
    }
}

// ── Exit-landing registration ──────────────────────────────────────

static EXIT_LANDING_RIP: AtomicU64 = AtomicU64::new(0);
static EXIT_LANDING_RSP: AtomicU64 = AtomicU64::new(0);

/// The kernel registers a (rip, rsp) pair via `set_exit_landing`
/// that the `ExitTask` handler redirects the trap frame to. After
/// the trap `iretq` lands at `rip` with `rsp` as the live stack,
/// the kernel can clean up, unmap the user AS, and move on.
pub fn set_exit_landing(rip: u64, rsp: u64) {
    EXIT_LANDING_RIP.store(rip, Ordering::Release);
    EXIT_LANDING_RSP.store(rsp, Ordering::Release);
}

/// Clear the exit landing.
pub fn clear_exit_landing() {
    EXIT_LANDING_RIP.store(0, Ordering::Release);
    EXIT_LANDING_RSP.store(0, Ordering::Release);
}

// ── Bootstrap — slow-path entry mint per-task config page ──────────
//
// Spec: `abi/specification/spec.md` §3.1. The full Stage-4
// bootstrap mints SubmissionQueue + CompletionQueue ring caps + a
// read-only config page cap. The minimum useful first cut is the
// config-page side: allocate a 4 KiB page in the caller's AS, map
// it R+U, write a header with task-id + ABI version + per-task
// fixed magic so the user library can verify the kernel handed it
// the page. Returns the user virt address.
//
// Future revision will return SQ + CQ caps too via the inline
// result words; today we just return the page pointer. The shape
// is `arg0..=arg5` ignored on entry; on success `value` =
// config-page user vaddr.

#[cfg(feature = "native-ring")]
const ABI_BOOTSTRAP_MAGIC: u32 = 0x4E_41_52_46; // "NARF" LE
#[cfg(feature = "native-ring")]
const ABI_BOOTSTRAP_VERSION: u32 = 3;
/// Ring depth for the kernel-only Arc<Ring> pair. Powers-of-two only.
#[cfg(feature = "native-ring")]
const BOOTSTRAP_RING_DEPTH: u64 = 64;
/// Ring depth for the user-mappable SharedRing pair. Powers-of-two
/// only. Each SharedRing must fit in a single 4 KiB page; 16 entries
/// keeps `SharedRing<Submission, 16>` (2368 bytes) and
/// `SharedRing<Completion, 16>` (1088 bytes) well within budget.
#[cfg(feature = "native-ring")]
pub const BOOTSTRAP_SHARED_RING_DEPTH: usize = 16;

#[repr(C)]
#[cfg(feature = "native-ring")]
struct BootstrapHeader {
    magic: u32,
    version: u32,
    task_id: u64,
    /// Capslot ids the user runtime invokes against. They name
    /// the SQ producer / CQ consumer the kernel-side dispatcher
    /// is bound to.
    sq_cap: u64,
    cq_cap: u64,
    /// Ring depths the kernel chose for this task.
    sq_depth: u32,
    cq_depth: u32,
    /// User vaddr of the shared SubmissionRing page. The user
    /// builds a `SharedProducer<Submission, 16>` against this.
    shared_sq_vaddr: u64,
    /// User vaddr of the shared CompletionRing page. The user
    /// builds a `SharedConsumer<Completion, 16>` against this.
    shared_cq_vaddr: u64,
    /// Depth for the SharedRing pair (must equal
    /// `BOOTSTRAP_SHARED_RING_DEPTH`; carried in the header so the
    /// user runtime can verify rather than hard-code).
    shared_depth: u32,
    _pad: u32,
}

// ── Per-task SQ/CQ store ──────────────────────────────────────────
//
// Bootstrap stores the kernel-side ring halves so the dispatcher
// task (when wired) can pull from the SQ drain + push to the CQ
// producer. Storage is the kernel-side ends only — the user-side
// halves are pointed at by capslot ids written into the config
// page.

use alloc::collections::BTreeMap;
#[cfg(feature = "native-ring")]
use core::sync::atomic::AtomicBool;
#[cfg(feature = "native-ring")]
use narf_abi::{
    completion_channel, submission_channel, Completion, CompletionDrain, CompletionQueue,
    SharedRing, Submission, SubmissionDrain, SubmissionQueue,
};
#[cfg(any(target_arch = "x86_64", feature = "native-ring"))]
use narf_memory::PhysAddr;

/// Kernel-side keep of the ring pair Bootstrap minted for a task.
/// Stored under the task id; SMP-safe via the outer lock.
#[cfg(feature = "native-ring")]
pub struct TaskRings {
    pub sq_drain: SubmissionDrain<64>,
    pub cq_prod: CompletionQueue<64>,
}

#[cfg(feature = "native-ring")]
impl core::fmt::Debug for TaskRings {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TaskRings").finish_non_exhaustive()
    }
}

/// User-side handles paired with the kernel-side ones above. Stored
/// here too so the kernel can still talk to user-side endpoints
/// before the user picks them up via cap (the cap slot id is just
/// a stable opaque key Stage-4 callers exchange).
#[cfg(feature = "native-ring")]
pub struct UserRingEnds {
    pub sq_prod: SubmissionQueue<64>,
    pub cq_drain: CompletionDrain<64>,
}

#[cfg(feature = "native-ring")]
impl core::fmt::Debug for UserRingEnds {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserRingEnds").finish_non_exhaustive()
    }
}

/// Kernel-side handles to the user-mappable shared rings. The
/// physical bases identify the backing pages; the kernel reaches
/// them through the low-4-GiB identity map. `SharedProducer` /
/// `SharedConsumer` are constructed on demand in `sys_ring_kick`.
#[derive(Copy, Clone, Debug)]
#[cfg(feature = "native-ring")]
pub struct SharedRingPair {
    /// Phys base of the SubmissionRing page (kernel reads).
    pub sq_phys: PhysAddr,
    /// Phys base of the CompletionRing page (kernel writes).
    pub cq_phys: PhysAddr,
    /// User vaddrs of the same pages (where the user binds its
    /// own SharedProducer / SharedConsumer halves).
    pub sq_user_vaddr: u64,
    pub cq_user_vaddr: u64,
}

/// A task's kernel-owned shared-ring binding. User-visible header fields
/// never select its owner. Arcs pin backings; authority/image checks gate use.
#[derive(Debug)]
#[cfg(feature = "native-ring")]
pub(crate) struct NativeSession {
    pub(crate) shared: SharedRingPair,
    pub(crate) authority: Arc<narf_scheduler::CallerAuthority>,
    pub(crate) image: u64,
    pub(crate) closed: Arc<AtomicBool>,
    // AddressSpace ownership alone does not retain pages after munmap.
    _ring_pages: [narf_memory::address_space::UserPagePin; 2],
    _address_space: Arc<AddressSpace>,
}

#[cfg(feature = "native-ring")]
impl NativeSession {
    pub(crate) fn context(&self) -> narf_abi::DispatchContext<'_> {
        narf_abi::DispatchContext::new(&self.authority, self.image)
    }
    pub(crate) fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.authority.notify_dispatchers();
        }
    }
}

#[cfg(feature = "native-ring")]
impl Drop for NativeSession {
    fn drop(&mut self) {
        self.close();
    }
}

/// Private current-continuation cell. Readers only borrow through
/// with_current_task_owner; foreign threads never mutate this field.
#[cfg(feature = "native-ring")]
pub(crate) struct NativeSessionSlot(core::cell::UnsafeCell<Option<Arc<NativeSession>>>);
#[cfg(feature = "native-ring")]
// SAFETY: replacement is exclusive to the owning task's executing Bootstrap
// continuation. Reap cannot destroy a Task while its future/continuation runs.
// Cross-task users own their session Arc instead of accessing this cell.
unsafe impl Sync for NativeSessionSlot {}
#[cfg(feature = "native-ring")]
impl NativeSessionSlot {
    pub(crate) const fn new() -> Self {
        Self(core::cell::UnsafeCell::new(None))
    }
    /// Caller must be this Task's executing continuation.
    pub(crate) unsafe fn get(&self) -> Option<&Arc<NativeSession>> {
        // SAFETY: the caller proves serialization with replacement.
        unsafe { (&*self.0.get()).as_ref() }
    }
    /// Caller must be the owner committing exec, with no native-ring borrow.
    pub(crate) unsafe fn clear(&self) {
        // SAFETY: exclusive owner continuation; no borrow escapes this cell.
        let previous = unsafe { (&mut *self.0.get()).take() };
        if let Some(previous) = previous {
            previous.close();
        }
    }
    /// Caller must be this Task's executing continuation with no session borrow.
    pub(crate) unsafe fn replace(&self, session: Arc<NativeSession>) {
        // SAFETY: sole executing continuation; no mutable reference escapes.
        let previous = unsafe { (&mut *self.0.get()).replace(session) };
        if let Some(previous) = previous {
            previous.close();
        }
    }
}

/// Successful exec invalidates all old native bindings before publishing
/// the new image. Retained workers own their backings until they stop.
#[cfg(feature = "native-ring")]
pub(crate) fn native_exec_commit(owner: &crate::task::Task) {
    owner.authority_control.replace_image();
    // SAFETY: called only by this owner's exec continuation, never by a
    // remote observer or while a RingKick borrow is active.
    unsafe { owner.native_session.clear() };
    let previous = BOOTSTRAP_TABLE
        .lock()
        .as_mut()
        .and_then(|map| map.remove(&owner.tid));
    if let Some(previous) = previous {
        previous.session.close();
    }
}

#[derive(Debug)]
#[allow(dead_code)] // fields read by the future dispatcher integration
#[cfg(feature = "native-ring")]
struct PerTaskBootstrap {
    kernel: Option<TaskRings>,
    user: Option<UserRingEnds>,
    shared: Option<SharedRingPair>,
    session: Arc<NativeSession>,
    sq_cap_id: u64,
    cq_cap_id: u64,
}

#[cfg(feature = "native-ring")]
static BOOTSTRAP_TABLE: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, PerTaskBootstrap>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Initialise the per-task bootstrap registry. Boot calls this
/// once before any user task can issue `Syscall::Bootstrap`.
/// This compatibility boot hook is a no-op without `native-ring`.
pub fn bootstrap_init() {
    #[cfg(feature = "native-ring")]
    {
        let previous = BOOTSTRAP_TABLE.lock().replace(BTreeMap::new());
        if let Some(previous) = previous {
            for entry in previous.values() {
                entry.session.close();
            }
        }
    }
}

/// Initialise every per-task state table the new syscalls depend
/// on — convenient single-call wiring for boot paths and test
/// fixtures so they don't have to enumerate every init helper.
/// Idempotent: each underlying init is a `*lock = Some(BTreeMap::new())`
/// or similar, safe to re-run.
///
/// This wires:
///   - bootstrap (per-task SQ/CQ rings)
///   - cwd
///   - brk
///   - sigaction + signal
///   - uid/gid + hostname + rlimit + nice + umask + prctl
///
/// The fd table store needs no counterpart here — its shards are
/// const-initialised and materialise a task's table on first touch
/// (see `crate::fd::with_table`).
/// The `end` argument `fs/file.c::alloc_fd` measures descriptor allocation
/// against: a task's RLIMIT_NOFILE soft limit, or the boot default before the
/// task has rlimits of its own.
pub(crate) fn task_nofile_limit(task: u64) -> u64 {
    read_rlimit(task, RLIMIT_NOFILE_RESOURCE)
        .map(|limit| limit.cur)
        .unwrap_or_else(|| default_rlimits()[RLIMIT_NOFILE_RESOURCE].cur)
}

/// `/proc/narf/tasks`, read-only.
#[derive(Debug)]
struct NarfTasksFile;

impl narf_filesystem::procfs::ProcFile for NarfTasksFile {
    fn read(&self) -> alloc::vec::Vec<u8> {
        narf_tasks_report()
    }
}

/// `/proc/narf/mm_holders`, read-only (sweeps RAM on every read).
#[derive(Debug)]
struct NarfMmHoldersFile;

impl narf_filesystem::procfs::ProcFile for NarfMmHoldersFile {
    fn read(&self) -> alloc::vec::Vec<u8> {
        narf_mm_holders_report()
    }
}

/// `/proc/narf/mm_orphans`, read-only.
#[derive(Debug)]
struct NarfMmOrphansFile;

impl narf_filesystem::procfs::ProcFile for NarfMmOrphansFile {
    fn read(&self) -> alloc::vec::Vec<u8> {
        narf_mm_orphans_report()
    }
}

/// Whether the caller may not sleep. A BPF program's load from a user
/// buffer, for one, faults like this.
fn in_atomic_context() -> bool {
    narf_scheduler::stackful::preempt_count() != 0
        || narf_rcu::reader_nesting() != 0
        || narf_lib::context::in_irq()
}

/// `narf_memory`'s wait for a swap batch. Yielding is enough while the batch
/// only needs its CPU back; one that waits for a disk, or whose task has a
/// lower real-time priority than this one, needs this task to sleep.
fn wait_for_swap_batch(attempt: u32) -> bool {
    const YIELDS: u32 = 16;
    if in_atomic_context() {
        return false;
    }
    if attempt < YIELDS || narf_scheduler::stackful::current_stackful_waker().is_none() {
        return cond_resched();
    }
    poll_blocking(narf_scheduler::narf_time::sleep_ms(1)).is_some()
}

/// Linux's killable folio wait: competitors sleep while one fault owns the
/// page, and SIGKILL can end that sleep without cancelling the owner's I/O.
fn wait_for_demand_owner(
    wait: narf_memory::address_space::DemandPageWait<'_>,
) -> Result<(), narf_memory::AddressSpaceError> {
    use core::future::Future;
    // The wait links its own queue entry once polled: pinned from here on,
    // and recorded so a task dropped while parked here has it unlinked
    // before its stack is retired. The record drops first, the wait last.
    let mut wait = core::pin::pin!(wait);
    // SAFETY: `detach_raw` unlinks exactly this pinned wait's entry and
    // does not block; the scheduler calls it only once this task has
    // stopped for good, while its stack (and so `wait`) is still mapped.
    let stack_wait = core::pin::pin!(unsafe {
        narf_scheduler::stackful::StackWait::new(
            core::ptr::from_ref(&*wait).cast(),
            narf_memory::address_space::DemandPageWait::detach_raw,
        )
    });
    let _record = narf_scheduler::stackful::record_stack_wait(stack_wait.as_ref());
    // No fallback spin inside an executor poll or an IRQ handler. A synchronous
    // caller without its own stack cannot wait for another task to run.
    if in_atomic_context() || narf_scheduler::stackful::current_stackful_waker().is_none() {
        return Err(narf_memory::AddressSpaceError::NotImplemented);
    }
    struct SignalWait {
        task: u64,
        armed: bool,
    }
    impl Drop for SignalWait {
        fn drop(&mut self) {
            if self.armed {
                drop_signal_waker(self.task);
            }
        }
    }
    let mut signal = SignalWait {
        task: current_task_id(),
        armed: false,
    };
    poll_blocking(core::future::poll_fn(|cx| {
        let result = wait.as_mut().poll(cx);
        if result.is_ready() {
            return result;
        }
        // Register before testing pending signals: a kill between the check
        // and park must leave a durable wake, just like the page completion.
        register_signal_waker(signal.task, cx.waker().clone());
        signal.armed = true;
        if current_task_fatal_signal_pending() {
            Poll::Ready(Err(narf_memory::AddressSpaceError::Bus))
        } else {
            Poll::Pending
        }
    }))
    .unwrap_or(Err(narf_memory::AddressSpaceError::Bus))
}

fn proc_net_namespace(
    outer_id: Option<u64>,
) -> Option<narf_filesystem::procfs::net::TableNamespace> {
    use narf_filesystem::procfs::net::TableNamespace;
    let task = match outer_id {
        None => current_task_id(),
        Some(id) => pid_to_task_raw(id).or_else(|| linux_tid_to_task_raw(id))?,
    };
    // Exit marks the task dead before releasing its namespace. Checking after
    // taking the reference prevents a racing exit from exposing the initial namespace.
    #[cfg(feature = "container")]
    let namespace = crate::namespaces::current_net_ns(task)
        .map_or(TableNamespace::Initial, |ns| TableNamespace::Private(ns));
    #[cfg(not(feature = "container"))]
    let namespace = TableNamespace::Initial;
    if outer_id.is_some() && crate::task::task_has_exited(task) {
        return None;
    }
    Some(namespace)
}

pub fn init_per_task_state() {
    bootstrap_init();
    narf_memory::address_space::install_demand_page_wait_hook(wait_for_demand_owner);
    narf_memory::address_space::install_vma_wait_hook(wait_for_swap_batch);
    // Publish the descriptor-allocation bound to the fd table. Until this is
    // installed every table is unbounded, which is what the boot path needs
    // while it seeds stdio into tables whose tasks do not exist yet.
    crate::fd::install_nofile_limit_lookup(task_nofile_limit);
    cwd_init();
    personality_init();
    sigaction_init();
    signal_init();
    crate::cred::reset_all();
    hostname_init();
    // Point `/proc/sys/kernel/{hostname,domainname}` at the UTS namespace.
    //
    // Installed here rather than in `frame::cross_crate_init` because that
    // runs only under `boot-init` and, per bare_main's own note, "never fires
    // under `cargo narf test test`" -- so the files fell back to procfs's private
    // statics in every kernel test, which is the split-brain this wiring
    // exists to remove. `init_per_task_state` runs in both, and
    // `narf-userspace` already depends on `narf-filesystem`, so no third
    // crate has to broker it.
    narf_filesystem::procfs::sys_kernel::install_uts_hooks(
        uts_hostname_for_current,
        uts_set_hostname_for_current,
        uts_domainname_for_current,
        uts_set_domainname_for_current,
    );
    // `/proc/sys/kernel/ns_last_pid` is the caller's pid-namespace cursor,
    // which lives here; same reasoning as the UTS hooks above.
    narf_filesystem::procfs::sys_kernel::install_ns_last_pid_hooks(
        crate::ns_last_pid_for_current,
        crate::set_ns_last_pid_for_current,
    );
    crate::futex_policy::register_sysctls();
    // `/proc/sys/kernel/{sem,msg*,shm*}` are the caller's IPC-namespace
    // limits, which live in `sysvipc`; same reasoning as the two above, and
    // installing them here (rather than only in `frame`'s cross-crate init)
    // is what makes them reachable from the kernel-test harness too.
    narf_filesystem::procfs::sys_kernel::install_ipc_sysctl_hooks(
        crate::proc_ipc_limit_read,
        crate::proc_ipc_limit_write,
    );
    narf_filesystem::procfs::net::install_namespace_resolver(proc_net_namespace);
    // securityfs `lsm` lists the modules `lsm_list_modules(2)` reports;
    // same reasoning as the UTS hooks above.
    crate::lsm::register_securityfs();
    // `queues/rx-<n>/rps_*` and `net.core.rps_sock_flow_entries`; same
    // reasoning as the UTS hooks above.
    crate::rps_files::install();
    // `no_file_caps` and `/sys/kernel/fscaps`; same reasoning.
    crate::file_caps::install();
    // `/proc/net/vlan` (8021q's `vlan_proc_init`); same reasoning.
    crate::vlan_files::install();
    // `queues/tx-<n>/byte_queue_limits/*` and `net.core.dev_weight*`.
    crate::txq_files::install();
    narf_filesystem::procfs::net::register_table(
        "net/unix",
        crate::socket::proc_sockets::render_unix,
    );
    // `/proc/net/tls_stat` (`tls_proc_init`).
    narf_filesystem::procfs::net::register_table("net/tls_stat", crate::socket::render_tls_stat);
    // `/proc/net/xfrm_stat` (`xfrm_proc_init`).
    crate::socket::xfrm::install_proc();
    // `/proc/narf/tasks`: scheduler tasks `/proc` does not list, and what
    // they still hold (see `narf_tasks_report`).
    narf_filesystem::procfs::register_proc("narf/tasks", Arc::new(NarfTasksFile));
    // `/proc/narf/mm_orphans`: address spaces no task reaches, and who still
    // holds them (see `narf_mm_orphans_report`).
    narf_filesystem::procfs::register_proc("narf/mm_orphans", Arc::new(NarfMmOrphansFile));
    narf_filesystem::procfs::register_proc("narf/mm_holders", Arc::new(NarfMmHoldersFile));
    rlimit_init();
    nice_init();
    umask_init();
    prctl_init();
    sched_param_init();
    // W^X JIT grants. `memory/src/wx.rs` has described this capability since
    // it was written; `CapKind::Jit` and `wx::jit_mprotect` are what finally
    // implement it. Swept per-task by `release_task_tables`.
    narf_memory::wx::jit_grants_init();
    pgid_init();
    sid_init();
    ioprio_init();
    wait_init();
    narf_filesystem::fuse_conn::install_request_context_provider(fuse_request_context);
    {
        ctty_init();
        // Wave-76: route PtySlave::ioctl(TIOCSCTTY) into our per-task
        // CTTY table. Hook is global; filesystem crate calls back through
        // a fn pointer to avoid a userspace→filesystem dep cycle.
        narf_filesystem::devfs_pty::set_controlling_tty_hook(set_controlling_tty);
        // Route /dev/console TIOCSCTTY / TIOCNOTTY / TIOCGSID into the same
        // per-task CTTY + session tables so getty/login can claim the console
        // as their session's controlling terminal via /dev/console (or
        // /dev/tty1), not only via a PTY slave.
        narf_filesystem::console_tty::install_ctty_hooks(
            console_tiocsctty,
            console_tiocnotty,
            console_tiocgsid,
        );
        // ISIG characters on a console tty raise their signal at that tty's
        // own foreground process group (Linux `isig` -> `kill_pgrp`).
        narf_filesystem::console_tty::install_signal_pgrp_hook(console_isig_to_pgrp);
        narf_filesystem::vt::install_process_hooks(current_task_id, vt_signal_controller);
        // The console tty's winsize follows the framebuffer console's text
        // grid (Linux `vc_do_resize` → `tty_do_resize`); applied at once if
        // the framebuffer console is already up.
        narf_console::set_text_grid_hook(narf_filesystem::console_tty::grid_changed);
    }
}

/// Reset the registry — test hook; drops every per-task ring set.
#[doc(hidden)]
#[cfg(feature = "native-ring")]
pub fn __test_bootstrap_reset() {
    bootstrap_init();
}

/// Diagnostic: number of tasks that have called Bootstrap.
#[cfg(feature = "native-ring")]
pub fn bootstrap_live_count() -> usize {
    BOOTSTRAP_TABLE
        .lock()
        .as_ref()
        .map(|m| m.len())
        .unwrap_or(0)
}

/// Pull this task's user-side ring ends out of the registry,
/// transferring ownership to the caller. Used by the test
/// harness (and a future relibc shim) to drive the rings from
/// the user side.
#[cfg(feature = "native-ring")]
pub fn take_user_ends(task: u64) -> Option<UserRingEnds> {
    BOOTSTRAP_TABLE.lock().as_mut()?.get_mut(&task)?.user.take()
}

/// Transfer the unique consumer endpoints once. A second take fails without
/// allocating ownerless replacement rings.
#[cfg(feature = "native-ring")]
pub fn take_kernel_ends(task: u64) -> Option<TaskRings> {
    BOOTSTRAP_TABLE
        .lock()
        .as_mut()?
        .get_mut(&task)?
        .kernel
        .take()
}

/// Look up the shared ring pair Bootstrap minted for `task`.
/// Returns the kernel-side phys addresses + user vaddrs so the
/// dispatcher (or `sys_ring_kick`) can attach to the same backing
/// the user binds against. Idempotent.
#[cfg(feature = "native-ring")]
pub fn shared_rings_for(task: u64) -> Option<SharedRingPair> {
    let g = BOOTSTRAP_TABLE.lock();
    g.as_ref()?.get(&task)?.shared
}

/// Monotonic capslot allocator for the SQ/CQ pair. Stage-4
/// structural — Stage-5 routes through the real `capabilities/`
/// table so revoke + transfer work.
#[cfg(feature = "native-ring")]
static NEXT_CAP_ID: AtomicU64 = AtomicU64::new(0x4000_0000);

/// Allocate two phys pages, init a SharedRing in each, map both
/// into `as_ref` at successive vaddrs from the MMAP cursor, and
/// return the kernel-side phys + user vaddr handles.
#[cfg(feature = "native-ring")]
unsafe fn mint_shared_ring_pair(
    as_ref: &alloc::sync::Arc<AddressSpace>,
) -> Result<(SharedRingPair, [narf_memory::address_space::UserPagePin; 2]), ()> {
    type SqRing = SharedRing<Submission, BOOTSTRAP_SHARED_RING_DEPTH>;
    type CqRing = SharedRing<Completion, BOOTSTRAP_SHARED_RING_DEPTH>;
    const _: () = assert!(core::mem::size_of::<SqRing>() <= 4096);
    const _: () = assert!(core::mem::size_of::<CqRing>() <= 4096);

    let sq_frame = narf_memory::alloc_frame().map_err(|_| ())?;
    let cq_frame = match narf_memory::alloc_frame() {
        Ok(frame) => frame,
        Err(_) => {
            narf_memory::free_frame(sq_frame);
            return Err(());
        }
    };
    let sq_phys = sq_frame.start_address();
    let cq_phys = cq_frame.start_address();
    // SAFETY: these fresh allocator frames are exclusively owned here and
    // have not been published in any VMA. Pin before mapping so a sibling
    // unmap or fork can never observe an unretained kernel ring backing.
    let pins = unsafe {
        [
            narf_memory::address_space::UserPagePin::retain_ram(sq_phys),
            narf_memory::address_space::UserPagePin::retain_ram(cq_phys),
        ]
    };
    // SAFETY: identity-mapped low 4 GiB + page-aligned phys.
    unsafe {
        core::ptr::write_bytes(sq_phys.kernel_mut_ptr::<u8>(), 0, 4096);
        core::ptr::write_bytes(cq_phys.kernel_mut_ptr::<u8>(), 0, 4096);
        SqRing::init_in(sq_phys.kernel_mut_ptr::<SqRing>());
        CqRing::init_in(cq_phys.kernel_mut_ptr::<CqRing>());
    }

    let sq_vaddr = MMAP_CURSOR.fetch_add(0x1000, Ordering::Relaxed);
    let cq_vaddr = MMAP_CURSOR.fetch_add(0x1000, Ordering::Relaxed);

    if as_ref
        .map_region(Region {
            base: VirtAddr::new(sq_vaddr),
            len: 0x1000,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::LOCK_EXEMPT,
            phys: alloc::vec![sq_phys].into(),
        })
        .is_err()
    {
        narf_memory::free_frame(sq_frame);
        narf_memory::free_frame(cq_frame);
        return Err(());
    }
    if as_ref
        .map_region(Region {
            base: VirtAddr::new(cq_vaddr),
            len: 0x1000,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::LOCK_EXEMPT,
            phys: alloc::vec![cq_phys].into(),
        })
        .is_err()
    {
        narf_memory::free_frame(cq_frame);
        return Err(());
    }
    // SAFETY: `as_ref` has a valid root and the two SharedRing regions were just
    // registered above; materialize installs PTEs only for those regions.
    // SAFETY: Valid memory or trusted environment
    unsafe { as_ref.materialize() }.map_err(|_| ())?;

    Ok((
        SharedRingPair {
            sq_phys,
            cq_phys,
            sq_user_vaddr: sq_vaddr,
            cq_user_vaddr: cq_vaddr,
        },
        pins,
    ))
}

// ── Open — arg0=path-ptr, arg1=path-len, arg2=mount-path-ptr,
//          arg3=mount-path-len ───────────────────────────────────────
//
// Stage-4 minimum: the user supplies (mount, path-under-mount) as
// two separate strings rather than the POSIX absolute-path
// convention. Resolves the mount, calls `filesystem::resolve` on
// it, installs the resulting `FileOps` in the calling task's fd
// table, returns the new fd. POSIX-shaped path parsing (split a
// single absolute path into mount + relative) lands when the VFS
// has a mount-point matcher.

/// `O_CREAT` — create the file if missing. Bit 6 to match Linux's
/// numeric convention so a libc consumer's `<fcntl.h>` lines up.
pub const O_CREAT: u64 = 0o100;

/// Shared open path. Resolves `path_owned_raw` (relative paths against the
/// task cwd + chroot in the absolute-mount form) and installs the fd. Split
/// out of `sys_open` so `sys_openat` can prepend a directory-fd's path and
/// reuse the exact same resolution / permission / O_CREAT / directory-fd /
/// inotify logic — a real `dirfd` is what sd-device's `chase_symlinks` (behind
/// libudev / elogind seat enumeration) walks with, one `openat` per component.
#[cfg(feature = "container")]
fn proc_namespace_fd_from_path(
    caller: u64,
    path: &str,
    proc_prefix: &str,
) -> Option<alloc::sync::Arc<crate::namespaces::NsFd>> {
    use crate::namespaces::NsFlavour;

    let relative = path.strip_prefix(proc_prefix)?.strip_prefix('/')?;
    let mut components = relative.split('/');
    let process = components.next()?;
    let process_task = match process {
        "self" | "thread-self" => caller,
        visible => {
            let inner = visible.parse::<u64>().ok()?;
            let outer = accept_pid_from(caller, inner)?;
            pid_to_task_raw(outer).or_else(|| linux_tid_to_task_raw(outer))?
        }
    };
    let target_task = match components.next()? {
        "ns" => process_task,
        "task" if process != "thread-self" => {
            let tid = components.next()?.parse::<u64>().ok()?;
            let thread = task_of_visible_tid(tid)?;
            // Match proc_task_lookup: a real tid from a different process
            // must not make an otherwise nonexistent pathname usable.
            if components.next()? != "ns"
                || !same_thread_group(process_task, thread)
                || crate::task::task_get(thread)?.state.load(Ordering::Acquire)
                    == crate::task::TASK_ZOMBIE
            {
                return None;
            }
            thread
        }
        _ => return None,
    };
    let flavour = match components.next()? {
        "uts" => NsFlavour::Uts,
        "net" => NsFlavour::Net,
        "ipc" => NsFlavour::Ipc,
        "pid" => NsFlavour::Pid,
        "mnt" => NsFlavour::Mnt,
        "cgroup" => NsFlavour::Cgroup,
        "user" => NsFlavour::User,
        "time" => NsFlavour::Time,
        "time_for_children" => NsFlavour::TimeForChildren,
        _ => return None,
    };
    if components.next().is_some() {
        return None;
    }
    namespace_fd_for_task(target_task, flavour)
}

/// `fs/open.c::build_open_how` + the flag half of `build_open_flags`, as the
/// legacy `open`/`openat`/`creat` entries apply them. Runs before `getname`
/// in `do_sys_openat2`, so its -EINVAL outranks -EFAULT on the pathname and
/// -EMFILE; callers invoke it before copying the path. Returns the effective
/// flags (O_PATH strips every flag outside `O_PATH_FLAGS`) or a positive
/// errno.
///
/// ```text
///   if (how.flags & O_PATH) how.flags &= O_PATH_FLAGS;          /* build_open_how */
///   if ((flags & (O_DIRECTORY | O_CREAT)) == (O_DIRECTORY | O_CREAT)) return -EINVAL;
///   if (flags & __O_TMPFILE) {
///           if ((flags & O_TMPFILE_MASK) != O_TMPFILE) return -EINVAL;
///           if (!(acc_mode & MAY_WRITE)) return -EINVAL;
///   }
/// ```
fn open_build_flags(flags: u64) -> Result<u64, i64> {
    const O_DIRECTORY: u64 = 0o200000;
    const O_NOFOLLOW: u64 = 0o400000;
    const O_CLOEXEC: u64 = 0o2000000;
    const O_PATH: u64 = 0o10000000;
    const O_TMPFILE_BIT: u64 = 0o20000000;
    let mut flags = flags;
    if flags & O_PATH != 0 {
        flags &= O_DIRECTORY | O_NOFOLLOW | O_PATH | O_CLOEXEC;
    }
    if flags & (O_DIRECTORY | O_CREAT) == (O_DIRECTORY | O_CREAT) {
        return Err(EINVAL);
    }
    if flags & O_TMPFILE_BIT != 0 {
        // O_TMPFILE_MASK = __O_TMPFILE | O_DIRECTORY | O_CREAT; O_CREAT
        // with O_DIRECTORY was refused just above.
        if flags & O_DIRECTORY == 0 {
            return Err(EINVAL);
        }
        // ACC_MODE: O_RDONLY is the only access mode without MAY_WRITE
        // (the "3" ioctl-only mode maps to MAY_READ | MAY_WRITE).
        if flags & 0o3 == 0 {
            return Err(EINVAL);
        }
    }
    Ok(flags)
}

/// `start` is where the walk starts: see [`resolve_from_pin_searchable`].
fn open_impl(
    ctx: &mut dyn TrapContext,
    path_owned_raw: alloc::string::String,
    start: WalkStart,
    flags: u64,
    mnt_ptr: u64,
    mnt_len: usize,
    create_mode: u32,
) {
    // FIFO open-peer rendezvous re-entry: a blocking FIFO `open()` installed
    // its fd and parked waiting for the peer direction (see `open_fifo`); the
    // park RIP-rewound and re-executed this syscall. Resume the peer-check for
    // the already-installed fd instead of re-resolving the path (which would
    // install a second fd and drop the first handle's open count).
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: `uctx` is the live per-task ctx; single-threaded syscall.
        let pending = unsafe {
            (*uctx)
                .fifo_open_pending_fd
                .load(core::sync::atomic::Ordering::Acquire)
        };
        if pending != 0 {
            resume_fifo_open(ctx, (pending - 1) as u32);
            return;
        }
    }
    // `build_open_flags` runs first of all (see `open_build_flags`); the
    // entry points already ran it ahead of their pathname copy, so this only
    // yields the effective (O_PATH-stripped) flags for them.
    let flags = match open_build_flags(flags) {
        Ok(flags) => flags,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // Linux open/openat reject an empty pathname with ENOENT. Do this before
    // cwd normalization: `resolve_from_pin(task, "")` otherwise collapses to
    // the cwd itself and accidentally opens a directory. dbus-broker probes an
    // optional empty path this way; opening cwd produced a regular fd that it
    // added to epoll, yielding an infinite readable-at-EOF loop. It is
    // `getname`'s answer, so it also precedes the descriptor reservation
    // below: `open("", …)` with a full table is ENOENT, not EMFILE.
    if path_owned_raw.is_empty() {
        ctx.set_return(errno_ret(ENOENT)); // -ENOENT
        return;
    }
    // Linux's `FD_ADD(flags, do_file_open(...))` reserves the lowest-free fd
    // before evaluating path lookup or O_CREAT. Apart from preserving exact
    // EMFILE precedence, that ordering is transactional: descriptor exhaustion
    // must not create an inode which the caller never received an fd for.
    let reservation = match fd::reserve(current_task_id()) {
        Some(reservation) => reservation,
        None => {
            ctx.set_return(errno_ret(EMFILE)); // -EMFILE
            return;
        }
    };
    open_impl_reserved(
        ctx,
        path_owned_raw,
        start,
        flags,
        mnt_ptr,
        mnt_len,
        create_mode,
        reservation,
    );
}

/// Continue an `open(2)` transaction after its descriptor number has been
/// reserved. A proc-fd magic link may re-enter this path with its target;
/// carrying the reservation prevents a concurrent `CLONE_FILES` sibling from
/// taking the descriptor number Linux allocated before pathname resolution.
#[allow(clippy::too_many_arguments)]
fn open_impl_reserved(
    ctx: &mut dyn TrapContext,
    path_owned_raw: alloc::string::String,
    start: WalkStart,
    flags: u64,
    mnt_ptr: u64,
    mnt_len: usize,
    create_mode: u32,
    mut reservation: fd::FdReservation,
) {
    // A trailing slash makes the final component a directory lookup
    // (`open_last_lookups`: `if (nd->last.name[nd->last.len]) nd->flags |=
    // LOOKUP_FOLLOW | LOOKUP_DIRECTORY;`), and on the create side it is
    // -EISDIR outright. Captured before normalization strips it.
    let trailing_slash = mnt_len == 0 && path_owned_raw.len() > 1 && path_owned_raw.ends_with('/');
    // Record the access mode (O_RDONLY/O_WRONLY/O_RDWR), O_PATH identity, and
    // the settable status flags (O_NONBLOCK | O_APPEND | O_DIRECT) on the fd, so
    // `fcntl(F_GETFL)` reports both. glibc's `fdopen(fd, "w")` reads the
    // access mode via F_GETFL and rejects the stream with EINVAL if it
    // doesn't match the requested mode — systemd fdopens a `cgroup.procs`
    // it opened O_WRONLY, so a dropped access mode failed that check.
    // (O_NONBLOCK matters on its own for libinput's evdev nodes — see
    // `InputEventFile::nonblock_read_eagain`.)
    let open_status_flags =
        (flags as u32) & (crate::fd::O_ACCMODE | crate::fd::O_SETFL_MASK | crate::fd::O_PATH);
    // `FD_ADD(how->flags, ...)` → `get_unused_fd_flags(O_CLOEXEC)`: the
    // descriptor's close-on-exec bit comes from the open flags whatever the
    // object turns out to be (file, directory, device, O_PATH, ns file).
    let open_fd_flags = if flags & crate::fd::O_CLOEXEC as u64 != 0 {
        crate::fd::FD_CLOEXEC
    } else {
        0
    };
    // O_RDONLY = 0, O_WRONLY = 1, O_RDWR = 2. Bits 0..1 of flags. What is
    // asked of the inode is `ACC_MODE`, "\004\002\006\006"[mode]: mode 3 asks
    // for reading and writing, though the file it opens does neither.
    let access_mode = flags & 0o3;
    let want_r = access_mode != 1;
    let want_w = access_mode != 0;
    let opens_r = crate::fd::opened_for_reading(access_mode as u32);
    let opens_w = crate::fd::opened_for_writing(access_mode as u32);
    let landlock_open = crate::landlock::OpenFor {
        read: opens_r,
        write: opens_w,
        exec: false,
    };
    let task = current_task_id();
    // `build_open_flags`: `if (flags & O_EXCL) { ... flags |= O_NOFOLLOW; }`
    // under O_CREAT — an exclusive create never follows a final symlink, so a
    // dangling link is EEXIST rather than a file created at its target.
    const O_EXCL: u64 = 0o200;
    let excl_create = flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL);
    // O_DIRECTORY or a trailing slash: the final object must be a directory
    // (`do_open`: `if ((nd->flags & LOOKUP_DIRECTORY) && !d_can_lookup(...))
    // return -ENOTDIR;`).
    let want_dir = flags & 0o200000 != 0 || trailing_slash;
    // Resolve relative paths against the task's cwd and collapse
    // `.`/`..` (absolute-mount form only; the explicit-mount form below
    // keeps its already-relative-to-the-mount path). This is what makes
    // `ls` (which opens ".") and any relative open work from a shell.
    //
    // `link_path_walk` asks for search permission on every directory on the
    // way, so a file is out of reach behind a directory that is.
    let (path_owned, search) = if mnt_len == 0 {
        match resolve_from_pin_searchable(task, &path_owned_raw, start) {
            Ok(found) => found,
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        }
    } else {
        (path_owned_raw, new_search(0, None))
    };
    // Filesystem-local resolution restarts an absolute symlink at the root of
    // the filesystem containing that link. Linux instead restarts at the
    // task's VFS root, which may cross a mount boundary (for example a distro
    // unit masked by `/etc/systemd/system/foo.service -> /dev/null`). Expand
    // those links through the current mount table before the final lookup.
    // O_NOFOLLOW still preserves a final link, while intermediate links must
    // always be traversed.
    const O_NOFOLLOW: u64 = 0o400000;
    let follow_final = flags & O_NOFOLLOW == 0 && !excl_create;
    let proc_magic_path = chroot_path_matches(task, &path_owned, "/proc", true);
    // `RESOLVE_NO_MAGICLINKS`: `nd_jump_link` refuses with -ELOOP before it
    // jumps. NARF's magic links are the procfs ones — `/proc/self/fd/N` and
    // `/proc/<pid>/ns/<flavour>` — and they are reached through the
    // `proc_magic_path` branches below rather than by reading a symlink
    // target, so the refusal belongs here rather than in the resolver.
    // ELOOP, matching the flag's sibling `RESOLVE_NO_SYMLINKS`: what the
    // caller hit was a link it asked not to traverse.
    if proc_magic_path
        && current_resolve_scope().is_some_and(|s| s.no_magiclinks)
        && proc_path_crosses_magic_link(task, &path_owned, follow_final)
    {
        ctx.set_return(errno_ret(ELOOP)); // -ELOOP
        return;
    }
    let mut fast_create =
        if mnt_len == 0 && !proc_magic_path && flags & O_CREAT != 0 && flags & 0o400000 == 0 {
            resolve_create_fast(&path_owned)
        } else {
            None
        };
    let fast_create_mount_id = fast_create.as_ref().map(FastCreateResolution::mount_id);
    let path_owned = if fast_create.is_some() {
        path_owned
    } else if mnt_len == 0 && !proc_magic_path {
        // Under an `openat2` scope a refusal is the ANSWER, not a reason to
        // fall back: `unwrap_or(path_owned)` would hand the caller the very
        // path it asked the kernel to refuse. Outside one, an unresolvable
        // path keeps the long-standing "use it as written and let the
        // lookup fail" behaviour, which is what the other callers rely on.
        // A directory on the link's way that may not be searched is an answer
        // either way.
        match resolve_vfs_symlink_path_searchable(&path_owned, follow_final, search) {
            Ok(resolved) => resolved,
            Err(errno) if errno == -EACCES || current_resolve_scope().is_some() => {
                pressure_ns_diag::report("open-scope", errno, &path_owned, flags, None);
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
            Err(_) => path_owned,
        }
    } else {
        path_owned
    };
    let path: &str = &path_owned;

    // `/dev/fd/N` is the ordinary devtmpfs symlink `/proc/self/fd/N`. The
    // VFS resolver above correctly crosses that mount boundary, but proc fd
    // links are magic links rather than filesystem-local symlinks: following
    // one reopens the descriptor, it does not look up a literal procfs node.
    // Check *after* VFS resolution as well as the direct `/proc/...` case, so
    // Bash process substitution (`< <(command)`) can open `/dev/fd/N`.
    //
    // Keep the pre-reserved descriptor through a path-backed reopen. Dropping
    // it and calling `open_impl` again would let a CLONE_FILES sibling steal
    // the lowest free number while this task is resolving the target.
    let proc_fd_magic = if mnt_len == 0 && follow_final {
        parse_proc_fd_magic_link(task, path)
    } else {
        None
    };
    if proc_fd_magic.is_some() && current_resolve_scope().is_some_and(|s| s.no_magiclinks) {
        ctx.set_return(errno_ret(ELOOP)); // -ELOOP
        return;
    }
    if let Some((owner, n)) = proc_fd_magic {
        // `/proc/<pid>/fd/N` is the PID's descriptor N. Resolving N in the
        // caller's own table reopened whatever the caller happened to hold
        // there (its stdin, say), so a diagnostic that opened another
        // process's pty through it got ENOTTY from its FIONREAD.
        // `proc_pid_get_link`: following it needs `proc_fd_access_allowed`,
        // i.e. `ptrace_may_access(task, PTRACE_MODE_READ_FSCREDS)`.
        if owner != task && !ptrace_may_access_mode(task, owner, PtraceCreds::Fs) {
            ctx.set_return(errno_ret(EACCES)); // -EACCES
            return;
        }
        if let Some(target) = fd_path_for_task(owner, n).filter(|p| p.starts_with('/')) {
            // `nd_jump_link` lands on the file: there is no way to it.
            let start = WalkStart::at(&target, fd_inode(owner, n));
            open_impl_reserved(ctx, target, start, flags, 0, 0, create_mode, reservation);
            return;
        }

        // Anonymous descriptors (pipes, sockets, memfds, eventfds) have no
        // filesystem pathname to walk. The proc magic link therefore obtains
        // another reference to the same object, with a fresh per-open
        // description and the caller's requested status/fd flags.
        let source = fd::with_table(owner, |table| {
            Some((table.get(n)?.ops.clone(), table.description(n)?))
        })
        .flatten();
        let Some((ops, source)) = source else {
            // A stale proc fd link is a dangling link, not EBADF from an
            // operation on a caller-supplied descriptor.
            ctx.set_return(errno_ret(ENOENT));
            return;
        };
        // A file whose name is gone is still an inode with a mode, on a
        // mount: `may_open` and `mnt_want_write` ask about it as about any
        // other, and holding it open for reading is not leave to write it.
        if let Some(name) = source.name() {
            if name.deleted && flags & u64::from(crate::fd::O_PATH) == 0 {
                let may_write = want_w || flags & 0o1000 != 0;
                let mut allowed = may_open_inode(task, &*ops, want_r, may_write);
                if allowed.is_ok() && (opens_w || flags & 0o1000 != 0) {
                    allowed = mnt_want_write(&name.path).map_err(|errno| -errno);
                }
                if allowed.is_ok() && inode_flags_refuse_open(&*ops, flags, want_w, may_write) {
                    allowed = Err(EPERM);
                }
                if let Err(errno) = allowed {
                    ctx.set_return(errno_ret(errno));
                    return;
                }
            }
        }
        // An `O_PATH` open has no `security_file_open`.
        if flags & crate::fd::O_PATH as u64 == 0 {
            match crate::landlock::reopen(task, &source, &*ops, landlock_open) {
                Ok(denied) => reservation.deny_landlock(denied),
                Err(errno) => {
                    ctx.set_return(errno_ret(errno));
                    return;
                }
            }
        }
        let fd_flags = if flags & crate::fd::O_CLOEXEC as u64 != 0 {
            crate::fd::FD_CLOEXEC
        } else {
            0
        };
        let new_fd = reservation.install(crate::fd::FdEntry {
            ops,
            offset: 0,
            flags: fd_flags,
            status_flags: open_status_flags,
        });
        match new_fd {
            Some(fd) => {
                crate::mqueue::register_fd_reopened(task, fd, &source);
                ctx.set_return(SyscallReturn::ok(fd as u64));
            }
            None => ctx.set_return(errno_ret(EMFILE)), // -EMFILE
        }
        return;
    }

    // `/proc/<pid>/{root,cwd,exe}` are magic links too, and following one has
    // to restart the walk at the TASK's root rather than inside procfs — see
    // `proc_task_link_target`. Checked after the fd links (whose targets may
    // be anonymous and have no pathname at all) and only when the final
    // component is actually being followed.
    if mnt_len == 0 && follow_final {
        // A trailing slash does NOT exempt the link: `open_last_lookups` adds
        // LOOKUP_FOLLOW | LOOKUP_DIRECTORY for one, so `open("…/root/")`
        // follows the link and then demands a directory. Match on the path
        // without it and put it back on the target, which is what carries the
        // directory requirement into the restarted walk.
        let probe = if path.len() > 1 {
            path.trim_end_matches('/')
        } else {
            path
        };
        if let Some(target) = proc_task_link_target(task, probe) {
            if current_resolve_scope().is_some_and(|s| s.no_magiclinks) {
                ctx.set_return(errno_ret(ELOOP)); // -ELOOP
                return;
            }
            // A target that re-enters as the same host path would recurse
            // forever. No current link can produce one (a root, cwd or exe is
            // never itself a `/proc/<pid>/{root,cwd,exe}` path), so this is a
            // guard against a future one, not a live case.
            if apply_chroot(&target) == probe {
                ctx.set_return(errno_ret(ELOOP)); // -ELOOP
                return;
            }
            let target = if trailing_slash {
                alloc::format!("{}/", target.trim_end_matches('/'))
            } else {
                target
            };
            let start = WalkStart::at(&target, proc_task_link_inode(task, probe));
            open_impl_reserved(ctx, target, start, flags, 0, 0, create_mode, reservation);
            return;
        }
    }

    // `open_last_lookups`, create side: once the parent has been walked,
    // `if (unlikely(nd->last.name[nd->last.len])) return ERR_PTR(-EISDIR);`
    // — `open("x/", O_CREAT)` is EISDIR whether `x` is missing, a file or a
    // directory. A parent that does not resolve fails its walk first
    // (ENOENT / ENOTDIR). Checked before anything below can create `x`.
    if trailing_slash && flags & O_CREAT != 0 {
        let parent = match path.rsplit_once('/') {
            Some(("", _)) => "/",
            Some((parent, _)) => parent,
            None => "/",
        };
        let errno = if resolve_dir_absolute(parent).is_some() {
            EISDIR
        } else {
            searched_lookup_errno(path, None)
        };
        ctx.set_return(errno_ret(errno));
        return;
    }

    // RLIMIT_NOFILE is enforced by the fd table itself now, so every
    // allocation site reports -EMFILE the same way. The pre-check that used
    // to live here counted OPEN descriptors, but `alloc_fd` bounds the
    // descriptor NUMBER: `if (fd >= end) error = -EMFILE`. With a sparse
    // table the two disagree — a task holding fds 0-2 and 900 is nowhere near
    // its 1024 limit by count, yet Linux lets it keep opening until the
    // lowest free number reaches 1024, and this check would have stopped it
    // at an unrelated point. Positional is the rule; the table applies it.

    // Following a proc namespace magic link yields an nsfs-like fd whose
    // held namespace can be consumed by setns(2). O_PATH|O_NOFOLLOW must
    // still open the symlink itself, so leave that case to the nofollow path.
    #[cfg(feature = "container")]
    if mnt_len == 0 && flags & 0o400000 == 0 {
        let proc_prefix = apply_chroot("/proc");
        if let Some(nsfd) = proc_namespace_fd_from_path(task, path, &proc_prefix) {
            let ops: Arc<dyn narf_filesystem::FileOps> = nsfd;
            let new_fd = reservation.install(crate::fd::FdEntry {
                ops,
                offset: 0,
                flags: open_fd_flags,
                status_flags: open_status_flags,
            });
            match new_fd {
                Some(n) => {
                    crate::mqueue::register_fd_path(task, n, path, current_mount_id_at(path));
                    ctx.set_return(SyscallReturn::ok(n as u64));
                }
                None => ctx.set_return(errno_ret(EMFILE)), // -EMFILE
            }
            return;
        }
    }

    // O_TMPFILE: create an unnamed (nameless) regular inode inside the
    // directory named by `path`, and hand back a normal read/write fd to
    // it. The inode has no name until `linkat(fd, "", …, AT_EMPTY_PATH)`
    // materialises it (see `sys_linkat`). It lives on the SAME tmpfs/memfs
    // that backs the target directory, so `link_node` can file it in
    // later. If the directory's filesystem can't hold such a node
    // (`supports_tmpfile()` is false — ext2 / a read-only backing), report
    // -EOPNOTSUPP so callers (systemd, Qt QSaveFile, libc tmpfile) fall
    // back to a named temp + rename. Linux ref: `vfs_tmpfile` →
    // `shmem_tmpfile`. `__O_TMPFILE` is set with O_DIRECTORY in the full
    // `O_TMPFILE` value; the directory arg is not itself opened.
    const O_TMPFILE_BIT: u64 = 0o20_000_000; // __O_TMPFILE (x86_64)
    if flags & O_TMPFILE_BIT != 0 && mnt_len == 0 {
        let dir = resolve_dir_absolute(path);
        // `do_tmpfile` takes `mnt_want_write`, then `vfs_tmpfile` asks for
        // `fsuidgid_has_mapping` and `inode_permission(idmap, dir, MAY_WRITE |
        // MAY_EXEC)`, all before it looks whether the filesystem has a tmpfile operation.
        if let Some(dir) = &dir {
            if let Err(errno) = mnt_want_write(path).and_then(|()| may_create_in(&**dir, task)) {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        }
        match dir {
            Some(dir) if dir.supports_tmpfile() => {
                // The rights to an unnamed file are those of its directory.
                match crate::landlock::tmpfile_open(task, path, &*dir, landlock_open) {
                    Ok(denied) => reservation.deny_landlock(denied),
                    Err(errno) => {
                        ctx.set_return(errno_ret(errno));
                        return;
                    }
                }
                // Linux `vfs_tmpfile`: the anonymous inode is born with the
                // CALLER's requested mode (& ~umask) and `inode_init_owner`
                // ownership — the creating task's fsuid/fsgid — NOT a hardcoded
                // root:0600. Qt's QSaveFile/QTemporaryFile (KConfig's atomic
                // config writer) creates via O_TMPFILE then `linkat()`s the node
                // into place; a root:0600 temp made the plasmalogin greeter's own
                // ~/.config/kdedefaults/* files unreadable to it (uid 957) once
                // linked — KConfig reported "inaccessible config location" and the
                // greeter never rendered.
                let tmp_mode = if create_mode & 0o7777 != 0 {
                    (create_mode & !current_umask()) & 0o7777
                } else {
                    0o600
                };
                let node = match poll_blocking(dir.tmpfile(tmp_mode)) {
                    Some(Ok(node)) => node,
                    Some(Err(narf_filesystem::FsError::Unsupported)) => {
                        // memfs predates the generic tmpfile hook and can
                        // safely accept the anonymous in-memory node.
                        narf_filesystem::new_anon_memfile()
                    }
                    _ => {
                        ctx.set_return(errno_ret(EOPNOTSUPP));
                        return;
                    }
                };
                // inode_init_owner: stamp the creating task's fsuid/fsgid so a
                // later `linkat` materialises a file the creator actually owns.
                let accessor = current_accessor(task);
                let _ = poll_blocking(node.set_owners(accessor.uid, accessor.gid));
                // `if (!(open_flag & O_EXCL)) inode_state_set(inode, I_LINKABLE)`.
                if flags & O_EXCL != 0 {
                    node.forbid_first_link();
                }
                let new_fd = reservation.install(crate::fd::FdEntry {
                    ops: node,
                    offset: 0,
                    flags: open_fd_flags,
                    status_flags: open_status_flags,
                });
                match new_fd {
                    Some(n) => {
                        crate::mqueue::register_fd_tmpfile(
                            task,
                            n,
                            path,
                            current_mount_id_at(path),
                            &dir,
                        );
                        ctx.set_return(SyscallReturn::ok(n as u64));
                    }
                    None => ctx.set_return(errno_ret(EMFILE)), // -EMFILE
                }
            }
            // Directory resolves but its FS can't hold an anonymous inode:
            // EOPNOTSUPP so the caller falls back rather than treating it as
            // fatal.
            Some(_) => ctx.set_return(errno_ret(EOPNOTSUPP)), // -EOPNOTSUPP
            // No directory there. `do_tmpfile` walks the path with
            // LOOKUP_DIRECTORY first, so this is the walk's own answer — a
            // non-directory is -ENOTDIR and a missing one -ENOENT — not a
            // capability of the filesystem (EOPNOTSUPP would send the caller
            // to its named-temp fallback in a directory that isn't there).
            None => {
                let errno = if stat_path_dir_aware(path).is_some() {
                    ENOTDIR
                } else {
                    searched_lookup_errno(path, None)
                };
                ctx.set_return(errno_ret(errno));
            }
        }
        return;
    }

    // `do_open`: `if ((open_flag & O_EXCL) && !(file->f_mode & FMODE_CREATED))
    // return -EEXIST;` — any existing object at the final component, a
    // directory or a (possibly dangling) symlink included, since O_EXCL made
    // the final lookup non-following. This open path never checked O_EXCL,
    // so `O_CREAT|O_EXCL` on an existing file silently opened it: lock-file
    // and mkstemp-style callers all believed they had created a fresh file.
    if excl_create && mnt_len == 0 {
        let exists = match fast_create.as_ref() {
            Some(FastCreateResolution::Existing { .. }) => true,
            Some(FastCreateResolution::Missing { .. }) => false,
            None => {
                current_resolve_absolute(path, |fs, root, rel| {
                    if rel.is_empty() {
                        fs.root_file()
                    } else {
                        poll_blocking(narf_filesystem::resolve_async_dentry_nofollow(root, rel))
                            .and_then(|r| r.ok())
                    }
                })
                .flatten()
                .is_some()
                    || resolve_dir_absolute(path).is_some()
            }
        };
        if exists {
            ctx.set_return(errno_ret(EEXIST)); // -EEXIST
            return;
        }
    }

    // O_NOFOLLOW: don't follow a final-component symlink. With O_PATH this
    // opens the symlink node ITSELF (the caller then readlink()s it); without
    // O_PATH, POSIX open(O_NOFOLLOW) on a symlink is -ELOOP. sd-device's
    // chase_symlinks opens each component O_PATH|O_NOFOLLOW, fstat()s it, and
    // readlinkat()s any symlink to resolve it to its target — following it
    // here instead reported the pre-resolution path (`/sys/dev/char/226:0`),
    // which sd-device then rejects as "outside of sysfs". Resolve the parent
    // (following symlinks) and look the leaf up WITHOUT following it.
    const O_PATH: u64 = 0o10000000;
    if flags & O_NOFOLLOW != 0 && mnt_len == 0 {
        // Look the leaf up WITHOUT following a trailing symlink, driving the
        // ASYNC resolver: on a disk-backed rootfs (ext2) the sync `lookup`
        // is stubbed (block reads can't run synchronously), so a sync
        // parent-lookup never sees an on-disk symlink and every
        // O_NOFOLLOW|O_PATH open silently followed it. That broke
        // `chase_symlinks`/`open_os_release_at` (systemd, sd-device), which
        // walk a path one `openat(…, O_NOFOLLOW|O_PATH)` per component and
        // `readlinkat()` each symlink — following the final component here
        // handed them the target instead of the link. `resolve_async_nofollow`
        // follows intermediate symlinks but returns a final symlink as-is.
        let leaf = current_resolve_absolute(path, |_fs, root, rel| {
            poll_blocking(narf_filesystem::resolve_async_dentry_nofollow(root, rel))
                .and_then(|r| r.ok())
        })
        .flatten();
        if let Some(lops) = leaf {
            if lops.stat().mode.file_type == narf_filesystem::FileType::Symlink {
                // An unfollowed symlink is not a directory: O_DIRECTORY
                // reports that (-ENOTDIR, `complete_walk`'s LOOKUP_DIRECTORY
                // check) before `may_open` can reach its S_IFLNK -ELOOP, and
                // for O_PATH as well as a real open.
                if want_dir {
                    ctx.set_return(errno_ret(ENOTDIR)); // -ENOTDIR
                    return;
                }
                if flags & O_PATH == 0 {
                    ctx.set_return(errno_ret(ELOOP)); // -ELOOP
                    return;
                }
                let new_fd = reservation.install(crate::fd::FdEntry {
                    ops: lops,
                    offset: 0,
                    flags: open_fd_flags,
                    status_flags: open_status_flags,
                });
                match new_fd {
                    Some(n) => {
                        crate::mqueue::register_fd_path(task, n, path, current_mount_id_at(path));
                        ctx.set_return(SyscallReturn::ok(n as u64));
                    }
                    None => ctx.set_return(errno_ret(EMFILE)), // -EMFILE
                }
                return;
            }
            // Not a symlink (a regular file leaf) — fall through to the normal
            // resolve; O_NOFOLLOW only constrains symlinks.
        }
        // Leaf absent via parent-lookup (a directory-only node, or O_CREAT) —
        // fall through to the directory / O_CREAT handling below.
    }

    // Two shapes:
    // - Absolute: arg2/arg3 = (0, 0). The path itself is `/foo/bar`;
    //   the registry finds the longest-matching mount.
    // - Explicit-mount: arg2/arg3 = (ptr, len). The path is relative.
    //   Useful when the caller already knows the mount.
    // A walk that could not be carried out — the device failed, this task
    // was killed while it waited, memory ran out — is the open's error, as
    // `lookup_slow`'s ERR_PTR is in `path_openat`. It is not a miss: the
    // directory and O_CREAT fallbacks below must not run on it.
    let mut walk_failure: Option<narf_filesystem::FsError> = None;
    // The directory the walk found the file in (Linux `dget_parent` of the
    // opened dentry), for the open's check against it below.
    let mut open_parent: Option<Arc<dyn narf_filesystem::DirOps>> = None;
    let ops =
        if let Some(FastCreateResolution::Existing { node, parent, .. }) = fast_create.as_ref() {
            open_parent = Some(Arc::clone(parent));
            Some(Arc::clone(node))
        } else if fast_create.is_some() {
            None
        } else if mnt_len == 0 {
            current_resolve_absolute(path, |fs, root, rel| {
                if rel.is_empty() {
                    // A file-rooted mount (mount --bind of a file) resolves to the
                    // file at its own path; a directory-rooted mount yields None
                    // here and is handled by the directory branch below.
                    fs.root_file()
                } else {
                    match poll_blocking(narf_filesystem::resolve_async_dentry_parent(root, rel))? {
                        Ok((file, parent)) => {
                            open_parent = parent;
                            Some(file)
                        }
                        Err(error) => {
                            if error.stops_lookup() {
                                walk_failure = Some(error);
                            }
                            None
                        }
                    }
                }
            })
            .flatten()
        } else {
            let mount_owned = match copy_user_path(mnt_ptr, mnt_len) {
                Some(s) => s,
                None => {
                    ctx.set_return(errno_ret(EFAULT)); // -EFAULT
                    return;
                }
            };
            narf_filesystem::registry()
                .with_mount_root(&mount_owned, |_fs, root| {
                    let (file, parent) =
                        poll_blocking(narf_filesystem::resolve_async_dentry_parent(root, path))?
                            .ok()?;
                    open_parent = parent;
                    Some(file)
                })
                .flatten()
        };
    if let (None, Some(error)) = (ops.as_ref(), walk_failure) {
        ctx.set_return(errno_ret(copy_fs_errno(error)));
        return;
    }

    // Directory open: hand back a directory fd (a `DirFdFile` carrying the
    // `DirOps`) when the path names a directory, either because it didn't
    // resolve to a `FileOps` at all or because it resolved to a
    // directory-typed node. `opendir`/`getdents64`/`ls` depend on this, and
    // it runs before the O_CREAT branch so `open(dir, O_RDONLY)` succeeds.
    //
    // `resolved_is_dir` covers a synthetic FS that returns a subdirectory
    // (e.g. `/proc/<pid>/fd`) from `lookup()` as a directory-typed `FileOps`
    // marker so the path resolver can descend into it: route it through
    // `resolve_dir_absolute` to get a real `DirFdFile` whose `as_dir()` is
    // `Some`, rather than opening the marker as a plain file.
    let resolved_is_dir = ops
        .as_ref()
        .map(|o| o.stat().mode.file_type == narf_filesystem::FileType::Dir)
        .unwrap_or(false);
    // A directory cannot be opened for writing: `do_open`'s
    // `if (open_flag & O_CREAT) { ... if (d_is_dir(...)) return -EISDIR; }`
    // and `may_open`'s `case S_IFDIR: if (acc_mode & MAY_WRITE) return
    // -EISDIR;`, where O_TRUNC adds MAY_WRITE and the ioctl-only access mode
    // 3 carries it too. O_PATH reaches here with every such flag stripped.
    let dir_write_intent = flags & (O_CREAT | 0o1000) != 0 || access_mode != 0;
    if fast_create.is_none() && (ops.is_none() || resolved_is_dir) && mnt_len == 0 {
        if let Some(dirops) = resolve_dir_absolute(path) {
            if dir_write_intent {
                ctx.set_return(errno_ret(EISDIR)); // -EISDIR
                return;
            }
            // An `O_PATH` open has neither `may_open`'s permission check nor
            // `security_file_open`.
            if flags & O_PATH == 0 {
                if !dir_read_permitted(&*dirops, task) {
                    ctx.set_return(errno_ret(EACCES));
                    return;
                }
                let dir = crate::landlock::Found::Dir(&*dirops);
                match crate::landlock::file_open(task, path, dir, landlock_open) {
                    Ok(denied) => reservation.deny_landlock(denied),
                    Err(errno) => {
                        ctx.set_return(errno_ret(errno));
                        return;
                    }
                }
            }
            let new_fd = reservation.install(crate::fd::FdEntry {
                ops: alloc::sync::Arc::new(DirFdFile { dir: dirops }),
                offset: 0,
                flags: open_fd_flags,
                status_flags: open_status_flags,
            });
            match new_fd {
                Some(n) => {
                    // Record the backing path so /proc/<pid>/fd/<n> readlinks
                    // to it (musl realpath, lsof, opendir-on-fd). See fd_path_of.
                    crate::mqueue::register_fd_path(task, n, path, current_mount_id_at(path));
                    ctx.set_return(SyscallReturn::ok(n as u64));
                }
                None => ctx.set_return(errno_ret(EMFILE)), // -EMFILE
            }
            return;
        }
    }

    // O_CREAT path: when the lookup misses and the caller asked for
    // creation, route through the parent directory's `create()`. The
    // explicit-mount form is rare on the create path and not yet
    // wired; absolute paths are the supported entry.
    let mut created = false;
    let ops = match ops {
        Some(o) => o,
        None if (flags & O_CREAT) != 0 && mnt_len == 0 => {
            // `may_o_create`: `security_path_mknod` comes before the
            // permission check and before there is a file. The rights to the
            // file itself are checked when it is opened, below.
            let landlock_create = |parent: &dyn narf_filesystem::DirOps| {
                let kind = narf_filesystem::FileType::File;
                crate::landlock::path_make(task, path, parent, kind)
            };
            // `lookup_open`: without write access to the mount
            // (`mnt_want_write` in `open_last_lookups`) a name that is not
            // there cannot be made, and that comes before `may_o_create`.
            let read_only = mnt_want_write(path).is_err();
            let accessor = current_accessor(task);
            // `open(O_CREAT)` -> `vfs_create` -> `shmem_create` ->
            // `simple_acl_create`. A parent with a default ACL replaces the
            // umask with it, so `permissions` cannot be computed until the
            // parent is known — see `inherit_acls_from_parent`.
            //
            // The mode mask is `S_IALLUGO` (07777), not 0777:
            // `vfs_create` passes the caller's set-user-ID and set-group-ID
            // bits through. That is safe because the new file is owned by
            // the CREATOR, so setuid-to-yourself confers nothing, and the
            // dangerous half — a group-executable set-group-ID file in a
            // setgid directory whose group the creator is not in — is what
            // `mode_strip_sgid` removes. Masking the bits off instead
            // meant `open(path, O_CREAT, 02755)` silently produced a
            // non-setgid file and `mode_strip_sgid` had nothing to guard.
            let mut inherited_access: Option<alloc::vec::Vec<u8>> = None;
            let mut permissions = (create_mode & !current_umask() & 0o777) as u16;
            // `inode_init_owner` hands the new file the parent's group when
            // the parent is setgid; without a parent in hand the creating
            // task's own ids are the answer.
            let mut owner = (accessor.uid, accessor.gid);
            // Async parent resolution so O_CREAT works in subdirectories of
            // a disk-backed (ext2) rootfs, not just sync-resolvable mounts.
            let create_result = fast_create
                .take()
                .and_then(|resolution| match resolution {
                    FastCreateResolution::Missing { parent, leaf, .. } => Some((parent, leaf)),
                    FastCreateResolution::Existing { .. } => None,
                })
                .map(|(parent, leaf)| {
                    // `path_openat` -> `open_last_lookups` -> `may_create`:
                    // write+exec on the directory the new name lands in.
                    // Without it any task could plant a file in any
                    // directory. Checked against the parent this path has
                    // ALREADY resolved — a second walk here would put a
                    // whole path lookup on every O_CREAT.
                    // `PermissionDenied` is the refusal the create-result
                    // match below already maps to EACCES, which is the
                    // errno `may_create` produces.
                    if read_only {
                        return Some(Err(narf_filesystem::FsError::ReadOnly));
                    }
                    if landlock_create(&*parent).is_err() {
                        return Some(Err(narf_filesystem::FsError::PermissionDenied));
                    }
                    if let Err(error) = may_open_create(&*parent, task) {
                        return Some(Err(error));
                    }
                    let inherited =
                        inherit_acls_from_parent(&*parent, (create_mode & 0o7777) as u16, false);
                    permissions = inherited.mode;
                    inherited_access = inherited.access;
                    owner = (inherited.uid, inherited.gid);
                    // `IS_DIRSYNC(dir)`: the new name commits before the
                    // open returns.
                    match poll_blocking(parent.create_with_attrs(
                        &leaf,
                        permissions,
                        owner.0,
                        owner.1,
                    )) {
                        Some(Ok(file)) => Some(dirsync_parent(path, &*parent).map(|()| file)),
                        other => other,
                    }
                })
                .or_else(|| {
                    resolve_parent_dir_async(path).map(|(parent, leaf)| {
                        if read_only {
                            return Some(Err(narf_filesystem::FsError::ReadOnly));
                        }
                        if landlock_create(&*parent).is_err() {
                            return Some(Err(narf_filesystem::FsError::PermissionDenied));
                        }
                        if let Err(error) = may_open_create(&*parent, task) {
                            return Some(Err(error));
                        }
                        let inherited = inherit_acls_from_parent(
                            &*parent,
                            (create_mode & 0o7777) as u16,
                            false,
                        );
                        permissions = inherited.mode;
                        inherited_access = inherited.access;
                        owner = (inherited.uid, inherited.gid);
                        // `IS_DIRSYNC(dir)`: the new name commits before the
                        // open returns.
                        match poll_blocking(parent.create_with_attrs(
                            &leaf,
                            permissions,
                            owner.0,
                            owner.1,
                        )) {
                            Some(Ok(file)) => Some(dirsync_parent(path, &*parent).map(|()| file)),
                            other => other,
                        }
                    })
                });
            match create_result {
                Some(Some(Ok(o))) => {
                    {
                        created = true;
                    }
                    // An inherited access ACL goes on before the fd is
                    // published: a file briefly visible without the ACL it
                    // should have been born with is a permission hole.
                    if let Some(blob) = inherited_access.as_ref() {
                        let _ = poll_blocking(o.set_xattr(
                            narf_filesystem::AclType::Access.xattr_name(),
                            blob,
                            0,
                        ));
                    }
                    o
                }
                Some(Some(Err(narf_filesystem::FsError::NoSpace))) => {
                    ctx.set_return(errno_ret(ENOSPC));
                    return;
                }
                Some(Some(Err(narf_filesystem::FsError::QuotaExceeded))) => {
                    ctx.set_return(errno_ret(EDQUOT));
                    return;
                }
                Some(Some(Err(error))) => {
                    let errno = match error {
                        narf_filesystem::FsError::NotFound => 2,          // ENOENT
                        narf_filesystem::FsError::NoSuchProcess => 3,     // ESRCH
                        narf_filesystem::FsError::PermissionDenied => 13, // EACCES
                        narf_filesystem::FsError::OperationNotPermitted => 1, // EPERM
                        narf_filesystem::FsError::BadAddress => 14,       // EFAULT
                        narf_filesystem::FsError::NotImplemented => 38,   // ENOSYS
                        narf_filesystem::FsError::AlreadyExists => 17,    // EEXIST
                        narf_filesystem::FsError::Io(_) => 5,             // EIO
                        narf_filesystem::FsError::InvalidPath
                        | narf_filesystem::FsError::InvalidData => 22, // EINVAL
                        narf_filesystem::FsError::SymlinkLoop => 40,      // ELOOP
                        narf_filesystem::FsError::CrossDevice => 18,      // EXDEV
                        // The name is taken — the backends' "exists"
                        // (`memfs::create_with_attrs`), which linkat/rename
                        // already read as EEXIST.
                        narf_filesystem::FsError::Busy => 17, // EEXIST
                        narf_filesystem::FsError::ReadOnly => 30, // EROFS
                        // The directory has no create op (the trait default):
                        // `lookup_open`'s `if (!dir_inode->i_op->create)
                        // { error = -EACCES; ... }` — sysfs answers EACCES.
                        narf_filesystem::FsError::Unsupported => 13, // EACCES
                        narf_filesystem::FsError::BrokenPipe
                        | narf_filesystem::FsError::StreamXrun
                        | narf_filesystem::FsError::Stalled => 32, // EPIPE
                        narf_filesystem::FsError::BadFileState => 77,
                        narf_filesystem::FsError::StreamSuspended => 86,
                        narf_filesystem::FsError::NoDeviceAddress => 6,
                        narf_filesystem::FsError::BadFd => 9, // EBADF
                        narf_filesystem::FsError::WouldBlock
                        | narf_filesystem::FsError::TryAgain => 11, // EAGAIN
                        narf_filesystem::FsError::TimedOut => 62, // ETIME
                        narf_filesystem::FsError::TransferTimedOut => 110, // ETIMEDOUT
                        narf_filesystem::FsError::OutOfRange => 34, // ERANGE
                        narf_filesystem::FsError::NotATty => 25, // ENOTTY
                        narf_filesystem::FsError::Protocol => 71, // EPROTO
                        narf_filesystem::FsError::Overflow => 75, // EOVERFLOW
                        narf_filesystem::FsError::NoData => 61, // ENODATA
                        narf_filesystem::FsError::HostUnreachable => 113, // EHOSTUNREACH
                        narf_filesystem::FsError::IsADirectory => 21, // EISDIR
                        narf_filesystem::FsError::RemoteIo => 121, // EREMOTEIO
                        narf_filesystem::FsError::TooManyLinks => 31, // EMLINK
                        narf_filesystem::FsError::Corrupted => 117, // EUCLEAN
                        narf_filesystem::FsError::BadChecksum => 74, // EBADMSG
                        narf_filesystem::FsError::NameTooLong => 36, // ENAMETOOLONG
                        narf_filesystem::FsError::Canceled => 125, // ECANCELED
                        narf_filesystem::FsError::Interrupted => 4, // EINTR
                        narf_filesystem::FsError::NoKey => 126, // ENOKEY
                        narf_filesystem::FsError::AlreadyStarted => 114, // EALREADY
                        narf_filesystem::FsError::NoSpace => 28,
                        narf_filesystem::FsError::NoDevice => 19, // ENODEV
                        narf_filesystem::FsError::Deadlock => 35, // EDEADLK
                        narf_filesystem::FsError::NoLocks => 37,  // ENOLCK
                        narf_filesystem::FsError::TooManyOpenFiles => 24, // EMFILE
                        narf_filesystem::FsError::OutOfMemory => 12,
                        narf_filesystem::FsError::QuotaExceeded => 122,
                        narf_filesystem::FsError::FileTooLarge => 27, // EFBIG
                        narf_filesystem::FsError::ArgumentListTooLong => 7, // E2BIG
                        // ENOTCONN. No `open` path produces it today — it is
                        // the qgroup ioctls' answer for "quotas are off" — but
                        // translating it truthfully costs nothing and is
                        // better than folding it into EINVAL if one ever does.
                        narf_filesystem::FsError::NotConnected => 107,
                        narf_filesystem::FsError::OperationNotSupported => 95, // EOPNOTSUPP
                    };
                    ctx.set_return(SyscallReturn::ok((-(errno as i64)) as u64));
                    return;
                }
                // The parent did not resolve: that is the walk's failure
                // (`link_path_walk`), -ENOENT for a missing component or
                // -ENOTDIR for a non-directory one — `open("file/x",
                // O_CREAT)` is ENOTDIR. It used to be -EIO, which reads as
                // a device error for a caller that merely named a missing
                // directory.
                None => {
                    ctx.set_return(errno_ret(searched_lookup_errno(path, None)));
                    return;
                }
                Some(None) => {
                    ctx.set_return(errno_ret(EIO)); // -EIO
                    return;
                }
            }
        }
        None => {
            // Missing file (no O_CREAT): report the lookup's errno, not the
            // generic -1 sentinel. musl maps the raw return to -errno, so a
            // daemon that opens an optional file (e.g. redis probing for
            // dump.rdb) sees ENOENT and continues instead of treating it
            // as a fatal EPERM. A non-directory prefix component is
            // -ENOTDIR (`open("/etc/passwd/x")`), as for stat — see
            // `path_lookup_errno`.
            let errno = searched_lookup_errno(path, None);
            pressure_ns_diag::report("open-lookup", errno, path, flags, None);
            ctx.set_return(errno_ret(errno));
            return;
        }
    };

    // `do_open`, on the object the walk found: O_DIRECTORY (or a trailing
    // slash) on a non-directory is -ENOTDIR — for O_PATH too, whose
    // `path_lookupat` applies the same LOOKUP_DIRECTORY check — and a
    // directory reached with write intent is -EISDIR (see
    // `dir_write_intent`). The directory branch above covers directories
    // that resolve as `DirOps`; this covers directory-typed file nodes.
    {
        let is_dir = ops.stat().mode.file_type == narf_filesystem::FileType::Dir;
        if want_dir && !is_dir {
            ctx.set_return(errno_ret(ENOTDIR)); // -ENOTDIR
            return;
        }
        if is_dir && dir_write_intent && !created {
            ctx.set_return(errno_ret(EISDIR)); // -EISDIR
            return;
        }
    }

    // O_PATH: install a bare path-reference fd. Per Linux `do_dentry_open`,
    // an O_PATH open resolves the node but invokes NO file operation — no
    // FIFO peer-rendezvous, no /dev/ptmx clone, no device `open`, and no
    // read/write permission check on the file itself (O_PATH needs only
    // search permission on the path components, already enforced by
    // resolution). The resulting fd is usable for fstat / as an `openat`
    // dirfd base / readlinkat, which is exactly what a walker needs. Without
    // this, `systemd-tmpfiles-setup-dev` and sd-device — which scan /dev with
    // `openat(…, O_PATH|O_NOFOLLOW)` purely to stat each node — parked forever
    // the moment they reached a FIFO with no writer. Directories still wrap in
    // `DirFdFile` so `openat`-relative descent works (getdents on it is
    // still -EBADF, as `fdget` masks FMODE_PATH — see sys_getdents_common).
    if flags & O_PATH != 0 {
        let ops = if let Some(dirops) = ops.as_dir() {
            alloc::sync::Arc::new(DirFdFile { dir: dirops }) as Arc<dyn narf_filesystem::FileOps>
        } else {
            ops
        };
        let new_fd = fd::install(
            task,
            crate::fd::FdEntry {
                ops,
                offset: 0,
                flags: open_fd_flags,
                status_flags: open_status_flags,
            },
        );
        match new_fd {
            Some(n) => {
                crate::mqueue::register_fd_path(task, n, path, current_mount_id_at(path));
                ctx.set_return(SyscallReturn::ok(n as u64));
            }
            None => ctx.set_return(errno_ret(EMFILE)), // -EMFILE
        }
        return;
    }

    // `/dev/tty` is the calling process's controlling terminal, not an alias
    // for the system console. Preserve O_PATH's side-effect-free path inode
    // above; a real open selects the console or live PTY slave recorded by
    // TIOCSCTTY. A session with no controlling terminal gets Linux ENXIO.
    let ops = if mnt_len == 0 && chroot_path_matches(task, path, "/dev/tty", false) {
        let selected: Arc<dyn narf_filesystem::FileOps> = match task_ctty(task) {
            Some(id) if narf_filesystem::is_console_tty_id(id) => {
                match narf_filesystem::devfs::console_tty_node(id) {
                    Some(node) => node,
                    None => ops.clone(),
                }
            }
            Some(id) => match narf_filesystem::devfs_pty::pty_by_id(id) {
                Some(pty) => Arc::new(narf_filesystem::devfs_pty::PtySlave::new(pty)),
                None => {
                    ctx.set_return(errno_ret(ENXIO)); // -ENXIO
                    return;
                }
            },
            None => {
                ctx.set_return(errno_ret(ENXIO)); // -ENXIO
                return;
            }
        };
        Arc::new(CurrentTtyFile {
            inner: selected,
            inode: ops.ino(),
        }) as Arc<dyn narf_filesystem::FileOps>
    } else {
        ops
    };

    // POSIX-2017 permission check. The accessor's UID/GID come from
    // the per-task uidgid table; the file's owners + perms come from
    // its FileOps trait. UID 0 (root) shortcuts; non-root must own
    // a matching r/w bit per POSIX `open(2)` description. Today most
    // FSes report (uid=0, gid=0, perms=0o666) so non-root tasks see
    // the "other" triplet's rw bits and pass; the gate is structural
    // until ext2/minix start surfacing real owners.
    // `build_open_flags`: `if (flags & O_TRUNC) acc_mode |= MAY_WRITE;` —
    // truncating is writing, so O_RDONLY|O_TRUNC still needs write
    // permission, a writable mount and a mutable inode. `do_open` drops
    // O_TRUNC (and the whole acc_mode) for a file it just created.
    let may_write = want_w || (flags & 0o1000 != 0 && !created);
    // Linux's may_open() permission check applies to an existing inode.
    // A newly created file is already open under the creation intent;
    // checking its just-created mode could reject `open(O_CREAT, 000)`
    // after the pathname had become visible.
    if !created {
        if let Err(errno) = may_open_inode(task, &*ops, want_r, may_write) {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }

    // `fs/namei.c::may_open`:
    //
    //     if (path->mnt->mnt_flags & MNT_NODEV && (S_ISBLK || S_ISCHR)) ...
    //     ...
    //     error = mnt_want_write(path->mnt);   /* for write intent */
    //
    // A write-intent open of a regular file, directory or symlink on a
    // read-only mount is EROFS, and a device node on a `nodev` mount cannot
    // be opened at all. Both are properties of the MOUNT, so they hold even
    // for root — which is the point: a sandbox mounts `nodev` precisely so a
    // privileged process inside it still cannot reach a device.
    //
    // A device, FIFO or socket opened for writing writes to the device, not
    // to the filesystem: `do_dentry_open` takes mount write access only for
    // `!special_file(inode->i_mode)`, and `sb_permission` refuses only
    // S_ISREG/S_ISDIR/S_ISLNK. systemd runs its generators with `/dev`
    // read-only, and the getty generator's `open("/dev/ttyS0", O_RDWR)`
    // (like any sandboxed `open("/dev/null", O_RDWR)`) must still work.
    if narf_filesystem::any_restricted_mounts() {
        let mnt = current_mount_flags_at(path);
        // `do_dentry_open` wants the mount writable for a file that writes,
        // and `do_open` for O_TRUNC. Mode 3 does neither, though Linux still
        // refuses it on a read-only superblock (`sb_permission`), which is
        // not told apart here.
        let writes = opens_w || (flags & 0o1000 != 0 && !created);
        if writes && mnt & narf_filesystem::mnt_flags::READONLY != 0 {
            let special = matches!(
                ops.stat().mode.file_type,
                narf_filesystem::FileType::Special
                    | narf_filesystem::FileType::Block
                    | narf_filesystem::FileType::Socket
                    | narf_filesystem::FileType::Fifo
            );
            if !special {
                ctx.set_return(errno_ret(EROFS)); // -EROFS
                return;
            }
        }
        if mnt & narf_filesystem::mnt_flags::NODEV != 0 {
            let kind = ops.stat().mode.file_type;
            if matches!(
                kind,
                narf_filesystem::FileType::Special | narf_filesystem::FileType::Block
            ) {
                // `may_open`'s device arm is -EACCES, not EPERM.
                ctx.set_return(errno_ret(EACCES));
                return;
            }
        }
    }

    // `devcgroup_inode_permission`: opening a device node needs the device
    // controller's (the caller's cgroup `BPF_CGROUP_DEVICE` programs') leave
    // for the read/write access the open asks for.
    #[cfg(feature = "cgroup")]
    {
        let kind = ops.stat().mode.file_type;
        let dev_type = match kind {
            narf_filesystem::FileType::Special => Some(crate::cgroup_bpf::DEVCG_DEV_CHAR),
            narf_filesystem::FileType::Block => Some(crate::cgroup_bpf::DEVCG_DEV_BLOCK),
            _ => None,
        };
        let access = u32::from(want_r) * crate::cgroup_bpf::DEVCG_ACC_READ
            + u32::from(may_write) * crate::cgroup_bpf::DEVCG_ACC_WRITE;
        if let (Some(dev_type), false) = (dev_type, access == 0 || created) {
            let (major, minor) = crate::cgroup_bpf::decode_dev(ops.rdev());
            if let Err(e) = crate::cgroup_bpf::check_dev_permission(
                task_to_pid_raw(task).unwrap_or(task),
                dev_type,
                major,
                minor,
                access,
            ) {
                ctx.set_return(errno_ret(-e));
                return;
            }
        }
    }

    if inode_flags_refuse_open(&*ops, flags, want_w, may_write) {
        ctx.set_return(errno_ret(EPERM)); // -EPERM
        return;
    }

    // `bdev_open` with `BLK_OPEN_EXCL`: an active swap area holds its device
    // exclusively. mkswap(8) opens this way.
    if flags & O_EXCL != 0
        && ops.stat().mode.file_type == narf_filesystem::FileType::Block
        && device_holds_swap(ops.as_ref())
    {
        ctx.set_return(errno_ret(EBUSY));
        return;
    }

    // `do_dentry_open` -> `security_file_open`, for a file that this open
    // created as well: being allowed to make files is not being allowed to
    // write to them.
    let landlock_denied = {
        let file = crate::landlock::Found::File(&*ops);
        match crate::landlock::file_open(task, path, file, landlock_open) {
            Ok(denied) => denied,
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        }
    };
    reservation.deny_landlock(landlock_denied);

    // `fscrypt_file_open`, which Linux runs from `->open` (`vfs_open`) before
    // `handle_truncate`: the directory the walk found an existing file in
    // may refuse to have it opened through it. An encrypted directory
    // refuses a regular file that does not carry its policy (EPERM), after
    // the file's own missing key (ENOKEY). `O_PATH` returned above without
    // it, as `do_dentry_open` calls no `->open` for `O_PATH`; a file this
    // open created inherited the directory's policy and needs none.
    if !created {
        let check = open_parent
            .as_ref()
            .and_then(|parent| parent.check_open_child(ops.as_ref()));
        if let Some(check) = check {
            match poll_blocking(check) {
                Some(Ok(())) => {}
                Some(Err(error)) => {
                    ctx.set_return(errno_ret(copy_fs_errno(error)));
                    return;
                }
                None => {
                    ctx.set_return(errno_ret(EIO));
                    return;
                }
            }
        }
    }

    // O_TRUNC: `do_open` -> `handle_truncate` -> `do_truncate(..., 0, ...)`
    // for an existing regular file, whatever the access mode (Linux
    // truncates on O_RDONLY|O_TRUNC too). This open path accepted O_TRUNC
    // but never truncated, so `creat()` / `open(O_WRONLY|O_CREAT|O_TRUNC)`
    // over a longer file left its old tail behind the new contents. Like
    // `truncate(2)`, the size change also clears set-user/group-ID. A
    // backend without a size op (`Unsupported` — synthetic attribute files
    // written with `echo > …`) keeps opening as before.
    if flags & 0o1000 != 0
        && !created
        && ops.stat().mode.file_type == narf_filesystem::FileType::File
        && landlock_denied & crate::landlock::access_fs::TRUNCATE != 0
    {
        // `handle_truncate` -> `security_file_truncate`.
        ctx.set_return(errno_ret(EACCES));
        return;
    }
    if flags & 0o1000 != 0
        && !created
        && ops.stat().mode.file_type == narf_filesystem::FileType::File
        && ops.stat().size != 0
    {
        if let Err(errno) = swapfile_check(ops.as_ref()) {
            ctx.set_return(errno_ret(errno));
            return;
        }
        // Excluded from writeback, and followed by the cache invalidation:
        // see `mapped_file::size_change_serialized`.
        let Some(outcome) =
            crate::mapped_file::size_change_serialized(&ops, || poll_blocking(ops.truncate(0)))
        else {
            // Killed while waiting for the file's writeback lock.
            ctx.set_return(errno_ret(EINTR));
            return;
        };
        match outcome {
            Some(Ok(())) => {
                file_remove_privs(ops.as_ref(), task);
                crate::mqueue::notify_modify_path(path);
            }
            Some(Err(narf_filesystem::FsError::Unsupported)) | None => {}
            Some(Err(error)) => {
                ctx.set_return(errno_ret(copy_fs_errno(error)));
                return;
            }
        }
    }

    // `ptmx_open` through a `c 5:2` node that is not a devpts instance's own
    // clone node — devtmpfs's /dev/ptmx, or one made with mknod: Linux
    // dispatches by rdev to the tty driver, whose `devpts_acquire` →
    // `devpts_ptmx_path` looks for the root of a devpts mounted at `pts` in
    // the node's own directory, and fails ENODEV without one. The master
    // reports the node it was opened through.
    let ops = if !ops.is_ptmx_clone()
        && ops.stat().mode.file_type == narf_filesystem::FileType::Special
        && ops.rdev() == narf_filesystem::devfs::linux_makedev(5, 2)
    {
        let dir = match path.rsplit_once('/') {
            Some(("", _)) | None => "",
            Some((dir, _)) => dir,
        };
        let pts = alloc::format!("{dir}/pts");
        match narf_filesystem::devfs_pty::ptmx_open_beside(ops.clone(), resolve_dir_absolute(&pts))
        {
            Ok(master) => master,
            Err(error) => {
                ctx.set_return(errno_ret(copy_fs_errno(error)));
                return;
            }
        }
    } else {
        ops
    };

    // Clone devices keep path lookup/stat side-effect free and allocate their
    // per-open state only here after permissions have passed. This covers
    // PTY masters and independent FUSE daemon connections.
    let context = handler_sys_ioctl::DeviceIoctlContext::new(open_status_flags);
    let ops = match ops.open_with(flags as u32, &context) {
        Ok(Some(instance)) => instance,
        Ok(None) => ops,
        Err(narf_filesystem::FsError::WouldBlock) => {
            // The device waits for others to close it (`wait_event_interruptible`
            // in its `open`). It says nothing when they do: look again.
            const AGAIN_NS: u64 = 20_000_000;
            let deadline = narf_time::wall::monotonic_ns().saturating_add(AGAIN_NS);
            if has_interrupting_signal(task) {
                ctx.set_return(errno_ret(EINTR));
            } else if !park_reexecute_on_io_until(ctx, deadline, false) {
                ctx.set_return(errno_ret(EAGAIN));
            }
            return;
        }
        Err(error) => {
            ctx.set_return(errno_ret(copy_fs_errno(error)));
            return;
        }
    };

    // Directory fd: a real fs directory resolves to its raw node, whose
    // read() yields 0 and whose poll_readiness() is the always-ready default.
    // A program that opens a directory and adds it to epoll (dbus-daemon
    // watching its service dirs) then busy-spins: epoll always reports it
    // ready, read returns 0, loop. Wrap it in DirFdFile so the fd behaves
    // like a directory — read/write are rejected, getdents64 rides `as_dir`,
    // and poll reports NOT readable (so epoll never spuriously wakes on it).
    let ops = if let Some(dirops) = ops.as_dir() {
        alloc::sync::Arc::new(DirFdFile { dir: dirops }) as Arc<dyn narf_filesystem::FileOps>
    } else {
        ops
    };

    // Named pipe (FIFO): the resolved node is a FIFO inode. Build a per-open
    // directional handle bound to the node's shared buffer (all openers of the
    // path rendezvous on it), apply the fifo(7) open-peer blocking semantics,
    // and install THAT — not the bare node. `open_fifo` may park (releasing
    // every lock first) and set the return itself.
    if let Some(shared) = ops.fifo_shared() {
        let node_ino = ops.ino();
        let perms = ops.stat().mode.perms;
        let (fifo_uid, fifo_gid) = ops.owners();
        open_fifo(
            ctx,
            shared,
            Arc::clone(&ops),
            node_ino,
            perms,
            fifo_uid,
            fifo_gid,
            open_status_flags,
            open_fd_flags,
            path,
            reservation,
        );
        return;
    }

    let new_fd = match reservation.install(crate::fd::FdEntry {
        ops,
        offset: 0,
        flags: open_fd_flags,
        status_flags: open_status_flags,
    }) {
        Some(n) => n,
        None => {
            ctx.set_return(errno_ret(EMFILE)); // -EMFILE
            return;
        }
    };
    // Inotify: emit IN_CREATE (new file) + IN_OPEN against any matching
    // watch, then move the normalized pathname into the fd identity table.
    // All three publications finish before the syscall returns; moving avoids
    // cloning the path only to free the original immediately afterwards.
    {
        let fd_mount_id = fast_create_mount_id.or_else(|| current_mount_id_at(path));
        if created {
            crate::mqueue::notify_create(path, false);
        }
        crate::mqueue::notify_open(path);
        crate::mqueue::register_fd_path_owned(task, new_fd, path_owned, fd_mount_id);
    }
    ctx.set_return(SyscallReturn::ok(new_fd as u64));
}

/// `may_open`'s `inode_permission(idmap, inode, acc_mode)`: the mode bits,
/// the ACCESS ACL and the capabilities that override them. Errors are
/// POSITIVE errnos.
fn may_open_inode(
    task: u64,
    ops: &dyn narf_filesystem::FileOps,
    want_r: bool,
    may_write: bool,
) -> Result<(), i64> {
    let stat = ops.stat();
    let (file_uid, file_gid) = ops.owners();
    let wanted = u16::from(want_r) * 0o4 + u16::from(may_write) * 0o2;
    let owner = current_host_fsuid(task) == file_uid;
    // Linux tests inode ownership before `check_acl`: ACL_USER_OBJ is
    // already mirrored into the mode's owner triplet, and no named ACL
    // entry may override it. The overwhelmingly common open-by-owner can
    // therefore finish from lock-free inode metadata without allocating
    // an xattr future or reading groups/capabilities.
    let unmapped = narf_filesystem::has_unmapped_id((file_uid, file_gid));
    if owner && !unmapped && ((stat.mode.perms >> 6) & wanted) == wanted {
        return Ok(());
    }
    // `may_open` reaches `check_acl` only after the owner branch. A
    // non-owner must still consult the ACCESS ACL; an owner denied by
    // its mode skips it but may receive a capability override below.
    let acl = if owner {
        None
    } else {
        match poll_blocking(narf_filesystem::acl_of_file(
            ops,
            narf_filesystem::AclType::Access,
        )) {
            Some(Ok(acl)) => acl,
            // A stored ACL that does not decode is NOT a fallback to
            // mode bits: check_acl returns the decode error unchanged.
            Some(Err(narf_filesystem::FsError::Unsupported)) => return Err(EOPNOTSUPP),
            Some(Err(_)) => return Err(EINVAL),
            None => None,
        }
    };
    // SECURITY: build the Accessor through the single translation
    // funnel so user-namespace ids and inode-scoped capability
    // overrides retain their existing host-id semantics.
    if narf_filesystem::posix_access_ok_with_acl(
        narf_filesystem::FileOwner {
            uid: file_uid,
            gid: file_gid,
            perms: stat.mode.perms,
            is_dir: stat.mode.file_type == narf_filesystem::FileType::Dir,
        },
        &accessor_for_inode(task, file_uid, file_gid),
        narf_filesystem::AccessRequest {
            read: want_r,
            write: may_write,
            exec: false,
        },
        acl.as_ref(),
    ) {
        Ok(())
    } else {
        // -EACCES, not the generic `fail` (-1/-EPERM). Linux open(2)
        // reserves EPERM for a different class of failure.
        Err(EACCES)
    }
}

/// `may_open`'s refusals by inode flag, EPERM for each: "Nobody gets write
/// access to an immutable file" (`inode_permission`), and
///
/// ```text
/// if (IS_APPEND(inode)) {
///         if ((flag & O_ACCMODE) != O_RDONLY && !(flag & O_APPEND))
///                 return -EPERM;
///         if (flag & O_TRUNC)
///                 return -EPERM;
/// }
/// ```
fn inode_flags_refuse_open(
    ops: &dyn narf_filesystem::FileOps,
    flags: u64,
    want_w: bool,
    may_write: bool,
) -> bool {
    const O_APPEND: u64 = 0o2000;
    const O_TRUNC: u64 = 0o1000;
    let iflags = ops.inode_flags();
    (may_write && iflags & narf_filesystem::FS_IMMUTABLE_FL != 0)
        || (iflags & narf_filesystem::FS_APPEND_FL != 0
            && ((want_w && flags & O_APPEND == 0) || flags & O_TRUNC != 0))
}

/// Open a named pipe (FIFO), applying the fifo(7) peer-rendezvous rules.
///
/// `access_mode` is the low-2-bit O_RDONLY/O_WRONLY/O_RDWR selector; `shared`
/// is the FIFO node's shared buffer (every opener of the path shares one).
/// A per-open [`narf_filesystem::fifo::FifoHandle`] carrying the direction is
/// installed as the fd — its open-count registration is what a peer waits on:
///
/// * O_RDWR: opens without blocking (Linux extension), counts as both ends.
/// * O_RDONLY: readable end; if a writer is already open, returns at once.
///   Otherwise O_NONBLOCK returns the fd immediately; a blocking open PARKS
///   until a writer appears.
/// * O_WRONLY: writable end; if a reader is already open, returns at once.
///   Otherwise O_NONBLOCK returns -ENXIO; a blocking open PARKS until a
///   reader appears.
///
/// The fd is installed BEFORE any park so its open count persists across the
/// RIP-rewind re-execution (`resume_fifo_open` handles re-entry). All
/// filesystem/fd-table locks are dropped before the park — a FIFO open that
/// blocked with a lock held would wedge the kernel.
#[allow(clippy::too_many_arguments)]
fn open_fifo(
    ctx: &mut dyn TrapContext,
    shared: Arc<narf_filesystem::fifo::FifoShared>,
    inode_owner: Arc<dyn narf_filesystem::FileOps>,
    node_ino: u64,
    perms: u16,
    uid: u32,
    gid: u32,
    status_flags: u32,
    fd_flags: u32,
    _path: &str,
    reservation: fd::FdReservation,
) {
    let access_mode = status_flags & crate::fd::O_ACCMODE;
    let nonblock = status_flags & crate::fd::O_NONBLOCK != 0;
    let task = current_task_id();
    let can_read = access_mode == 0 || access_mode == 2; // O_RDONLY | O_RDWR
    let can_write = access_mode == 1 || access_mode == 2; // O_WRONLY | O_RDWR
    // `fifo_open`: `default: ret = -EINVAL;` for a file that is neither.
    if !can_read && !can_write {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let rdwr = access_mode == 2;

    // O_WRONLY | O_NONBLOCK with no reader present is -ENXIO (fifo(7)) — and
    // must NOT register a writer (that would be observable to a later reader
    // as a phantom peer). Checked before building the handle.
    if can_write && !can_read && nonblock && shared.reader_count() == 0 {
        ctx.set_return(errno_ret(ENXIO)); // -ENXIO
        return;
    }

    // Build + install the per-open handle. This registers the direction's
    // open count, which is exactly what the peer rendezvous observes.
    let handle = Arc::new(narf_filesystem::fifo::FifoHandle::open_owned(
        shared.clone(),
        inode_owner,
        node_ino,
        perms,
        uid,
        gid,
        can_read,
        can_write,
    ));
    handle.set_packetized(status_flags & crate::fd::O_DIRECT != 0);
    let new_fd = match reservation.install(crate::fd::FdEntry {
        ops: handle,
        offset: 0,
        flags: fd_flags,
        status_flags,
    }) {
        Some(n) => n,
        None => {
            // `fs/namei.c::do_open` allocates the descriptor with
            // `get_unused_fd_flags`, so a table at RLIMIT_NOFILE is -EMFILE.
            // `!0u64` is the `-1` sentinel in disguise and reached userspace
            // as EPERM — which for a FIFO open reads as "you may not open
            // this pipe", a permission problem the caller cannot retry.
            ctx.set_return(errno_ret(EMFILE)); // -EMFILE
            return;
        }
    };

    // The file is open on `_path` from here on, whether or not this open
    // goes on to wait for a peer.
    crate::mqueue::register_fd_path(task, new_fd, _path, current_mount_id_at(_path));

    // Opening either direction changes the FIFO peer condition. Blocking
    // openers use the normal deduplicated I/O-waker registry below; publish
    // the transition only after the handle/open-count is visible. The shared
    // readiness generation closes the notify-before-register race.
    narf_net::readiness::notify(0);

    // Peer already present (or O_RDWR / O_NONBLOCK) → return the fd now.
    let peer_ready = rdwr
        || nonblock
        || (can_read && shared.writer_count() > 0)
        || (can_write && shared.reader_count() > 0);
    if peer_ready {
        ctx.set_return(SyscallReturn::ok(new_fd as u64));
        return;
    }

    // Blocking open with no peer yet: stash the fd and park until the peer
    // opens (or the ~1ms wheel backstop re-checks). The handle stays installed
    // so its open count is visible to the peer across the park.
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: live per-task ctx; single-threaded syscall.
        unsafe {
            (*uctx)
                .fifo_open_pending_fd
                .store(new_fd as u64 + 1, core::sync::atomic::Ordering::Release);
        }
    }
    fifo_park_or_finish(ctx, new_fd);
}

/// Re-entry after a FIFO-open park: re-check whether the peer has appeared for
/// the already-installed `fd`. Returns the fd (clearing the pending slot) once
/// the peer is present, else parks again on the ~1ms backstop.
fn resume_fifo_open(ctx: &mut dyn TrapContext, fd: u32) {
    let task = current_task_id();
    // The handle retains the counterpart edge observed before it published
    // itself, so a peer open+close is not lost merely because its level is
    // already clear when this task runs again.
    let ready = fd::with_table(task, |t| {
        t.get(fd).and_then(|e| {
            e.ops
                .as_any()
                .and_then(|any| any.downcast_ref::<narf_filesystem::fifo::FifoHandle>())
                .map(narf_filesystem::fifo::FifoHandle::peer_ready_or_seen)
        })
    })
    .flatten()
    .unwrap_or(true); // fd vanished (closed under us) → stop parking.

    if ready {
        if let Some(uctx) = crate::user_task::current_user_task() {
            // SAFETY: live per-task ctx; single-threaded syscall.
            unsafe {
                (*uctx)
                    .fifo_open_pending_fd
                    .store(0, core::sync::atomic::Ordering::Release);
            }
        }
        ctx.set_return(SyscallReturn::ok(fd as u64));
        return;
    }
    fifo_park_or_finish(ctx, fd);
}

/// Release the cross-execution park state of a restart-pending syscall
/// whose signal delivery just completed it as -EINTR (see
/// `default_signal_delivery_restart_pending`): the re-execution that would
/// normally re-check/unwind that state never happens, so everything a park
/// keeps across its re-executions goes here: the FIFO open's pre-installed
/// fd (whose open count would otherwise advertise a phantom endpoint to the
/// peer rendezvous), the timed waits' persisted deadline and restart
/// records, and poll/select's entry-time state — select also writes back
/// its remaining time, as `poll_select_finish` does for -ERESTARTNOHAND.
/// Also drops the restart marker: the syscall is complete.
pub(crate) fn abort_restart_pending_park_state(task: u64) {
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: the in-flight task's poller-pinned ctx, live for this trap.
        let uc = unsafe { &*uctx };
        let deadline = uc
            .blocking_deadline_ns
            .load(core::sync::atomic::Ordering::Acquire);
        crate::select::abort_interrupted(task, (deadline != 0).then_some(deadline));
        crate::poll::abort_interrupted(task, uc);
        // An epoll_wait completed here never reaches its own teardown: take
        // its wait node off the instance and hand on any event it was woken
        // for (`ep_poll`'s wait entry leaves the queue on every return).
        crate::epoll::abort_task_wait(&uc.epoll_wait_node);
        // The park routing flags belong to the call that just ended. Left
        // set, the task's next park inherited them: a stale `epoll_wait_fd`
        // sent a poll's lost-wake recheck to the old epoll instance, and a
        // stale `durable_io_wait` made the next epoll_wait skip the generic
        // I/O waiter its fallback registrations depend on.
        uc.net_io_wait
            .store(false, core::sync::atomic::Ordering::Release);
        uc.durable_io_wait
            .store(false, core::sync::atomic::Ordering::Release);
        uc.epoll_wait_fd
            .store(0, core::sync::atomic::Ordering::Release);
        // SAFETY: the in-flight task's poller-pinned ctx; atomics only.
        let pending = unsafe {
            (*uctx)
                .syscall_parked_restarting
                .store(false, core::sync::atomic::Ordering::Release);
            (*uctx).syscall_restart_kind.store(
                crate::user_task::SYSCALL_RESTART_SYS,
                core::sync::atomic::Ordering::Release,
            );
            // A timed FUTEX_WAIT completed as -EINTR: its restart_block
            // (`futex_wait_restart`) will never run.
            (*uctx)
                .futex_restart_uaddr
                .store(0, core::sync::atomic::Ordering::Release);
            // Likewise a relative nanosleep's (`hrtimer_nanosleep_restart`).
            (*uctx)
                .nanosleep_restart_req
                .store(0, core::sync::atomic::Ordering::Release);
            // The call is over, so the deadline poll/select/epoll_wait (and
            // the other timed waits) keep across their re-executions in
            // `blocking_deadline_ns` must go with it. Left behind, the NEXT
            // timed call took it as its own: a fresh 300 ms poll after an
            // interrupted 5 s one slept the old call's remaining ~4.7 s, and
            // a fresh 2 s poll after an interrupted one timed out early.
            (*uctx)
                .blocking_deadline_ns
                .store(0, core::sync::atomic::Ordering::Release);
            (*uctx)
                .sleep_deadline_ns
                .store(0, core::sync::atomic::Ordering::Release);
            (*uctx)
                .fifo_open_pending_fd
                .swap(0, core::sync::atomic::Ordering::AcqRel)
        };
        if pending != 0 {
            let _ = fd::with_table(task, |t| t.take((pending - 1) as u32));
        }
    }
}

/// Abort a blocking FIFO open because a deliverable signal is pending.
///
/// The open installed its fd (and registered its direction's open count)
/// BEFORE parking, so failing the syscall must unwind both: removing the
/// table entry drops the `FifoHandle`, whose Drop unregisters the end and
/// re-syncs the peer-presence readiness a counterpart may be parked on. The
/// pending-fd re-entry slot is cleared so the rewound RIP (if the signal
/// handler returns into the syscall) starts a fresh open instead of resuming
/// a dead one.
fn fifo_open_abort_eintr(ctx: &mut dyn TrapContext, task: u64, fd: u32) {
    let _ = fd::with_table(task, |t| t.take(fd));
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: live per-task ctx; single-threaded syscall.
        unsafe {
            (*uctx)
                .fifo_open_pending_fd
                .store(0, core::sync::atomic::Ordering::Release);
        }
    }
    ctx.set_return(errno_ret(EINTR));
}

/// Park the current task on the shared I/O-waker registry and RIP-rewind so
/// the syscall re-executes (and `resume_fifo_open` re-checks the peer). The
/// timer wheel remains only a ~1ms lost-wake backstop. Falls back to returning
/// the fd in a non-executor (kernel-test) context.
fn fifo_park_or_finish(ctx: &mut dyn TrapContext, fd: u32) {
    let task = current_task_id();
    let ops = fd::with_table(task, |t| t.get(fd).map(|e| e.ops.clone())).flatten();
    if let Some(ops) = ops {
        if let Some(handle) = ops
            .as_any()
            .and_then(|any| any.downcast_ref::<narf_filesystem::fifo::FifoHandle>())
        {
            if let Some(waker) = narf_scheduler::stackful::current_stackful_waker() {
                match handle.arm_peer(task, &waker) {
                    Poll::Ready(()) => {
                        if let Some(uctx) = crate::user_task::current_user_task() {
                            // SAFETY: live per-task ctx; single-threaded syscall.
                            unsafe {
                                (*uctx)
                                    .fifo_open_pending_fd
                                    .store(0, core::sync::atomic::Ordering::Release);
                            }
                        }
                        ctx.set_return(SyscallReturn::ok(fd as u64));
                        return;
                    }
                    Poll::Pending => {
                        // fifo(7) blocking open waits INTERRUPTIBLY: Linux's
                        // `wait_for_partner` returns -ERESTARTSYS on a signal
                        // and `fifo_open`'s error path releases the just-
                        // registered end. NARF's RIP-rewind re-execution would
                        // otherwise restart the open unconditionally — a task
                        // whose itimer fires every 1ms re-parks forever and
                        // never sees EINTR. Checked after `arm_peer` so a peer
                        // that appeared concurrently still wins over the
                        // signal, matching wait_event_interruptible's
                        // condition-before-signal ordering.
                        if has_interrupting_signal(task) {
                            handle.disarm_peer(task);
                            fifo_open_abort_eintr(ctx, task, fd);
                            return;
                        }
                        let parked = park_reexecute_on_io(ctx);
                        handle.disarm_peer(task);
                        if parked {
                            return;
                        }
                    }
                }
            } else if park_reexecute_on_io(ctx) {
                return;
            }
        } else if park_reexecute_on_io(ctx) {
            return;
        }
    } else if park_reexecute_on_io(ctx) {
        return;
    }
    // No executor (kernel-test): can't park; hand back the fd so the round
    // trip still completes (the peer-rendezvous blocking is only exercised
    // under a live scheduler).
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: live per-task ctx.
        unsafe {
            (*uctx)
                .fifo_open_pending_fd
                .store(0, core::sync::atomic::Ordering::Release);
        }
    }
    ctx.set_return(SyscallReturn::ok(fd as u64));
}

// ── Write — arg0=fd, arg1=buf, arg2=len ────────────────────────────
//
// fd 1 / fd 2: console (stdout/stderr) — direct path so user code
// without an explicit Open of stdio still works.
// Other fds: routed through the per-task fd table.

// ── Read — arg0=fd, arg1=buf, arg2=len ─────────────────────────────

/// Drain fanotify events and copy their metadata transactionally with respect
/// to object-fd publication. Linux removes the event even when copy_to_user
/// faults, but reserves and installs the embedded fd only after all event data
/// copied successfully; an EFAULT must not leak a reachable descriptor.
fn fanotify_read_to_user(
    task: u64,
    gid: u64,
    max: usize,
    copy: impl FnOnce(&[u8]) -> Result<(), u64>,
) -> Result<usize, u64> {
    let cap = max / crate::mqueue::FAN_EVENT_METADATA_LEN;
    if cap == 0 {
        return Ok(0);
    }
    let events = crate::mqueue::fanotify_drain(gid, cap);
    let mut resolved = alloc::vec::Vec::with_capacity(events.len());
    let mut fd_count = 0usize;
    for (path, mask, pid) in events {
        // `create_fd` opens the object as the reader (`dentry_open`), who may
        // not be allowed to: the event then comes without a descriptor.
        let opened = fanotify_resolve_object(&path).and_then(|ops| {
            let denied = fanotify_landlock(task, &path, &*ops).ok()?;
            Some((ops, denied))
        });
        fd_count += usize::from(opened.is_some());
        resolved.push((opened, mask, pid));
    }
    // Reserving the batch is `get_unused_fd_flags` repeated: if the task's
    // RLIMIT_NOFILE cannot cover every object in this drain, the read fails
    // -EMFILE and the queue keeps its events, rather than delivering metadata
    // that names descriptors which were never installed.
    let Some(reserved) = fd::with_table_alloc(task, |table| table.reserve_fds(fd_count)).flatten()
    else {
        return Err(EMFILE as u64);
    };
    if reserved.len() != fd_count {
        let _ = fd::with_table(task, |table| table.release_reserved(&reserved));
        return Err(EFAULT as u64);
    }
    let mut reserved_iter = reserved.iter().copied();
    let mut installs = alloc::vec::Vec::with_capacity(fd_count);
    let mut staging =
        alloc::vec::Vec::with_capacity(resolved.len() * crate::mqueue::FAN_EVENT_METADATA_LEN);
    for (opened, mask, pid) in resolved {
        let fd = match opened {
            Some((ops, denied)) => {
                let fd = reserved_iter
                    .next()
                    .expect("one reservation per resolved fanotify object");
                installs.push((fd, ops, denied));
                fd as i32
            }
            None => -1,
        };
        let meta = crate::mqueue::build_fan_metadata(mask, fd, pid);
        staging.extend_from_slice(&meta);
    }
    if let Err(errno) = copy(&staging) {
        let _ = fd::with_table(task, |table| table.release_reserved(&reserved));
        return Err(errno);
    }
    let installed = fd::with_table(task, |table| {
        let entries = installs
            .into_iter()
            .map(|(fd, ops, denied)| {
                let entry = fd::FdEntry {
                    ops,
                    offset: 0,
                    flags: 0,
                    status_flags: crate::fd::O_RDONLY,
                };
                (fd, entry, denied)
            })
            .collect();
        table.install_reserved_batch(entries)
    });
    if installed != Some(true) {
        let _ = fd::with_table(task, |table| table.release_reserved(&reserved));
        return Err(EFAULT as u64);
    }
    // LINUX-GAP: these descriptors do not say which file they are
    // (`file->f_path`). With a name they would make events of their own, which
    // `FMODE_NONOTIFY` prevents in Linux, so Landlock lets nobody open one again.
    Ok(staging.len())
}

/// Require every page in a fanotify metadata destination to belong to the
/// active user address space before entering the guarded copy. x86 keeps a
/// supervisor-only low-memory identity map live while user CR3 is active;
/// STAC disables SMAP, so a shape-valid low pointer with no user VMA could
/// otherwise write that supervisor mapping without faulting. Linux's user
/// page tables have no such alias and `copy_to_user` returns EFAULT.
///
/// This check runs from the copy closure, after fanotify selected/removed the
/// event and reserved its embedded fd number, preserving Linux's event
/// consumption ordering. Publication still happens only after the guarded
/// copy succeeds.
fn validate_fanotify_copy_range(ptr: u64, len: usize) -> Result<(), u64> {
    if len == 0 {
        return Ok(());
    }
    validate_user_range(ptr, len)?;
    if let Some(aspace) = current_address_space() {
        let last = ptr + len as u64 - 1;
        let mut page = ptr & !0xfff;
        let last_page = last & !0xfff;
        loop {
            if !aspace.contains_address(VirtAddr::new(page)) {
                return Err(EFAULT as u64);
            }
            if page == last_page {
                return Ok(());
            }
            page += 0x1000;
        }
    }

    // ABI kernel tests have no active user AS and deliberately use kernel
    // scratch buffers under an explicit scope. Preserve that test-only bridge,
    // but never let a lower-half address fall through to x86's identity map.
    #[cfg(feature = "kernel-test")]
    if kernel_buf_scope::active() && !in_user_half(ptr) {
        return Ok(());
    }
    Err(EFAULT as u64)
}

fn fanotify_resolve_object(abs: &str) -> Option<Arc<dyn narf_filesystem::FileOps>> {
    let root_rel = narf_filesystem::registry()
        .resolve_absolute(abs, |fs, rel| (fs.root(), alloc::string::String::from(rel)));
    let (root, rel) = root_rel?;
    poll_blocking(narf_filesystem::resolve_async(root, &rel))?.ok()
}

/// `security_file_open` for an object of [`fanotify_resolve_object`] that `task`
/// is to read: which optional rights the open file does not get.
fn fanotify_landlock(
    task: u64,
    abs: &str,
    ops: &dyn narf_filesystem::FileOps,
) -> Result<u32, i64> {
    let open = crate::landlock::OpenFor {
        read: true,
        ..Default::default()
    };
    let dir = ops.as_dir();
    let found = match dir.as_deref() {
        Some(dir) => crate::landlock::Found::Dir(dir),
        None => crate::landlock::Found::File(ops),
    };
    crate::landlock::file_open(task, abs, found, open)
}

/// Resolve `abs` and install a fresh read fd for open_by_handle_at. The path
/// is looked up in the caller's mount namespace, where `name_to_handle_at`
/// found it and where the descriptor's name is read. `Err` is a positive errno.
fn fanotify_open_object(task: u64, abs: &str) -> Result<u32, i64> {
    // Without symlinks, as the descriptor is to have it for a name.
    let abs = resolve_vfs_symlink_path(abs, true).ok_or(ESTALE)?;
    let abs = abs.as_str();
    let ops = current_resolve_absolute(abs, |_fs, root, rel| {
        poll_blocking(narf_filesystem::resolve_async_dentry(root, rel))?.ok()
    })
    .flatten()
    .ok_or(ESTALE)?;
    // `do_open_by_handle_at` opens through `path_openat`, with its
    // `security_file_open`.
    let landlock_denied = fanotify_landlock(task, abs, &*ops)?;
    let mut reservation = fd::reserve(task).ok_or(EMFILE)?;
    reservation.deny_landlock(landlock_denied);
    let entry = fd::FdEntry {
        ops,
        offset: 0,
        flags: 0,
        status_flags: crate::fd::O_RDONLY,
    };
    let fd = reservation.install(entry).ok_or(EMFILE)?;
    crate::mqueue::notify_open(abs);
    crate::mqueue::register_fd_path(task, fd, abs, current_mount_id_at(abs));
    Ok(fd)
}

// ── File handles: name_to_handle_at / open_by_handle_at ─────────────
//
// Linux file handles are an opaque, FS-defined encoding of a file's
// identity that `open_by_handle_at` later resolves. NARF's Stat carries no
// inode number, so instead of an inode/fid encoding we store the file's
// absolute path directly in `f_handle[]` — a self-contained, stateless
// handle that round-trips through both syscalls. `handle_type` carries a
// NARF marker so a foreign handle is rejected with ESTALE.

const NARF_HANDLE_TYPE: i32 = 0x4e41; // "NA"

// ── Dup family + fcntl ─────────────────────────────────────────────
//
// Stage-4 round 2: the dup'd fd is a *clone* of the source FdEntry —
// `ops` Arc shared, `offset` reset to 0 on the duplicate. Real POSIX
// `dup` shares the open-file description (so reads on either fd
// advance the same offset); NARF's fd table is currently a flat
// `FdEntry`-per-slot rather than the POSIX two-tier (fd → OFD →
// inode) layout. The simplification is sound for Stage-4 callers
// (relibc's `dup` is used to redirect stdio post-fork, not to share
// a cursor) and is documented here so the Stage-5 OFD work can lift
// the offset into a separate Arc without touching the syscall ABI.

// ── fcntl command constants (Linux numbering) ──────────────────────
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_GETLK: u64 = 5;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;
const F_SETOWN: u64 = 8;
const F_GETOWN: u64 = 9;
const F_SETSIG: u64 = 10;
const F_GETSIG: u64 = 11;
const F_SETOWN_EX: u64 = 15;
const F_GETOWN_EX: u64 = 16;
/// Open-file-description locks. Same `struct flock` wire shape as the
/// three above; what differs is the OWNER (`fl_owner = filp`, not
/// `current->files`) and therefore when the lock is released.
const F_OFD_GETLK: u64 = 36;
const F_OFD_SETLK: u64 = 37;
const F_OFD_SETLKW: u64 = 38;
const F_DUPFD_CLOEXEC: u64 = 1030;
/// Linux fcntl `F_ADD_SEALS` (1033) — add seal bits to a memfd.
const F_ADD_SEALS: u64 = 1033;
/// Linux fcntl `F_GET_SEALS` (1034) — read the seal word.
const F_GET_SEALS: u64 = 1034;
/// Linux inode write-lifetime hint commands.
const F_GET_RW_HINT: u64 = 1035;
const F_SET_RW_HINT: u64 = 1036;

/// Linux EAGAIN value (11).
/// Linux EPERM (1) — returned as the value of the failed syscall
/// (sign-flipped at libc; we follow the existing -1 convention).
const _EPERM: u64 = 1;

/// Wire-stable `struct flock` (Linux x86_64 / aarch64 layout).
#[repr(C)]
#[derive(Copy, Clone, Default, Debug)]
struct UFlock {
    l_type: i16,
    l_whence: i16,
    _pad: [u8; 4],
    l_start: i64,
    l_len: i64,
    l_pid: i32,
    _pad2: [u8; 4],
}

fn flock_size() -> usize {
    core::mem::size_of::<UFlock>()
}

// ── ioctl(2) ───────────────────────────────────────────────────────
//
// Generic ioctl dispatcher. `cmd` is the Linux-shaped `_IOC` encoded
// request word (dir|size|type|nr); `arg` is the raw user-pointer
// argument the caller passed in RDX (on x86_64). Every per-fd
// `FileOps` impl decides which `cmd` values it recognises, validates
// the user pointer with the `copy_from_user` / `copy_to_user`
// helpers, and returns a non-negative i64 on success or
// `FsError::Unsupported` (→ ENOTTY) for an unknown number.
//
// EBADF on closed fd; ENOTTY on a FileOps without an `ioctl` impl
// or on an unrecognised cmd — mirrors Linux's `do_vfs_ioctl`.

// ── Stat / Fstat ───────────────────────────────────────────────────
//
// `StatBuf` is the kernel-user wire-stable shape NARF surfaces today.
// It mirrors `narf_filesystem::Stat` minus the `Mode` enum (collapsed
// to a `u32` so the user side doesn't need to import `narf_filesystem`
// to read the result). This is *not* POSIX `struct stat`; the relibc
// shim translates as needed when a real POSIX `stat()` lands.

/// Wire-stable stat output. `mode` carries the FileType in the high
/// bits (POSIX-shaped: `0o100000` = file, `0o040000` = dir) and the
/// 9 perm bits in the low end, giving a consumer one word that
/// reads like a POSIX `st_mode`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct StatBuf {
    pub size: u64,
    pub blocks: u64,
    pub mode: u32,
    pub _pad: u32,
    pub mtime_cycles: u64,
}

// ── Ftruncate — arg0=fd, arg1=len ──────────────────────────────────
//
// Resize the file backing `fd` to exactly `len` bytes. Routes
// through `FileOps::truncate` — read-only filesystems return
// `Unsupported`, which we surface as the wire `-1` sentinel.

// ── Pread / Pwrite — positional I/O without per-fd offset ─────────
//
// FileOps::read / write already take an offset arg; the regular
// sys_read / sys_write handlers walk through the per-fd cursor on
// top. pread / pwrite skip the cursor mutation — POSIX guarantees
// the per-fd offset is unchanged after these calls.

// ── Fallocate — preallocate file space ─────────────────────────────
//

// ── CopyFileRange — chunked file→file copy ─────────────────────────
//
// Linux copy_file_range(2): in-kernel copy without bouncing the
// data through user memory. Real consumers (cp, rsync, GNU cat,
// container runtimes) prefer this over the read/write loop. NARF's
// MemFs has no special "copy without unmapping pages" path; we just
// read into a stack chunk and write it out.
//
// ABI (Linux, x86_64):
//   copy_file_range(int fd_in, loff_t *off_in,
//                   int fd_out, loff_t *off_out,
//                   size_t len, unsigned int flags)
// The offsets are POINTERS. NULL means "start at this fd's file
// offset and advance it by the copied count"; a non-NULL pointer
// means "start at *off, write back *off + copied, and leave the fd
// cursor alone". Getting this wrong is not subtle: glibc's `cat`
// issues `copy_file_range(3, NULL, 1, NULL, huge, 0)`, and reading
// the args in the old NARF-native `(fd_in, fd_out, off_in, off_out)`
// order decoded that as "read fd 3 from offset 1, write to fd 0",
// which dropped the first byte, sent the copy to stdin's device, and
// never advanced either offset — so `cat` looped forever.

// ── Truncate — path-based file resize ──────────────────────────────
//
// Linux truncate(2). Equivalent to open + ftruncate + close in one
// syscall. Resolves the absolute path to a FileOps and calls
// `truncate(len)` directly — no fd-table involvement. Routes to the
// same trait method that backs SYS_FTRUNCATE.

// ── unlinkat / mkdirat / renameat — *at-keyed FS mutation ─────────
//
// Each ignores dirfd, requires absolute paths, and routes through
// the existing SYS_UNLINK / SYS_RMDIR / SYS_MKDIR / SYS_RENAME
// handler bodies via the same Reshape proxy pattern as openat.
//
// unlinkat honours AT_REMOVEDIR (0x200) — when set, route to rmdir.

pub(crate) const AT_REMOVEDIR: u64 = 0x200;

/// Shared node-creation used by both `mknod` and `mknodat`. `S_IFDIR` creates
/// a directory; `S_IFCHR`/`S_IFBLK` create a device node via the directory's
/// `mknod` (devfs materialises a real char/block special with `st_rdev == dev`
/// — the udev-coldplug `/dev/<name>` path), falling back to a regular file on
/// filesystems without device-node support; everything else is a regular file
/// (see `sys_mknodat` docs). Never returns a bare -1 for a supported node type.
fn mknod_common(raw_path: &str, mode: u64, dev: u64) -> SyscallReturn {
    const S_IFMT: u64 = 0o170000;
    const S_IFCHR: u64 = 0o020000;
    const S_IFBLK: u64 = 0o060000;
    const S_IFIFO: u64 = 0o010000;
    const S_IFSOCK: u64 = 0o140000;
    if let Err(errno) = may_mknod(mode) {
        return SyscallReturn::ok(errno as u64);
    }
    if raw_path.is_empty() {
        return errno_ret(ENOENT); // -ENOENT
    }
    // `raw_path` is already the caller's path string; `sys_mknodat` has
    // applied its dirfd so a relative path is resolved against the dirfd's
    // directory, not the cwd. `resolve_cwd_path` then only normalises a
    // cwd-relative `mknod(2)` path (absolute inputs pass through unchanged).
    // The last-component shape is read off the RAW string first, since
    // normalising erases a trailing slash and a final `.`.
    let last = LastComponent::of(raw_path);
    let path = resolve_from_pin(current_task_id(), raw_path);
    let fmt = mode & S_IFMT;
    // `filename_create`: walk errors, then EEXIST for an existing name (or
    // `.`/`..`/`/`), then ENOENT for a trailing slash — all BEFORE the
    // read-only, permission and CAP_MKNOD checks below. The one NARF-local
    // exception is the empty regular-file placeholder a FIFO/device node
    // may replace (see the unlink further down).
    match filename_create_check(&path, last) {
        Ok(()) => {}
        Err(errno)
            if errno == -EEXIST
                && last == LastComponent::Norm
                && (fmt == S_IFIFO || fmt == S_IFCHR || fmt == S_IFBLK)
                && resolve_parent_dir_async(&path)
                    .and_then(|(parent, leaf)| poll_blocking(parent.lookup_async(&leaf)))
                    .and_then(Result::ok)
                    .is_some_and(|entry| {
                        entry.stat().mode.file_type == narf_filesystem::FileType::File
                            && entry.stat().size == 0
                    }) => {}
        Err(errno) => return SyscallReturn::ok(errno as u64),
    }
    let path_ref = path.as_str();
    let (parent, leaf) = match resolve_parent_dir_async(path_ref) {
        Some(p) => p,
        None => {
            return SyscallReturn::ok((-path_lookup_errno(path_ref, None)) as u64);
        }
    };
    if let Err(errno) = mnt_want_write(path_ref) {
        return SyscallReturn::ok(errno as u64);
    }
    let kind = match fmt {
        S_IFCHR => narf_filesystem::FileType::Special,
        S_IFBLK => narf_filesystem::FileType::Block,
        S_IFIFO => narf_filesystem::FileType::Fifo,
        S_IFSOCK => narf_filesystem::FileType::Socket,
        _ => narf_filesystem::FileType::File,
    };
    if let Err(errno) = crate::landlock::path_make(current_task_id(), path_ref, &*parent, kind) {
        return errno_ret(errno);
    }
    // `do_mknodat` -> `filename_create` -> `may_create(dir, ..)`: write+exec
    // on the directory gaining the node.
    if let Err(errno) = may_create_in(&*parent, current_task_id()) {
        return SyscallReturn::ok(errno as u64);
    }
    // `vfs_mknod`:
    //
    //     if ((S_ISCHR(mode) || S_ISBLK(mode)) && !is_whiteout &&
    //         !capable(CAP_MKNOD))
    //             return -EPERM;
    //
    // A device node is a direct handle on a driver, so creating one is a
    // privileged act however permissive the directory is: an unprivileged
    // task that could mknod its own `/dev/sda` would read the disk past
    // every file permission on it. FIFOs and sockets are NOT covered —
    // they carry no such authority, which is why the check names only the
    // two device types.
    if (fmt == S_IFCHR || fmt == S_IFBLK) && !capable(CAP_MKNOD) {
        return errno_ret(EPERM); // -EPERM
    }
    // `devcgroup_inode_mknod`: the device controller (a cgroup's
    // `BPF_CGROUP_DEVICE` programs) must allow `BPF_DEVCG_ACC_MKNOD` on the
    // node's major:minor. A character whiteout (0:0) is not a device.
    #[cfg(feature = "cgroup")]
    if (fmt == S_IFCHR && dev != 0) || fmt == S_IFBLK {
        let (major, minor) = crate::cgroup_bpf::decode_dev(dev);
        let dev_type = if fmt == S_IFBLK {
            crate::cgroup_bpf::DEVCG_DEV_BLOCK
        } else {
            crate::cgroup_bpf::DEVCG_DEV_CHAR
        };
        let task = current_task_id();
        if let Err(e) = crate::cgroup_bpf::check_dev_permission(
            task_to_pid_raw(task).unwrap_or(task),
            dev_type,
            major,
            minor,
            crate::cgroup_bpf::DEVCG_ACC_MKNOD,
        ) {
            return errno_ret(-e);
        }
    }
    mknod_create(path_ref, &*parent, &leaf, mode, fmt, dev)
}

/// `fs/namei.c::may_mknod` — the node-type screen `do_mknodat` runs before
/// it even reads the pathname, so a bad mode outranks -EFAULT for a bad
/// path pointer and every path-walk error.
fn may_mknod(mode: u64) -> Result<(), i64> {
    const S_IFMT: u64 = 0o170000;
    // `fs/namei.c::may_mknod` screens the node type BEFORE `filename_create`
    // looks the path up, so a mode mknod cannot create outranks a bad path:
    //
    //     case S_IFREG: case S_IFCHR: case S_IFBLK:
    //     case S_IFIFO: case S_IFSOCK: case 0:  return 0;
    //     case S_IFDIR:                         return -EPERM;
    //     default:                              return -EINVAL;
    //
    // A directory is EPERM — mkdir(2) is the only way to make one, and glibc
    // relies on that to decide whether to fall back. NARF used to accept
    // S_IFDIR here and create the directory, which is a NARF-only extension
    // no portable caller can use, and reported every other malformed mode as
    // the `-1` sentinel (EPERM) — colliding with the one mode that really is
    // EPERM and hiding the EINVAL that says "this node type does not exist".
    const S_IFREG: u64 = 0o100000;
    const S_IFCHR: u64 = 0o020000;
    const S_IFBLK: u64 = 0o060000;
    const S_IFIFO: u64 = 0o010000;
    const S_IFSOCK: u64 = 0o140000;
    const S_IFDIR: u64 = 0o040000;
    match mode & S_IFMT {
        0 | S_IFREG | S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK => Ok(()),
        S_IFDIR => Err(-EPERM),
        _ => Err(-EINVAL),
    }
}

/// The node-creating tail of [`mknod_common`], once every `filename_create`
/// / `vfs_mknod` check has passed.
fn mknod_create(
    path: &str,
    parent: &dyn narf_filesystem::DirOps,
    leaf: &str,
    mode: u64,
    fmt: u64,
    dev: u64,
) -> SyscallReturn {
    const S_IFCHR: u64 = 0o020000;
    const S_IFBLK: u64 = 0o060000;
    const S_IFIFO: u64 = 0o010000;
    let leaf = alloc::string::String::from(leaf);
    // Already exists → -EEXIST (Linux mknod semantics).
    if let Some(Ok(entry)) = poll_blocking(parent.lookup_async(&leaf)) {
        if (fmt == S_IFIFO || fmt == S_IFCHR || fmt == S_IFBLK)
            && entry.stat().mode.file_type == narf_filesystem::FileType::File
            && entry.stat().size == 0
        {
            let _ = poll_blocking(parent.unlink(&leaf));
        } else {
            return errno_ret(EEXIST); // -EEXIST
        }
    }
    // S_IFDIR never reaches here: `may_mknod` rejected it with -EPERM above,
    // as Linux does. mkdir(2) is the only way to create a directory.
    // The created node handle, so the requested mode can be persisted below.
    let node: Option<Arc<dyn narf_filesystem::FileOps>> = if fmt == S_IFCHR || fmt == S_IFBLK {
        // A char/block device node (udev coldplug creating /dev/<name>). Route
        // to the directory's `mknod` so a devfs parent materialises a node that
        // stats as the right special device with st_rdev == dev. Filesystems
        // that don't support device nodes fall back to a plain file so the node
        // at least EXISTS (matching the old behaviour for the elogind sandbox
        // nodes). `dev` is the Linux dev_t as passed by userspace.
        let file_type = if fmt == S_IFBLK {
            narf_filesystem::FileType::Block
        } else {
            narf_filesystem::FileType::Special
        };
        match poll_blocking(parent.mknod(&leaf, file_type, dev)) {
            Some(Ok(n)) => Some(n),
            _ => poll_blocking(parent.create(&leaf)).and_then(|r| r.ok()),
        }
    } else if fmt == S_IFIFO {
        // A named pipe (musl `mkfifo` → `mknodat(S_IFIFO|mode, 0)`). Route to
        // the directory's `mknod` so a tmpfs parent (`/run`, `/tmp`) creates a
        // real FIFO inode whose later `open()` connects to a shared pipe
        // buffer keyed by the node identity — NOT a plain file. No device-node
        // fallback: a FIFO on a filesystem without FIFO support is a hard
        // failure, not a degraded regular file.
        poll_blocking(parent.mknod(&leaf, narf_filesystem::FileType::Fifo, 0)).and_then(|r| r.ok())
    } else {
        poll_blocking(parent.create(&leaf)).and_then(|r| r.ok())
    };
    match node {
        Some(n) => {
            // Linux mknod(2)/mkfifo(3): the new node is owned by the creating
            // task's filesystem uid/gid and carries the permission bits from
            // `mode` (the caller already folded in its umask). Persist both so
            // a later stat reports them — systemd's `fifo_address_create()`
            // rejects `/run/initctl` unless the FIFO is BOTH owned by the
            // caller (`st_uid == getuid()`) AND has the exact `socket_mode`
            // (`st_mode & 0777 == 0600`) it created it with; and the DAC open
            // check needs the owner set so the non-root creator can reopen its
            // own 0600 pipe.
            // `shmem_mknod` -> `shmem_get_inode` -> `inode_init_owner`: a
            // setgid parent hands down its group. A device node or FIFO in
            // a shared group directory has to land in that group like
            // anything else.
            let inherited = inherit_acls_from_parent(parent, (mode & 0o7777) as u16, false);
            let _ = poll_blocking(n.set_owners(inherited.uid, inherited.gid));
            let _ = poll_blocking(n.set_perms(inherited.mode));
            if let Some(blob) = inherited.access.as_ref() {
                let _ = poll_blocking(n.set_xattr(
                    narf_filesystem::AclType::Access.xattr_name(),
                    blob,
                    0,
                ));
            }
            // `IS_DIRSYNC(dir)`: the new name commits before returning.
            if dirsync_parent(path, parent).is_err() {
                return errno_ret(EIO);
            }
            SyscallReturn::ok(0)
        }
        // The parent resolved and the type is one mknod can make, so a failure
        // to create the node is the filesystem's own — `vfs_mknod` surfaces
        // that rather than a blanket error. The sentinel reached userspace as
        // EPERM, colliding with the one genuine EPERM this syscall has
        // (S_IFDIR, screened above).
        None => errno_ret(EIO), // -EIO
    }
}

/// Materialise the S_IFSOCK filesystem node for a pathname AF_UNIX
/// `bind()` (Linux creates a real socket inode at the path). Best-effort:
/// abstract-namespace sockets (leading NUL) get no node, and a filesystem
/// that can't hold a socket inode just leaves the path invisible — bind
/// still succeeds either way (connection routing is the LISTENERS
/// registry, independent of this node). Makes `stat`/`[ -S ]`/`ls`/
/// `unlink`/`chmod` on the bound path behave like Linux — wayland, dbus,
/// and shells all probe the socket path this way.
///
/// `Err` (a positive errno) when the mount is read-only (`filename_create`'s
/// EROFS), a Landlock domain forbids the node, or the caller may not make it
/// in that directory (`vfs_mknod`'s `may_create`: EACCES, or EOVERFLOW for ids
/// that the mount does not map): the bind then has to fail.
///
/// Without `make` the checks alone are done.
pub(crate) fn create_unix_socket_node(path: &str, make: bool) -> Result<(), i64> {
    // Abstract namespace (sun_path[0] == '\0') has no filesystem presence.
    if path.is_empty() || path.starts_with('\0') {
        return Ok(());
    }
    // Symlinks on the way may lead to another mount than the one spelled, and
    // that is the one the node goes on.
    let abs = unix_expand_parent_symlinks(resolve_from_pin(current_task_id(), path));
    let path_ref = abs.trim_end_matches('/');
    if path_ref.is_empty() {
        return Ok(());
    }
    if let Some((parent, leaf)) = resolve_parent_dir_async(path_ref) {
        // Linux unix_bind_bsd applies umask to the socket's 0777 mode before
        // vfs_mknod; inode_init_owner supplies fsuid and either the parent's
        // setgid group or fsgid. A root-owned marker makes an unprivileged
        // creator's later chmod fail with EPERM (e.g. Codex daemon startup).
        let task = current_task_id();
        mnt_want_write(path_ref).map_err(|errno| -errno)?;
        let kind = narf_filesystem::FileType::Socket;
        crate::landlock::path_make(task, path_ref, &*parent, kind)?;
        may_create_in(&*parent, task).map_err(|errno| -errno)?;
        if !make {
            return Ok(());
        }
        let mode = (0o777 & !current_umask()) as u16;
        let inherited = inherit_acls_from_parent(&*parent, mode, false);
        if !parent.can_own(inherited.uid, inherited.gid) {
            return Err(EOVERFLOW);
        }
        if let Some(Ok(file)) = poll_blocking(parent.create_socket_with_attrs(
            &leaf,
            inherited.mode,
            inherited.uid,
            inherited.gid,
        )) {
            if let Some(acl) = inherited.access {
                let _ = poll_blocking(file.set_xattr("system.posix_acl_access", &acl, 0));
            }
            // `IS_DIRSYNC(dir)`, best-effort like the node itself.
            let _ = dirsync_parent(path_ref, &*parent);
            crate::mqueue::notify_create(&abs, false);
        }
    }
    Ok(())
}

// ── symlinkat / readlinkat — *at-keyed symlink ops ─────────────────
//
// Both forward via Reshape proxies. dirfd ignored; path args are
// absolute. The symlink handler reads (target_ptr, target_len,
// link_ptr, link_len) from arg0..=arg3; readlink reads
// (path_ptr, path_len, buf_ptr, buf_len) from arg0..=arg3.

// ── access / chmod / chown — legacy entry points ───────────────────
//
// Linux access(path, mode), chmod(path, mode), chown(path, uid, gid)
// — pre-*at calls that take a relative-or-absolute path with no
// directory fd. NARF treats them as faccessat / fchmodat / fchownat
// with `dirfd = AT_FDCWD` and forwards into the shared
// `sys_fchmodat_or_fchownat` body, which already enforces the
// "path must be absolute, mode/uid/gid bits ignored" contract.

// ── newfstatat — *at-keyed stat ────────────────────────────────────
//
// Linux newfstatat(dirfd, path, statbuf, flags). Same dirfd-
// ignored / path-must-be-absolute simplification. Re-shape args
// to the SYS_STAT signature (path_ptr, path_len, stat_out) and
// reuse sys_stat's body.

// ── statx — Linux statx(2) wire-shape ─────────────────────────────
//
// statx(dirfd, path, flags, mask, statxbuf). 256-byte struct with
// 64-bit ns-precision timestamps and a request mask. The mask is
// advisory — Linux fills more than asked when cheap, fills less
// when the field isn't available, and reports what was filled in
// `stx_mask`. NARF's filesystem layer only carries size/blocks/
// mode/mtime_cycles, so we fill those plus type/ino, and set
// `stx_mask` to STATX_BASIC_STATS minus the fields we cannot
// produce (atime/ctime/uid/gid/nlink).
//
// Gated behind `linux-compat` so a NARF-only userspace doesn't
// pay the size cost of the layout assertion or pull in the
// Linux-shaped constants.

pub mod linux_compat {
    //! Linux x86_64 ABI shapes for stat / statx. Layout-checked
    //! against the upstream uapi at compile time via const asserts.

    use core::mem::{align_of, size_of};

    #[repr(C)]
    #[derive(Copy, Clone, Debug, Default)]
    pub struct Timespec {
        pub tv_sec: i64,
        pub tv_nsec: i64,
    }

    // ── stat (arch/x86/include/uapi/asm/stat.h, x86_64) — 144 bytes ──
    #[cfg(not(target_arch = "aarch64"))]
    #[repr(C)]
    #[derive(Copy, Clone, Debug, Default)]
    pub struct Stat {
        pub st_dev: u64,
        pub st_ino: u64,
        pub st_nlink: u64,
        pub st_mode: u32,
        pub st_uid: u32,
        pub st_gid: u32,
        pub __pad0: u32,
        pub st_rdev: u64,
        pub st_size: i64,
        pub st_blksize: i64,
        pub st_blocks: i64,
        pub st_atim: Timespec,
        pub st_mtim: Timespec,
        pub st_ctim: Timespec,
        pub __unused: [i64; 3],
    }

    #[cfg(not(target_arch = "aarch64"))]
    const _: () = assert!(size_of::<Stat>() == 144);

    // ── stat (include/uapi/asm-generic/stat.h, arm64) — 128 bytes ──
    // arm64 has no stat.h of its own; it takes the generic layout, where
    // `st_mode` precedes a 32-bit `st_nlink` and `st_blksize` is an int.
    // Reusing the x86_64 shape here put the link count where every
    // aarch64 libc reads `st_mode`.
    #[cfg(target_arch = "aarch64")]
    #[repr(C)]
    #[derive(Copy, Clone, Debug, Default)]
    pub struct Stat {
        pub st_dev: u64,
        pub st_ino: u64,
        pub st_mode: u32,
        pub st_nlink: u32,
        pub st_uid: u32,
        pub st_gid: u32,
        pub st_rdev: u64,
        pub __pad1: u64,
        pub st_size: i64,
        pub st_blksize: i32,
        pub __pad2: i32,
        pub st_blocks: i64,
        pub st_atim: Timespec,
        pub st_mtim: Timespec,
        pub st_ctim: Timespec,
        pub __unused: [u32; 2],
    }

    #[cfg(target_arch = "aarch64")]
    const _: () = assert!(size_of::<Stat>() == 128);
    const _: () = assert!(align_of::<Stat>() == 8);

    // ── statx (kernel uapi) — 256 bytes ──────────────────────────
    #[repr(C)]
    #[derive(Copy, Clone, Debug, Default)]
    pub struct StatxTimestamp {
        pub tv_sec: i64,
        pub tv_nsec: u32,
        pub __reserved: i32,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Debug, Default)]
    pub struct Statx {
        pub stx_mask: u32,
        pub stx_blksize: u32,
        pub stx_attributes: u64,
        pub stx_nlink: u32,
        pub stx_uid: u32,
        pub stx_gid: u32,
        pub stx_mode: u16,
        pub __spare0: [u16; 1],
        pub stx_ino: u64,
        pub stx_size: u64,
        pub stx_blocks: u64,
        pub stx_attributes_mask: u64,
        pub stx_atime: StatxTimestamp,
        pub stx_btime: StatxTimestamp,
        pub stx_ctime: StatxTimestamp,
        pub stx_mtime: StatxTimestamp,
        pub stx_rdev_major: u32,
        pub stx_rdev_minor: u32,
        pub stx_dev_major: u32,
        pub stx_dev_minor: u32,
        pub stx_mnt_id: u64,
        pub stx_dio_mem_align: u32,
        pub stx_dio_offset_align: u32,
        pub __spare3: [u64; 12],
    }

    const _: () = assert!(size_of::<Statx>() == 256);
    const _: () = assert!(align_of::<Statx>() == 8);

    // ── Mask bits (linux/stat.h) ─────────────────────────────────
    pub const STATX_TYPE: u32 = 0x0001;
    pub const STATX_MODE: u32 = 0x0002;
    pub const STATX_NLINK: u32 = 0x0004;
    pub const STATX_UID: u32 = 0x0008;
    pub const STATX_GID: u32 = 0x0010;
    pub const STATX_ATIME: u32 = 0x0020;
    pub const STATX_MTIME: u32 = 0x0040;
    pub const STATX_CTIME: u32 = 0x0080;
    pub const STATX_INO: u32 = 0x0100;
    pub const STATX_SIZE: u32 = 0x0200;
    pub const STATX_BLOCKS: u32 = 0x0400;
    pub const STATX_BASIC_STATS: u32 = 0x07ff;
    pub const STATX_BTIME: u32 = 0x0800;
    pub const STATX_MNT_ID: u32 = 0x1000;

    // Linux 6.6+ uses this attribute for the cheap mount-point probe that
    // systemd runs before attempting to mount its API filesystems.
    pub const STATX_ATTR_MOUNT_ROOT: u64 = 0x0000_2000;

    // ── Flag bits (fcntl.h AT_*) ─────────────────────────────────
    pub const AT_FDCWD: i32 = -100;
    pub const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
    pub const AT_NO_AUTOMOUNT: u32 = 0x800;
    pub const AT_EMPTY_PATH: u32 = 0x1000;
    pub const AT_STATX_SYNC_TYPE: u32 = 0x6000;
}

// Build a Linux-shaped struct stat from a `narf_filesystem::Stat` plus the
// fields it does not carry (`narf_filesystem::InodeAttrs`).
//
// `attrs` is `Default` for a filesystem that models none of them, and each
// field then falls back to what this reported before the attrs existed:
// `st_nlink = 1`, `st_dev = 0`, and mtime standing in for atime and ctime.
/// Test hook — the `st_mtim` (`tv_sec`, `tv_nsec`) [`linux_stat_from_fs`]
/// reports for a filesystem `Stat` + `InodeAttrs`.
#[doc(hidden)]
pub fn __test_linux_stat_mtim(
    s: narf_filesystem::Stat,
    attrs: narf_filesystem::InodeAttrs,
) -> (i64, i64) {
    let out = linux_stat_from_fs(s, 0, 0, 0, 1, attrs);
    (out.st_mtim.tv_sec, out.st_mtim.tv_nsec)
}

fn linux_stat_from_fs(
    s: narf_filesystem::Stat,
    uid: u32,
    gid: u32,
    rdev: u64,
    ino: u64,
    attrs: narf_filesystem::InodeAttrs,
) -> linux_compat::Stat {
    let ftype_bits: u32 = match s.mode.file_type {
        narf_filesystem::FileType::File => 0o100000,
        narf_filesystem::FileType::Dir => 0o040000,
        narf_filesystem::FileType::Symlink => 0o120000,
        narf_filesystem::FileType::Special => 0o020000,
        narf_filesystem::FileType::Block => 0o060000,
        narf_filesystem::FileType::Socket => 0o140000,
        narf_filesystem::FileType::Fifo => 0o010000,
    };
    let mode_word: u32 = ftype_bits | (s.mode.perms as u32 & 0o7777);
    let mtime_ns = if attrs.mtime_ns != 0 {
        attrs.mtime_ns
    } else {
        narf_time::cycles_to_ns(s.mtime_cycles)
    };
    let timespec = |ns: u64| linux_compat::Timespec {
        tv_sec: (ns / 1_000_000_000) as i64,
        tv_nsec: (ns % 1_000_000_000) as i64,
    };
    let mtime = timespec(mtime_ns);
    // A filesystem that tracks atime/ctime separately gets them reported
    // separately: `chmod` must move ctime without moving mtime, or `tar`,
    // `rsync` and incremental-backup tooling cannot tell a re-permissioned
    // file from a rewritten one.
    let atime = timespec(if attrs.atime_ns != 0 {
        attrs.atime_ns
    } else {
        mtime_ns
    });
    let ctime = timespec(if attrs.ctime_ns != 0 {
        attrs.ctime_ns
    } else {
        mtime_ns
    });
    linux_compat::Stat {
        st_dev: attrs.dev,
        // The filesystem's inode. Every FileOps reports one (the Linux
        // pseudo-filesystem model in filesystem::inode_id); the old size/mtime
        // hash fallback aliased same-size files (musl's DSO dedup) and changed
        // whenever the file did.
        st_ino: ino,
        // `tracked` and not `nlink != 0` is the test on purpose: an
        // `O_TMPFILE` inode really does have zero links until `linkat`
        // gives it a name, and that zero is how userspace tells an
        // unlinked temporary from a named file.
        st_nlink: if attrs.tracked { attrs.nlink as _ } else { 1 },
        st_mode: mode_word,
        st_uid: uid_to_user(current_task_id(), uid),
        st_gid: gid_to_user(current_task_id(), gid),
        st_rdev: rdev,
        st_size: s.size as i64,
        st_blksize: 4096,
        st_blocks: s.blocks as i64,
        st_atim: atime,
        st_mtim: mtime,
        st_ctim: ctime,
        ..Default::default()
    }
}

/// `cp_new_stat` / `cp_stat64`: copy `st` to the user `out_ptr` in the
/// layout of the ABI the call arrived through. A native call gets the
/// arch's `struct stat`; an i386 one (`in_ia32_syscall()`) gets the packed
/// 96-byte `struct stat64` (`arch/x86/include/asm/ia32.h`), which is what
/// every stat entry the i386 table serves writes (`stat64`, `lstat64`,
/// `fstat64`, `fstatat64` — the old `newstat` family is not served). The
/// values are the same `kstat`; only the encoding differs.
fn put_linux_stat(ctx: &dyn TrapContext, out_ptr: u64, st: &linux_compat::Stat) -> Result<(), u64> {
    #[cfg(target_arch = "x86_64")]
    if ctx.in_ia32_syscall() {
        let bytes = stat64_bytes(st);
        // SAFETY: copy_to_user range-validates and fault-brackets the
        // caller's statbuf.
        return unsafe { copy_to_user(out_ptr, &bytes) };
    }
    let _ = ctx;
    // SAFETY: `st` is a live repr(C) Stat; the slice spans exactly its size.
    let bytes: &[u8] = unsafe {
        core::slice::from_raw_parts(
            st as *const linux_compat::Stat as *const u8,
            core::mem::size_of::<linux_compat::Stat>(),
        )
    };
    // SAFETY: copy_to_user range-validates and fault-brackets the caller's
    // statbuf.
    unsafe { copy_to_user(out_ptr, bytes) }
}

/// `cp_stat64` (`arch/x86/kernel/sys_ia32.c`): the i386 `struct stat64`
/// image of `st`. `__st_ino` carries the inode truncated to 32 bits and
/// `st_ino` the whole of it (`STAT64_HAS_BROKEN_ST_INO`); the times are
/// 32-bit; `st_dev`/`st_rdev` are the `huge_encode_dev` words native
/// `struct stat` also carries.
#[cfg(target_arch = "x86_64")]
fn stat64_bytes(st: &linux_compat::Stat) -> [u8; 96] {
    let mut b = [0u8; 96];
    let mut put = |off: usize, bytes: &[u8]| b[off..off + bytes.len()].copy_from_slice(bytes);
    put(0, &st.st_dev.to_le_bytes());
    put(12, &(st.st_ino as u32).to_le_bytes());
    put(16, &st.st_mode.to_le_bytes());
    put(20, &(st.st_nlink as u32).to_le_bytes());
    put(24, &st.st_uid.to_le_bytes());
    put(28, &st.st_gid.to_le_bytes());
    put(32, &st.st_rdev.to_le_bytes());
    put(44, &st.st_size.to_le_bytes());
    put(52, &(st.st_blksize as u32).to_le_bytes());
    put(56, &st.st_blocks.to_le_bytes());
    put(64, &(st.st_atim.tv_sec as u32).to_le_bytes());
    put(68, &(st.st_atim.tv_nsec as u32).to_le_bytes());
    put(72, &(st.st_mtim.tv_sec as u32).to_le_bytes());
    put(76, &(st.st_mtim.tv_nsec as u32).to_le_bytes());
    put(80, &(st.st_ctim.tv_sec as u32).to_le_bytes());
    put(84, &(st.st_ctim.tv_nsec as u32).to_le_bytes());
    put(88, &st.st_ino.to_le_bytes());
    b
}

// Linux-ABI sys_stat: writes the arch's uapi `struct stat`. Same path-
// resolution as the NARF-shape sys_stat, only the wire layout
// changes.

/// Shared body for the Linux path-stat family. `follow_final` selects
/// whether a trailing symlink is followed (plain `stat`/`fstatat`) or
/// stat'd as the link itself (`lstat` / `fstatat(AT_SYMLINK_NOFOLLOW)`).
fn stat_linux_common(ctx: &mut dyn TrapContext, path_ptr: u64, out_arg: u64, follow_final: bool) {
    // The previous shape matched NARF's `(path_ptr, path_len, out_ptr)`
    // triplet which is unreachable from musl: musl passes the statbuf in
    // arg1, we read it as `path_len`, copy_from_user bails on the "huge
    // length", every stat returns -1, errno = EPERM, busybox sh prints
    // "Operation not permitted" for every PATH-search candidate, and
    // every pipeline that touches an exec dies.
    // NOTE the ORDER. `SYSCALL_DEFINE2(newstat)` is
    //
    //     error = vfs_stat(filename, &stat);
    //     if (unlikely(error)) return error;
    //     return cp_new_stat(&stat, statbuf);
    //
    // so the pathname is copied and RESOLVED before `statbuf` is touched at
    // all. Checking the output pointer first — which this did — reported
    // -EFAULT for `stat("/does/not/exist", NULL)` where Linux reports
    // -ENOENT, and hid every path error behind the destination check. The
    // null test now lives in `stat_linux_path`, after resolution.
    // `getname()`: -EFAULT for an unreadable pointer, -ENAMETOOLONG for a
    // path that reaches PATH_MAX with no terminator. Folding both into
    // -EFAULT told a caller its POINTER was bad when the pointer was fine.
    let raw = match copy_user_cstr_checked(path_ptr, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok((-errno) as u64));
            return;
        }
    };
    // stat/lstat pass no LOOKUP_EMPTY, so `getname()` rejects "" with
    // -ENOENT. Joined onto the cwd it used to stat the cwd and succeed.
    if raw.is_empty() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    stat_linux_path(ctx, &raw, out_arg, follow_final);
}

/// Write a Linux `struct stat` for a path in the caller's visible namespace.
/// `raw` may be absolute or relative to the caller's cwd; callers of
/// `newfstatat(2)` first join its relative pathname to the supplied dirfd.
/// `fstat`-shaped stat of a descriptor's node, used when a `/proc/self/fd/N`
/// magic symlink names a pathless/anonymous object (memfd, socket, O_TMPFILE).
/// Mirrors the `AT_EMPTY_PATH` branch of `sys_newfstatat`.
fn stat_linux_fd(ctx: &mut dyn TrapContext, n: u32, out_ptr: *mut linux_compat::Stat) {
    let task = current_task_id();
    // Clone the FileOps out from under the fd-table lock before querying:
    // `owners()` on a procfs node reaches `proc_task_info` →
    // `with_table(same task)` (a non-reentrant IrqSafeSpinLock), so querying
    // inside the closure self-deadlocks when `/proc/self/fd/N` names a procfs
    // node. See sys_fstat_linux.
    let ops = fd::with_table(task, |t| t.get(n).map(|e| e.ops.clone()));
    match ops {
        Some(Some(ops)) => stat_linux_ops(ctx, &ops, out_ptr),
        _ => ctx.set_return(errno_ret(EBADF)),
    }
}

/// `cp_new_stat` of an already-resolved file object.
fn stat_linux_ops(
    ctx: &mut dyn TrapContext,
    ops: &Arc<dyn narf_filesystem::FileOps>,
    out_ptr: *mut linux_compat::Stat,
) {
    let (s, (uid, gid), rdev, ino, attrs) = (
        ops.stat(),
        ops.owners(),
        ops.rdev(),
        ops.ino(),
        ops.inode_attrs(),
    );
    if out_ptr.is_null() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let out = linux_stat_from_fs(s, uid, gid, rdev, ino, attrs);
    // `cp_new_stat`, or `cp_stat64` for an i386 call: see `put_linux_stat`.
    if put_linux_stat(&*ctx, out_ptr as u64, &out).is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}

fn stat_linux_path(ctx: &mut dyn TrapContext, raw: &str, out_arg: u64, follow_final: bool) {
    let mut follow_final = follow_final;
    let out_ptr = out_arg as *mut linux_compat::Stat;
    let task = current_task_id();
    // `/proc/self/fd/N` (and `/proc/<pid>/fd/N`) is a magic symlink: `stat(2)`
    // follows it to the object the descriptor refers to. NARF's path resolver
    // does not walk procfs magic symlinks, so without this the name is taken
    // literally (chroot-applied to `.../proc/self/fd/N`) and misses with ENOENT.
    // libacl's `acl_get_file` stats `/proc/self/fd/N` to synthesise a node's
    // base ACL from its mode on ENODATA; the udev `uaccess` builtin opens
    // `/dev/dri/card0` O_PATH and hands that fd's `/proc/self/fd/N` to
    // `devnode_acl` — so a miss here makes `acl_get_file` return NULL, the
    // builtin skips the setxattr, and card0 never gets the `user:<uid>:rw` ACL
    // (the greeter's kwin then EACCES's on card0). fexecve/xattr/mount already
    // resolve this symlink per-call; the stat family must too.
    //
    // Only a FOLLOWED magic link jumps (`lstat` describes the /proc link
    // itself), and the jump lands on the fd's own file without following it
    // further (`nd_jump_link`): an O_PATH|O_NOFOLLOW fd on a symlink stats as
    // that symlink. Following on from the jump chased /etc/localtime to its
    // target and missed with ENOENT.
    //
    // A walk anchored outside the caller's root (a dirfd opened before a later
    // chroot, e.g. Chromium's `/proc` fd) has no caller-view spelling, so its
    // magic-link form is read from where it lies inside the covering procfs
    // mount. A descriptor whose file the root no longer reaches cannot be
    // re-walked by path either; `nd_jump_link` lands on the open file, so
    // stat the descriptor itself.
    let anchored_proc_view = anchored_procfs_view(raw);
    let magic_src = anchored_proc_view.as_deref().unwrap_or(raw);
    let magic_owned;
    let raw: &str =
        if let Some((owner, n)) = proc_fd_link_owner(task, magic_src).filter(|_| follow_final) {
            if owner != task {
                // `/proc/<pid>/fd/N` names the pid's descriptor, not the
                // caller's (see `open_impl`): stat what it names.
                if !ptrace_may_access_mode(task, owner, PtraceCreds::Fs) {
                    ctx.set_return(errno_ret(EACCES));
                    return;
                }
                let ops = fd::with_table(owner, |t| t.get(n).map(|e| e.ops.clone())).flatten();
                match ops {
                    Some(ops) => stat_linux_ops(ctx, &ops, out_ptr),
                    None => ctx.set_return(errno_ret(ENOENT)),
                }
                return;
            }
            if anchored_proc_view.is_some() || !fd_file_within_root(task, n) {
                stat_linux_fd(ctx, n, out_ptr);
                return;
            }
            match fd_path_for_task(task, n).filter(|p| p.starts_with('/')) {
                // A descriptor with a real filesystem path: stat that node. The
                // path is the fd's view (chroot-stripped), so it goes back through
                // resolve_cwd_path below to re-root under the task's chroot.
                Some(real) => {
                    magic_owned = real;
                    follow_final = false;
                    &magic_owned
                }
                // A pathless/anonymous fd (memfd, socket, O_TMPFILE, pipe): there is
                // no name to walk, so stat the descriptor's node directly, exactly
                // as `fstat`/`AT_EMPTY_PATH` does.
                None => {
                    stat_linux_fd(ctx, n, out_ptr);
                    return;
                }
            }
        } else {
            raw
        };
    // `link_path_walk` sees the name as written: `file/`, `file/.` and
    // `file/../x` are -ENOTDIR, which the normalised path below cannot
    // tell. A name ending in a slash is also followed even for lstat, so the
    // proven directory (link-expanded) is what gets described.
    let dir_named = match literal_walk_check(task, raw) {
        Ok(dir) => dir,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // Resolve relative paths (e.g. `ls`'s `lstat(".")`) against the
    // caller's cwd before chroot, so the stat family works from any
    // working directory — not just absolute paths.
    // resolve_cwd_path already re-roots under the task's chroot — do
    // not apply_chroot again or the prefix is composed twice.
    let path_owned = dir_named.unwrap_or_else(|| resolve_from_pin(task, raw));
    let _ = (); // silence unused-binding lint when both arms drop the value
    let path: &str = &path_owned;
    // A FOLLOWED `/proc/<pid>/ns/<flavour>` magic link lands on the nsfs
    // inode, whose st_ino is the namespace's inum (`proc_ns_get_link` ->
    // `ns_get_path`). systemd's `namespace_is_init` compares exactly that
    // against PROC_PID_INIT_INO. Describing the procfs link node instead made
    // every boot "Detected virtualization container-other", which starts
    // console-getty competing with getty@tty1 for the one console.
    #[cfg(feature = "container")]
    if follow_final {
        let proc_prefix = apply_chroot("/proc");
        if let Some(nsfd) = proc_namespace_fd_from_path(task, path, &proc_prefix) {
            let ops: Arc<dyn narf_filesystem::FileOps> = nsfd;
            stat_linux_ops(ctx, &ops, out_ptr);
            return;
        }
    }
    // `resolve_absolute` splits an absolute path into (mount, rel).
    // For a path that IS the mount point itself (`/bin`, `/dev`,
    // `/tmp`, …) rel is empty and `resolve(_, "")` rejects with
    // InvalidPath. busybox `ls /bin` lands here, so synthesise a
    // directory-shaped stat for the mount root.
    let (s, ino, rdev, uid, gid, attrs) = match stat_ino_path_dir_aware_ext(path, follow_final) {
        Ok(tuple) => tuple,
        Err(error) => {
            // Missing file → ENOENT, not the bare -1 (musl → EPERM). Probes
            // like libwayland's wl_socket_lock require the real errno.
            //
            // `filename_lookup` also yields -ENOTDIR when a NON-FINAL
            // component is not a directory, which is a different answer for
            // the caller: ENOENT invites it to create the path, ENOTDIR says
            // a prefix is a file and creating it never will work. The
            // resolver reports no reason, so the walk is re-classified on
            // this failure path — see `path_lookup_errno`.
            ctx.set_return(SyscallReturn::ok(
                (-path_lookup_errno(path, Some(error))) as u64,
            ));
            return;
        }
    };
    // `cp_new_stat(&stat, statbuf)` — the destination is inspected only now
    // that the path has resolved, so a bad path outranks a bad statbuf.
    if out_ptr.is_null() {
        ctx.set_return(errno_ret(EFAULT)); // -EFAULT
        return;
    }
    // Report the device node's rdev (major:minor) for PATH stat too: seatd /
    // libudev validate a device's type from a path stat before opening it, so
    // a 0 rdev makes them reject evdev nodes (weston input never opens).
    let out = linux_stat_from_fs(s, uid, gid, rdev, ino, attrs);
    // `cp_new_stat`, or `cp_stat64` for an i386 call: see `put_linux_stat`.
    if put_linux_stat(&*ctx, out_ptr as u64, &out).is_err() {
        ctx.set_return(errno_ret(EFAULT)); // -EFAULT
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}

// newfstatat under linux-compat: reshape args then delegate.

// ── openat — *at-keyed open ────────────────────────────────────────
//
// Linux openat(dirfd, path, flags, mode) — modern replacement for
// open. dirfd is ignored (NARF has no directory-fd type); path
// must be absolute. The body re-shapes args into the SYS_OPEN
// signature (path_ptr, path_len, mount_ptr=0, mount_len=0, flags)
// and routes through the existing sys_open handler so the open
// path is identical.

// ── fchmodat / fchownat — *at-keyed mode/owner ─────────────────────
//
// NARF doesn't support directory fds, so the dirfd arg is
// ignored. Path must be absolute; if it resolves we report
// success (mode/uid/gid bits are structural-only state we don't
// enforce). Relative paths are rejected with -1 to keep the
// consumer's error-checking honest.

// ── fchmod / fchown — accept-and-ignore on known fd ───────────────
//
// NARF has no per-file permission bits or owner; the kernel
// surface exists so consumers (tar, cp, install) can round-trip
// the values without breaking. Both succeed for any open fd, fail
// (-1) for a closed/unknown fd.

// ── memfd_create — anonymous in-memory file ────────────────────────
//
// Linux memfd_create(2): mint a fresh in-memory file backed by a
// fresh (no directory entry) MemFile, install it in the caller's
// fd table, return the fd. The name is recorded for debug-only
// introspection; we don't preserve it in NARF today (no
// /proc-style listing). Real consumers (sandboxes, IPC, tmpfile)
// rely on the surface alone.

// ── Wave-70 MemFdFile side table ───────────────────────────────────
static MEMFD_ARCS: ArcShardTable<crate::linux_compat::MemFdFile> =
    [const { ArcShard::new() }; ARC_SHARDS];

fn memfd_arc_register(arc: &alloc::sync::Arc<crate::linux_compat::MemFdFile>) {
    arc_shard_register(&MEMFD_ARCS, arc);
}

pub(crate) fn memfd_arc_from_fd(
    task: u64,
    fd: u32,
) -> Option<alloc::sync::Arc<crate::linux_compat::MemFdFile>> {
    let arc_ops = fd::with_table(task, |t| t.get(fd).map(|e| e.ops.clone())).flatten()?;
    let raw = alloc::sync::Arc::as_ptr(&arc_ops) as *const () as usize;
    arc_shard_get(&MEMFD_ARCS, raw)
}

// ── Fsync / Fdatasync — flush stubs ────────────────────────────────
//
// NARF's filesystems are in-memory; there's nothing to flush. We
// surface success for any open fd so consumer code that error-
// checks fsync sees a sane return, and -1 for an unknown fd so
// the contract still distinguishes "valid handle" from "stale".

// ── Pipe ────────────────────────────────────────────────────────────
//
// Allocates a fresh `PipeRead`/`PipeWrite` pair, installs them into
// the calling task's fd table at the next two free slots, then
// writes the two i32 fds back to the user-supplied output pointer
// in `[read, write]` order (matching POSIX `int pipefd[2]`).

// ── Pipe2 — pipe + atomic flag set ─────────────────────────────────
//
// Linux pipe2(2): same as pipe but the second arg sets per-fd
// flags atomically with the install. We honour O_CLOEXEC by
// stamping FD_CLOEXEC on both halves; O_NONBLOCK is accepted and
// ignored (NARF pipe reads short-return on empty already, no
// blocking model to toggle).

const O_CLOEXEC_BIT: u64 = 0x80000;

// ── Lseek — arg0=fd, arg1=offset(i64), arg2=whence ─────────────────
//
// Updates the per-fd offset and returns the new value. SEEK_CUR /
// SEEK_END are computed against the current offset / current size
// reported by the FileOps `stat()`. Negative resulting offsets are
// rejected with `InvalidOp` so callers don't get a wraparound u64.

const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;

// ── Unlink — arg0=path_ptr, arg1=path_len ──────────────────────────
//
// Splits the absolute path at the last `/`, walks the parent dir via
// the VFS registry, and dispatches to that DirOps's `unlink(leaf)`.
// FSes that haven't overridden the trait default surface
// `FsError::Unsupported`, which we translate to `InvalidOp` on the
// wire (no errno channel today).

/// Map an `FsError` from a delete-family op to the errno `unlink(2)` reports.
///
/// The arms come from `fs/namei.c::vfs_unlink` and the `may_delete_dentry`
/// it opens with. Everything the latter rejects has its own errno, and the
/// filesystem's own `->unlink` supplies the rest — btrfs starts a transaction
/// to unlink, so ENOSPC and EDQUOT are ordinary answers there, not exotic
/// ones.
///
/// The catch-all stays EPERM because that is what `vfs_unlink` returns for
/// the conditions it names last (a swapfile, a filesystem with no `->unlink`),
/// but it is now a genuine default rather than somewhere unmapped errors go
/// to be flattened. Every arm below used to land on it, which told a caller
/// "you may not do this" when the truth was a full disk, a failing device, or
/// a directory it lacked write permission on.
fn unlink_errno(e: narf_filesystem::FsError) -> u64 {
    use narf_filesystem::FsError;
    let code: i64 = match e {
        // An owner the mount, or an overlay's layer, does not map.
        FsError::Overflow => -EOVERFLOW,
        FsError::NotFound => -ENOENT,    // may_delete_dentry: d_is_negative
        FsError::InvalidPath => -EISDIR, // may_delete_dentry: d_is_dir(victim)
        // `inode_permission(idmap, dir, MAY_WRITE | MAY_EXEC)`, whose two
        // failures are these: sb_permission gives EROFS, the mode check EACCES.
        FsError::ReadOnly => -EROFS,
        FsError::PermissionDenied => -EACCES,
        // may_delete_dentry: IS_APPEND / check_sticky / IS_IMMUTABLE.
        FsError::OperationNotPermitted => -EPERM,
        FsError::Busy => -EBUSY,        // is_local_mountpoint
        FsError::SymlinkLoop => -ELOOP, // path walk
        // From `dir->i_op->unlink` itself.
        FsError::NoSpace => -ENOSPC,
        FsError::QuotaExceeded => -EDQUOT,
        FsError::Io(_) => -EIO,
        // A damaged directory or inode (EFSCORRUPTED / EFSBADCRC).
        FsError::Corrupted => -EUCLEAN,
        FsError::BadChecksum => -EBADMSG,
        // An invalid overlay redirect (`ovl_get_redirect_xattr`).
        FsError::InvalidData => -EINVAL,
        // The path walk's own failures (`lookup_slow`'s ERR_PTR).
        FsError::Interrupted => -EINTR,
        e if e.is_unanswered() => -copy_fs_errno(e),
        // An encrypted directory whose key is absent (`fscrypt_prepare_*`).
        FsError::NoKey => -narf_lib::errno::ENOKEY,
        FsError::OutOfMemory => -ENOMEM,
        FsError::ArgumentListTooLong => -E2BIG,
        _ => -EPERM, // `if (!dir->i_op->unlink)`
    };
    code as u64
}

/// Map an `FsError` from `DirOps::rmdir` to the Linux errno userspace
/// expects. `NotFound` → ENOENT (no such name), `Busy` → ENOTEMPTY (the
/// directory still has children — MemFs flags a non-empty rmdir this way),
/// `InvalidPath` → ENOTDIR (the target is a file/symlink, not a dir),
/// `ReadOnly` → EROFS, `Unsupported` → EPERM. Never a bare -1 → systemd's
/// mount-teardown does `rmdir("/run/systemd/propagate/<unit>")` and treats
/// ENOENT (already gone) as success; a bare -1 → EPERM aborted the teardown
/// with "Unable to remove propagation dir … Operation not permitted".
/// Map an `FsError` from a bind mount to the errno `do_loopback`
/// (fs/namespace.c) would report.
///
/// `kern_path` on an unresolvable source is -ENOENT; everything else
/// do_loopback rejects — a namespace loop, a source outside the caller's
/// namespace — falls through its `err = -EINVAL` default. A revoked mount
/// authority has no Linux counterpart (the capability is TCB-minted, not
/// something a caller holds), so it takes -EPERM, which is what
/// `may_mount()` failing reports.
fn bind_errno(e: narf_filesystem::FsError) -> u64 {
    use narf_filesystem::FsError;
    let code: i64 = match e {
        // `kern_path(old_name, ...)` could not resolve the source.
        FsError::NotFound => -ENOENT,
        FsError::PermissionDenied => -EPERM,
        FsError::ReadOnly => -EROFS,
        FsError::Busy => -EBUSY,
        FsError::ArgumentListTooLong => -E2BIG,
        // `count_mounts`: the mount namespace is at `fs.mount-max`.
        FsError::NoSpace => -ENOSPC,
        // do_loopback's `err = -EINVAL` default: a source that resolves but
        // may not be bound.
        _ => -EINVAL,
    };
    code as u64
}

/// Map an `FsError` from `rmdir(2)`, per `fs/namei.c::vfs_rmdir` and the
/// `may_delete_dentry(..., isdir = true)` it opens with.
fn rmdir_errno(e: narf_filesystem::FsError) -> u64 {
    use narf_filesystem::FsError;
    let code: i64 = match e {
        // An owner the mount, or an overlay's layer, does not map.
        FsError::Overflow => -EOVERFLOW,
        FsError::NotFound => -ENOENT,
        // ENOTEMPTY rather than the EBUSY `vfs_rmdir` uses for a mountpoint:
        // NARF's directory backends signal a non-empty victim as `Busy`, and
        // that is overwhelmingly the case a caller of rmdir is in. The
        // mountpoint case is caught before the filesystem is reached.
        FsError::Busy => -ENOTEMPTY,              // from ->rmdir
        FsError::InvalidPath => -ENOTDIR,         // may_delete_dentry: !d_is_dir
        FsError::ReadOnly => -EROFS,              // inode_permission
        FsError::PermissionDenied => -EACCES,     // inode_permission
        FsError::OperationNotPermitted => -EPERM, // sticky / immutable
        FsError::NoSpace => -ENOSPC,              // from ->rmdir
        FsError::QuotaExceeded => -EDQUOT,        // ditto
        FsError::Io(_) => -EIO,
        // A damaged directory or inode (EFSCORRUPTED / EFSBADCRC).
        FsError::Corrupted => -EUCLEAN,
        FsError::BadChecksum => -EBADMSG,
        // An invalid overlay redirect (`ovl_get_redirect_xattr`).
        FsError::InvalidData => -EINVAL,
        // The path walk's own failures (`lookup_slow`'s ERR_PTR).
        FsError::Interrupted => -EINTR,
        e if e.is_unanswered() => -copy_fs_errno(e),
        // An encrypted directory whose key is absent (`fscrypt_prepare_*`).
        FsError::NoKey => -narf_lib::errno::ENOKEY,
        FsError::OutOfMemory => -ENOMEM,
        FsError::ArgumentListTooLong => -E2BIG,
        FsError::Unsupported => -EPERM, // `if (!dir->i_op->rmdir)`
        _ => -EPERM,
    };
    code as u64
}

/// Map an `FsError` from `DirOps::rename` to the Linux errno userspace
/// expects. `NotFound` → ENOENT (source is gone), `Busy` → ENOTEMPTY,
/// `InvalidPath` → EINVAL, `CrossDevice` → EXDEV, `ReadOnly` → EROFS,
/// everything else → EPERM.
/// Never a bare -1 → systemd renames propagation dirs during mount
/// teardown and a spurious EPERM there aborts the whole unit.
fn rename_errno(e: narf_filesystem::FsError) -> u64 {
    use narf_filesystem::FsError;
    let code: i64 = match e {
        // An owner the mount, or an overlay's layer, does not map.
        FsError::Overflow => -EOVERFLOW,
        FsError::NotFound => -ENOENT,
        // The backends (memfs `validate_replacement`, ext2's empty check)
        // report a non-empty destination DIRECTORY as `Busy`; `->rename`
        // answers that with -ENOTEMPTY. It used to read EEXIST, an errno
        // plain rename(2) never returns (RENAME_NOREPLACE's EEXIST is decided
        // by `rename_impl` before the backend is reached).
        FsError::Busy => -ENOTEMPTY,
        FsError::InvalidPath => -EINVAL,
        FsError::CrossDevice => -EXDEV,
        FsError::ReadOnly => -EROFS, // inode_permission
        FsError::QuotaExceeded => -EDQUOT,
        // `vfs_rename` reaches both `may_delete_dentry` and
        // `may_create_dentry`, so the same inode_permission failures apply,
        // and the filesystem's own ->rename supplies the rest.
        FsError::PermissionDenied => -EACCES,
        FsError::OperationNotPermitted => -EPERM,
        FsError::SymlinkLoop => -ELOOP,
        FsError::NoSpace => -ENOSPC,
        FsError::Io(_) => -EIO,
        // `ext4_rename`: moving a directory under a new parent that is at
        // its link limit (`EXT4_DIR_LINK_MAX`).
        FsError::TooManyLinks => -EMLINK,
        // A damaged directory or inode (EFSCORRUPTED / EFSBADCRC).
        FsError::Corrupted => -EUCLEAN,
        FsError::BadChecksum => -EBADMSG,
        // An invalid overlay redirect (`ovl_get_redirect_xattr`).
        FsError::InvalidData => -EINVAL,
        // The path walk's own failures (`lookup_slow`'s ERR_PTR).
        FsError::Interrupted => -EINTR,
        e if e.is_unanswered() => -copy_fs_errno(e),
        // An encrypted directory whose key is absent (`fscrypt_prepare_*`).
        FsError::NoKey => -narf_lib::errno::ENOKEY,
        FsError::OutOfMemory => -ENOMEM,
        FsError::ArgumentListTooLong => -E2BIG,
        // "everything else → EPERM", per the doc comment above.
        _ => -EPERM,
    };
    code as u64
}

/// `nd->last_type` plus "did the last component carry trailing slashes"
/// (`last.name[last.len] != 0`) for a caller's RAW pathname.
///
/// NARF normalises a path lexically (`resolve_cwd_path`) before resolving
/// it, which erases exactly the two facts `fs/namei.c` bases several
/// namespace-mutation errnos on: `rmdir("d/.")` is -EINVAL and
/// `rename("d/.", x)` -EBUSY (LAST_DOT), `unlink("f/")` is -ENOTDIR and
/// `mknod("new/")` -ENOENT (trailing slash). Classify BEFORE normalising.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LastComponent {
    /// `LAST_NORM`, no trailing slash.
    Norm,
    /// `LAST_NORM` followed by one or more `/`.
    NormSlash,
    /// `LAST_DOT` — the path ends in `.`.
    Dot,
    /// `LAST_DOTDOT` — the path ends in `..`.
    DotDot,
    /// `LAST_ROOT` — the path is only slashes.
    Root,
}

impl LastComponent {
    pub(crate) fn of(raw: &str) -> Self {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            return if raw.is_empty() {
                Self::Norm
            } else {
                Self::Root
            };
        }
        match trimmed.rsplit('/').next().unwrap_or(trimmed) {
            "." => Self::Dot,
            ".." => Self::DotDot,
            _ if trimmed.len() != raw.len() => Self::NormSlash,
            _ => Self::Norm,
        }
    }

    pub(crate) fn is_norm(self) -> bool {
        matches!(self, Self::Norm | Self::NormSlash)
    }
}

/// The parent directory of a normalised absolute path (`"/"` for `"/x"`).
fn parent_of_abs(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

/// Is `path` a strict descendant of `ancestor` (both normalised absolute)?
fn path_is_strictly_under(path: &str, ancestor: &str) -> bool {
    if ancestor == "/" {
        return path != "/";
    }
    path.len() > ancestor.len()
        && path.starts_with(ancestor)
        && path.as_bytes()[ancestor.len()] == b'/'
}

/// What `lookup_one_qstr_excl` finds at a normalised absolute path, without
/// following a final symlink: `Ok(is_dir)`, or the lookup's error (a
/// negative dentry is `NotFound`).
fn namespace_node_kind(path: &str) -> Result<bool, narf_filesystem::FsError> {
    stat_ino_path_dir_aware_ext(path, false)
        .map(|(st, ..)| st.mode.file_type == narf_filesystem::FileType::Dir)
}

/// `filename_parentat`: walk to the directory the last component lives in.
/// Returns that directory's path, or the negative errno the walk fails with
/// (-ENOENT / -ENOTDIR / -EACCES / -ELOOP, via `path_lookup_errno`). For a
/// `.`/`..` last component the walk goes THROUGH the named directory, so
/// the normalised path itself must resolve.
fn parentat_dir(path: &str, last: LastComponent) -> Result<alloc::string::String, i64> {
    let dir = match last {
        LastComponent::Root => return Ok(alloc::string::String::from("/")),
        LastComponent::Dot | LastComponent::DotDot => path,
        _ => parent_of_abs(path),
    };
    // The dir-aware stat covers real directories, mount roots, synthetic
    // mount ancestors and — since intermediate components are followed —
    // a symlink to a directory (`/proc/self/…`).
    let found = stat_ino_path_dir_aware(dir);
    if found
        .as_ref()
        .is_ok_and(|(st, ..)| st.mode.file_type == narf_filesystem::FileType::Dir)
    {
        return Ok(alloc::string::String::from(dir));
    }
    // `path_lookup_errno` classifies every component BEFORE the leaf, so
    // hand it a path whose parent is `dir`.
    Err(-path_lookup_errno(&alloc::format!("{dir}/."), found.err()))
}

/// `fs/namei.c::filename_create` up to (not including) `mnt_want_write`,
/// for a non-directory create (`mknod`, `symlink`, `link`'s new name):
///
/// ```text
/// error = filename_parentat(..);             /* walk errors */
/// if (unlikely(type != LAST_NORM)) -EEXIST;  /* ".", "..", "/" */
/// dentry = lookup_one_qstr_excl(.., LOOKUP_CREATE | LOOKUP_EXCL);
///                                            /* positive -> -EEXIST */
/// if (unlikely(!create_flags) && last.name[last.len]) -ENOENT;
/// if (unlikely(err2 /* mnt_want_write */)) -EROFS;
/// ```
///
/// So an existing name is EEXIST whatever else is wrong with the request —
/// a read-only mount or an unwritable directory included — and a trailing
/// slash on a name that does not exist is ENOENT, not a silently created
/// node.
fn filename_create_check(path: &str, last: LastComponent) -> Result<(), i64> {
    parentat_dir(path, last)?;
    if !last.is_norm() {
        return Err(-EEXIST);
    }
    match namespace_node_kind(path) {
        Ok(_) => return Err(-EEXIST),
        // `filename_create`'s lookup failed outright: its error, not a
        // creation over a name nobody could look up.
        Err(error) if error.stops_lookup() => return Err(-copy_fs_errno(error)),
        Err(_) => {}
    }
    if last == LastComponent::NormSlash {
        return Err(-ENOENT);
    }
    Ok(())
}

// ── Mkdir / Rmdir / Rename — Tier-3b directory mutation ────────────
//
// All three follow the unlink shape: resolve the parent through the
// VFS registry, dispatch to the relevant `DirOps` method, return
// POSIX-style 0 / -1. Mode argument on mkdir is accepted and ignored
// — NARF doesn't model POSIX permission bits at the FS layer.

/// Resolve the parent directory of an absolute path to a `DirOps`,
/// driving the ASYNC resolver. The sync `resolve_parent_absolute` walks
/// via `lookup_dir`, which disk-backed filesystems (ext2) stub because
/// block reads can't run synchronously — so creating a file or directory
/// under a subdirectory of a mounted ext2 rootfs (e.g. udevd's
/// `mkdir("/run/udev")`) resolved no parent and returned a bare -1 →
/// musl EPERM. Same fix shape as the stat-async path. Returns
/// `(parent_dir, leaf_name)`.
pub(crate) fn resolve_parent_dir_async(
    abs: &str,
) -> Option<(
    alloc::sync::Arc<dyn narf_filesystem::DirOps>,
    alloc::string::String,
)> {
    let last = abs.rfind('/')?;
    let leaf = &abs[last + 1..];
    if leaf.is_empty() {
        return None;
    }
    let parent_path = if last == 0 { "/" } else { &abs[..last] };
    let dir = current_resolve_absolute(parent_path, |_fs, root, rel| {
        let dentry = poll_blocking(narf_filesystem::resolve_directory_dentry_async(root, rel))
            .and_then(Result::ok)?;
        dentry.directory()
    })
    .flatten()?;
    Some((dir, alloc::string::String::from(leaf)))
}

/// Build the VFS key for a pathname AF_UNIX socket. The preferred identity is
/// `(backing filesystem, socket inode)`: a file bind gets the source
/// filesystem identity and exposes that exact inode at its mount root, so the
/// two spellings alias. A pathname not yet materialised as a filesystem node
/// falls back to `(backing filesystem, parent inode, leaf)`; that is the
/// identity needed while `bind(2)` creates the socket node. The legacy
/// initramfs reports inode zero, so it falls back to the parent spelling within
/// the stable backing filesystem.
pub(crate) fn unix_socket_path_key(
    path: &str,
    follow_final: bool,
) -> Option<(
    usize,
    u64,
    Option<alloc::string::String>,
    alloc::string::String,
)> {
    unix_socket_path_key_depth(path, follow_final, 0)
}

/// If `path_ref`'s final component is a symlink, return its target string
/// verbatim (absolute or relative) so the caller can re-resolve it in the
/// GLOBAL namespace. Resolves the node NOFOLLOW (tmpfs sync path + async
/// fallback), then reads the link target. `None` if the final component is
/// not a symlink or does not resolve.
fn resolve_final_symlink_target(path_ref: &str) -> Option<alloc::string::String> {
    current_resolve_absolute(path_ref, |fs, root, rel| {
        let file = if rel.is_empty() {
            fs.root_file()
        } else {
            narf_filesystem::resolve_dentry(root.clone(), rel)
                .ok()
                .or_else(|| {
                    poll_blocking(narf_filesystem::resolve_async_dentry_nofollow(root, rel))
                        .and_then(|result| result.ok())
                })
        };
        file.and_then(|file| {
            if file.stat().mode.file_type != narf_filesystem::FileType::Symlink {
                return None;
            }
            let mut buf = alloc::vec![0u8; 4096];
            let n = poll_blocking(file.read(0, &mut buf)).and_then(|r| r.ok())?;
            core::str::from_utf8(&buf[..n])
                .ok()
                .map(alloc::string::String::from)
        })
    })
    .flatten()
}

/// Expand symlinks in the DIRECTORY part of an AF_UNIX pathname through the
/// task's mount table, leaving the final component alone.
///
/// `unix_find_bsd` / `unix_bind_bsd` resolve the name with `kern_path` /
/// `kern_path_create`: an ordinary path walk, so a symlink in any
/// intermediate component is followed, across mounts. The key computation
/// below hands the whole path to the single filesystem that covers it
/// lexically, and that filesystem resolves a link target inside itself. For
/// `/var/run/dbus/system_bus_socket` — `/var/run -> ../run`, with `/run` a
/// separate tmpfs — that looked for `run/dbus/...` in the ROOT filesystem's
/// own empty `/run` directory and reported -ENOENT, so every client using
/// the legacy `/var/run` spelling of the system bus (zbus's default) could
/// not connect. The final component keeps its own handling: bind names the
/// literal leaf, connect follows it in the callers below.
fn unix_expand_parent_symlinks(abs: alloc::string::String) -> alloc::string::String {
    let trimmed = abs.trim_end_matches('/');
    let Some((parent, leaf)) = trimmed.rsplit_once('/') else {
        return abs;
    };
    if parent.is_empty() || leaf.is_empty() {
        return abs;
    }
    match resolve_vfs_symlink_path(parent, true) {
        Some(resolved) if resolved != parent => {
            alloc::format!("{}/{leaf}", resolved.trim_end_matches('/'))
        }
        _ => abs,
    }
}

fn unix_socket_path_key_depth(
    path: &str,
    follow_final: bool,
    depth: usize,
) -> Option<(
    usize,
    u64,
    Option<alloc::string::String>,
    alloc::string::String,
)> {
    if path.is_empty() || path.starts_with('\0') {
        return None;
    }
    let abs = resolve_from_pin(current_task_id(), path);
    let abs = unix_expand_parent_symlinks(abs);
    let path_ref = abs.trim_end_matches('/');
    // CONNECT (follow_final) follows a FINAL symlink at the GLOBAL namespace
    // level so a symlinked socket alias keys by the TARGET listener's identity.
    // systemd socket units publish aliases this way (systemd-userdbd.socket
    // `Symlinks=` makes io.systemd.DropIn / io.systemd.NameServiceSwitch
    // symlinks to io.systemd.Multiplexer, with an ABSOLUTE target). Following
    // here (not inside resolve_async) is required because resolve_async
    // restarts an absolute symlink target from the CURRENT fs root — wrong when
    // the socket dir is its own mount (/run tmpfs) → /run/run/... NotFound.
    // resolve_cwd_path re-roots the target across mounts + chroot, then we
    // recurse. Keying a connect by the symlink's own inode found no listener
    // and returned ECONNREFUSED, wedging nss_systemd's userdb group lookup and
    // failing user@<uid>'s PAM session (EXIT_PAM). bind() must NOT follow (it
    // names the literal path), so this is gated per-caller.
    if follow_final && depth < 40 {
        if let Some(target) = resolve_final_symlink_target(path_ref) {
            let target_abs = if target.starts_with('/') {
                target
            } else {
                let parent = path_ref.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                alloc::format!("{parent}/{target}")
            };
            return unix_socket_path_key_depth(&target_abs, true, depth + 1);
        }
    }
    // Linux pathname AF_UNIX sockets are named by their dentry/inode.  This
    // also covers a `mount --bind <socket-file> <target-file>`: the target is
    // a file-rooted mount (`rel` is empty) whose `root_file()` is the original
    // socket node.  Do this before the parent fallback so a private overmount
    // cannot split a service's `$NOTIFY_SOCKET` from PID 1's endpoint.
    if let Some(Some(key)) = current_resolve_absolute(path_ref, |fs, root, rel| {
        let file = if rel.is_empty() {
            fs.root_file()
        } else {
            // Socket nodes on tmpfs/memfs are intentionally lightweight and
            // expose the synchronous DirOps path; block-backed filesystems
            // need the async resolver.  Use each according to the backing's
            // capability so this identity path never makes an in-memory
            // S_IFSOCK node disappear. (A final symlink was already followed by
            // the follow_final preamble above; here `rel` is the real node.)
            narf_filesystem::resolve_dentry(root.clone(), rel)
                .ok()
                .or_else(|| {
                    poll_blocking(narf_filesystem::resolve_async_dentry_nofollow(root, rel))
                        .and_then(|result| result.ok())
                })
        };
        file.and_then(|file| {
            let ino = file.ino();
            (ino != 0).then(|| {
                (
                    fs.backing_identity(),
                    ino,
                    None,
                    alloc::string::String::new(),
                )
            })
        })
    }) {
        return Some(key);
    }
    let last = path_ref.rfind('/')?;
    let parent_path = if last == 0 { "/" } else { &path_ref[..last] };
    let (parent, leaf) = resolve_parent_dir_async(path_ref)?;
    let name = leaf;
    current_resolve_absolute(parent_path, |fs, _root, rel| {
        let parent_ino = parent.ino();
        let fallback_parent_path = (parent_ino == 0).then(|| alloc::string::String::from(rel));
        (
            fs.backing_identity(),
            parent_ino,
            fallback_parent_path,
            name,
        )
    })
}

/// The resolved path that an AF_UNIX pathname leads to, and the node there.
/// Symlinks are followed as `connect(2)` does (see [`unix_socket_path_key`]).
pub(crate) fn unix_socket_node(
    path: &str,
) -> Option<(
    alloc::string::String,
    alloc::sync::Arc<dyn narf_filesystem::FileOps>,
)> {
    let abs = resolve_from_pin(current_task_id(), path);
    let resolved = resolve_vfs_symlink_path(&abs, true)?;
    let node = current_resolve_absolute(&resolved, |fs, root, rel| {
        if rel.is_empty() {
            return fs.root_file();
        }
        narf_filesystem::resolve_dentry(root.clone(), rel)
            .ok()
            .or_else(|| {
                poll_blocking(narf_filesystem::resolve_async_dentry_nofollow(root, rel))
                    .and_then(|result| result.ok())
            })
    })
    .flatten()?;
    Some((resolved, node))
}

/// Whether an AF_UNIX pathname's FINAL node currently exists in the VFS,
/// following a final symlink the way `connect(2)`/`sendto(2)` do (Linux
/// `unix_find_bsd` uses `kern_path(..., LOOKUP_FOLLOW, ...)`). Used to tell
/// ENOENT ("path absent") from ECONNREFUSED ("node present but no live
/// listener") on a FAILED AF_UNIX connect/sendto: Linux returns -ENOENT when
/// `kern_path` fails and -ECONNREFUSED when the node exists but is not a live
/// socket. Unlike [`unix_socket_path_key`], this deliberately does NOT fall
/// back to the parent directory — an absent leaf must read as absent.
pub(crate) fn unix_path_final_node_exists(path: &str) -> bool {
    unix_path_final_node_exists_depth(path, 0)
}
fn unix_path_final_node_exists_depth(path: &str, depth: usize) -> bool {
    if path.is_empty() || path.starts_with('\0') {
        return false;
    }
    let abs = resolve_from_pin(current_task_id(), path);
    let abs = unix_expand_parent_symlinks(abs);
    let path_ref = abs.trim_end_matches('/');
    // Follow a final symlink (LOOKUP_FOLLOW) exactly as the key computation
    // does, so a symlinked socket alias resolves to its target's existence.
    if depth < 40 {
        if let Some(target) = resolve_final_symlink_target(path_ref) {
            let target_abs = if target.starts_with('/') {
                target
            } else {
                let parent = path_ref.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                alloc::format!("{parent}/{target}")
            };
            return unix_path_final_node_exists_depth(&target_abs, depth + 1);
        }
    }
    // Resolve ONLY the final node (mirrors the primary block of
    // `unix_socket_path_key_depth`); a present node of any type → exists.
    current_resolve_absolute(path_ref, |fs, root, rel| {
        let file = if rel.is_empty() {
            fs.root_file()
        } else {
            narf_filesystem::resolve_dentry(root.clone(), rel)
                .ok()
                .or_else(|| {
                    poll_blocking(narf_filesystem::resolve_async_dentry_nofollow(root, rel))
                        .and_then(|result| result.ok())
                })
        };
        file.map(|file| file.ino() != 0).unwrap_or(false)
    })
    .unwrap_or(false)
}

/// Move `old_abs` to `new_abs` when the two live in DIFFERENT parent
/// directories. Returns the raw syscall value: `0` on success, or a
/// negative errno.
///
/// `DirOps::rename` is a single-directory operation (it renames a name
/// within one directory), so a cross-directory move is expressed with
/// the primitives that do span directories: look the node up in the old
/// parent, `link_node` it into the new parent, then unlink the old name.
/// The node `Arc` is aliased, not copied, so open fds and the new name
/// keep referring to one inode — which is what makes the "write a temp
/// file, rename it into place" pattern behave.
///
/// Works on the parents that `rename_impl` checked, which are on one mount, and
/// does not walk the paths again: they could lead to other directories by now.
/// A move across mounts is a genuine `EXDEV` and every caller falls back to
/// copy+unlink on it.
fn cross_dir_rename(old_abs: &str, old: &RenameSide, new_abs: &str, new: &RenameSide) -> i64 {
    use crate::errno::wire::{EISDIR, ENOENT, ENOTDIR, EXDEV};
    let (old_dir, old_leaf) = (&*old.parent, old.leaf.as_str());
    let (new_dir, new_leaf) = (&*new.parent, new.leaf.as_str());
    let old_is_dir = old_dir.lookup_dir(old_leaf).is_some();
    let old_node = poll_blocking(old_dir.lookup_async(old_leaf));
    let old_is_file = old_node.as_ref().is_some_and(|r| r.is_ok());
    if !old_is_dir && !old_is_file {
        return ENOENT;
    }

    let new_is_dir = new_dir.lookup_dir(new_leaf).is_some();
    let new_node = poll_blocking(new_dir.lookup_async(new_leaf));
    let new_is_file = new_node.as_ref().is_some_and(|r| r.is_ok());

    // Linux vfs_rename / POSIX rename:
    // Cannot overwrite a non-directory with a directory (-ENOTDIR),
    // and cannot overwrite a directory with a non-directory (-EISDIR).
    if new_is_dir || new_is_file {
        if old_is_dir && !new_is_dir {
            return ENOTDIR;
        }
        if !old_is_dir && new_is_dir {
            return EISDIR;
        }
    }

    // `IS_DIRSYNC(dir)`: both directories commit before returning.
    let sync_both =
        || match dirsync_parent(old_abs, old_dir).and_then(|()| dirsync_parent(new_abs, new_dir)) {
            Ok(()) => 0,
            Err(error) => rename_errno(error) as i64,
        };
    match poll_blocking(old_dir.rename_to(old_leaf, new_dir, new_leaf, 0)) {
        Some(Ok(())) => return sync_both(),
        Some(Err(narf_filesystem::FsError::Unsupported)) | None => {}
        Some(Err(e)) => return rename_errno(e) as i64,
    }
    // Directories would need a DirOps-shaped `link_node` the
    // trait doesn't have yet; report EXDEV so callers fall back
    // to a recursive copy rather than silently doing nothing.
    if old_is_dir {
        return EXDEV;
    }
    let node = match old_node {
        Some(Ok(n)) => n,
        _ => return ENOENT,
    };
    // POSIX rename REPLACES an existing destination; `link_node`
    // refuses to (linkat never clobbers), so clear the target
    // first. Best-effort: if it isn't there, the unlink fails
    // harmlessly and link_node succeeds.
    let _ = poll_blocking(new_dir.unlink(new_leaf));
    match poll_blocking(new_dir.link_node(new_leaf, node)) {
        Some(Ok(())) => {}
        // A filesystem that can't adopt a foreign node (read-only
        // or block-backed) still owes the caller EXDEV so it
        // copy+unlinks instead.
        _ => return EXDEV,
    }
    match poll_blocking(old_dir.unlink(old_leaf)) {
        Some(Ok(())) => sync_both(),
        // The new name is live but the old one wouldn't go away.
        // Undo the link so the move is all-or-nothing rather than
        // leaving the file visible under both names.
        _ => {
            let _ = poll_blocking(new_dir.unlink(new_leaf));
            EXDEV
        }
    }
}

// ── link / linkat — hard links ─────────────────────────────────────
//
// Cross-parent links are routed through `DirOps::link_to` when both
// parents belong to one filesystem; different mounts return EXDEV.

/// Shared body: both paths already read from user memory, still raw
/// (cwd-relative allowed). Resolves, enforces same-parent, calls the
/// parent's `DirOps::link`, and maps `FsError` to the Linux errno the
/// caller's libc expects.
///
/// `old_start` and `new_start` are where the walks start: see
/// [`resolve_from_pin_searchable`].
fn link_impl(
    ctx: &mut dyn TrapContext,
    old_raw: &str,
    old_start: WalkStart,
    new_raw: &str,
    new_start: WalkStart,
) {
    if old_raw.is_empty() || new_raw.is_empty() {
        ctx.set_return(errno_ret(ENOENT)); // -ENOENT
        return;
    }
    let task = current_task_id();
    let old_last = LastComponent::of(old_raw);
    let new_last = LastComponent::of(new_raw);
    let old_path = match resolve_from_pin_searchable(task, old_raw, old_start) {
        Ok((path, _)) => path,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // `do_linkat` resolves the OLD name first (`filename_lookup`, no
    // LOOKUP_FOLLOW), so a missing source is -ENOENT (or the walk's
    // -ENOTDIR) whatever is wrong with the new name. A trailing slash makes
    // the lookup demand a directory: `link("file/", x)` is -ENOTDIR.
    let old_is_dir = match namespace_node_kind(&old_path) {
        Ok(is_dir) => is_dir,
        Err(error) => {
            ctx.set_return(errno_ret(searched_lookup_errno(&old_path, Some(error))));
            return;
        }
    };
    if !old_is_dir && old_last == LastComponent::NormSlash {
        ctx.set_return(errno_ret(ENOTDIR));
        return;
    }
    let new_path = match resolve_from_pin_searchable(task, new_raw, new_start) {
        Ok((path, _)) => path,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // Then `filename_create(newdfd, new, ..)`: walk errors, EEXIST for an
    // existing name — the backend used to decide that AFTER the read-only
    // and permission checks, and before noticing a missing source — and
    // ENOENT for a trailing slash on a new name.
    if let Err(errno) = filename_create_check(&new_path, new_last) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    // Only the directory GAINING a name is written, so only that mount
    // needs to be writable — a hard link from a read-only mount into a
    // writable one is legal.
    if let Err(errno) = mnt_want_write(&new_path) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    // `do_linkat`: `if (old_path.mnt != new_path.mnt) goto out (-EXDEV)` —
    // before `vfs_link` runs `may_create`, so a cross-mount link is EXDEV
    // even into a directory the caller could not write.
    if current_mount_id_at(&old_path) != current_mount_id_at(parent_of_abs(&new_path)) {
        ctx.set_return(errno_ret(EXDEV));
        return;
    }
    // `may_linkat`: "Inode writeback is not safe when the uid or gid are
    // invalid."
    if resolve_file_absolute_ext(&old_path, false)
        .is_some_and(|file| narf_filesystem::has_unmapped_id(file.owners()))
    {
        ctx.set_return(errno_ret(EOVERFLOW));
        return;
    }
    // From here on the two directories are the ones found now, so that what is
    // linked is what was checked. `/` has none, and is refused as a directory.
    let sides = probe_rename_side(&old_path).zip(probe_rename_side(&new_path));
    // `security_path_link`, before `vfs_link`.
    if let Some((old_side, new_side)) = &sides {
        if !old_side.exists() {
            ctx.set_return(errno_ret(ENOENT));
            return;
        }
        let (old, new) = (old_side.name(&old_path), new_side.name(&new_path));
        if let Err(errno) =
            crate::landlock::path_refer(task, old, new, crate::landlock::Refer::Link)
        {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }
    // `vfs_link` -> `may_create(new_dir, ..)`. The OLD name is only read, so
    // it needs no directory write permission — only the directory gaining a
    // name does.
    if let Err(errno) = check_may_create(&new_path) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    // `vfs_link`: `if (IS_APPEND(inode) || IS_IMMUTABLE(inode)) return
    // -EPERM;` — a new NAME for an immutable inode is a change to it.
    if path_inode_flags(&old_path) & narf_filesystem::FS_PRIVILEGED_FL != 0 {
        ctx.set_return(errno_ret(EPERM)); // -EPERM
        return;
    }
    // `vfs_link`: `if (S_ISDIR(inode->i_mode)) return -EPERM;`. The backends
    // refuse a directory as `InvalidPath`, which the cross-directory branch
    // below reported as EXDEV.
    if old_is_dir {
        ctx.set_return(errno_ret(EPERM)); // -EPERM
        return;
    }
    let Some((old_side, new_side)) = sides else {
        ctx.set_return(errno_ret(ENOENT));
        return;
    };
    // `IS_DIRSYNC(dir)`: the directory gaining the name commits before
    // returning.
    let sync = |outcome: Option<Result<(), narf_filesystem::FsError>>| match outcome {
        Some(Ok(())) => Some(dirsync_parent(&new_path, &*new_side.parent)),
        other => other,
    };
    if parent_of_abs(&old_path) != parent_of_abs(&new_path) {
        let outcome = sync(poll_blocking(old_side.parent.link_to(
            &old_side.leaf,
            &*new_side.parent,
            &new_side.leaf,
        )));
        match outcome {
            Some(Ok(())) => {
                crate::mqueue::notify_create(&new_path, false);
                ctx.set_return(SyscallReturn::ok(0));
            }
            Some(Err(narf_filesystem::FsError::NotFound)) => ctx.set_return(errno_ret(ENOENT)),
            Some(Err(narf_filesystem::FsError::Busy)) => ctx.set_return(errno_ret(EEXIST)),
            Some(Err(narf_filesystem::FsError::QuotaExceeded)) => ctx.set_return(errno_ret(EDQUOT)),
            // Same filesystem, no hard-link support: `vfs_link`'s
            // `if (!dir->i_op->link) return -EPERM;`. EXDEV is only for
            // names on different mounts (checked before the link op).
            Some(Err(narf_filesystem::FsError::Unsupported)) => ctx.set_return(errno_ret(EPERM)),
            // A read-only filesystem refusing the new name is EROFS, never
            // the EXDEV this branch's fallback reports.
            Some(Err(narf_filesystem::FsError::ReadOnly)) => ctx.set_return(errno_ret(EROFS)),
            // `ext4_link`'s own failures: the link limit, a full or damaged
            // filesystem, an I/O error.
            Some(Err(
                error @ (narf_filesystem::FsError::TooManyLinks
                | narf_filesystem::FsError::Corrupted
                | narf_filesystem::FsError::BadChecksum
                | narf_filesystem::FsError::NoSpace
                | narf_filesystem::FsError::Overflow
                | narf_filesystem::FsError::Io(_)),
            )) => ctx.set_return(SyscallReturn::ok((-copy_fs_errno(error)) as u64)),
            _ => ctx.set_return(errno_ret(EXDEV)),
        }
        return;
    }
    let outcome = sync(poll_blocking(
        old_side.parent.link(&old_side.leaf, &new_side.leaf),
    ));
    match outcome {
        Some(Ok(())) => {
            crate::mqueue::notify_create(&new_path, false);
            ctx.set_return(SyscallReturn::ok(0));
        }
        // link(2) errno map: missing source → ENOENT, existing dest →
        // EEXIST, directory source / no-hard-link fs → EPERM.
        Some(Err(narf_filesystem::FsError::NotFound)) => ctx.set_return(errno_ret(ENOENT)),
        Some(Err(narf_filesystem::FsError::Busy)) => ctx.set_return(errno_ret(EEXIST)),
        Some(Err(narf_filesystem::FsError::QuotaExceeded)) => ctx.set_return(errno_ret(EDQUOT)),
        // `vfs_link`: `if (!dir->i_op->link) return -EPERM;`. The generic
        // `Unsupported` -> EINVAL mapping told fontconfig's FcAtomicLock its
        // link(tmp, .LCK) was malformed instead of "no hard links here",
        // which is the errno its mkdir-lock fallback keys on.
        Some(Err(narf_filesystem::FsError::Unsupported)) => ctx.set_return(errno_ret(EPERM)),
        // `fs/namei.c::vfs_link` surfaces the filesystem's own error rather
        // than a blanket one; the `-1` sentinel here reached userspace as
        // EPERM, which link(2) also returns legitimately (a directory source,
        // or an immutable inode), so a caller could not tell the two apart.
        Some(Err(error)) => ctx.set_return(SyscallReturn::ok((-copy_fs_errno(error)) as u64)),
        _ => ctx.set_return(errno_ret(EIO)), // -EIO
    }
}

/// `security_path_link` for a file that is linked by its descriptor: the old
/// name is the one the file was opened by, or for `O_TMPFILE` a name in the
/// directory it was made in.
fn landlock_link_fd(
    task: u64,
    description: &crate::fd::OpenFileDescription,
    node: &dyn narf_filesystem::FileOps,
    new_path: &str,
    new_dir: &dyn narf_filesystem::DirOps,
) -> Result<(), i64> {
    use crate::landlock::{Found, Name, Refer};
    if !crate::landlock::restricts_files(task) {
        return Ok(());
    }
    // A pipe, a socket or a memfd is on another mount than any path.
    let old = description.name().ok_or(EXDEV)?;
    let old_dir = resolve_dir_absolute(parent_of_abs(&old.path)).ok_or(ENOENT)?;
    if old.deleted {
        // The directory may be another one than the file was in.
        let is_there = !old.orphan
            && old
                .parent
                .as_ref()
                .is_some_and(|parent| parent.key == old_dir.inode_key());
        if !is_there {
            return Err(EACCES);
        }
    } else if !crate::landlock::is_at(&*old_dir, &old.path, node) {
        // Another file, or none, has the name by now.
        return Err(EACCES);
    }
    crate::landlock::path_refer(
        task,
        Name {
            path: &old.path,
            parent: &*old_dir,
            found: Some(Found::File(node)),
        },
        Name {
            path: new_path,
            parent: new_dir,
            found: None,
        },
        Refer::Link,
    )
}

/// `path_init` under `LOOKUP_LINKAT_EMPTY`, which `linkat` sets for
/// AT_EMPTY_PATH:
///
/// ```text
/// if (fd_file(f)->f_cred != current_cred() &&
///     !ns_capable(fd_file(f)->f_cred->user_ns, CAP_DAC_READ_SEARCH))
///         return ERR_PTR(-ENOENT);
/// ```
///
/// Being handed a descriptor is not leave to give the file another name. A
/// file with no recorded opener was not opened by path (a memfd, a pipe): it is
/// on no mount, and [`link_fd_node_impl`] refuses it for that.
pub(crate) fn may_link_from_fd(task: u64, src_fd: u32) -> Result<(), i64> {
    let description = fd::with_table(task, |t| t.description(src_fd))
        .flatten()
        .ok_or(-EBADF)?;
    let Some(opener) = description.opener() else {
        return Ok(());
    };
    if opener.is_current(task) {
        return Ok(());
    }
    #[cfg(feature = "container")]
    let capable = match opener.user_ns() {
        Some(ns) => task_ns_capable(task, ns, CAP_DAC_READ_SEARCH),
        None => task_capable(task, CAP_DAC_READ_SEARCH),
    };
    #[cfg(not(feature = "container"))]
    let capable = task_capable(task, CAP_DAC_READ_SEARCH);
    if capable {
        Ok(())
    } else {
        Err(-ENOENT)
    }
}

/// Materialise the anonymous inode held by `src_fd` at the absolute path
/// `new_path`, i.e. give an `O_TMPFILE` inode its first name. The fd keeps
/// its own reference; the new name aliases the same inode via the target
/// directory's `DirOps::link_node`. Returns the Linux errno / 0 the caller
/// should hand back. Used for both `linkat(fd,"",…,AT_EMPTY_PATH)` and the
/// `linkat(AT_FDCWD,"/proc/self/fd/N",…,AT_SYMLINK_FOLLOW)` form systemd
/// uses to publish its O_TMPFILE-staged files.
///
/// Checked in the order `filename_linkat` and `vfs_link` check, as
/// [`link_impl`] does for a source named by path: naming the source by
/// descriptor changes nothing about the directory that gains the name.
///
/// `owner` is the task whose table holds `src_fd`: the caller, or the process
/// a `/proc/<pid>/fd/N` link belongs to.
fn link_fd_node_impl(
    task: u64,
    owner: u64,
    src_fd: u32,
    new_path: &str,
    new_last: LastComponent,
) -> i64 {
    // Pull the fd's backing node out of the table (keeping its Arc alive),
    // with the description that says which mount it was opened through.
    let source = fd::with_table(owner, |t| {
        Some((t.get(src_fd)?.ops.clone(), t.description(src_fd)?))
    })
    .flatten();
    let Some((node, description)) = source else {
        return -EBADF;
    };
    if let Err(errno) = filename_create_check(new_path, new_last) {
        return errno;
    }
    if let Err(errno) = mnt_want_write(new_path) {
        return errno;
    }
    // `if (old_path.mnt != new_path.mnt) goto out_dput (-EXDEV)`. A file
    // with no name here (a memfd, a pipe) is on one of Linux's internal
    // mounts, which no path is on either. NARF looks the new directory up by
    // path even when `newdirfd` names it, so two descriptors kept from a
    // mount namespace the caller has since left are -EXDEV too.
    if description.name().and_then(|name| name.mount_id)
        != current_mount_id_at(parent_of_abs(new_path))
    {
        return -EXDEV;
    }
    let Some(split) = new_path.rfind('/') else {
        return -22; // -EINVAL: newpath has no directory component
    };
    let new_leaf = alloc::string::String::from(&new_path[split + 1..]);
    if new_leaf.is_empty() {
        // Only `/` normalises to an empty leaf: `filename_create` answers
        // LAST_ROOT with -EEXIST.
        return -EEXIST;
    }
    let dir_path = if split == 0 { "/" } else { &new_path[..split] };
    let Some(dir) = resolve_dir_absolute(dir_path) else {
        // The walk to the target directory failed; say why (ENOENT, or
        // ENOTDIR for a file component) as `link_path_walk` does.
        return -searched_lookup_errno(new_path, None);
    };
    // `may_linkat`.
    if narf_filesystem::has_unmapped_id(node.owners()) {
        return -EOVERFLOW;
    }
    // `security_path_link`, before `vfs_link`.
    if let Err(errno) = landlock_link_fd(task, &description, &*node, new_path, &*dir) {
        return -errno;
    }
    // `vfs_link`: `may_create_dentry(idmap, dir, new_dentry)`, asked of the
    // directory the link is made in rather than of its path a second time.
    if let Err(errno) = may_create_in(&*dir, task) {
        return errno;
    }
    // `if (IS_APPEND(inode) || IS_IMMUTABLE(inode)) return -EPERM;` and
    // `if (S_ISDIR(inode->i_mode)) return -EPERM;`.
    if node.inode_flags() & narf_filesystem::FS_PRIVILEGED_FL != 0
        || node.stat().mode.file_type == narf_filesystem::FileType::Dir
    {
        return -EPERM;
    }
    match poll_blocking(dir.link_node(&new_leaf, node)) {
        Some(Ok(())) => {
            // `IS_DIRSYNC(dir)`: the new name commits before returning.
            if dirsync_parent(new_path, &*dir).is_err() {
                return -EIO;
            }
            crate::mqueue::notify_create(new_path, false);
            0
        }
        // `fs/namei.c::vfs_link`, and `may_create_dentry` before it.
        // Name already taken — linkat never replaces (EEXIST).
        Some(Err(narf_filesystem::FsError::Busy)) => -EEXIST,
        Some(Err(narf_filesystem::FsError::QuotaExceeded)) => -EDQUOT,
        // `vfs_link`: `if (!dir->i_op->link) return -EPERM;`. A filesystem
        // with no link operation is EPERM, not EOPNOTSUPP — `link(2)` lists
        // EPERM for exactly this ("the filesystem does not support the
        // creation of hard links") and does not list EOPNOTSUPP at all, so a
        // caller matching the documented set never saw this answer.
        Some(Err(narf_filesystem::FsError::Unsupported)) => -EPERM,
        // `vfs_link`'s `if (dir->i_sb != inode->i_sb) return -EXDEV;`. The
        // comparison happens in the backend, which is the only place that
        // knows which filesystem an `Arc<dyn FileOps>` belongs to; it reports
        // the mismatch as `CrossDevice` and this turns it into the errno `cp`
        // and `mv` look for before falling back to a copy.
        Some(Err(narf_filesystem::FsError::CrossDevice)) => -EXDEV,
        Some(Err(narf_filesystem::FsError::NotFound)) => -ENOENT,
        Some(Err(narf_filesystem::FsError::ReadOnly)) => -EROFS,
        Some(Err(narf_filesystem::FsError::PermissionDenied)) => -EACCES,
        Some(Err(narf_filesystem::FsError::NoSpace)) => -ENOSPC,
        Some(Err(narf_filesystem::FsError::Io(_))) => -EIO,
        // `ext4_link`: the target inode is at `EXT4_LINK_MAX`.
        Some(Err(narf_filesystem::FsError::TooManyLinks)) => -EMLINK,
        Some(Err(narf_filesystem::FsError::Corrupted)) => -EUCLEAN,
        Some(Err(narf_filesystem::FsError::BadChecksum)) => -EBADMSG,
        _ => -EPERM,
    }
}

// ── Readlink / Symlink — MemFs-backed symlink read + create ───────
//
// MemFs grew an `Entry::Symlink(MemSymlink)` variant: the symlink
// target lives as an immutable String exposed through `FileOps::read`,
// and `DirOps::symlink` mints fresh entries. These two handlers are
// the path-based bridges to that surface — readlink reads the bytes,
// symlink installs the entry. Both operate over absolute paths via
// the registry's resolve_parent_absolute helper, mirroring the shape
// of sys_unlink / sys_mkdir / sys_rmdir.

/// Shared readlink path. Split out of `sys_readlink` so `sys_readlinkat` can
/// prepend a directory-fd's path: sd-device's `chase_symlinks` readlinkat()s
/// a symlink relative to its parent-directory fd, so ignoring the dirfd made
/// the symlink chase fail.
fn readlink_impl(
    ctx: &mut dyn TrapContext,
    raw: alloc::string::String,
    buf_ptr: *mut u8,
    buf_len: i64,
) {
    // `fs/stat.c::do_readlinkat` opens with `if (bufsiz <= 0) return -EINVAL;`
    // — BEFORE the path is looked up, so a bad size outranks a missing file.
    // A null destination is NOT rejected here: Linux only discovers it when
    // `vfs_readlink` copies out, which is -EFAULT. Collapsing the two into one
    // `-1` told a caller "Operation not permitted" for what is either a
    // malformed size or a bad pointer — and sd-device's `chase_symlinks`
    // branches on exactly this errno (`if (errno != EINVAL) return 0;`), so
    // the wrong one aborts a device walk instead of continuing it.
    if buf_len <= 0 {
        ctx.set_return(errno_ret(EINVAL)); // -EINVAL
        return;
    }
    let buf_len = buf_len as usize;
    // `link_path_walk` sees the name as written: `file/`, `file/.` and
    // `file/../x` are -ENOTDIR. A name ending in `/`, `/.` or `/..` is
    // resolved FOLLOWING its final link, so what it names is a directory
    // and never a symlink: -EINVAL (`readlink("dirlink/")` on 6.18).
    match literal_walk_check(current_task_id(), &raw) {
        Ok(None) => {}
        Ok(Some(_dir)) => {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }
    // resolve_cwd_path already re-roots under the task's chroot — do
    // not apply_chroot again or the prefix is composed twice.
    let path = resolve_from_pin(current_task_id(), &raw);
    // Resolve the leaf via the ASYNC path in NoFollow mode. The sync
    // `DirOps::lookup` returns None for ext2 (lookups are async there),
    // so the old resolve_parent_absolute(lookup) path reported EINVAL for
    // every ext2-backed symlink; the async walker returns the real node.
    // NoFollow so we obtain the symlink itself and can read its target,
    // rather than following it to (a copy of) the target's contents.
    // Resolve through the caller's PRIVATE mount namespace, not the global
    // registry: a systemd service sandbox unshare(NEWNS)s, binds the API
    // filesystems (sysfs at /sys especially) into its `/run/systemd/mount-
    // rootfs` staging root, and pivot_roots into it. In the GLOBAL registry
    // that staging path is just the tmpfs skeleton, so a global readlink of
    // `/sys/dev/char/226:0` from inside logind's namespace hits tmpfs and
    // EINVALs — which fails sd-device's `sd_device_new_from_devnum`, then
    // `session_device_verify()` → `TakeDevice` over D-Bus → kwin "Failed to
    // open /dev/dri/card0 device (Invalid argument)". The open/stat path
    // already resolves namespace-aware (current_resolve_absolute); readlink
    // must match or a pivoted service cannot readlink its own /sys symlinks.
    let root_rel = current_resolve_absolute(&path, |_fs, root, rel| {
        (root, alloc::string::String::from(rel))
    });
    let file = match root_rel {
        Some((root, rel)) => {
            match poll_blocking(narf_filesystem::resolve_async_dentry_nofollow(root, &rel)) {
                Some(Ok(o)) => Some(o),
                _ => None,
            }
        }
        None => None,
    };
    // POSIX errno discipline matters here: musl's realpath() walks a path by
    // readlink()-ing each prefix and treats any failure other than EINVAL as
    // fatal (`if (errno != EINVAL) return 0;`). A non-symlink that exists must
    // therefore report EINVAL (not the generic -1 → EPERM, which aborted
    // realpath at the first directory component); a path that names nothing
    // reports ENOENT.
    let file = match file {
        Some(f) => f,
        None => {
            // Not a file. Directories and mount roots exist but aren't
            // symlinks → EINVAL; a path that does not resolve reports the
            // walk's own errno — -ENOENT, or -ENOTDIR for a non-directory
            // ancestor (`readlink("file/x")`), -ELOOP, -EACCES, -ENAMETOOLONG.
            if stat_path_dir_aware(&path).is_some() {
                ctx.set_return(errno_ret(EINVAL));
            } else {
                ctx.set_return(errno_ret(path_lookup_errno(&path, None)));
            }
            return;
        }
    };
    readlink_node(ctx, &file, buf_ptr, buf_len);
}

/// `vfs_readlink` on a node already looked up: -EINVAL unless it is a
/// symlink, then the target copied out (EFAULT only at the copy).
fn readlink_node(
    ctx: &mut dyn TrapContext,
    file: &alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    buf_ptr: *mut u8,
    buf_len: usize,
) {
    // Refuse non-symlinks — POSIX readlink returns EINVAL for those.
    let st = file.stat();
    if st.mode.file_type != narf_filesystem::FileType::Symlink {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // `st_size` is only a hint for symlinks and is deliberately zero for
    // Linux procfs magic links such as /proc/self and /proc/<pid>/ns/mnt.
    // readlink(2) is defined by the caller's buffer length, so read directly
    // into a buffer of that size and let FileOps return the actual byte count.
    let mut staging = alloc::vec![0u8; buf_len];
    let n = match poll_blocking(file.read(0, &mut staging)) {
        Some(Ok(n)) => n,
        // The node resolved and IS a symlink, so a failure to read its target
        // is the filesystem's own error, not a caller mistake.
        Some(Err(error)) => {
            ctx.set_return(SyscallReturn::ok((-copy_fs_errno(error)) as u64));
            return;
        }
        None => {
            ctx.set_return(errno_ret(EIO)); // -EIO
            return;
        }
    };
    // Copy result into user buffer under SMAP bracket. This is where Linux
    // discovers a null or unmapped destination — `vfs_readlink`'s copy_to_user
    // — so it is -EFAULT, reached only after the size and the symlink checks.
    // SAFETY: buf_ptr is a user VA; copy_to_user range-validates it; n <= buf_len.
    if unsafe { copy_to_user(buf_ptr as u64, &staging[..n]) }.is_err() {
        ctx.set_return(errno_ret(EFAULT)); // -EFAULT
        return;
    }
    ctx.set_return(SyscallReturn::ok(n as u64));
}

// ── Listdir — arg0=path, arg1=path_len, arg2=cursor,
//             arg3=out_buf, arg4=out_buf_len ────────────────────────
//
// Path-based readdir. Resolves the absolute path to a directory,
// snapshots the entry list via DirOps::enumerate, and serialises
// the cursor-th entry into the user's buffer in
// `[name_len: u32][file_type: u32][name bytes...]` format. The
// libc shim (opendir / readdir / closedir) drives this with a
// monotonically-increasing cursor; the kernel re-snapshots each
// call rather than holding state per-fd. This is racy under
// concurrent mutation but Stage-4 user mode is single-threaded
// and the typical caller iterates a stable directory.
//
// Returns:
//   `value` = bytes_written (8 + name_len) on success
//   `value` = 0              on end-of-directory (cursor past end)
//   `value` = -1             on bad input / lookup failure / buf
//                            too small to hold the header + name.
//
// Returning the FileType as the second u32 lets the libc fill in
// `dirent.d_type` directly without a follow-on stat.

// ── Getdents64 — fd-based batched directory read (linux_dirent64) ──
//
// Linux ABI: `getdents64(unsigned int fd, void *dirp, unsigned int
// count)`. arg0 = directory fd (from `open(path, O_DIRECTORY)` →
// DirFdFile), arg1 = user buffer, arg2 = buffer size. The read cursor
// lives in the fd's `offset` field, advanced across successive calls.
//
// linux_dirent64 wire layout:
//   d_ino:    u64
//   d_off:    u64    — cursor of the *next* entry
//   d_reclen: u16    — total record length, 8-byte aligned
//   d_type:   u8
//   d_name:  [u8]    — NUL-terminated, padded to alignment
//
// Total record size: round_up_8(19 + name_len + 1).
//
// Continues writing entries until either the directory is
// exhausted or the next record won't fit. Returns the total
// bytes written; 0 on end-of-directory.

// ── Getdents — legacy fd-based directory read (linux_dirent) ───────
//
// Linux ABI: `getdents(unsigned int fd, void *dirp, unsigned int
// count)` — x86_64 78. The aarch64 / generic ABI does NOT expose the
// legacy `getdents` (only `getdents64`, 61), so there is no aarch64
// wire number for it; libc on that arch always issues getdents64.
//
// This is the pre-largefile twin of [[sys_getdents64]] — same
// directory-resolution + enumerate + cursor logic, only the per-record
// serialisation differs. The legacy `struct linux_dirent`:
//   d_ino:    unsigned long (u64 on LP64)
//   d_off:    unsigned long (u64) — cursor of the *next* entry
//   d_reclen: unsigned short (u16) — total record length, 8-byte aligned
//   d_name:  [u8]                  — NUL-terminated
//   <zero pad>
//   d_type:   u8                   — stored at the LAST byte (reclen-1)
//
// Note the d_type placement: unlike getdents64 (which has an explicit
// d_type field at offset 18), the legacy record hides d_type in the pad
// byte at `buf[offset + d_reclen - 1]`, and there is always a NUL after
// the name before that pad/d_type byte. Total record size therefore
// rounds up `18 (header) + name_len + 1 (NUL) + 1 (d_type)` to 8.
//
// EBADF / ENOTDIR / return-bytes semantics match sys_getdents64.

// ── Close — arg0=fd ────────────────────────────────────────────────

// ── Mmap — arg0=hint, arg1=len, arg2=flags ─────────────────────────

// Mmap virt cursor: starts at PML4[129] = 64.5 TiB, well outside
// the kernel's identity-map PML4[0] (which lacks the USER bit on
// its PML4 entry — putting user mappings under it would deny user
// access at the PML4 walk level even with USER set on every level
// below).
// Legacy global mmap cursor — kept until every internal caller of
// `MMAP_CURSOR.fetch_add(...)` (FB shmem ring, NVMe queue maps, etc.
// inside this crate) is migrated to the per-AS variant. New code
// should always use `as_ref.place_mmap_va(...)` for the active
// AS.
static MMAP_CURSOR: AtomicU64 = AtomicU64::new(0x0000_4080_0000_0000);

/// Translate POSIX `PROT_*` bits into NARF region perms.
fn perms_of_prot(prot: u32) -> RegionPerms {
    const PROT_READ: u32 = 0x1;
    const PROT_WRITE: u32 = 0x2;
    const PROT_EXEC: u32 = 0x4;
    let mut p = RegionPerms::default();
    if prot & PROT_READ != 0 {
        p = p | RegionPerms::READ;
    }
    if prot & PROT_WRITE != 0 {
        p = p | RegionPerms::WRITE;
    }
    if prot & PROT_EXEC != 0 {
        p = p | RegionPerms::EXEC;
    }
    p
}

/// `execute_only_pkey`: the protection key for a mapping of the current address
/// space that can only be executed, or 0 where there is none. The calling
/// thread cannot read through it; the others of the process may have it open
/// until they make such a mapping themselves, as on Linux.
fn execute_only_pkey(aspace: &AddressSpace) -> u8 {
    let Some(key) = aspace.protection_keys().execute_only_or_alloc() else {
        return 0;
    };
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::pku;
        pku::set_current_rights(key, pku::DISABLE_ACCESS);
    }
    key
}

/// `sendfile(out_fd, in_fd, off*, count)` — copy up to `count` bytes
/// from `in_fd` to `out_fd` entirely in the kernel (no user buffer).
/// If `off` is non-NULL it is a pread-style start offset that is
/// updated and does NOT advance `in_fd`'s own file offset; NULL uses
/// and advances the fd offset. Returns the number of bytes copied.
/// Shared core for `sendfile(2)` / `splice(2)`: copy up to `count`
/// bytes from `in_fd` to `out_fd` entirely in the kernel via the fd
/// table's FileOps. When `in_off_ptr` is non-zero it is a user
/// pread-style offset pointer (read from, updated, and the fd's own
/// offset is left untouched); zero uses and advances the fd offset.
/// Returns the accepted byte count or the first filesystem error before any
/// progress. Syscall-specific fd, offset-uaccess, and errno ordering stays in
/// the sendfile/splice entry modules.
enum CopyFdError {
    Fs(narf_filesystem::FsError),
}

/// One fd-table snapshot held across a sendfile/splice transfer.  Linux's
/// `fdget()` pins the open file while the syscall runs; cloning the FileOps
/// Arc gives NARF the same lifetime even if a CLONE_FILES peer closes the
/// numeric descriptor concurrently. The captured description similarly pins
/// f_pos and receives every commit directly, so close+numeric-fd reuse cannot
/// redirect an update to an unrelated file.
#[derive(Clone)]
struct CopyFdEndpoint {
    ops: Arc<dyn narf_filesystem::FileOps>,
    description: crate::fd::Description,
    status_flags: u32,
}

impl CopyFdEndpoint {
    fn readable(&self) -> bool {
        crate::fd::opened_for_reading(self.status_flags)
    }

    fn writable(&self) -> bool {
        crate::fd::opened_for_writing(self.status_flags)
    }

    fn nonblocking(&self) -> bool {
        self.status_flags & crate::fd::O_NONBLOCK != 0
    }

    fn read_options(&self) -> narf_filesystem::ReadOptions {
        narf_filesystem::ReadOptions {
            // Read current shared-description status at the invocation, not
            // the fd lookup's earlier snapshot. dup/F_SETFL share this atomic.
            nonblocking: self.description.status_flags() & crate::fd::O_NONBLOCK != 0,
        }
    }

    fn append(&self) -> bool {
        self.status_flags & crate::fd::O_APPEND != 0
    }

    fn is_pipe(&self) -> bool {
        self.ops.stat().mode.file_type == narf_filesystem::FileType::Fifo
    }
}

pub(crate) fn copy_fs_errno(error: narf_filesystem::FsError) -> i64 {
    match error {
        narf_filesystem::FsError::NotFound => 2,
        narf_filesystem::FsError::NoSuchProcess => 3, // ESRCH
        narf_filesystem::FsError::PermissionDenied => 13,
        narf_filesystem::FsError::OperationNotPermitted => 1,
        narf_filesystem::FsError::BadAddress => 14,
        narf_filesystem::FsError::NotImplemented => 38,
        narf_filesystem::FsError::AlreadyExists => 17,
        narf_filesystem::FsError::Io(_) => 5,
        narf_filesystem::FsError::InvalidPath
        | narf_filesystem::FsError::InvalidData
        | narf_filesystem::FsError::Unsupported => 22,
        // `fs/namei.c`: a walk that exhausts MAXSYMLINKS is -ELOOP, not the
        // -EINVAL a malformed path gets. Folding it into InvalidPath told
        // callers the path was syntactically wrong when it was structurally
        // circular.
        narf_filesystem::FsError::SymlinkLoop => 40,
        narf_filesystem::FsError::CrossDevice => 18,
        narf_filesystem::FsError::Busy => 16,
        narf_filesystem::FsError::ReadOnly => 30,
        narf_filesystem::FsError::NoSpace => 28,
        narf_filesystem::FsError::NoDevice => 19, // ENODEV
        narf_filesystem::FsError::OutOfMemory => 12,
        narf_filesystem::FsError::QuotaExceeded => 122,
        narf_filesystem::FsError::FileTooLarge => 27, // EFBIG
        narf_filesystem::FsError::ArgumentListTooLong => 7, // E2BIG
        // ENOTCONN — see `FsError::NotConnected`.
        narf_filesystem::FsError::NotConnected => 107,
        narf_filesystem::FsError::OperationNotSupported => 95, // EOPNOTSUPP
        narf_filesystem::FsError::BrokenPipe
        | narf_filesystem::FsError::StreamXrun
        | narf_filesystem::FsError::Stalled => 32,
        narf_filesystem::FsError::BadFd => 9,
        narf_filesystem::FsError::BadFileState => 77,
        narf_filesystem::FsError::StreamSuspended => 86,
        narf_filesystem::FsError::NoDeviceAddress => 6,
        narf_filesystem::FsError::WouldBlock | narf_filesystem::FsError::TryAgain => EAGAIN,
        narf_filesystem::FsError::TimedOut => 62, // ETIME
        narf_filesystem::FsError::TransferTimedOut => 110, // ETIMEDOUT
        narf_filesystem::FsError::OutOfRange => 34, // ERANGE
        narf_filesystem::FsError::NotATty => 25,  // ENOTTY
        narf_filesystem::FsError::Protocol => 71, // EPROTO
        narf_filesystem::FsError::Overflow => 75, // EOVERFLOW
        narf_filesystem::FsError::NoData => 61,   // ENODATA
        narf_filesystem::FsError::HostUnreachable => 113, // EHOSTUNREACH
        narf_filesystem::FsError::IsADirectory => 21, // EISDIR
        narf_filesystem::FsError::RemoteIo => 121, // EREMOTEIO
        narf_filesystem::FsError::TooManyLinks => EMLINK,
        // Linux EFSCORRUPTED / EFSBADCRC.
        narf_filesystem::FsError::Corrupted => EUCLEAN,
        narf_filesystem::FsError::BadChecksum => EBADMSG,
        narf_filesystem::FsError::NameTooLong => ENAMETOOLONG,
        narf_filesystem::FsError::Canceled => 125, // ECANCELED
        narf_filesystem::FsError::Interrupted => EINTR,
        narf_filesystem::FsError::NoKey => narf_lib::errno::ENOKEY,
        narf_filesystem::FsError::AlreadyStarted => narf_lib::errno::EALREADY,
        narf_filesystem::FsError::Deadlock => EDEADLK,
        narf_filesystem::FsError::NoLocks => ENOLCK,
        narf_filesystem::FsError::TooManyOpenFiles => EMFILE,
    }
}

const LINUX_MAX_RW_COUNT: usize = 0x7fff_f000;
const LINUX_IOV_MAX: usize = 1024;

fn read_pipe_user(
    ctx: &mut dyn TrapContext,
    endpoint: &CopyFdEndpoint,
    pipe: &crate::pipe::Endpoint<'_>,
    count: usize,
    mut copy: impl FnMut(usize, *const u8, usize) -> Result<(), u64>,
) {
    // A woken reader resumes in place instead of re-executing the whole
    // syscall: the fd lookup, range validation and pipe resolution in the
    // caller are already done, and a WouldBlock attempt moved no bytes, so
    // retrying `read_endpoint` directly cannot duplicate a copy. This
    // mirrors the socket `stream_wait_with_progress` in-place retry. A
    // signal that ends the park keeps the rewound restart-pending frame
    // (return without a value), so the exit trap still applies the
    // EINTR/SA_RESTART rule exactly as a re-execution would.
    // `slept` is Linux `anon_pipe_read`'s `wake_next_reader`: a reader woken
    // from the exclusive wait passes the baton on when data remains.
    let mut slept = false;
    loop {
        match crate::pipe::read_endpoint(pipe, count, true, slept, &mut copy) {
            Ok(n) => {
                ctx.set_return(SyscallReturn::ok(n as u64));
                return;
            }
            Err(errno) if errno == EAGAIN as u64 && !endpoint.nonblocking() => {
                if has_interrupting_signal(current_task_id()) {
                    ctx.set_return(errno_ret(EINTR));
                    return;
                }
                // Linux `anon_pipe_read`:
                // `wait_event_interruptible_exclusive(pipe->rd_wait, ...)`.
                let interest = narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP;
                let parked = park_on_wait_entry(ctx, || pipe.wait_owner(), interest, u64::MAX)
                    .unwrap_or_else(|| park_reexecute_on_fd(ctx, endpoint.ops.as_ref(), interest));
                if !parked {
                    ctx.set_return(errno_ret(EAGAIN));
                    return;
                }
                if has_interrupting_signal(current_task_id()) {
                    // This reader may have been the one exclusive waiter a
                    // write selected; it restarts instead of consuming.
                    pipe.pass_on_wakeup(true);
                    return;
                }
                resume_parked_syscall_in_place(ctx);
                slept = true;
            }
            Err(errno) => {
                ctx.set_return(errno_ret(errno as i64));
                return;
            }
        }
    }
}

/// Native pipes consume scalar/vector iterators directly under their payload
/// mutex. A blocked large write retains its accepted prefix on the task's
/// kernel stack instead of restarting and duplicating bytes already sent.
///
/// # Safety
/// `copy` must initialize all requested bytes on Ok, access only the supplied
/// destination range, and retain no destination pointer after the callback.
unsafe fn write_pipe_user(
    ctx: &mut dyn TrapContext,
    endpoint: &CopyFdEndpoint,
    pipe: &crate::pipe::Endpoint<'_>,
    count: usize,
    mut copy: impl FnMut(usize, *mut u8, usize) -> Result<(), u64>,
) {
    let task = current_task_id();
    let mut total = 0;
    // `slept` is Linux `anon_pipe_write`'s `wake_next_writer`: a writer woken
    // from the exclusive wait passes the baton on when room remains.
    let mut slept = false;
    loop {
        // SAFETY: the syscall adapter guarantees full initialization on Ok.
        match unsafe {
            crate::pipe::write_from_raw_iter(pipe, count - total, slept, |offset, ptr, len| {
                copy(total + offset, ptr, len)
            })
        } {
            Ok((n, full)) => {
                total += n;
                if total == count || (n != 0 && !full) {
                    break;
                }
            }
            Err(errno) => {
                if errno == EPIPE as u64 {
                    raise_signal_pending(task, 13);
                }
                if total == 0 {
                    ctx.set_return(errno_ret(errno as i64));
                    return;
                }
                break;
            }
        }
        if endpoint.nonblocking() {
            if total == 0 {
                ctx.set_return(errno_ret(EAGAIN));
                return;
            }
            break;
        }
        // With no committed bytes the syscall can safely resume in place:
        // retrying the transfer keeps the resolved endpoint and skips the
        // full syscall re-execution (fd lookup, validation, pipe
        // resolution), mirroring the read side above. A signal that ends
        // the park keeps the rewound restart-pending frame (return:
        // re-execute as before) so signal delivery can distinguish
        // SA_RESTART from EINTR. Once a prefix is committed, keep it on
        // this stack and return it rather than replaying the write.
        // Linux `anon_pipe_write`:
        // `wait_event_interruptible_exclusive(pipe->wr_wait, ...)`.
        let interest = narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR;
        if total == 0
            && park_on_wait_entry(ctx, || pipe.wait_owner(), interest, u64::MAX)
                .unwrap_or_else(|| park_reexecute_on_fd(ctx, endpoint.ops.as_ref(), interest))
        {
            if has_interrupting_signal(task) {
                // This writer may have been the one exclusive waiter a read
                // selected; it restarts instead of consuming the room.
                pipe.pass_on_wakeup(false);
                return;
            }
            resume_parked_syscall_in_place(ctx);
            slept = true;
            continue;
        }
        if has_interrupting_signal(task) {
            if total == 0 {
                ctx.set_return(errno_ret(EINTR));
                return;
            }
            break;
        }
        if narf_scheduler::stackful::current_stackful_waker().is_none() {
            break;
        }
        let ready = poll_blocking(core::future::poll_fn(|cx| {
            // Register before checking pending signals: a signal racing this
            // check must leave the task runnable before it parks on pipe space.
            register_signal_waker(task, cx.waker().clone());
            if has_interrupting_signal(task) {
                return Poll::Ready(false);
            }
            match endpoint.ops.arm_readiness_exclusive(
                task,
                narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR,
                cx.waker(),
            ) {
                Some(Poll::Ready(_)) => Poll::Ready(true),
                Some(Poll::Pending) => Poll::Pending,
                None => Poll::Ready(false),
            }
        }));
        drop_signal_waker(task);
        endpoint.ops.disarm_readiness(task);
        if ready != Some(true) {
            pipe.pass_on_wakeup(false);
            if total == 0 {
                ctx.set_return(errno_ret(EINTR));
                return;
            }
            break;
        }
        slept = true;
    }
    if total != 0 {
        wake_fifo_io_waiters(endpoint.ops.as_ref());
    }
    ctx.set_return(SyscallReturn::ok(total as u64));
}

/// Linux `access_ok()` shape for read/write buffers, without NARF's generic
/// 16-MiB single-copy allocation cap. Large I/O is staged in bounded chunks;
/// range validation must still cover the caller's original count before fd
/// state or a destructive stream is touched.
///
/// The same end-based `__access_ok` check as `validate_user_range`,
/// against `ACCESS_OK_LIMIT`: null passes (a zero-length null range
/// succeeds, a nonzero one faults at the copy), and a zero-length
/// address above the limit still fails.
pub(crate) fn validate_rw_user_range(ptr: u64, len: usize) -> Result<(), u64> {
    let Some(end) = ptr.checked_add(len as u64) else {
        return Err(EFAULT as u64);
    };
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        if end > crate::handlers::ACCESS_OK_LIMIT {
            #[cfg(feature = "kernel-test")]
            {
                let last = if len == 0 { ptr } else { end - 1 };
                if kernel_buf_scope::active()
                    && canonical(ptr)
                    && canonical(last)
                    && (ptr >> 63) == (last >> 63)
                {
                    return Ok(());
                }
            }
            return Err(EFAULT as u64);
        }
    }
    Ok(())
}

/// `fs/read_write.c::rw_verify_area` position/length half, for a file whose
/// position is meaningful (Linux passes `ppos == NULL` for FMODE_STREAM, so
/// callers skip streams unless Linux uses `f_pos` unconditionally):
///
/// ```text
///   if (unlikely((ssize_t) count < 0)) return -EINVAL;
///   if (pos < 0) return -EINVAL;                     /* !unsigned_offsets */
///   else if ((loff_t) (pos + count) < 0) return -EINVAL;
/// ```
///
/// So `pread(fd, buf, 10, INT64_MAX - 5)` is -EINVAL, not a 0-byte EOF.
fn rw_verify_area_pos(pos: u64, count: usize) -> Result<(), i64> {
    rw_verify_area_pos_mode(pos, count, false)
}

/// [`rw_verify_area_pos`] for a specific open file, honouring Linux's
/// `unsigned_offsets(file)` (`FOP_UNSIGNED_OFFSET`, e.g. `/proc/<pid>/mem`):
///
/// ```text
///   if (unlikely(pos < 0)) {
///           if (!unsigned_offsets(file)) return -EINVAL;
///           if (count >= -pos) return -EOVERFLOW;   /* both in 0..LLONG_MAX */
///   } else if (unlikely((loff_t) (pos + count) < 0)) {
///           if (!unsigned_offsets(file)) return -EINVAL;
///   }
/// ```
fn rw_verify_area_file(
    ops: &dyn narf_filesystem::FileOps,
    pos: u64,
    count: usize,
) -> Result<(), i64> {
    rw_verify_area_pos_mode(pos, count, ops.unsigned_offsets())
}

fn rw_verify_area_pos_mode(pos: u64, count: usize, unsigned_offsets: bool) -> Result<(), i64> {
    if count > isize::MAX as usize {
        return Err(EINVAL);
    }
    if unsigned_offsets {
        // `-pos` of LLONG_MIN wraps to 2^63 under -fno-strict-overflow,
        // which no admitted count reaches.
        if (pos as i64) < 0 && count as u64 >= (pos as i64).wrapping_neg() as u64 {
            return Err(EOVERFLOW);
        }
        return Ok(());
    }
    if (pos as i64) < 0 || (pos as i64).checked_add(count as i64).is_none() {
        return Err(EINVAL);
    }
    Ok(())
}

#[derive(Copy, Clone)]
struct ImportedRwIovec {
    base: u64,
    len: usize,
}

fn import_rw_iovecs(iov_ptr: u64, iovcnt: usize) -> Result<alloc::vec::Vec<ImportedRwIovec>, u64> {
    import_rw_iovecs_abi(iov_ptr, iovcnt, false)
}

/// [`import_rw_iovecs`] for the ABI the call arrived through: `compat` reads
/// 8-byte `struct compat_iovec { compat_uptr_t iov_base; compat_size_t
/// iov_len; }` (`lib/iov_iter.c::copy_compat_iovec_from_user`, chosen by
/// `in_compat_syscall()`), whose `iov_len` is refused when negative as a
/// `compat_ssize_t`.
fn import_rw_iovecs_abi(
    iov_ptr: u64,
    iovcnt: usize,
    compat: bool,
) -> Result<alloc::vec::Vec<ImportedRwIovec>, u64> {
    if iovcnt == 0 {
        return Ok(alloc::vec::Vec::new());
    }
    if iovcnt > LINUX_IOV_MAX {
        return Err(EINVAL as u64);
    }
    let stride = if compat { 8 } else { 16 };
    // (base, signed length) of one array element.
    let decode = |slot: &[u8]| -> (u64, i64) {
        if compat {
            (
                u64::from(u32::from_ne_bytes(slot[..4].try_into().unwrap())),
                i64::from(i32::from_ne_bytes(slot[4..8].try_into().unwrap())),
            )
        } else {
            (
                u64::from_ne_bytes(slot[..8].try_into().unwrap()),
                u64::from_ne_bytes(slot[8..16].try_into().unwrap()) as i64,
            )
        }
    };
    // SAFETY: 1024 native iovecs occupy 16 KiB, below MAX_USER_COPY.
    let raw = unsafe { copy_from_user_vec(iov_ptr, iovcnt * stride) }?;
    // `lib/iov_iter.c::copy_iovec_from_user` rejects an iov_len with the
    // ssize_t sign bit set (-EINVAL) while copying the array — before
    // `__import_iovec` runs a single access_ok, so a negative length outranks
    // a bad base in an earlier element.
    if raw.chunks_exact(stride).any(|slot| decode(slot).1 < 0) {
        return Err(EINVAL as u64);
    }
    let mut out = alloc::vec::Vec::with_capacity(iovcnt);
    let mut remaining = LINUX_MAX_RW_COUNT;
    for slot in raw.chunks_exact(stride) {
        let (base, requested) = decode(slot);
        let requested = requested as usize;
        // A one-element vector takes `__import_iovec_ubuf` -> `import_ubuf`,
        // which clamps to MAX_RW_COUNT BEFORE access_ok; the multi-element
        // loop checks the full length first.
        if iovcnt == 1 {
            validate_rw_user_range(base, core::cmp::min(requested, remaining))?;
        } else {
            validate_rw_user_range(base, requested)?;
        }
        let len = core::cmp::min(requested, remaining);
        remaining -= len;
        out.push(ImportedRwIovec { base, len });
    }
    Ok(out)
}

/// The memory that an iovec array names, for a call that reads it all into one
/// buffer (`import_iovec`).
pub(crate) fn import_iovec_ranges(
    iov_ptr: u64,
    count: usize,
    compat: bool,
) -> Result<alloc::vec::Vec<(u64, usize)>, i64> {
    let iovecs = import_rw_iovecs_abi(iov_ptr, count, compat).map_err(|errno| errno as i64)?;
    Ok(iovecs.into_iter().map(|iov| (iov.base, iov.len)).collect())
}

fn copy_fd_endpoint(task: u64, fd_num: u32) -> Option<CopyFdEndpoint> {
    let file = fd::lookup(task, fd_num)?;
    let status_flags = file.description.status_flags();
    if status_flags & crate::fd::O_PATH != 0 {
        return None;
    }
    Some(CopyFdEndpoint {
        ops: file.ops,
        description: file.description,
        status_flags,
    })
}

fn copy_fd_endpoint_from_table(table: &crate::fd::FdTable, fd_num: u32) -> Option<CopyFdEndpoint> {
    let entry = table.get(fd_num)?;
    let status_flags = table.status_flags(fd_num)?;
    // `fdget()` is `__fget_light(fd, FMODE_PATH)`: an O_PATH file is
    // invisible to every fdget() user, so it is -EBADF at lookup time — before
    // ESPIPE (pread/preadv), EFAULT (splice offsets), or the -EINVAL that
    // ftruncate/fallocate give a non-writable file. Only fdget_raw() callers
    // (fstat, fchdir, *at dirfds…) may see O_PATH, and none of them use this.
    if status_flags & crate::fd::O_PATH != 0 {
        return None;
    }
    Some(CopyFdEndpoint {
        ops: entry.ops.clone(),
        description: table.description(fd_num)?,
        status_flags,
    })
}

/// Snapshot two descriptors under one fd-table acquisition. Linux resolves
/// the input first and does not inspect the output after an input EBADF; the
/// `?` ordering below keeps that precedence while avoiding a second shard-map
/// lookup, Arc clone, IRQ-disable section, and table lock on two-fd syscalls.
fn copy_fd_endpoints(
    task: u64,
    first_fd: u32,
    second_fd: u32,
) -> Option<(CopyFdEndpoint, CopyFdEndpoint)> {
    fd::with_table(task, |table| {
        let first = copy_fd_endpoint_from_table(table, first_fd)?;
        if first_fd == second_fd {
            return Some((first.clone(), first));
        }
        let second = copy_fd_endpoint_from_table(table, second_fd)?;
        Some((first, second))
    })
    .flatten()
}

fn copy_fd_to_fd(
    input: &CopyFdEndpoint,
    output: &CopyFdEndpoint,
    explicit_in_off: Option<u64>,
    explicit_out_off: Option<u64>,
    count: usize,
) -> Result<usize, CopyFdError> {
    let use_off_ptr = explicit_in_off.is_some();
    let use_out_off_ptr = explicit_out_off.is_some();
    let same_description = Arc::ptr_eq(&input.description, &output.description);
    // `sendfile`/`splice` read the source through the page cache on Linux,
    // so they see a `MAP_SHARED` store that has not been written back. The
    // pipe paths below hand out the filesystem's own pages; commit the
    // source's dirty mapped pages first so those pages hold them.
    if !input.ops.is_stream() {
        crate::mapped_file::flush_file_for_read(&input.ops);
    }
    // Pipes and other streams have no f_pos. Their syscall modules reject an
    // explicit offset before reaching this core, and an implicit transfer must
    // neither serialize nor mutate the otherwise-unused description cursor.
    let track_input_position = !use_off_ptr && !input.ops.is_stream();
    let track_output_position = !use_out_off_ptr && !output.ops.is_stream();

    // Linux locks each seekable `struct file::f_pos` across the complete
    // positioned transfer. Acquire distinct descriptions by stable address
    // order so two opposite-direction copies cannot ABBA deadlock; aliases
    // lock once.
    let mut input_position_guard = None;
    let mut output_position_guard = None;
    if track_input_position && track_output_position && !same_description {
        let input_key = Arc::as_ptr(&input.description) as usize;
        let output_key = Arc::as_ptr(&output.description) as usize;
        if input_key < output_key {
            input_position_guard = poll_blocking(input.description.position_lock.lock());
            if input_position_guard.is_some() {
                output_position_guard = poll_blocking(output.description.position_lock.lock());
            }
        } else {
            output_position_guard = poll_blocking(output.description.position_lock.lock());
            if output_position_guard.is_some() {
                input_position_guard = poll_blocking(input.description.position_lock.lock());
            }
        }
        if input_position_guard.is_none() || output_position_guard.is_none() {
            return Err(CopyFdError::Fs(narf_filesystem::FsError::Busy));
        }
    } else if (track_input_position || track_output_position) && same_description {
        input_position_guard = poll_blocking(input.description.position_lock.lock());
        if input_position_guard.is_none() {
            return Err(CopyFdError::Fs(narf_filesystem::FsError::Busy));
        }
    } else {
        if track_input_position {
            input_position_guard = poll_blocking(input.description.position_lock.lock());
            if input_position_guard.is_none() {
                return Err(CopyFdError::Fs(narf_filesystem::FsError::Busy));
            }
        }
        if track_output_position {
            output_position_guard = poll_blocking(output.description.position_lock.lock());
            if output_position_guard.is_none() {
                return Err(CopyFdError::Fs(narf_filesystem::FsError::Busy));
            }
        }
    }

    // Snapshot implicit positions only after their serialization lock is held.
    // Explicit-offset and stream sides neither read nor modify the cursor.
    let mut in_off = explicit_in_off.unwrap_or_else(|| {
        if track_input_position {
            input.description.offset()
        } else {
            0
        }
    });
    let mut out_off = explicit_out_off.unwrap_or_else(|| {
        if track_output_position {
            output.description.offset()
        } else {
            0
        }
    });
    let input_ops = &input.ops;
    let output_ops = &output.ops;
    // Where the output range starts, for the synchronous-write commit
    // below (`generic_write_sync` over the bytes this transfer moved).
    let output_start = out_off;

    let mut total = 0usize;
    // Transfer granularity for splice/sendfile/copy_file_range. Sized to a
    // whole default pipe buffer (64 KiB) so a full-pipe splice completes in a
    // single read+write pair — one heap Vec and two `fd::with_table` lock
    // acquisitions — instead of 16 four-KiB round trips.
    const CHUNK: usize = 65536;
    while total < count {
        let want = core::cmp::min(CHUNK, count - total);
        let step_out_off = out_off;
        let moved = if crate::pipe::is_pipe(input_ops.as_ref()) {
            if let Some(result) =
                crate::pipe::transfer(input_ops.as_ref(), output_ops.as_ref(), want, false)
            {
                result
            } else {
                let mut sink_off = step_out_off;
                crate::pipe::splice_to_sink(input_ops.as_ref(), want, |bytes| {
                    let stamp = crate::mapped_file::write_stamp_for(output_ops.as_ref());
                    // The payload mutex is sleepable. Keep the source prefix
                    // until the sink accepts it, including an asynchronous sink.
                    let result = poll_blocking(output_ops.write(sink_off, bytes))
                        .unwrap_or(Err(narf_filesystem::FsError::WouldBlock));
                    if let Ok(written) = result {
                        if written != 0 && written <= bytes.len() {
                            crate::mapped_file::note_file_written(
                                output_ops,
                                sink_off,
                                &bytes[..written],
                                stamp,
                            );
                        }
                        sink_off = sink_off.saturating_add(written as u64);
                    }
                    result
                })
            }
        } else if crate::pipe::is_pipe(output_ops.as_ref()) {
            crate::pipe::splice_from_source(input_ops.as_ref(), in_off, output_ops.as_ref(), want)
        } else {
            let mut kbuf = alloc::vec![0u8; want];
            // (No overlay here: `copy_fd_to_fd` committed the source's
            // dirty mapped pages before the loop.)
            let n = match poll_blocking(input_ops.read(in_off, &mut kbuf))
                .unwrap_or(Err(narf_filesystem::FsError::WouldBlock))
            {
                Ok(n) => n,
                Err(error) => {
                    if total == 0 {
                        return Err(CopyFdError::Fs(error));
                    }
                    break;
                }
            };
            kbuf.truncate(n);
            if n == 0 {
                break;
            }
            let stamp = crate::mapped_file::write_stamp_for(output_ops.as_ref());
            match poll_blocking(output_ops.write(step_out_off, &kbuf))
                .unwrap_or(Err(narf_filesystem::FsError::WouldBlock))
            {
                Ok(written) if written <= n => {
                    if written != 0 {
                        crate::mapped_file::note_file_written(
                            output_ops,
                            step_out_off,
                            &kbuf[..written],
                            stamp,
                        );
                    }
                    Ok(written)
                }
                Ok(_) => Err(narf_filesystem::FsError::InvalidData),
                Err(error) => Err(error),
            }
        };

        let moved = match moved {
            Ok(moved) => moved,
            Err(narf_filesystem::FsError::WouldBlock) if total == 0 => {
                return Err(CopyFdError::Fs(narf_filesystem::FsError::WouldBlock));
            }
            Err(error) if total == 0 => return Err(CopyFdError::Fs(error)),
            Err(_) => break,
        };

        // Commit to the pinned descriptions, never by numeric fd. A concurrent
        // close+reuse cannot redirect cursor updates to an unrelated file.
        if track_input_position || track_output_position {
            if same_description && track_input_position && track_output_position {
                // Both local cursors started together and advanced by the same
                // accepted prefix; one shared f_pos is advanced once.
                input
                    .description
                    .set_offset(in_off.saturating_add(moved as u64));
            } else {
                if track_input_position {
                    input
                        .description
                        .set_offset(in_off.saturating_add(moved as u64));
                }
                if track_output_position {
                    output
                        .description
                        .set_offset(out_off.saturating_add(moved as u64));
                }
            }
        }
        total += moved;
        in_off = in_off.saturating_add(moved as u64);
        out_off = out_off.saturating_add(moved as u64);
        if moved < want {
            break;
        }
    }

    // `generic_write_sync` for the sink: a description opened `O_SYNC`/
    // `O_DSYNC`, or a file on an `MS_SYNC` mount (`IS_SYNC(inode)`), does
    // not return until the bytes moved are on stable storage. Streams
    // (pipes, sockets) have no such promise and are left alone.
    if total != 0 && !output.ops.is_stream() {
        let sync =
            crate::killable_wait::WriteSync::of_description(output.description.status_flags())
                .with_sb_flags(output.description.sb_flags());
        if sync != crate::killable_wait::WriteSync::None {
            let last = output_start.saturating_add(total as u64 - 1);
            match poll_blocking(output.ops.fsync_range(
                output_start,
                last,
                sync == crate::killable_wait::WriteSync::Data,
            )) {
                Some(Ok(())) => {}
                Some(Err(error)) => return Err(CopyFdError::Fs(error)),
                None => return Err(CopyFdError::Fs(narf_filesystem::FsError::WouldBlock)),
            }
        }
    }

    Ok(total)
}

// ── capget / capset ──────────────────────────────────────────────────
//
// Linux capability sets, stored per-task as three 64-bit masks
// (effective / permitted / inheritable) in its credential. `capable()` and
// its relatives read the effective set.
//
//   struct __user_cap_header_struct { __u32 version; int pid; };
//   struct __user_cap_data_struct   { __u32 effective, permitted, inheritable; };
//
// Versions: _LINUX_CAPABILITY_VERSION_1 (1 data element, 32-bit caps),
// _2 / _3 (2 data elements, 64-bit caps split lo/hi across the array).

const CAP_VERSION_1: u32 = 0x1998_0330;
const CAP_VERSION_2: u32 = 0x2007_1026;
const CAP_VERSION_3: u32 = 0x2008_0522;

// ── POSIX capability credentials ───────────────────────────────────
//
// Linux capability numbers, `include/uapi/linux/capability.h`. Only the
// ones NARF actually consults are named; the rest still round-trip
// through capget/capset as opaque bits.
//
// NOTE these are the LINUX ambient-authority capabilities (CAP_SETUID and
// friends), which are a completely different mechanism from NARF's own
// object capabilities in the `capabilities/` crate (`CapKind::MountPoint`,
// unforgeable references minted by the TCB). The two share a word and
// nothing else; do not route one through the other.
// Only the capabilities actually CONSULTED are named. The rest still
// round-trip through capget/capset as opaque bits — naming one before
// something enforces it would advertise a check that does not exist.
pub(crate) const CAP_DAC_OVERRIDE: u32 = 1;
pub(crate) const CAP_DAC_READ_SEARCH: u32 = 2;
pub(crate) const CAP_SETGID: u32 = 6;
pub(crate) const CAP_SETUID: u32 = 7;
/// `CAP_NET_ADMIN` (`include/uapi/linux/capability.h`) — forced socket-buffer
/// sizing and other host-network administration operations.
pub(crate) const CAP_NET_ADMIN: u32 = 12;
/// `CAP_NET_RAW` (`include/uapi/linux/capability.h`) — raw sockets, and
/// re-binding a socket that is already pinned to an interface.
pub(crate) const CAP_NET_RAW: u32 = 13;
/// `CAP_IPC_LOCK` (`include/uapi/linux/capability.h`: 14) — lock memory
/// (`mlock`/`mlockall`/`mmap MAP_LOCKED`/`shmctl SHM_LOCK`) and bypass
/// `RLIMIT_MEMLOCK`. Linux `mm/mlock.c::can_do_mlock` and the mlock accounting
/// consult it host-scoped (`capable`, not `ns_capable`).
pub(crate) const CAP_IPC_LOCK: u32 = 14;
/// `CAP_IPC_OWNER` (`include/uapi/linux/capability.h`: 15) — bypass the
/// permission checks on a System V IPC object. `ipc/util.c::ipcperms` asks
/// for it against the IPC namespace's user namespace, and it is the ONLY
/// bypass there: a uid-0 task that dropped it is refused like any other.
pub(crate) const CAP_IPC_OWNER: u32 = 15;
pub(crate) const CAP_SYS_MODULE: u32 = 16;
pub(crate) const CAP_SYS_CHROOT: u32 = 18;
pub(crate) const CAP_SYS_NICE: u32 = 23;
pub(crate) const CAP_SYS_ADMIN: u32 = 21;
/// `CAP_SYS_BOOT` (`include/uapi/linux/capability.h`: 22) — `reboot(2)` and
/// `kexec_load(2)`. `kernel/reboot.c` checks it against the caller's ACTIVE
/// PID namespace's user namespace, so a container owner holds it over its own
/// namespace — see `sys_reboot`'s `reboot_pid_ns`.
pub(crate) const CAP_SYS_BOOT: u32 = 22;
/// `CAP_SYSLOG` — read the kernel log and control what reaches the console.
/// Split out of CAP_SYS_ADMIN in 2.6.37 precisely so a log reader need not
/// be given the whole of it.
pub(crate) const CAP_SYSLOG: u32 = 34;
pub(crate) const CAP_SYS_TIME: u32 = 25;
/// `CAP_SYS_TTY_CONFIG` (`include/uapi/linux/capability.h`: 26) — configure tty devices,
/// call vhangup(2), and set keyboard modes.
pub(crate) const CAP_SYS_TTY_CONFIG: u32 = 26;
pub(crate) const CAP_WAKE_ALARM: u32 = 35;
/// Linux checkpoint/restore authority accepted by clone3(set_tid), alongside
/// CAP_SYS_ADMIN.
pub(crate) const CAP_CHECKPOINT_RESTORE: u32 = 40;

/// `CAP_FULL_SET` — every capability up to and including `CAP_LAST_CAP`
/// (`include/linux/capability.h`: `CAP_VALID_MASK`).
pub(crate) const CAP_FULL_SET: u64 = if CAP_LAST_CAP >= 63 {
    u64::MAX
} else {
    (1u64 << (CAP_LAST_CAP + 1)) - 1
};

/// Linux's five per-task capability sets (`struct cred`, include/linux/cred.h:
/// `cap_effective`, `cap_permitted`, `cap_inheritable`, `cap_bset`,
/// `cap_ambient`).
///
/// The previous store was a bare `[u64; 3]` holding only the first three,
/// which is exactly the ABI shape capget/capset exchange — fine as a
/// round-trip buffer, but a bounding set is what makes a drop irreversible,
/// so without it there was nothing for `cap_capset` to check a raise
/// against.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) struct Caps {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub bounding: u64,
    pub ambient: u64,
}

impl Caps {
    /// The credential a task has before anything narrows it: everything
    /// permitted and effective, the full bounding set, nothing inheritable
    /// or ambient. This is what Linux gives init (`kernel/cred.c`'s
    /// `init_cred` uses `CAP_FULL_SET` for permitted/effective/bset).
    pub(crate) const fn boot() -> Self {
        Self {
            effective: CAP_FULL_SET,
            permitted: CAP_FULL_SET,
            inheritable: 0,
            bounding: CAP_FULL_SET,
            ambient: 0,
        }
    }
}

/// `PR_SET_MDWE` bits, per task — Linux keeps them as `MMF_HAS_MDWE` /
/// `MMF_HAS_MDWE_NO_INHERIT` on the mm.
///
/// Absent means MDWE is off, which is every task until one asks for it.
static MDWE_TABLE: narf_lib::sync::IrqSafeSpinLock<Option<alloc::collections::BTreeMap<u64, u64>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// `PR_MDWE_REFUSE_EXEC_GAIN` — refuse mappings that gain execute.
pub(crate) const PR_MDWE_REFUSE_EXEC_GAIN: u64 = 1;
/// `PR_MDWE_NO_INHERIT` — do not carry the setting across execve.
pub(crate) const PR_MDWE_NO_INHERIT: u64 = 2;

/// `get_current_mdwe()` for an explicit task.
pub(crate) fn task_mdwe(task: u64) -> u64 {
    MDWE_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&process_state_key(task)).copied())
        .unwrap_or(0)
}

/// Test hook — MDWE is one-way by design, so a test that sets it would
/// otherwise leave every later mprotect in the shared kernel image refusing to
/// grant execute. Same class of leak as the namespace tables reset alongside
/// it, and the same fix: clear it in the harness rather than per test.
#[doc(hidden)]
pub fn __test_mdwe_reset() {
    *MDWE_TABLE.lock() = Some(alloc::collections::BTreeMap::new());
}

pub(crate) fn set_task_mdwe(task: u64, bits: u64) {
    let mut guard = MDWE_TABLE.lock();
    let map = guard.get_or_insert_with(alloc::collections::BTreeMap::new);
    map.insert(process_state_key(task), bits);
}

/// `include/linux/mman.h::map_deny_write_exec` — would this permission change
/// gain execute in a way MDWE refuses?
///
/// ```text
/// if (!mm_flags_test(MMF_HAS_MDWE, current->mm))  return false;
/// if (!(new & VM_EXEC))                           return false;
/// if (new & VM_WRITE)                             return true;
/// if (!(old & VM_EXEC))                           return true;
/// return false;
/// ```
///
/// The two `true` arms are different attacks. The first is the obvious one —
/// a mapping that is writable and executable at once. The second is the one
/// that makes the feature worth having: a process may not take a page it
/// already wrote and turn it executable afterwards, which is exactly the
/// shape a JIT-spraying exploit needs. Denying only W+X would leave that
/// path open while looking like it was closed.
///
/// A mapping that is already executable may stay executable — otherwise
/// mprotect could never drop WRITE from a W+X region inherited from before
/// MDWE was set, and a process could not even make itself safer.
pub(crate) fn mdwe_denies(
    task: u64,
    old: narf_memory::RegionPerms,
    new: narf_memory::RegionPerms,
) -> bool {
    if task_mdwe(task) & PR_MDWE_REFUSE_EXEC_GAIN == 0 {
        return false;
    }
    if !new.contains(narf_memory::RegionPerms::EXEC) {
        return false;
    }
    if new.contains(narf_memory::RegionPerms::WRITE) {
        return true;
    }
    !old.contains(narf_memory::RegionPerms::EXEC)
}

/// The capability sets in `task`'s credential (`crate::cred`). They are the
/// thread's own: during glibc's setxid broadcast each thread keeps its sets
/// until it has run the syscall itself. Before anything set a credential they
/// are the full ones of [`Caps::boot`], which is what init starts with.
fn read_caps(task: u64) -> Caps {
    crate::cred::read(task, |cred| cred.caps)
}

fn write_caps(task: u64, caps: Caps) {
    crate::cred::commit(task, |cred| cred.caps = caps);
}

/// What `commit_creds` does to a task that gets more or other rights.
pub(crate) fn forget_trust(task: u64) {
    crate::proc_task::set_dumpable(task, false);
    modify_prctl(task, |s| s.pdeathsig = 0);
}

/// `kernel/capability.c::capable(cap)` — does the CURRENT task hold `cap`
/// in its effective set?
///
/// This is `ns_capable(&init_user_ns, cap)`: authority over the HOST. A
/// resource that lives in a namespace must ask [`task_ns_capable`] against
/// that namespace's owning user namespace instead, or an unprivileged
/// container owner is refused inside its own namespace.
pub(crate) fn capable(cap: u32) -> bool {
    task_capable(current_task_id(), cap)
}

/// `ns_capable(ipc_ns->user_ns, cap)` — the authority every System V IPC
/// privilege check asks for (`ipcperms`' CAP_IPC_OWNER,
/// `ipcctl_obtain_check`'s CAP_SYS_ADMIN, `shmctl_do_lock`'s CAP_IPC_LOCK).
///
/// Scoped to the IPC namespace's owning user namespace, as Linux scopes it:
/// the owner of a container's IPC namespace administers the objects in it
/// without holding anything on the host.
///
/// LINUX-GAP: a build without the `container` feature has no IPC namespace
/// to scope against, so the check is host-scoped `capable()` — strictly
/// narrower, and the same answer in the single-namespace case that build
/// has.
pub(crate) fn ipc_ns_capable(cap: u32) -> bool {
    #[cfg(feature = "container")]
    {
        let task = current_task_id();
        let ipc_ns = crate::namespaces::current_ipc_namespace(task);
        task_ns_capable(task, &ipc_ns.owner_user_ns(), cap)
    }
    #[cfg(not(feature = "container"))]
    {
        capable(cap)
    }
}

/// `security/commoncap.c::cap_capable` — does `task` hold `cap` with respect
/// to the user namespace `target`?
///
/// ```text
/// struct user_namespace *ns = targ_ns;
/// for (;;) {
///         if (likely(ns == cred->user_ns))
///                 return cap_raised(cred->cap_effective, cap) ? 0 : -EPERM;
///         if (ns->level <= cred->user_ns->level)
///                 return -EPERM;
///         if ((ns->parent == cred->user_ns) && uid_eq(ns->owner, cred->euid))
///                 return 0;
///         ns = ns->parent;
/// }
/// ```
///
/// Two rules, and both matter. Reaching the caller's OWN namespace decides on
/// the effective set, exactly as [`task_capable`] does — so a host-privileged
/// task is unaffected by any of this. Otherwise, a namespace strictly BENEATH
/// the caller's whose owner uid is the caller's euid grants every capability
/// inside it: that is what makes `unshare -Ur --uts hostname foo` work for a
/// user with no host privilege at all.
///
/// The depth comparison is not redundant with the walk. Without it a
/// namespace on an unrelated branch that happens to share an owner uid would
/// grant authority there too — privilege leaking sideways between sibling
/// containers owned by the same user, which is precisely what a user
/// namespace is supposed to prevent.
///
/// Walking upward terminates at the initial namespace, so an unprivileged
/// task can never acquire authority over the host by nesting.
#[cfg(feature = "container")]
pub(crate) fn task_ns_capable(
    task: u64,
    target: &crate::namespaces::UserNamespace,
    cap: u32,
) -> bool {
    let cred_ns = crate::namespaces::current_user_ns(task);
    cred_ns_capable(
        &cred_ns,
        read_uidgid(task).euid,
        read_caps(task).effective,
        target,
        cap,
    )
}

/// Linux cap_capable_helper, also used with an open file's credential snapshot.
#[cfg(feature = "container")]
fn cred_ns_capable(
    cred_ns: &crate::namespaces::UserNamespace,
    cred_euid: u32,
    effective: u64,
    target: &crate::namespaces::UserNamespace,
    cap: u32,
) -> bool {
    if u64::from(cap) > CAP_LAST_CAP {
        return false;
    }
    let mut cursor = Some(target);
    while let Some(ns) = cursor {
        if ns.id() == cred_ns.id() {
            return effective & (1u64 << cap) != 0;
        }
        if ns.level() <= cred_ns.level() {
            return false;
        }
        // Ownership confers authority only from the direct parent. A deeper
        // namespace on a sibling branch must not pass merely by sharing a UID.
        if ns.parent().is_some_and(|p| p.id() == cred_ns.id()) && ns.owner_uid() == cred_euid {
            return true;
        }
        cursor = ns.parent().map(|parent| &**parent);
    }
    false
}

/// [`task_ns_capable`] for the current task.
#[cfg(feature = "container")]
#[allow(dead_code)]
pub(crate) fn ns_capable(target: &crate::namespaces::UserNamespace, cap: u32) -> bool {
    task_ns_capable(current_task_id(), target, cap)
}

/// CAP_SYS_ADMIN with respect to `task`'s UTS namespace — the check
/// `sethostname`/`setdomainname` actually require
/// (`ns_capable(current->nsproxy->uts_ns->user_ns, CAP_SYS_ADMIN)`).
///
/// Without the `container` feature there are no namespaces, so every resource
/// is the host's and the question collapses to plain `capable()`.
/// Read the calling task's hostname the way `gethostname(2)` and `uname(2)`
/// resolve it: the task's UTS namespace when it has one, else the global
/// slot. Also backs `/proc/sys/kernel/hostname`, so the file and the
/// syscalls cannot disagree -- they used to, because procfs kept a third
/// copy of its own in `narf-filesystem`.
pub fn uts_hostname_for_current() -> alloc::string::String {
    let task = current_task_id();
    #[cfg(feature = "container")]
    if let Some(ns) = crate::namespaces::uts_ns_of(task) {
        return ns.hostname();
    }
    let _ = task;
    HOSTNAME.lock().clone()
}

/// Write the calling task's hostname, resolving the target exactly as
/// `sethostname(2)` does.
///
/// Linux's `/proc/sys/kernel/hostname` carries no capability check of its
/// own: the file is root-owned 0644, so an unprivileged `open(O_WRONLY)`
/// fails with EACCES before any handler runs. NARF's procfs stores a `perms`
/// word on each sysctl entry and never consults it, so that gate does not
/// exist here -- which is why the check `sethostname` performs is repeated
/// on this path. Without it, routing the write to the real UTS namespace
/// would let an unprivileged task rename the host.
pub fn uts_set_hostname_for_current(name: &str) -> Result<(), ()> {
    let task = current_task_id();
    if !uts_admin(task) {
        return Err(());
    }
    if name.len() > HOSTNAME_MAX {
        return Err(());
    }
    #[cfg(feature = "container")]
    if let Some(ns) = crate::namespaces::uts_ns_of(task) {
        ns.set_hostname(name);
        return Ok(());
    }
    let mut g = HOSTNAME.lock();
    g.clear();
    g.push_str(name);
    Ok(())
}

/// As [`uts_hostname_for_current`], for the NIS domain name.
pub fn uts_domainname_for_current() -> alloc::string::String {
    // `DOMAINNAME` only exists in the non-container build: with the feature
    // on, setdomainname(2) and uname(2) both resolve through
    // `current_uts_ns`, so this mirrors them rather than falling back to a
    // static that is not compiled.
    #[cfg(feature = "container")]
    {
        crate::namespaces::current_uts_ns(current_task_id()).domainname()
    }
    #[cfg(not(feature = "container"))]
    {
        DOMAINNAME.lock().clone()
    }
}

/// As [`uts_set_hostname_for_current`], for the NIS domain name.
pub fn uts_set_domainname_for_current(name: &str) -> Result<(), ()> {
    let task = current_task_id();
    if !uts_admin(task) {
        return Err(());
    }
    if name.len() > HOSTNAME_MAX {
        return Err(());
    }
    #[cfg(feature = "container")]
    {
        crate::namespaces::current_uts_ns(task).set_domainname(name);
    }
    #[cfg(not(feature = "container"))]
    {
        let mut g = DOMAINNAME.lock();
        g.clear();
        g.push_str(name);
    }
    Ok(())
}

pub(crate) fn uts_admin(task: u64) -> bool {
    #[cfg(feature = "container")]
    {
        task_ns_capable(
            task,
            &crate::namespaces::current_uts_ns(task).owner_user_ns(),
            CAP_SYS_ADMIN,
        )
    }
    #[cfg(not(feature = "container"))]
    {
        task_capable(task, CAP_SYS_ADMIN)
    }
}

/// What `setns(2)`'s per-flavour `install` hook decided.
#[cfg(feature = "container")]
pub(crate) enum SetnsVerdict {
    Ok,
    Einval,
    Eperm,
    Eusers,
}

/// The `install` preconditions for joining `held` — `kernel/nsproxy.c`'s
/// `validate_ns` dispatching to `utsns_install`, `ipcns_install`,
/// `netns_install`, `pidns_install`, `mntns_install`, `timens_install` or
/// `userns_install`.
///
/// Every flavour but user asks the SAME pair:
///
///     if (!ns_capable(ns->user_ns, CAP_SYS_ADMIN) ||
///         !ns_capable(nsset->cred->user_ns, CAP_SYS_ADMIN))
///             return -EPERM;
///
/// Both halves matter. The first is authority over the namespace being
/// JOINED — without it any task could walk into a container by opening its
/// /proc/<pid>/ns file. The second is authority in the caller's own
/// namespace, which is what stops a task that has dropped into an
/// unprivileged user namespace from using a namespace fd it still holds as a
/// way back out.
///
/// Three flavours differ, and all differences are load-bearing:
///
/// - time asks first that nobody else runs in the caller's memory, or
///   -EUSERS: the vDSO reads the namespace's offsets from there, so the others
///   would have their clocks jump.
/// - mount adds `!ns_capable(user_ns, CAP_SYS_CHROOT)`. Joining a mount
///   namespace relocates the caller's root, so it demands the capability that
///   governs exactly that, not just CAP_SYS_ADMIN.
/// - user has no caller-namespace check at all, and instead rejects
///   re-entering the namespace it is already in:
///
///       /* Don't allow gaining capabilities by reentering
///        * the same user namespace.
///        */
///       if (user_ns == current_user_ns())
///               return -EINVAL;
///
///   That EINVAL is a security rule, not a tidiness one. `userns_install`
///   ends in `set_cred_user_ns`, which grants a FULL capability set; without
///   this check a task that had dropped its capabilities could re-enter its
///   own namespace to get them all back.
#[cfg(feature = "container")]
pub(crate) fn setns_install_check(caller: u64, held: &crate::namespaces::HeldNs) -> SetnsVerdict {
    use crate::namespaces::HeldNs;
    // `timens_install`: `if (!current_is_single_threaded()) return -EUSERS;`
    if matches!(held, HeldNs::Time(_)) && !crate::time_ns::single_threaded(caller) {
        return SetnsVerdict::Eusers;
    }
    // `ns_capable(nsset->cred->user_ns, CAP_SYS_ADMIN)` — the caller's own.
    let own_admin = task_capable_in_own_ns(caller, CAP_SYS_ADMIN);
    // Authority over the namespace being joined. The `*Global` variants are
    // the initial namespaces, owned by the initial user namespace, so the
    // question there is the host one.
    let target_admin = match held {
        HeldNs::Uts(ns) => task_ns_capable(caller, &ns.owner_user_ns(), CAP_SYS_ADMIN),
        HeldNs::Net(ns) => task_ns_capable(caller, &ns.owner_user_ns(), CAP_SYS_ADMIN),
        HeldNs::Ipc(ns) => task_ns_capable(caller, &ns.owner_user_ns(), CAP_SYS_ADMIN),
        HeldNs::Pid(ns) => task_ns_capable(caller, &ns.owner_user_ns(), CAP_SYS_ADMIN),
        HeldNs::Mnt(ns) => match ns.owner().and_then(|owner| {
            owner
                .as_any()
                .downcast_ref::<crate::namespaces::UserNamespace>()
        }) {
            Some(user_ns) => task_ns_capable(caller, user_ns, CAP_SYS_ADMIN),
            None => task_capable(caller, CAP_SYS_ADMIN),
        },
        HeldNs::User(ns) => task_ns_capable(caller, ns, CAP_SYS_ADMIN),
        HeldNs::Time(ns) => task_ns_capable(caller, &ns.owner_user_ns(), CAP_SYS_ADMIN),
        #[cfg(feature = "cgroup")]
        HeldNs::Cgroup(ns) => match ns.owner().and_then(|owner| {
            owner
                .as_any()
                .downcast_ref::<crate::namespaces::UserNamespace>()
        }) {
            Some(user_ns) => task_ns_capable(caller, user_ns, CAP_SYS_ADMIN),
            None => task_capable(caller, CAP_SYS_ADMIN),
        },
    };

    if let HeldNs::User(ns) = held {
        // `if (user_ns == current_user_ns()) return -EINVAL;`
        if ns.id() == crate::namespaces::current_user_ns(caller).id() {
            return SetnsVerdict::Einval;
        }
        // `if (!thread_group_empty(current)) return -EINVAL;` — a thread
        // group must share one user namespace.
        if !thread_group_empty(caller) {
            return SetnsVerdict::Einval;
        }
        // No caller-namespace check for this flavour.
        return if target_admin {
            SetnsVerdict::Ok
        } else {
            SetnsVerdict::Eperm
        };
    }

    let extra = match held {
        // `!ns_capable(user_ns, CAP_SYS_CHROOT)` — mount only.
        HeldNs::Mnt(_) => task_capable_in_own_ns(caller, CAP_SYS_CHROOT),
        _ => true,
    };
    if target_admin && own_admin && extra {
        // `pidns_install` performs this after both capability checks: a task
        // may select only its active PID namespace or a descendant for future
        // children. Joining a parent/sibling would let descendants escape.
        let pid_relation_ok = match held {
            // `None` is "the initial namespace" to
            // `may_setns_for_children`, which is how it spells the root of
            // the pid hierarchy — so the initial object maps to `None`.
            HeldNs::Pid(ns) if ns.id() == crate::namespaces::init_ns_id::PID => {
                crate::pid_ns::may_setns_for_children(caller, None)
            }
            HeldNs::Pid(ns) => crate::pid_ns::may_setns_for_children(caller, Some(ns)),
            _ => true,
        };
        if !pid_relation_ok {
            return SetnsVerdict::Einval;
        }
        SetnsVerdict::Ok
    } else {
        SetnsVerdict::Eperm
    }
}

/// `ns_capable(__task_cred(p)->user_ns, cap)` — authority over ANOTHER task,
/// measured in THAT task's user namespace.
///
/// `kernel/sys.c::set_one_prio_perm` and `sched_setaffinity` both use this
/// shape, and the comment above the former says so outright: "or has
/// CAP_SYS_NICE to p's user_ns". Asking the host question instead would let
/// a host-privileged task renice a process inside a container it has no
/// authority over, and refuse a container's own root over its own processes.
pub(crate) fn capable_over_task(target: u64, cap: u32) -> bool {
    task_capable_over(current_task_id(), target, cap)
}

/// [`capable_over_task`] for another task than the caller.
pub(crate) fn task_capable_over(task: u64, target: u64, cap: u32) -> bool {
    #[cfg(feature = "container")]
    {
        task_ns_capable(task, &crate::namespaces::current_user_ns(target), cap)
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = target;
        task_capable(task, cap)
    }
}

/// CAP_SYS_ADMIN with respect to `task`'s MOUNT namespace — the check
/// `mount(2)` requires (`fs/namespace.c::may_mount`):
///
///     return ns_capable(current->nsproxy->mnt_ns->user_ns, CAP_SYS_ADMIN);
///
/// A task that unshared a user namespace and then a mount namespace owns the
/// result and may mount inside it. A task in a user namespace still using the
/// HOST mount namespace may not — its owner is the initial user namespace,
/// which the walk refuses to reach.
pub(crate) fn mount_admin(task: u64) -> bool {
    #[cfg(feature = "container")]
    {
        let ns = current_mount_namespace();
        let owned = ns.as_ref().and_then(|ns| ns.owner()).and_then(|owner| {
            owner
                .as_any()
                .downcast_ref::<crate::namespaces::UserNamespace>()
        });
        match owned {
            Some(user_ns) => task_ns_capable(task, user_ns, CAP_SYS_ADMIN),
            // No recorded owner is the initial user namespace, which is
            // exactly the host question.
            None => task_capable(task, CAP_SYS_ADMIN),
        }
    }
    #[cfg(not(feature = "container"))]
    {
        task_capable(task, CAP_SYS_ADMIN)
    }
}

/// `capable()` for an explicit task — authority over the HOST.
///
/// `capable(cap)` is `ns_capable(&init_user_ns, cap)`, and `cap_capable`
/// walking to the initial namespace answers:
///
///     if (ns == &init_user_ns)
///             return -EPERM;
///
/// So a task in ANY non-initial user namespace has no host authority,
/// whatever its effective set says. That is what makes the full capability
/// set `unshare(CLONE_NEWUSER)` grants safe to hold: the caps are real, but
/// they buy nothing outside the namespace they are bound to. Testing the
/// effective set alone here would turn that grant into a host privilege
/// escalation available to any unprivileged process.
pub(crate) fn task_capable(task: u64, cap: u32) -> bool {
    #[cfg(feature = "container")]
    {
        if !crate::namespaces::current_user_ns(task).is_initial() {
            return false;
        }
    }
    cap_effective(task, cap)
}

/// The raw `cap_raised(cred->cap_effective, cap)` test, with no namespace
/// scoping. Only the two functions that have ALREADY established which
/// namespace the question is about may use it.
fn cap_effective(task: u64, cap: u32) -> bool {
    if u64::from(cap) > CAP_LAST_CAP {
        return false;
    }
    read_caps(task).effective & (1u64 << cap) != 0
}

/// `ns_capable(current_user_ns(), cap)` for an explicit task — authority over
/// resources the task's OWN user namespace governs (its credentials, its
/// root directory, the namespaces it unshares).
///
/// The walk matches at its first arm, so this is the effective set — but it
/// is the effective set for a reason that survives `capable()` becoming
/// host-scoped, which the bare test would not.
pub(crate) fn task_capable_in_own_ns(task: u64, cap: u32) -> bool {
    #[cfg(feature = "container")]
    {
        task_ns_capable(task, &crate::namespaces::current_user_ns(task), cap)
    }
    #[cfg(not(feature = "container"))]
    {
        cap_effective(task, cap)
    }
}

/// [`task_capable_in_own_ns`] for the current task.
pub(crate) fn capable_in_own_ns(cap: u32) -> bool {
    task_capable_in_own_ns(current_task_id(), cap)
}

// ── securebits (`include/uapi/linux/securebits.h`) ───────────────
//
// One `u64` per task, exactly as Linux keeps one `securebits` word in
// `struct cred`. NARF previously kept `keep_caps` as a SEPARATE bool
// beside it, which split a single Linux field in two: `PR_SET_KEEPCAPS`
// is literally `securebits |= issecure_mask(SECURE_KEEP_CAPS)`
// (`security/commoncap.c:1394`) and `PR_GET_KEEPCAPS` is
// `issecure(SECURE_KEEP_CAPS)` (`:1382`), so the two stores could disagree
// about the same bit and `PR_SET_SECUREBITS` could not reach the one the
// setuid path actually read.

/// `CAP_SETPCAP` — "modify the capability sets". The gate on
/// `PR_SET_SECUREBITS`, because changing a securebit changes how every
/// later capability decision is made, on `PR_CAPBSET_DROP`, and on raising
/// the inheritable set past the permitted one.
pub(crate) const CAP_SETPCAP: u32 = 8;

pub(crate) const SECURE_NOROOT: u32 = 0;
pub(crate) const SECURE_NO_SETUID_FIXUP: u32 = 2;
pub(crate) const SECURE_KEEP_CAPS: u32 = 4;
/// Each settable bit has its LOCK one position higher; setting the lock
/// makes the bit immutable, which is what makes a securebit one-way.
pub(crate) const SECURE_KEEP_CAPS_LOCKED: u32 = 5;
pub(crate) const SECURE_NO_CAP_AMBIENT_RAISE: u32 = 6;
/// Two bits that a script interpreter reads about itself
/// (`Documentation/userspace-api/check_exec.rst`). The kernel stores them and
/// enforces nothing.
const SECURE_EXEC_RESTRICT_FILE: u32 = 8;
const SECURE_EXEC_DENY_INTERACTIVE: u32 = 10;

const fn issecure_mask(bit: u32) -> u64 {
    1u64 << bit
}

/// `SECURE_ALL_UNPRIVILEGED`: the bits that need no CAP_SETPCAP.
const SECURE_ALL_UNPRIVILEGED: u64 =
    issecure_mask(SECURE_EXEC_RESTRICT_FILE) | issecure_mask(SECURE_EXEC_DENY_INTERACTIVE);
/// `SECURE_ALL_BITS` — the settable bits. Each has a LOCK one
/// position higher, hence `<< 1`.
const SECURE_ALL_BITS: u64 = issecure_mask(SECURE_NOROOT)
    | issecure_mask(SECURE_NO_SETUID_FIXUP)
    | issecure_mask(SECURE_KEEP_CAPS)
    | issecure_mask(SECURE_NO_CAP_AMBIENT_RAISE)
    | SECURE_ALL_UNPRIVILEGED;
/// `SECURE_ALL_LOCKS`.
const SECURE_ALL_LOCKS: u64 = SECURE_ALL_BITS << 1;

/// `issecure(bit)` for an explicit task.
pub(crate) fn issecure(task: u64, bit: u32) -> bool {
    read_prctl(task).securebits & issecure_mask(bit) != 0
}

pub(crate) fn task_securebits(task: u64) -> u64 {
    read_prctl(task).securebits
}

pub(crate) fn set_task_securebits(task: u64, bits: u64) {
    modify_prctl(task, |s| s.securebits = bits);
}

/// `cap_task_prctl`'s PR_SET_SECUREBITS guard (`security/commoncap.c:1336`).
///
/// ```text
/// if ((((old->securebits & SECURE_ALL_LOCKS) >> 1)
///      & (old->securebits ^ arg2))                        /*[1]*/
///     || ((old->securebits & SECURE_ALL_LOCKS & ~arg2))   /*[2]*/
///     || (arg2 & ~(SECURE_ALL_LOCKS | SECURE_ALL_BITS)))  /*[3]*/
///         return -EPERM;
/// if (securebits_need_setpcap(old->securebits, arg2) &&
///     !ns_capable(current_user_ns(), CAP_SETPCAP))        /*[4]*/
///         return -EPERM;
/// ```
///
/// All four are -EPERM, including [3], the "bit this kernel does not know"
/// arm — libcap reads EINVAL as "too old to have securebits at all", so the
/// distinction is load-bearing.
///
/// [1] refuses CHANGING a bit whose lock is set; [2] refuses CLEARING a
/// lock. Together they are what makes a securebit one-way, which is the
/// entire security property: a sandbox that locks NOROOT must not be able
/// to be talked out of it later.
pub(crate) fn securebits_change_permitted(task: u64, want: u64) -> bool {
    let old = task_securebits(task);
    if ((old & SECURE_ALL_LOCKS) >> 1) & (old ^ want) != 0 {
        return false;
    }
    if old & SECURE_ALL_LOCKS & !want != 0 {
        return false;
    }
    if want & !(SECURE_ALL_LOCKS | SECURE_ALL_BITS) != 0 {
        return false;
    }
    // `securebits_need_setpcap`: a change of the unprivileged bits and their
    // locks alone needs nothing. No change at all does, "for legacy reasons".
    let changed = old ^ want;
    let unprivileged = SECURE_ALL_UNPRIVILEGED | (SECURE_ALL_UNPRIVILEGED << 1);
    if changed != 0 && changed & !unprivileged == 0 {
        return true;
    }
    // `ns_capable(current_user_ns(), CAP_SETPCAP)`: securebits belong to the
    // caller's credential, so its own user namespace governs them.
    task_capable_in_own_ns(task, CAP_SETPCAP)
}

/// The bounding set of `task` (`cred->cap_bset`).
pub(crate) fn task_bounding(task: u64) -> u64 {
    read_caps(task).bounding
}

/// `security/commoncap.c::cap_prctl_drop`:
///
/// ```text
/// if (!ns_capable(current_user_ns(), CAP_SETPCAP))
///         return -EPERM;
/// if (!cap_valid(cap))
///         return -EINVAL;
/// cap_lower(new->cap_bset, cap);
/// ```
///
/// The privilege check comes first. Only the bounding set changes: the
/// capability stays in the sets that already hold it, and the next execve
/// (`cap_bprm_creds_from_file`) or a raise of the inheritable set
/// ([`cap_capset`]) can no longer grant it. There is no way to put it back.
pub(crate) fn cap_prctl_drop(task: u64, cap: u64) -> Result<(), i64> {
    if !task_capable_in_own_ns(task, CAP_SETPCAP) {
        return Err(EPERM);
    }
    if cap > CAP_LAST_CAP {
        return Err(EINVAL);
    }
    let caps = read_caps(task);
    write_caps(
        task,
        Caps {
            bounding: caps.bounding & !(1u64 << cap),
            ..caps
        },
    );
    Ok(())
}

/// Seed the inheritable set — the precondition `PR_CAP_AMBIENT_RAISE`
/// checks, which the boot credential leaves empty.
#[doc(hidden)]
pub fn __test_set_inheritable(task: u64, bits: u64) {
    let caps = read_caps(task);
    write_caps(
        task,
        Caps {
            inheritable: bits,
            ..caps
        },
    );
}

/// Ambient set of an explicit task, for a case to observe.
#[doc(hidden)]
pub fn __test_ambient(task: u64) -> u64 {
    read_caps(task).ambient
}

/// Ambient set of an explicit task — `cred->cap_ambient`.
pub(crate) fn task_ambient(task: u64) -> u64 {
    read_caps(task).ambient
}

/// `PR_CAP_AMBIENT_RAISE` (`security/commoncap.c:1421`).
///
/// ```text
/// if (arg2 == PR_CAP_AMBIENT_RAISE &&
///     (!cap_raised(current_cred()->cap_permitted, arg3) ||
///      !cap_raised(current_cred()->cap_inheritable, arg3) ||
///      issecure(SECURE_NO_CAP_AMBIENT_RAISE)))
///         return -EPERM;
/// ```
///
/// Both set memberships are required. Ambient is the set that SURVIVES an
/// exec into permitted and effective, so raising one you do not already
/// hold permitted-and-inheritable would manufacture privilege out of the
/// exec rather than carry it across — which is the invariant
/// `cap_ambient_invariant_ok` exists to assert.
pub(crate) fn ambient_raise(task: u64, cap: u32) -> bool {
    if u64::from(cap) > CAP_LAST_CAP {
        return false;
    }
    let bit = 1u64 << cap;
    let caps = read_caps(task);
    if caps.permitted & bit == 0
        || caps.inheritable & bit == 0
        || issecure(task, SECURE_NO_CAP_AMBIENT_RAISE)
    {
        return false;
    }
    write_caps(
        task,
        Caps {
            ambient: caps.ambient | bit,
            ..caps
        },
    );
    true
}

/// `cap_lower(new->cap_ambient, arg3)`. Unconditional: dropping a
/// capability never needs permission.
pub(crate) fn ambient_lower(task: u64, cap: u32) {
    if u64::from(cap) > CAP_LAST_CAP {
        return;
    }
    let caps = read_caps(task);
    write_caps(
        task,
        Caps {
            ambient: caps.ambient & !(1u64 << cap),
            ..caps
        },
    );
}

/// `cap_clear(new->cap_ambient)`.
pub(crate) fn ambient_clear_all(task: u64) {
    let caps = read_caps(task);
    write_caps(task, Caps { ambient: 0, ..caps });
}

/// `security/commoncap.c::cap_emulate_setxuid` — make the capability sets
/// follow a uid change.
///
/// ```text
/// if ((old->uid == 0 || old->euid == 0 || old->suid == 0) &&
///     (new->uid != 0 && new->euid != 0 && new->suid != 0)) {
///         if (!issecure(SECURE_KEEP_CAPS)) {
///                 cap_clear(new->cap_permitted);
///                 cap_clear(new->cap_effective);
///         }
///         cap_clear(new->cap_ambient);
/// }
/// if (old->euid == 0 && new->euid != 0)  cap_clear(new->cap_effective);
/// if (old->euid != 0 && new->euid == 0)  new->cap_effective = new->cap_permitted;
/// ```
///
/// This is what makes "drop to an unprivileged uid" actually drop
/// privilege, and it became load-bearing the moment DAC stopped testing
/// `uid == 0` and started testing CAP_DAC_OVERRIDE. Without it a service
/// that called `setuid(1000)` would keep every capability it held and so
/// keep bypassing DAC — the old code got the right ANSWER here for the
/// wrong reason, because uid was the only thing it looked at.
///
/// Note the last clause is a RAISE: returning the effective euid to 0
/// restores effective from permitted, which is how a set-uid-root helper
/// regains its powers after temporarily dropping them.
///
/// `SECURE_KEEP_CAPS` is honored through the securebit that
/// `PR_SET_KEEPCAPS` maintains: a task that asked to keep its capabilities
/// across a uid change retains its permitted/effective sets, exactly as
/// `!issecure(SECURE_KEEP_CAPS)` gates the clear in Linux. Ambient is
/// cleared regardless, matching `cap_clear(new->cap_ambient)` which sits
/// OUTSIDE the securebit test.
///
/// This is the privilege-drop dance a launcher like `dbus-broker-launch`
/// runs — `PR_SET_KEEPCAPS(1); capset; setresuid(nonroot);
/// PR_SET_KEEPCAPS(0); capset` — to hand the broker a single retained
/// capability (CAP_AUDIT_WRITE under `--audit`). Without the gate the
/// second `capset` saw an emptied permitted set and returned EPERM, so the
/// broker child aborted, the system bus never came up, and logind
/// fail-looped — no graphical session.
///
/// `SECURE_NO_SETUID_FIXUP` suppresses this fixup ENTIRELY, and is checked
/// first: a task that set it manages its own capability sets across uid
/// changes, and applying half the rules would leave it with neither its
/// own policy nor the kernel's.
fn cap_emulate_setxuid(task: u64, caps: &mut Caps, old: UidGid, new: UidGid) {
    let root_uid = uid_from_user(task, 0).unwrap_or(u32::MAX);
    // `cap_task_fix_setuid`: `if (!issecure(SECURE_NO_SETUID_FIXUP))
    // cap_emulate_setxuid(new, old);` — the whole juggle is suppressed, not
    // parts of it. A process that set the bit is saying "I manage my own
    // capability sets across uid changes", and applying half the rules
    // would leave it with neither its own policy nor the kernel's.
    if issecure(task, SECURE_NO_SETUID_FIXUP) {
        return;
    }
    let was_root = old.uid == root_uid || old.euid == root_uid || old.suid == root_uid;
    let is_root = new.uid == root_uid || new.euid == root_uid || new.suid == root_uid;
    if was_root && !is_root {
        // `if (!issecure(SECURE_KEEP_CAPS))`. Reads the SECUREBIT, which is
        // the same storage `PR_SET_KEEPCAPS` writes — they are one field in
        // Linux and one field here.
        if !issecure(task, SECURE_KEEP_CAPS) {
            caps.permitted = 0;
            caps.effective = 0;
        }
        caps.ambient = 0;
    }
    if old.euid == root_uid && new.euid != root_uid {
        caps.effective = 0;
    }
    if old.euid != root_uid && new.euid == root_uid {
        caps.effective = caps.permitted;
    }
}

/// Change the uids of `task`, and with them the capability sets that follow
/// (`security_task_fix_setuid`): one new credential, so no other task ever
/// sees the new ids with the old capabilities.
fn change_uids(task: u64, change: impl FnOnce(&mut UidGid)) {
    crate::cred::commit(task, |cred| {
        let old = cred.ids;
        change(&mut cred.ids);
        cap_emulate_setxuid(task, &mut cred.caps, old, cred.ids);
    });
}

/// Test hook — is `cap` in `task`'s EFFECTIVE set?
///
/// The fs-capability fixup is only observable through the effective set, and
/// no syscall reports it directly (`capget` reports the whole word, but the
/// point here is one bit moving with fsuid).
#[doc(hidden)]
pub fn __test_cap_effective(task: u64, cap: u32) -> bool {
    cap_effective(task, cap)
}

/// Test hook — `task`'s whole PERMITTED set, the word an exec must rebuild.
#[doc(hidden)]
pub fn __test_caps_permitted(task: u64) -> u64 {
    read_caps(task).permitted
}

/// `CAP_FS_SET` (`include/linux/capability.h`) — the capabilities that
/// follow the FILESYSTEM uid rather than the effective one.
///
/// ```text
/// # define CAP_FS_MASK (BIT_ULL(CAP_CHOWN) | BIT_ULL(CAP_MKNOD)
///                     | BIT_ULL(CAP_DAC_OVERRIDE) | BIT_ULL(CAP_DAC_READ_SEARCH)
///                     | BIT_ULL(CAP_FOWNER) | BIT_ULL(CAP_FSETID)
///                     | BIT_ULL(CAP_MAC_OVERRIDE))
/// # define CAP_FS_SET  ((kernel_cap_t) { CAP_FS_MASK | BIT_ULL(CAP_LINUX_IMMUTABLE) })
/// ```
/// `CAP_CHOWN` (0) and `CAP_MAC_OVERRIDE` (32) — named here because
/// `CAP_FS_SET` is the only thing in NARF that needs them.
const CAP_CHOWN: u32 = 0;
const CAP_MAC_OVERRIDE: u32 = 32;

const CAP_FS_SET: u64 = (1 << CAP_CHOWN)
    | (1 << CAP_MKNOD)
    | (1 << CAP_DAC_OVERRIDE)
    | (1 << CAP_DAC_READ_SEARCH)
    | (1 << CAP_FOWNER)
    | (1 << CAP_FSETID)
    | (1 << CAP_MAC_OVERRIDE)
    | (1 << CAP_LINUX_IMMUTABLE);

/// `security/commoncap.c::cap_task_fix_setuid`, the `LSM_SETID_FS` arm —
/// the capability fixup that follows a `setfsuid` across root.
///
/// ```text
/// if (uid_eq(old->fsuid, root_uid) && !uid_eq(new->fsuid, root_uid))
///         new->cap_effective = cap_drop_fs_set(new->cap_effective);
/// if (!uid_eq(old->fsuid, root_uid) && uid_eq(new->fsuid, root_uid))
///         new->cap_effective = cap_raise_fs_set(new->cap_effective,
///                                               new->cap_permitted);
/// ```
///
/// Deliberately NOT the same transition [`cap_emulate_setxuid`] makes: that
/// one empties the whole set when a task leaves root for good, while this
/// moves only the FILE-related capabilities and is reversible, because
/// `setfsuid` is meant to be used in pairs.
///
/// Without it the drop is half a drop. The idiom this exists for is a file
/// server that holds CAP_SETUID and lowers fsuid to the requesting user for
/// one operation — but CAP_DAC_OVERRIDE is consulted by the same checks
/// fsuid is, so keeping it would let the server right through the very
/// permission bits it lowered fsuid to be bound by.
///
/// Raising back is `cap_intersect(permitted, CAP_FS_SET)`, so returning to
/// root restores only what the task was permitted to hold — a task that
/// never had CAP_DAC_OVERRIDE does not acquire it by round-tripping fsuid.
///
/// `SECURE_NO_SETUID_FIXUP` suppresses this, as it does `cap_emulate_setxuid`.
fn cap_emulate_setfsuid(task: u64, caps: &mut Caps, old_fsuid: u32, new_fsuid: u32) {
    if issecure(task, SECURE_NO_SETUID_FIXUP) {
        return;
    }
    let root_uid = uid_from_user(task, 0).unwrap_or(u32::MAX);
    if old_fsuid == root_uid && new_fsuid != root_uid {
        caps.effective &= !CAP_FS_SET;
    } else if old_fsuid != root_uid && new_fsuid == root_uid {
        caps.effective |= caps.permitted & CAP_FS_SET;
    }
}

/// The credential an `execve` installs: `struct linux_binprm`'s `cred`,
/// `secureexec`, and the `BINPRM_FLAGS_ENFORCE_NONDUMP` interp flag.
///
/// Computed BEFORE the new image is loaded and committed only AFTER it has
/// been, because that is where Linux draws the line: `bprm_creds_from_file`
/// fills `bprm->cred`, the ELF loader reads it for `AT_UID`/`AT_EUID`/
/// `AT_SECURE`, and `commit_creds` installs it past the point of no return.
/// Installing it up front (what NARF did) meant an `execve` that then failed
/// — a set-user-ID-root file that is not a valid ELF, say — returned
/// ENOEXEC to a caller that was now running as root.
#[derive(Clone, Copy)]
pub(crate) struct ExecCred {
    ids: UidGid,
    caps: Caps,
    /// `bprm->secureexec` — the `AT_SECURE` auxv word.
    secureexec: bool,
    /// `BINPRM_FLAGS_ENFORCE_NONDUMP`, set by `would_dump`.
    enforce_nondump: bool,
}

/// `fs/exec.c::bprm_fill_uid` — the set-user-ID / set-group-ID half of
/// `bprm_creds_from_file`, applied to the proposed credential `new`.
///
/// ```text
/// if (!mnt_may_suid(file->f_path.mnt)) return;
/// if (task_no_new_privs(current))      return;
/// mode = READ_ONCE(inode->i_mode);
/// if (!(mode & (S_ISUID|S_ISGID)))     return;
/// ...
/// err = inode_permission(idmap, inode, MAY_EXEC);
/// /* Did the exec bit vanish out from under us? Give up. */
/// if (err) return;
/// /* We ignore suid/sgid if there are no mappings for them in the ns */
/// if (!vfsuid_has_mapping(bprm->cred->user_ns, vfsuid) ||
///     !vfsgid_has_mapping(bprm->cred->user_ns, vfsgid)) return;
/// if (mode & S_ISUID) bprm->cred->euid = vfsuid_into_kuid(vfsuid);
/// if ((mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP))
///         bprm->cred->egid = vfsgid_into_kgid(vfsgid);
/// ```
///
/// `file` is the file the exec actually maps — for a `#!` script that is
/// the INTERPRETER (`bprm_creds_from_file` reads `bprm->file`, which
/// `exec_binprm` has swapped for the interpreter), so a script's own bits
/// confer nothing while a set-user-ID interpreter's do. `mount_path` is the
/// absolute path that file was resolved at, AFTER the caller's chroot has
/// been applied, because that is the path the mount table is keyed by.
///
/// It used to take the caller's path and resolve it again, WITHOUT the
/// chroot. On a chrooted distro root (NARF runs CachyOS's systemd chrooted
/// into `/mnt`) `/usr/bin/sudo` then named nothing, the lookup failed, and
/// every set-user-ID binary ran with the invoker's euid — sudo's "effective
/// uid is not 0".
///
/// S_ISGID without S_IXGRP is the mandatory-locking marker, not a privilege
/// request, which is why the group arm tests both bits.
fn bprm_fill_uid(
    task: u64,
    file: &dyn narf_filesystem::FileOps,
    mount_path: &str,
    new: &mut UidGid,
) {
    // `mnt_may_suid`. LINUX-GAP: its other two terms — the mount belongs to
    // the caller's mount namespace (`check_mnt`) and the superblock's user
    // namespace is one the caller is in (`current_in_userns(s_user_ns)`) —
    // are not tested: NARF resolves by path in the caller's own namespace,
    // and only tmpfs says which user namespace it was mounted from.
    if narf_filesystem::any_restricted_mounts()
        && current_mount_flags_at(mount_path) & narf_filesystem::mnt_flags::NOSUID != 0
    {
        return;
    }
    if read_prctl(task).no_new_privs {
        return;
    }
    let mode = file.stat().mode.perms;
    if mode & 0o6000 == 0 {
        return;
    }
    let (file_uid, file_gid) = file.owners();
    if node_permission(
        task,
        Some(file),
        mode,
        file_uid,
        file_gid,
        false,
        narf_filesystem::AccessRequest {
            read: false,
            write: false,
            exec: true,
        },
    )
    .is_err()
    {
        return;
    }
    if !inode_ids_mapped(task, file_uid, file_gid) {
        return;
    }
    if mode & 0o4000 != 0 {
        new.euid = file_uid;
    }
    if mode & 0o2010 == 0o2010 {
        new.egid = file_gid;
    }
}

/// `kernel/groups.c::in_group_p` against the CURRENT credential:
///
/// ```text
/// if (!gid_eq(grp, cred->fsgid))
///         retval = groups_search(cred->group_info, grp);
/// ```
fn cred_in_group_p(task: u64, cur: UidGid, gid: u32) -> bool {
    cur.fsgid == gid || in_supplementary_groups(task, gid)
}

/// `kernel/capability.c::ptracer_capable(current, new->user_ns)`: "an absent
/// tracer adds no restrictions"; a present one must hold CAP_SYS_PTRACE over
/// the exec'ing task's user namespace.
///
/// LINUX-GAP: Linux asks this of `tsk->ptracer_cred`, the tracer's
/// credential SNAPSHOTTED at attach time. NARF's ptrace registry records the
/// tracer's identity only, so the tracer's CURRENT capabilities are asked —
/// a tracer that dropped CAP_SYS_PTRACE after attaching is treated as
/// incapable (stricter), one that gained it after attaching as capable.
fn exec_ptracer_capable(task: u64) -> bool {
    let Some(tracer) = crate::ptrace::tracer_task_of(task) else {
        return true;
    };
    #[cfg(feature = "container")]
    {
        task_ns_capable(
            tracer,
            &crate::namespaces::current_user_ns(task),
            CAP_SYS_PTRACE,
        )
    }
    #[cfg(not(feature = "container"))]
    {
        cap_effective(tracer, CAP_SYS_PTRACE)
    }
}

/// `security/commoncap.c::cap_bprm_creds_from_file`, on EVERY exec, with
/// `handle_privileged_root` inlined. Returns `bprm->secureexec`.
///
/// `fcaps` is what [`get_file_caps`] made of the file's
/// `security.capability` (`None`: no file capabilities); line for line:
///
/// ```text
/// ret = get_file_caps(bprm, file, &effective, &has_fcap);
/// root_uid = make_kuid(new->user_ns, 0);
/// handle_privileged_root(bprm, has_fcap, &effective, root_uid);
/// id_changed = !uid_eq(new->euid, old->euid) || !in_group_p(new->egid);
/// if ((id_changed || __cap_gained(permitted, new, old)) &&
///     ((bprm->unsafe & ~LSM_UNSAFE_PTRACE) ||
///      !ptracer_capable(current, new->user_ns))) {
///         if (!ns_capable(new->user_ns, CAP_SETUID) ||
///             (bprm->unsafe & LSM_UNSAFE_NO_NEW_PRIVS)) {
///                 new->euid = new->uid;
///                 new->egid = new->gid;
///         }
///         new->cap_permitted = cap_intersect(new->cap_permitted,
///                                            old->cap_permitted);
/// }
/// new->suid = new->fsuid = new->euid;
/// new->sgid = new->fsgid = new->egid;
/// if (has_fcap || id_changed) cap_clear(new->cap_ambient);
/// new->cap_permitted = cap_combine(new->cap_permitted, new->cap_ambient);
/// if (effective) new->cap_effective = new->cap_permitted;
/// else           new->cap_effective = new->cap_ambient;
/// ...
/// if (id_changed || !uid_eq(new->euid, old->uid) ||
///     !gid_eq(new->egid, old->gid) ||
///     (!__is_real(root_uid, new) &&
///      (effective || __cap_grew(permitted, ambient, new))))
///         bprm->secureexec = 1;
/// ```
///
/// Points that are easy to get wrong and each matter:
///
///   * `handle_privileged_root` runs whether or not the file was
///     set-user-ID: a root task that narrowed its permitted set and then
///     execs an ordinary program gets the full set back (`pP' = bset | pI`),
///     which is Linux's "root is root across exec" rule. SECURE_NOROOT
///     switches it off.
///   * `id_changed` is computed BEFORE the downgrade and not recomputed, so
///     a downgraded exec still clears ambient and is still `secureexec`.
///   * the saved and filesystem ids are reset to the effective ones on every
///     exec, not only on a transition.
///
/// LINUX-GAP: `LSM_UNSAFE_SHARE` (another process shares this task's
/// `fs_struct` via CLONE_FS) is not detected — NARF keeps no count of
/// fs_struct sharers — so that arm of the downgrade never fires.
fn cap_bprm_creds_from_file(
    task: u64,
    old: UidGid,
    old_caps: Caps,
    new: &mut UidGid,
    caps: &mut Caps,
    fcaps: Option<crate::file_caps::FileCapsGrant>,
) -> bool {
    let root_uid = uid_from_user(task, 0).unwrap_or(u32::MAX);
    let has_fcap = fcaps.is_some_and(|f| f.has_fcap);
    let mut effective = fcaps.is_some_and(|f| f.effective);
    // `get_file_caps` opens with `cap_clear(bprm->cred->cap_permitted)`:
    // the new image's permitted set is rebuilt from scratch on every exec
    // (root's below, file capabilities, then ambient), never inherited.
    // Carrying the caller's set over leaked a non-root task's leftover
    // privilege into the new image AND tripped `__cap_grew(permitted,
    // ambient)` below, so the exec published AT_SECURE=1 and glibc's
    // `secure_getenv` hid the environment — `systemd --user` then exited
    // "Failed to determine $XDG_RUNTIME_DIR path" (ENXIO) at every login.
    // `bprm_caps_from_vfs_caps` then sets it from the file's capabilities.
    caps.permitted = fcaps.map_or(0, |f| f.permitted);
    // `handle_privileged_root`; `root_privileged()` is
    // `!issecure(SECURE_NOROOT)`. "If the legacy file capability is set,
    // then don't set privs for a setuid root binary run by a non-root
    // user" (`has_fcap && __is_suid(root_uid, new)`).
    let is_suid = new.uid != root_uid && new.euid == root_uid;
    if !(issecure(task, SECURE_NOROOT) || (has_fcap && is_suid)) {
        if new.euid == root_uid || new.uid == root_uid {
            caps.permitted = old_caps.bounding | old_caps.inheritable;
        }
        if new.euid == root_uid {
            effective = true;
        }
    }
    let gained = caps.permitted & !old_caps.permitted != 0;
    let id_changed = new.euid != old.euid || !cred_in_group_p(task, old, new.egid);
    if id_changed || gained {
        let nnp = read_prctl(task).no_new_privs;
        if nnp || !exec_ptracer_capable(task) {
            if !task_capable_in_own_ns(task, CAP_SETUID) || nnp {
                new.euid = new.uid;
                new.egid = new.gid;
            }
            caps.permitted &= old_caps.permitted;
        }
    }
    new.suid = new.euid;
    new.fsuid = new.euid;
    new.sgid = new.egid;
    new.fsgid = new.egid;
    if has_fcap || id_changed {
        caps.ambient = 0;
    }
    caps.permitted |= caps.ambient;
    caps.effective = if effective {
        caps.permitted
    } else {
        caps.ambient
    };
    id_changed
        || new.euid != old.uid
        || new.egid != old.gid
        || (new.uid != root_uid && (effective || caps.permitted & !caps.ambient != 0))
}

/// `fs/exec.c::would_dump` — "If the binary is not readable then enforce
/// mm->dumpable=0":
///
/// ```text
/// if (inode_permission(idmap, inode, MAY_READ) < 0)
///         bprm->interp_flags |= BINPRM_FLAGS_ENFORCE_NONDUMP;
/// ```
///
/// An execute-only binary (mode 0711) is one its invoker may run but not
/// read; a dumpable process would hand them its text through a core file
/// or `ptrace` anyway.
///
/// LINUX-GAP: Linux also runs this on the ELF interpreter
/// (`load_elf_binary`) and walks `mm->user_ns` up to a namespace privileged
/// over the inode; NARF's loader opens the interpreter itself and an
/// address space carries no user namespace, so only the main binary is
/// checked.
fn would_dump(task: u64, file: &dyn narf_filesystem::FileOps) -> bool {
    let (uid, gid) = file.owners();
    node_permission(
        task,
        Some(file),
        file.stat().mode.perms,
        uid,
        gid,
        false,
        narf_filesystem::AccessRequest {
            read: true,
            write: false,
            exec: false,
        },
    )
    .is_err()
}

/// `bprm_creds_from_file` + `would_dump`: the credential an exec of `file`
/// will install, without installing it. `file` is `None` for an image with
/// no file behind it (an anonymous memfd handed to `execveat`), which has
/// no set-id bits to honour but still gets the capability recomputation.
///
/// `Err` is the positive errno the exec fails with: `get_file_caps` refused
/// the file's `security.capability` (malformed, or a legacy binary the
/// bounding set cannot give every capability it forces).
pub(crate) fn exec_prepare_credentials(
    task: u64,
    file: Option<&dyn narf_filesystem::FileOps>,
    mount_path: &str,
) -> Result<ExecCred, i64> {
    let old = read_uidgid(task);
    let old_caps = read_caps(task);
    let mut ids = old;
    let mut caps = old_caps;
    let mut fcaps = None;
    if let Some(file) = file {
        bprm_fill_uid(task, file, mount_path, &mut ids);
        fcaps = get_file_caps(task, file, mount_path, &old_caps)?;
    }
    let secureexec = cap_bprm_creds_from_file(task, old, old_caps, &mut ids, &mut caps, fcaps);
    Ok(ExecCred {
        ids,
        caps,
        secureexec,
        enforce_nondump: file.is_some_and(|f| would_dump(task, f)),
    })
}

/// `security/commoncap.c::get_file_caps`: the file capabilities an exec of
/// `file` grants, `None` when it grants none.
///
/// ```text
/// if (!file_caps_enabled) return 0;
/// if (!mnt_may_suid(file->f_path.mnt)) return 0;
/// rc = get_vfs_caps_from_disk(file_mnt_idmap(file), file->f_path.dentry, &vcaps);
/// if (rc < 0) {
///         if (rc == -EINVAL) printk(KERN_NOTICE "Invalid argument reading file caps for %s\n", ..);
///         else if (rc == -ENODATA) rc = 0;
///         goto out;
/// }
/// rc = bprm_caps_from_vfs_caps(&vcaps, bprm, effective, has_fcap);
/// ```
///
/// `get_vfs_caps_from_disk` answers `-ENODATA` — no file capabilities,
/// not an error — when the xattr is absent or unsupported, and when the
/// root id it names owns none of the caller's user namespaces
/// ([`rootid_owns_currentns`]). The no_new_privs case is not decided here:
/// `cap_bprm_creds_from_file`'s downgrade intersects the grant with the
/// old permitted set.
///
/// The xattr of a file in an ID-mapped mount comes with the mount's root id
/// (`make_vfsuid`, narf-filesystem's `idmap`). LINUX-GAP: `make_kuid(fs_ns,
/// ..)` is the identity, as on-disk ids are the initial namespace's.
fn get_file_caps(
    task: u64,
    file: &dyn narf_filesystem::FileOps,
    mount_path: &str,
    old_caps: &Caps,
) -> Result<Option<crate::file_caps::FileCapsGrant>, i64> {
    if !crate::file_caps::enabled() {
        return Ok(None);
    }
    // `mnt_may_suid`, as `bprm_fill_uid` reads it.
    if narf_filesystem::any_restricted_mounts()
        && current_mount_flags_at(mount_path) & narf_filesystem::mnt_flags::NOSUID != 0
    {
        return Ok(None);
    }
    let Some(raw) = exec_file_caps_xattr(file, mount_path)? else {
        return Ok(None);
    };
    let vcaps = match crate::file_caps::decode(&raw, CAP_FULL_SET) {
        Ok(v) => v,
        Err(e) => {
            if e == EINVAL {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "Invalid argument reading file caps for {mount_path}"
                );
            }
            return Err(e);
        }
    };
    if !rootid_owns_currentns(task, vcaps.rootid.unwrap_or(0)) {
        return Ok(None);
    }
    crate::file_caps::grant(&vcaps, old_caps.bounding, old_caps.inheritable).map(Some)
}

/// `__vfs_getxattr(dentry, inode, XATTR_NAME_CAPS, ..)` for the file being
/// executed: its own xattr store, then the path-keyed side table that
/// `setxattr` falls back to for a node without one. `None` is
/// `-ENODATA` / `-EOPNOTSUPP` ("no data, that's ok").
///
/// The side table is consulted not only when the file has no xattr store
/// (`Unsupported`) but also when a real store answers `NotFound` /
/// `NoData`: the value may have been side-tabled while the path named a
/// node without a store — a lower layer of an overlay, say — and an
/// overlay copy-up then puts a store-backed upper file at the same path
/// whose store has never heard of it. Linux overlayfs honours the lower
/// `security.capability` and copy-up preserves it, so answering "no caps"
/// here silently stripped the grant on copy-up. Only a side-table miss
/// after that is `-ENODATA`.
fn exec_file_caps_xattr(
    file: &dyn narf_filesystem::FileOps,
    mount_path: &str,
) -> Result<Option<alloc::vec::Vec<u8>>, i64> {
    match poll_blocking(file.get_xattr(XATTR_NAME_CAPS)) {
        Some(Ok(value)) => return Ok(Some(value)),
        Some(Err(
            narf_filesystem::FsError::Unsupported
            | narf_filesystem::FsError::NotFound
            | narf_filesystem::FsError::NoData,
        ))
        | None => {}
        Some(Err(error)) => {
            return match xattr_errno(error) {
                Some(XE_NODATA | XE_OPNOTSUPP) | None => Ok(None),
                Some(errno) => Err(-errno),
            };
        }
    }
    Ok(xattr_side_get(mount_path, XATTR_NAME_CAPS))
}

/// `security/commoncap.c::rootid_owns_currentns`: the capability root id
/// maps to uid 0 in the caller's user namespace or one of its ancestors.
///
/// ```text
/// for (ns = current_user_ns();; ns = ns->parent) {
///         if (from_kuid(ns, kroot) == 0) return true;
///         if (ns == &init_user_ns) break;
/// }
/// return false;
/// ```
fn rootid_owns_currentns(task: u64, kroot: u32) -> bool {
    #[cfg(feature = "container")]
    {
        let mut ns = crate::namespaces::current_user_ns(task);
        loop {
            if ns.is_initial() {
                return kroot == 0;
            }
            if ns.translate_uid_from_host(kroot) == Some(0) {
                return true;
            }
            let Some(parent) = ns.parent().cloned() else {
                return kroot == 0;
            };
            ns = parent;
        }
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = task;
        kroot == 0
    }
}

/// The `AT_UID`/`AT_EUID`/`AT_GID`/`AT_EGID`/`AT_SECURE` words
/// `create_elf_tables` emits from the PROPOSED credential:
///
/// ```text
/// NEW_AUX_ENT(AT_UID, from_kuid_munged(cred->user_ns, cred->uid));
/// NEW_AUX_ENT(AT_EUID, from_kuid_munged(cred->user_ns, cred->euid));
/// NEW_AUX_ENT(AT_GID, from_kgid_munged(cred->user_ns, cred->gid));
/// NEW_AUX_ENT(AT_EGID, from_kgid_munged(cred->user_ns, cred->egid));
/// NEW_AUX_ENT(AT_SECURE, bprm->secureexec);
/// ```
///
/// These are what libc's secure mode keys on — glibc reads AT_SECURE, musl
/// compares AT_UID/AT_EUID/AT_GID/AT_EGID as well — so a constant set (the
/// loader's default, all zero) made every set-user-ID program honour
/// LD_PRELOAD and LD_LIBRARY_PATH from the user who ran it.
pub(crate) fn exec_auxv(task: u64, cred: &ExecCred) -> [crate::AuxEntry; 5] {
    [
        crate::AuxEntry::Uid(uid_to_user(task, cred.ids.uid)),
        crate::AuxEntry::Euid(uid_to_user(task, cred.ids.euid)),
        crate::AuxEntry::Gid(gid_to_user(task, cred.ids.gid)),
        crate::AuxEntry::Egid(gid_to_user(task, cred.ids.egid)),
        crate::AuxEntry::Secure(cred.secureexec),
    ]
}

/// `_STK_LIM` — the RLIMIT_STACK a secure exec is clamped to.
const STK_LIM: u64 = 8 * 1024 * 1024;

/// Install `cred`: the credential half of `begin_new_exec` and
/// `commit_creds`, in their order. Called once the new image is loaded and
/// the old one's close-on-exec descriptors are gone.
///
/// ```text
/// if (bprm->secureexec) {
///         me->pdeath_signal = 0;
///         if (bprm->rlim_stack.rlim_cur > _STK_LIM)
///                 bprm->rlim_stack.rlim_cur = _STK_LIM;
/// }
/// if (bprm->interp_flags & BINPRM_FLAGS_ENFORCE_NONDUMP ||
///     !(uid_eq(current_euid(), current_uid()) &&
///       gid_eq(current_egid(), current_gid())))
///         set_dumpable(current->mm, suid_dumpable);
/// else
///         set_dumpable(current->mm, SUID_DUMP_USER);
/// ...
/// commit_creds(bprm->cred);
/// ```
///
/// and in `commit_creds`:
///
/// ```text
/// if (!uid_eq(old->euid, new->euid) || !gid_eq(old->egid, new->egid) ||
///     !uid_eq(old->fsuid, new->fsuid) || !gid_eq(old->fsgid, new->fsgid) ||
///     !cred_cap_issubset(old, new)) {
///         set_dumpable(task->mm, suid_dumpable);
///         task->pdeath_signal = 0;
/// }
/// ```
///
/// The `begin_new_exec` test reads `current`, the credential BEFORE the
/// commit — Linux's own comment calls that "wrong, but userspace depends
/// on it" — and `commit_creds` then catches the transitions. Together: a
/// set-user-ID image is non-dumpable (the commit changed euid), an ordinary
/// image run by a process whose euid already differs from its uid is
/// non-dumpable (the first test), and an ordinary image otherwise becomes
/// dumpable again even if its predecessor called `PR_SET_DUMPABLE(0)`.
///
/// `suid_dumpable` is `/proc/sys/fs/suid_dumpable`, default 0
/// (SUID_DUMP_DISABLE); NARF has no knob for it, so "suid_dumpable" is
/// always "not dumpable".
///
/// `cap_bprm_creds_from_file` also clears SECURE_KEEP_CAPS in the new
/// credential; it is applied here with the rest of the credential.
pub(crate) fn exec_commit_credentials(task: u64, cred: &ExecCred) {
    let old = read_uidgid(task);
    let old_caps = read_caps(task);
    let new = cred.ids;
    let mut dumpable = !(cred.enforce_nondump || old.euid != old.uid || old.egid != old.gid);
    let changed = old.euid != new.euid
        || old.egid != new.egid
        || old.fsuid != new.fsuid
        || old.fsgid != new.fsgid
        || cred.caps.permitted & !old_caps.permitted != 0;
    if changed {
        dumpable = false;
    }
    let clear_pdeath = cred.secureexec || changed;
    crate::cred::update(task, |committed| {
        committed.ids = new;
        committed.caps = cred.caps;
        committed.keys.leave_program();
    });
    crate::proc_task::set_dumpable_of_image(task, dumpable);
    modify_prctl(task, |s| {
        if clear_pdeath {
            s.pdeathsig = 0;
        }
        s.securebits &= !issecure_mask(SECURE_KEEP_CAPS);
    });
    if cred.secureexec {
        if let Some(stack) = read_rlimit(task, RLIMIT_STACK) {
            if stack.cur > STK_LIM {
                let _ = update_rlimit_atomic(
                    task,
                    None,
                    RLIMIT_STACK,
                    Some(RLimitPair {
                        cur: STK_LIM,
                        max: stack.max,
                    }),
                    true,
                );
            }
        }
    }
}

/// Linux `CAP_FSETID` — "don't clear set-user-ID and set-group-ID mode
/// bits when a file is modified".
pub(crate) const CAP_FSETID: u32 = 4;

/// Linux `CAP_MKNOD` — "create special files using mknod(2)".
pub(crate) const CAP_MKNOD: u32 = 27;

/// Linux `CAP_LINUX_IMMUTABLE` — "set the FS_APPEND_FL and
/// FS_IMMUTABLE_FL inode flags".
pub(crate) const CAP_LINUX_IMMUTABLE: u32 = 9;

/// The immutable / append-only refusals the VFS makes on an inode's
/// `chattr` flags, in one place because Linux asks the same question from
/// six different call sites (`inode_permission`, `may_delete`,
/// `may_setattr`, `may_write_xattr`, `vfs_link`, `do_truncate`).
///
/// `write` selects `inode_permission`'s rule — "Nobody gets write access
/// to an immutable file" — which holds for root as well; that is the
/// whole point of `chattr +i`. Append-only is the weaker form: the data
/// may grow but never be rewritten, so a non-appending write is refused
/// while an appending one is not.
fn immutable_check(flags: u32, write: bool, appending: bool) -> Result<(), i64> {
    if flags & narf_filesystem::FS_IMMUTABLE_FL != 0 {
        return Err(-EPERM); // -EPERM
    }
    if write && !appending && flags & narf_filesystem::FS_APPEND_FL != 0 {
        return Err(-EPERM);
    }
    Ok(())
}

/// `generic_write_checks` and the other places that refuse to change an
/// active swap area, whose blocks belong to the swap code: -ETXTBSY. For a
/// block device `blkdev_write_iter` has the same test.
pub(crate) fn swapfile_check(file: &dyn narf_filesystem::FileOps) -> Result<(), i64> {
    if narf_filesystem::swapfile::is_active(file) {
        return Err(ETXTBSY);
    }
    Ok(())
}

/// The inode flags `may_delete` looks at. `IS_SWAPFILE` refuses there just
/// as `IS_IMMUTABLE` does.
pub(crate) fn may_delete_flags(file: &dyn narf_filesystem::FileOps) -> u32 {
    let flags = file.inode_flags();
    // `IS_SWAPFILE` is a flag of the file, or of the block device: not of a
    // node that names the device.
    if file.stat().mode.file_type != narf_filesystem::FileType::Block
        && narf_filesystem::swapfile::is_active(file)
    {
        flags | narf_filesystem::FS_IMMUTABLE_FL
    } else {
        flags
    }
}

/// The `chattr` flags of the inode at `path`, or 0 when nothing there
/// models them.
fn path_inode_flags(path: &str) -> u32 {
    resolve_file_absolute_ext(path, true)
        .map(|file| file.inode_flags())
        .unwrap_or(0)
}

/// `fs/attr.c::setattr_should_drop_suidgid`, applied by
/// `file_remove_privs` on every write and by `do_truncate`:
///
/// ```text
/// /* suid always must be killed */
/// if (unlikely(mode & S_ISUID))
///         kill = ATTR_KILL_SUID;
/// kill |= setattr_should_drop_sgid(idmap, inode);
/// if (unlikely(kill && !capable(CAP_FSETID) && S_ISREG(mode)))
///         return kill;
/// ```
///
/// and `setattr_should_drop_sgid`, which spares an S_ISGID that is the
/// mandatory-locking marker (no group-execute) held by someone in the
/// file's own group:
///
/// ```text
/// if (!(mode & S_ISGID))  return 0;
/// if (mode & S_IXGRP)     return ATTR_KILL_SGID;
/// if (!in_group_or_capable(idmap, inode, i_gid_into_vfsgid(idmap, inode)))
///                         return ATTR_KILL_SGID;
/// return 0;
/// ```
///
/// This became load-bearing the moment set-user-ID execution started
/// working: without it, anyone who can write a set-user-ID-root binary
/// keeps it set-user-ID-root, which turns "can modify this file" into
/// "can become root".
fn file_remove_privs(file: &dyn narf_filesystem::FileOps, task: u64) {
    let stat = file.stat();
    // "!S_ISREG(inode->i_mode)" — only regular files carry these as
    // privilege, and only they are stripped.
    if stat.mode.file_type != narf_filesystem::FileType::File {
        return;
    }
    let mode = stat.mode.perms;
    if mode & 0o6000 == 0 {
        return;
    }
    let (uid, gid) = file.owners();
    let mut kill = 0u16;
    if mode & 0o4000 != 0 {
        kill |= 0o4000;
    }
    if mode & 0o2000 != 0 && (mode & 0o010 != 0 || !in_group_or_capable(task, uid, gid)) {
        kill |= 0o2000;
    }
    if kill == 0 {
        return;
    }
    // A CAP_FSETID holder keeps the bits — that is the capability's entire
    // definition.
    if capable_wrt_inode(task, uid, gid, CAP_FSETID) {
        return;
    }
    let _ = poll_blocking(file.set_perms(mode & !kill));
}

/// `fs/inode.c::in_group_or_capable` — is the caller in the file's group,
/// or privileged enough over it to act as if it were?
///
/// ```text
/// if (vfsgid_in_group_p(vfsgid)) return true;
/// if (capable_wrt_inode_uidgid(idmap, inode, CAP_FSETID)) return true;
/// return false;
/// ```
/// [`in_group_or_capable`] for callers outside this file.
pub(crate) fn task_in_group_or_capable(task: u64, file_uid: u32, file_gid: u32) -> bool {
    in_group_or_capable(task, file_uid, file_gid)
}

fn in_group_or_capable(task: u64, file_uid: u32, file_gid: u32) -> bool {
    let ids = read_uidgid(task);
    if ids.fsgid == file_gid || in_supplementary_groups(task, file_gid) {
        return true;
    }
    capable_wrt_inode(task, file_uid, file_gid, CAP_FSETID)
}

/// Test window onto the exec credential step. A full `execve` needs a
/// loadable image and a task switch, neither of which the ABI harness can
/// stage, so the smoke drives the DECISION — which is the part that decides
/// whether privilege is granted — directly.
///
/// `path` is resolved exactly as `execve` resolves it (the caller's chroot
/// applied, then the caller's mount namespace), and the credential is
/// prepared and committed through the same two calls the exec path makes,
/// so a case driving this hook covers the composition.
///
/// Returns `(euid, egid, fsuid, effective caps)` after the call.
#[doc(hidden)]
pub fn __test_bprm_fill_uid(task: u64, path: &str) -> (u32, u32, u32, u64) {
    let _ = __test_exec_credentials(task, path);
    let ids = read_uidgid(task);
    (ids.euid, ids.egid, ids.fsuid, read_caps(task).effective)
}

/// [`__test_bprm_fill_uid`], returning `bprm->secureexec` (the `AT_SECURE`
/// word the exec would publish).
#[doc(hidden)]
pub fn __test_exec_credentials(task: u64, path: &str) -> bool {
    let mount_path = apply_chroot(path);
    let file = resolve_file_absolute_ext(&mount_path, true);
    let Ok(cred) = exec_prepare_credentials(task, file.as_deref(), &mount_path) else {
        return false;
    };
    exec_commit_credentials(task, &cred);
    cred.secureexec
}

/// [`exec_prepare_credentials`] then commit, as `execve` runs them, with
/// the errno a refused exec fails with.
#[doc(hidden)]
pub fn __test_exec_credentials_result(task: u64, path: &str) -> Result<bool, i64> {
    let mount_path = apply_chroot(path);
    let file = resolve_file_absolute_ext(&mount_path, true);
    let cred = exec_prepare_credentials(task, file.as_deref(), &mount_path)?;
    exec_commit_credentials(task, &cred);
    Ok(cred.secureexec)
}

/// `PR_GET_DUMPABLE` for an explicit task — the observable the exec
/// dumpability step writes.
#[doc(hidden)]
pub fn __test_dumpable(task: u64) -> bool {
    crate::proc_task::dumpable(task)
}

/// Seed the flag for an explicit task, so a case can set up the
/// "predecessor asked not to be dumpable" state without being that task.
#[doc(hidden)]
pub fn __test_set_dumpable_for_test(task: u64, dumpable: bool) {
    crate::proc_task::set_dumpable_of_image(task, dumpable);
}

/// `copy_creds`: the child starts with its parent's credential, the same
/// object: ids, supplementary groups, capabilities (those change at execve,
/// not at fork) and user namespace. Changing one task's later leaves the
/// other's alone.
pub(crate) fn cred_fork(parent: u64, child: u64) {
    crate::network_daemon::inherit(parent, child);
    crate::cred::share(parent, child);
}

/// `security/commoncap.c::cap_capset` — the rules that make a capability
/// credential trustworthy rather than merely stored.
///
/// ```text
/// if (!cap_issubset(*inheritable, cap_combine(old->cap_inheritable,
///                                             old->cap_permitted)))
///         return -EPERM;          /* (when cap_inh_is_capped()) */
/// if (!cap_issubset(*inheritable, cap_combine(old->cap_inheritable,
///                                             old->cap_bset)))
///         return -EPERM;          /* no new pI outside the bounding set */
/// if (!cap_issubset(*permitted, old->cap_permitted))
///         return -EPERM;          /* pP may only ever SHRINK */
/// if (!cap_issubset(*effective, *permitted))
///         return -EPERM;          /* pE must be within the new pP */
/// new->cap_ambient = cap_intersect(new->cap_ambient,
///                                  cap_intersect(*permitted, *inheritable));
/// ```
///
/// `!cap_issubset(*permitted, old->cap_permitted)` is the load-bearing
/// line. Without it a task can hand itself any capability it likes, so
/// gating a syscall on `capable()` would be defeated by calling
/// `capset` first — enforcement that looks real and is not, which is
/// strictly worse than an honest unenforced note.
///
/// `inh_is_capped` is `cap_inh_is_capped()`: whether the caller lacks
/// CAP_SETPCAP in its own user namespace. A holder may make inheritable any
/// capability its bounding set still has, permitted or not.
///
/// Returns the new credential, or `Err(EPERM)`.
fn cap_capset(
    old: Caps,
    effective: u64,
    permitted: u64,
    inheritable: u64,
    inh_is_capped: bool,
) -> Result<Caps, i64> {
    let subset = |a: u64, b: u64| a & !b == 0;
    if inh_is_capped && !subset(inheritable, old.inheritable | old.permitted) {
        return Err(EPERM);
    }
    if !subset(inheritable, old.inheritable | old.bounding) {
        return Err(EPERM);
    }
    if !subset(permitted, old.permitted) {
        return Err(EPERM);
    }
    if !subset(effective, permitted) {
        return Err(EPERM);
    }
    Ok(Caps {
        effective,
        permitted,
        inheritable,
        bounding: old.bounding,
        ambient: old.ambient & permitted & inheritable,
    })
}

/// Reset every task's capabilities — test hook.
#[doc(hidden)]
pub fn __test_caps_reset() {
    crate::cred::update_all(|cred| cred.caps = Caps::boot());
}

/// Test-only: move a task's EFFECTIVE uid, so a case can exercise the
/// "not your process" arm of `set_one_prio_perm` without a second live
/// credential context.
#[doc(hidden)]
pub fn __test_set_uidgid_euid(task: u64, euid: u32) {
    crate::cred::update(task, |cred| {
        cred.ids.uid = euid;
        cred.ids.euid = euid;
    });
}

/// Test-only: run the setuid capability fixup with explicit `(uid, euid,
/// suid)` old/new credentials. A real `setresuid` would strand FAKE_TASK
/// at a non-root uid for every later test; this drives the fixup directly
/// (it only writes the caps table) so the KEEP_CAPS retention path is
/// exercisable in isolation.
#[doc(hidden)]
pub fn __test_cap_emulate_setxuid(task: u64, old: (u32, u32, u32), new: (u32, u32, u32)) {
    let mk = |t: (u32, u32, u32)| UidGid {
        uid: t.0,
        euid: t.1,
        suid: t.2,
        ..Default::default()
    };
    crate::cred::update(task, |cred| {
        cap_emulate_setxuid(task, &mut cred.caps, mk(old), mk(new));
    });
}

/// Test-only: [`task_capable`] for an explicit task.
#[doc(hidden)]
pub fn __test_task_capable(task: u64, cap: u32) -> bool {
    task_capable(task, cap)
}

/// Test-only: [`task_ns_capable`] for an explicit task and target user ns.
#[doc(hidden)]
#[cfg(feature = "container")]
pub fn __test_task_ns_capable(
    task: u64,
    target: &crate::namespaces::UserNamespace,
    cap: u32,
) -> bool {
    task_ns_capable(task, target, cap)
}

/// Test-only: [`uts_admin`] for an explicit task.
#[doc(hidden)]
pub fn __test_uts_admin(task: u64) -> bool {
    uts_admin(task)
}

/// `kernel/user_namespace.c::set_cred_user_ns` — rebind `task`'s credentials
/// to a freshly created user namespace.
///
/// ```text
/// cred->securebits = SECUREBITS_DEFAULT;
/// cred->cap_inheritable = CAP_EMPTY_SET;
/// cred->cap_permitted = CAP_FULL_SET;
/// cred->cap_effective = CAP_FULL_SET;
/// cred->cap_ambient = CAP_EMPTY_SET;
/// cred->cap_bset = CAP_FULL_SET;
/// ```
///
/// The comment above it in Linux — "Start with the same capabilities as init
/// but useless for doing anything as the capabilities are bound to the new
/// user namespace" — is the whole design. THIS is what makes an unprivileged
/// `unshare -Ur` able to administer what it creates; the owner rule in
/// `cap_capable` covers a different case (a task looking at a namespace
/// beneath its own).
///
/// The grant is only sound because [`task_capable`] is host-scoped: these
/// capabilities are real inside the new namespace and worth nothing outside
/// it. Inheritable and ambient are deliberately CLEARED — a full set that
/// survived an execve into a setuid-root binary would carry namespace-bound
/// authority somewhere it was never meant to reach.
#[cfg(feature = "container")]
pub(crate) fn set_cred_user_ns(task: u64, ns: Arc<crate::namespaces::UserNamespace>) {
    crate::cred::commit(task, |cred| {
        cred.user_ns = Some(ns);
        cred.caps = Caps::boot();
        cred.keys.enter_user_ns();
    });
    // `SECUREBITS_DEFAULT`. A lock taken outside says nothing about the new
    // namespace: its root would otherwise exec without any capability.
    set_task_securebits(task, 0);
}

/// Test-only: install an explicit credential for `task`, so a case can
/// exercise an UNPRIVILEGED path (the default is [`Caps::boot`]).
#[doc(hidden)]
pub fn __test_set_caps(task: u64, effective: u64, permitted: u64) {
    crate::cred::update(task, |cred| {
        cred.caps = Caps {
            effective,
            permitted,
            inheritable: 0,
            bounding: CAP_FULL_SET,
            ambient: 0,
        };
    });
}

/// Data-element count for a capability version; None if unsupported.
fn cap_ndata(version: u32) -> Option<usize> {
    match version {
        CAP_VERSION_1 => Some(1),
        CAP_VERSION_2 | CAP_VERSION_3 => Some(2),
        _ => None,
    }
}

// ── setxattr / getxattr / listxattr ──────────────────────────────────
//
// Extended attributes, stored in a side table keyed by (resolved path,
// attribute name). NARF's in-memory FSes have no on-disk xattr store,
// so this gives a faithful round-trip without touching the inodes.
//
// The table is a fallback store, not a second authority: an entry is
// created only when `setxattr` finds no real store (`Unsupported`, or no
// xattr target at all), and the read paths consult it when the real
// store is absent OR answers `NotFound` / `NoData` — the path may have
// gained a store since the entry was written (overlay copy-up onto a
// store-backed upper), and the entry is still the attribute's value.
// That fallback is only sound while the write paths keep the two stores
// coherent, so `xattr_set_core` / `xattr_remove_core` clear the side
// entry whenever the real store accepts a set/remove, and a remove the
// real store answers `NotFound` / `NoData` removes the side entry
// instead: a deleted or replaced value must never resurrect through the
// fallback.
//
// LINUX-GAP: entries are keyed by path, not inode, and nothing purges
// them on unlink/rename. Unlinking a side-tabled file and recreating a
// different file at the same path inherits the old entries (for
// `security.capability`, the old grant), and a rename leaves entries
// behind at the old path. That predates the `NotFound` fallback — it
// already applied to every store-less filesystem — and fixing it wants
// an inode-keyed store or purge hooks in the unlink/rename paths, which
// is its own change.

/// `(path, name) -> value` extended-attribute store.
#[allow(clippy::type_complexity)]
static XATTR_TABLE: narf_lib::sync::IrqSafeSpinLock<
    Option<
        alloc::collections::BTreeMap<
            (alloc::string::String, alloc::string::String),
            alloc::vec::Vec<u8>,
        >,
    >,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

/// The side-table value for `(path, name)`, if one was ever stored.
fn xattr_side_get(path: &str, name: &str) -> Option<alloc::vec::Vec<u8>> {
    let key = (
        alloc::string::String::from(path),
        alloc::string::String::from(name),
    );
    XATTR_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&key).cloned())
}

/// Whether the side table holds `(path, name)` — the attribute exists
/// for `XATTR_CREATE` / `XATTR_REPLACE` purposes even when the file's
/// own store has never heard of it.
fn xattr_side_contains(path: &str, name: &str) -> bool {
    let key = (
        alloc::string::String::from(path),
        alloc::string::String::from(name),
    );
    XATTR_TABLE
        .lock()
        .as_ref()
        .is_some_and(|m| m.contains_key(&key))
}

/// Drop the side-table entry for `(path, name)`; `true` if one existed.
fn xattr_side_remove(path: &str, name: &str) -> bool {
    let key = (
        alloc::string::String::from(path),
        alloc::string::String::from(name),
    );
    XATTR_TABLE
        .lock()
        .as_mut()
        .is_some_and(|m| m.remove(&key).is_some())
}

/// The attribute names the side table holds for `path`.
fn xattr_side_names(path: &str) -> alloc::vec::Vec<alloc::string::String> {
    let g = XATTR_TABLE.lock();
    match g.as_ref() {
        Some(m) => m
            .keys()
            .filter(|(p, _)| p == path)
            .map(|(_, n)| n.clone())
            .collect(),
        None => alloc::vec::Vec::new(),
    }
}

/// Seed a side-table entry directly. Staging the overlay copy-up state
/// — a value side-tabled while the path had no xattr store, read back
/// after a store-backed file took the path over — otherwise needs two
/// filesystems and a copy-up; the entry itself is the state under test.
#[doc(hidden)]
pub fn __test_xattr_side_seed(path: &str, name: &str, value: &[u8]) {
    let key = (
        alloc::string::String::from(path),
        alloc::string::String::from(name),
    );
    let mut g = XATTR_TABLE.lock();
    g.get_or_insert_with(alloc::collections::BTreeMap::new)
        .insert(key, alloc::vec::Vec::from(value));
}

const XATTR_CREATE: u64 = 1;
const XATTR_REPLACE: u64 = 2;

/// Resolve the fd argument of an `f*xattr` syscall to a side-table key.
/// NARF has no fd→pathname cache yet, so `fd_path_of` returns a stable
/// per-fd `anon_inode:[Type]` placeholder: `f*xattr` calls round-trip
/// against each other on the same fd, but do NOT share storage with the
/// path-keyed `*xattr` family (a documented limitation).
fn xattr_fd_key(fd: u32) -> Option<alloc::string::String> {
    fd_path_string_of(current_task_id(), fd)
}

/// `AT_*` bits the xattr `*at` syscalls accept.
const XATTR_AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const XATTR_AT_EMPTY_PATH: u32 = 0x1000;
const XATTR_AT_FDCWD: i64 = -100;

/// The `(dfd, pathname, at_flags)` prologue shared by all four xattr `*at`
/// syscalls, and by the twelve legacy entry points that are presets of them.
///
/// `fs/xattr.c::path_setxattrat` and its three siblings all open the same
/// way:
///
/// ```text
/// if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
///         return -EINVAL;
/// if (!(at_flags & AT_SYMLINK_NOFOLLOW))
///         lookup_flags = LOOKUP_FOLLOW;
/// CLASS(filename_maybe_null, filename)(pathname, at_flags);
/// if (!filename && dfd >= 0) { ... file_setxattr(fd_file(f), &ctx); }
/// else { ... filename_setxattr(dfd, filename, lookup_flags, &ctx); }
/// ```
///
/// `filename_maybe_null` is what makes a NULL pathname legal, and only with
/// AT_EMPTY_PATH; the `dfd >= 0` guard is why `AT_FDCWD` with a NULL path
/// still takes the path branch — where the empty lookup names the cwd. The
/// list/remove bodies lack that guard (see `cwd_ok` below).
///
/// Returns the resolved absolute path (or the `f*xattr` fd key) together
/// with the `follow_final` the caller must hand to the core.
fn xattr_at_path(
    dfd: i64,
    path_ptr: u64,
    at_flags: u32,
    cwd_ok: bool,
) -> Result<(alloc::string::String, bool), i64> {
    // The caller (`xattr_*_at`) has already run the `at_flags` check and
    // imported the name/value: `path_*xattrat` does both BEFORE it touches
    // the pathname, so a bad name is -ERANGE even when the path or the
    // descriptor is also bad.
    let follow = at_flags & XATTR_AT_SYMLINK_NOFOLLOW == 0;
    let task = current_task_id();
    // `int dfd`: only the low 32 bits of the register are the argument.
    let dfd = dfd as i32 as i64;
    // A NULL pathname is `filename_maybe_null` returning NULL, which is only
    // legal with AT_EMPTY_PATH; an empty STRING reaches the same arm because
    // `getname_flags` maps "" + AT_EMPTY_PATH to it too.
    let raw = if path_ptr == 0 {
        if at_flags & XATTR_AT_EMPTY_PATH == 0 {
            // `getname` on a NULL pointer is -EFAULT.
            return Err(XE_FAULT);
        }
        alloc::string::String::new()
    } else {
        let raw = copy_user_cstr(path_ptr, 4096).ok_or(XE_FAULT)?;
        if raw.is_empty() && at_flags & XATTR_AT_EMPTY_PATH == 0 {
            // `getname` rejects "" without AT_EMPTY_PATH: -ENOENT.
            return Err(-ENOENT);
        }
        raw
    };
    if raw.is_empty() {
        // `path_setxattrat` / `path_getxattrat` test
        // `if (!filename && dfd >= 0)`: only a real descriptor takes the fd
        // branch, and AT_FDCWD falls through to `filename_*xattr(AT_FDCWD,
        // NULL, ...)`, whose empty lookup lands on the cwd itself. The list
        // and remove bodies test plain `if (!filename)`, so there AT_FDCWD
        // reaches `fdget` and is -EBADF. Probed on Linux 6.18:
        // `fgetxattr(AT_FDCWD, ...)` / `fsetxattr` act on the cwd, while
        // `fremovexattr` / `flistxattr` / `listxattrat(AT_FDCWD, "",
        // AT_EMPTY_PATH)` are EBADF. `cwd_ok` selects the former.
        if cwd_ok && dfd == XATTR_AT_FDCWD {
            return xattr_lookup(task, dfd, ".", follow);
        }
        if dfd < 0 {
            return Err(XE_BADF);
        }
        // `CLASS(fd, f)(dfd)` is `fdget`, which does not hand out O_PATH
        // files: `fgetxattr(open(p, O_PATH), ...)` is -EBADF.
        let status = fd::with_table(task, |t| t.status_flags(dfd as u32)).flatten();
        if status.is_some_and(|flags| flags & crate::fd::O_PATH != 0) {
            return Err(XE_BADF);
        }
        // Same side-table key the `f*xattr` family uses, so an AT_EMPTY_PATH
        // call and an `f*xattr` call on the same descriptor address the same
        // attributes. (Both are separate from the path-keyed family — see
        // `xattr_fd_key`.)
        return xattr_fd_key(dfd as u32)
            .map(|key| (key, follow))
            .ok_or(XE_BADF);
    }
    xattr_lookup(task, dfd, &raw, follow)
}

/// The `filename_lookup` half of [`xattr_at_path`].
fn xattr_lookup(
    task: u64,
    dfd: i64,
    raw: &str,
    follow: bool,
) -> Result<(alloc::string::String, bool), i64> {
    // `resolve_cwd_path`, not a bare `apply_chroot`: a RELATIVE name has to
    // be joined onto the cwd before anything can resolve it (`apply_chroot`
    // passes relative paths through untouched).
    let anchored = resolve_from_pin(task, &resolve_at_path(task, dfd, raw)?);
    // The VFS-level symlink walk, exactly as `open` runs it:
    //
    //   resolve_vfs_symlink_path(&path_owned, flags & O_NOFOLLOW == 0)
    //
    // This is where LOOKUP_FOLLOW actually lives. It has the mount
    // table, so it can follow an ABSOLUTE symlink target out of the
    // filesystem the link sits on — which the in-filesystem resolver
    // cannot, since it restarts such a target at its own mount root.
    // Every absolute target (`/usr/bin/awk` -> `/etc/alternatives/awk`,
    // and every `/lib` -> `/usr/lib` merge) depends on that.
    //
    // `unwrap_or` keeps a path the walk could not resolve, so the check
    // below can classify WHY it did not resolve.
    let resolved = resolve_vfs_symlink_path(&anchored, follow).unwrap_or(anchored);
    // `filename_lookup` fails before any xattr code runs: a name that is
    // not there is -ENOENT (-ENOTDIR / -ELOOP / -EACCES from the walk),
    // never a silent store into the path-keyed side table. A node the
    // xattr resolver cannot reach but `stat` can (a synthetic filesystem
    // with no xattr store) still exists, and keeps the side table.
    // With LOOKUP_FOLLOW a dangling final symlink is -ENOENT too: the walk
    // above left it unexpanded, and the xattr resolver (which never follows)
    // would otherwise find the link itself.
    let found = stat_ino_path_dir_aware_ext(&resolved, follow);
    let exists = found.is_ok()
        || match xattr_target(&resolved) {
            Some(XattrTarget::File(file)) => {
                !follow || file.stat().mode.file_type != narf_filesystem::FileType::Symlink
            }
            Some(XattrTarget::Dir(_)) => true,
            None => false,
        };
    if !exists {
        return Err(-path_lookup_errno(&resolved, found.err()));
    }
    Ok((resolved, follow))
}

/// `struct xattr_args` (`include/uapi/linux/xattr.h`), read with
/// `copy_struct_from_user`'s extensible-struct rules.
///
/// ```text
/// struct xattr_args { __aligned_u64 value; __u32 size; __u32 flags; };
/// #define XATTR_ARGS_SIZE_VER0 16
/// ```
///
/// `setxattrat`/`getxattrat` take this rather than a flat argument list so
/// the struct can grow. The size handling is the part worth getting right,
/// because it is what lets an OLD kernel refuse a NEW caller safely:
///
/// ```text
/// if (unlikely(usize < XATTR_ARGS_SIZE_VER0)) return -EINVAL;
/// if (usize > PAGE_SIZE)                      return -E2BIG;
/// error = copy_struct_from_user(&args, sizeof(args), uargs, usize);
/// ```
///
/// and `copy_struct_from_user` itself requires every byte PAST the struct
/// this kernel knows to be zero, answering -E2BIG when it is not. That is
/// the safety property: a caller who sets a field this kernel would ignore
/// is told so instead of having it silently dropped.
fn xattr_args_from_user(uargs: u64, usize_bytes: u64) -> Result<(u64, u32, u32), i64> {
    const VER0: u64 = 16;
    const PAGE: u64 = 4096;
    if usize_bytes < VER0 {
        return Err(XE_INVAL);
    }
    if usize_bytes > PAGE {
        return Err(XE_2BIG);
    }
    let mut buf = [0u8; VER0 as usize];
    // SAFETY: `copy_from_user` range-validates `uargs` and brackets the
    // 16-byte read; the buffer is exactly VER0 bytes.
    if unsafe { copy_from_user(&mut buf, uargs) }.is_err() {
        return Err(XE_FAULT);
    }
    // `check_zeroed_user` over the tail this kernel does not know about.
    if usize_bytes > VER0 {
        let rest = (usize_bytes - VER0) as usize;
        // SAFETY: the tail lies inside the caller-declared struct, which
        // `copy_from_user_vec` range-validates before reading.
        let tail = match unsafe { copy_from_user_vec(uargs + VER0, rest) } {
            Ok(v) => v,
            Err(_) => return Err(XE_FAULT),
        };
        if tail.iter().any(|&b| b != 0) {
            return Err(XE_2BIG);
        }
    }
    let value = u64::from_ne_bytes(buf[0..8].try_into().unwrap());
    let size = u32::from_ne_bytes(buf[8..12].try_into().unwrap());
    let flags = u32::from_ne_bytes(buf[12..16].try_into().unwrap());
    Ok((value, size, flags))
}

// ── VFS-level xattr checks (fs/xattr.c) ──────────────────────────────
//
// These run BEFORE the filesystem is consulted, and in Linux's order, so
// the errno a caller sees does not depend on which filesystem the path
// landed on.

/// `XATTR_NAME_MAX + 1` — the `struct xattr_name` buffer `import_xattr_name`
/// copies into.
const XATTR_NAME_BUF: usize = 256;
/// `XATTR_SIZE_MAX` (include/uapi/linux/limits.h).
const XATTR_SIZE_MAX: usize = 65536;

/// `fs/xattr.c::import_xattr_name`.
///
/// `strncpy_from_user` into a 256-byte buffer, then:
///
/// ```text
/// if (error == 0 || error == sizeof(kname->name))
///         return -ERANGE;
/// ```
///
/// So an EMPTY name and a name that fills the buffer are both **ERANGE**,
/// not EINVAL — `getfattr -n ''` gets "Numerical result out of range", and
/// a caller testing for ERANGE to grow a buffer must not be told EINVAL.
fn xattr_import_name(ptr: u64) -> Result<alloc::string::String, i64> {
    // `copy_user_cstr_checked` keeps the two failures apart the way
    // `strncpy_from_user` does: a bad pointer is EFAULT (14), a string that
    // fills the buffer with no terminator is "too long" (36). Only the
    // latter is `error == sizeof(kname->name)`, and an xattr name reports
    // it as ERANGE rather than the ENAMETOOLONG a pathname would.
    const TOO_LONG: i64 = 36;
    match copy_user_cstr_checked(ptr, XATTR_NAME_BUF) {
        Ok(name) if !name.is_empty() => Ok(name),
        Ok(_) | Err(TOO_LONG) => Err(XE_RANGE),
        Err(_) => Err(XE_FAULT),
    }
}

/// `fs/xattr.c::xattr_resolve_name`, for the handler set every NARF
/// filesystem with xattrs presents (`security`, `trusted`, `user`, and
/// `system` for the two POSIX ACL names).
///
/// This runs LAST among the VFS checks — after the lookup,
/// `mnt_want_write` and `xattr_permission` — because Linux only resolves
/// the handler inside `__vfs_setxattr` / `__vfs_getxattr` /
/// `__vfs_removexattr`. So `setxattr("/nonexistent", "foo.bar")` is ENOENT,
/// a read-only mount is EROFS, and an unwritable file is EACCES, all ahead
/// of the EOPNOTSUPP an unknown prefix earns (probed on Linux 6.18). The
/// `trusted.*` privilege rule is `xattr_permission`'s, not this one's.
fn xattr_resolve_name(name: &str) -> Result<(), i64> {
    // On every filesystem NARF has, the only `system.*` handlers are the
    // two POSIX ACL names; anything else fails to resolve to a handler.
    if name.starts_with("system.") {
        return if is_acl_xattr(name) {
            Ok(())
        } else {
            Err(XE_OPNOTSUPP)
        };
    }
    if name.starts_with("security.") || name.starts_with("trusted.") || name.starts_with("user.") {
        return Ok(());
    }
    // No handler for this prefix: `xattr_resolve_name` returns -EOPNOTSUPP.
    Err(XE_OPNOTSUPP)
}

// Negative errno values for the xattr family, as the syscall return
// convention wants them. Prefixed so they cannot be confused with the
// positive-errno constants elsewhere in this file.
const XE_RANGE: i64 = -34;
const XE_NODATA: i64 = -61;
const XE_OPNOTSUPP: i64 = -95;
const XE_PERM: i64 = -1;
const XE_2BIG: i64 = -7;
const XE_EXIST: i64 = -17;
const XE_INVAL: i64 = -22;
const XE_FAULT: i64 = -14;
const XE_ACCES: i64 = -13;
const XE_NOSPC: i64 = -28;
const XE_DQUOT: i64 = -122;
const XE_IO: i64 = -5;
const XE_BADF: i64 = -9;
const XE_ROFS: i64 = -30;

/// Map an `FsError` from an xattr operation onto Linux's errno.
///
/// `Unsupported` is the one that must NOT be translated here: it means the
/// backing filesystem has no xattr store, and the caller falls through to
/// the generic side table instead.
fn xattr_errno(error: narf_filesystem::FsError) -> Option<i64> {
    use narf_filesystem::FsError;
    Some(match error {
        FsError::Unsupported => return None,
        // `simple_xattr_set`: XATTR_CREATE on an existing attribute.
        FsError::Busy => XE_EXIST,
        FsError::NotFound | FsError::NoData => XE_NODATA,
        // `xattr_permission`: `user.*` on an inode that is neither a
        // regular file nor a directory.
        FsError::OperationNotPermitted => XE_PERM,
        FsError::PermissionDenied => XE_ACCES,
        // `shmem_xattr_handler_set` when the mount's inode space is gone.
        FsError::NoSpace => XE_NOSPC,
        FsError::QuotaExceeded => XE_DQUOT,
        FsError::InvalidData => XE_INVAL,
        FsError::ReadOnly => XE_ROFS,
        FsError::ArgumentListTooLong => XE_2BIG,
        FsError::Corrupted => -EUCLEAN,
        FsError::BadChecksum => -EBADMSG,
        // A FUSE server's own: a buffer that is too small, and the like.
        FsError::OutOfRange
        | FsError::NameTooLong
        | FsError::OperationNotSupported
        | FsError::NotConnected
        | FsError::Interrupted
        | FsError::OutOfMemory => -copy_fs_errno(error),
        _ => XE_IO,
    })
}

/// `fs/inode.c::inode_owner_or_capable`:
///
/// ```text
/// if (vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, inode), current_fsuid()))
///         return true;
/// ns = current_user_ns();
/// if (vfsuid_has_mapping(ns, vfsuid) && ns_capable(ns, CAP_FOWNER))
///         return true;
/// return false;
/// ```
///
/// "You own it, or you hold CAP_FOWNER over it." This is the gate on
/// changing an inode's ACL, and NARF had none: any task that could reach
/// an inode could rewrite its access ACL — and with it, since
/// `posix_acl_update_mode` writes the mode back, its permission bits.
fn inode_owner_or_capable(task: u64, file_uid: u32, file_gid: u32) -> bool {
    if current_host_fsuid(task) == file_uid {
        return true;
    }
    capable_wrt_inode(task, file_uid, file_gid, CAP_FOWNER)
}

/// `fs/attr.c::notify_change` + `setattr_prepare` for an `ATTR_MODE`
/// change (chmod / fchmod / fchmodat / fchmodat2), in their order:
///
/// ```text
/// may_setattr:     if (IS_IMMUTABLE(inode) || IS_APPEND(inode)) return -EPERM;
/// notify_change:   if (S_ISLNK(inode->i_mode)) return -EOPNOTSUPP;
/// setattr_prepare: if (!inode_owner_or_capable(idmap, inode)) return -EPERM;
/// ```
///
/// Returns a positive errno. Without the owner test any task that could
/// name a file could re-permission it (Linux: EPERM for a non-owner).
fn chmod_setattr_check(
    task: u64,
    iflags: u32,
    is_symlink: bool,
    uid: u32,
    gid: u32,
) -> Result<(), i64> {
    if iflags & narf_filesystem::FS_PRIVILEGED_FL != 0 {
        return Err(EPERM);
    }
    if is_symlink {
        return Err(EOPNOTSUPP);
    }
    // `notify_change`: "Don't allow modifications of files with invalid uids
    // or gids".
    if narf_filesystem::has_unmapped_id((uid, gid)) {
        return Err(EOVERFLOW);
    }
    if !inode_owner_or_capable(task, uid, gid) {
        return Err(EPERM);
    }
    Ok(())
}

/// `fs/attr.c::notify_change` + `setattr_prepare` for a chown. `new_uid` /
/// `new_gid` are `u32::MAX` for "leave unchanged", which sets neither
/// ATTR_UID nor ATTR_GID — so `chown(p, -1, -1)` succeeds for anyone, even
/// on an immutable inode (probed on Linux 6.18). Otherwise:
///
/// ```text
/// chown_ok: (owner && uid unchanged) || capable_wrt_inode_uidgid(CAP_CHOWN)
/// chgrp_ok: (owner && (gid unchanged || in_group_p(gid))) || capable_wrt_inode_uidgid(CAP_CHOWN)
/// ```
///
/// both -EPERM. Returns a positive errno.
fn chown_setattr_check(
    task: u64,
    iflags: u32,
    file_uid: u32,
    file_gid: u32,
    new_uid: u32,
    new_gid: u32,
) -> Result<(), i64> {
    let set_uid = new_uid != u32::MAX;
    let set_gid = new_gid != u32::MAX;
    if !set_uid && !set_gid {
        return Ok(());
    }
    // `may_setattr`: ATTR_UID / ATTR_GID on an immutable or append-only inode.
    if iflags & narf_filesystem::FS_PRIVILEGED_FL != 0 {
        return Err(EPERM);
    }
    // "...unless those uids & gids are being made valid."
    if (!set_uid && file_uid == u32::MAX) || (!set_gid && file_gid == u32::MAX) {
        return Err(EOVERFLOW);
    }
    if capable_wrt_inode(task, file_uid, file_gid, CAP_CHOWN) {
        return Ok(());
    }
    // `chown_ok` and `chgrp_ok`: an id the mount does not map can be replaced
    // with CAP_CHOWN over the filesystem's user namespace. LINUX-GAP: taken to
    // be the initial one.
    let replaces = |id: u32| id == u32::MAX && capable(CAP_CHOWN);
    let owner = current_host_fsuid(task) == file_uid;
    if set_uid && !(owner && new_uid == file_uid) && !replaces(file_uid) {
        return Err(EPERM);
    }
    if set_gid && !replaces(file_gid) {
        let ids = read_uidgid(task);
        let in_group = ids.fsgid == new_gid || in_supplementary_groups(task, new_gid);
        if !(owner && (new_gid == file_gid || in_group)) {
            return Err(EPERM);
        }
    }
    Ok(())
}

/// The inode an xattr call names. A directory is an inode with extended
/// attributes, but path resolution hands back `DirOps` for one, so the
/// `FileOps` form alone can never see it.
pub(crate) enum XattrTarget {
    File(alloc::sync::Arc<dyn narf_filesystem::FileOps>),
    Dir(alloc::sync::Arc<dyn narf_filesystem::DirOps>),
}

impl XattrTarget {
    /// `(uid, gid, perms, is_dir)` — everything `xattr_permission` needs.
    fn meta(&self) -> (u32, u32, u16, bool) {
        match self {
            Self::File(file) => {
                let (uid, gid) = file.owners();
                let mode = file.stat().mode;
                // Ext2 hands directories out through `FileOps` too.
                let is_dir = mode.file_type == narf_filesystem::FileType::Dir;
                (uid, gid, mode.perms, is_dir)
            }
            Self::Dir(dir) => {
                let (uid, gid) = dir.dir_owners();
                (uid, gid, dir.dir_mode(), true)
            }
        }
    }

    /// `S_ISREG(mode) || S_ISDIR(mode)` — the only inodes `xattr_permission`
    /// lets carry `user.*` attributes.
    fn user_xattr_capable(&self) -> bool {
        match self {
            Self::File(file) => matches!(
                file.stat().mode.file_type,
                narf_filesystem::FileType::File | narf_filesystem::FileType::Dir
            ),
            Self::Dir(_) => true,
        }
    }

    fn access_acl(&self) -> Option<narf_filesystem::PosixAcl> {
        let fetched = match self {
            Self::File(file) => poll_blocking(narf_filesystem::acl_of_file(
                file.as_ref(),
                narf_filesystem::AclType::Access,
            )),
            Self::Dir(dir) => poll_blocking(narf_filesystem::acl_of_dir(
                dir.as_ref(),
                narf_filesystem::AclType::Access,
            )),
        };
        fetched.and_then(|r| r.ok()).flatten()
    }
}

/// Resolve `path` to the inode an xattr call should act on, file or
/// directory, in ONE walk.
fn xattr_target(path: &str) -> Option<XattrTarget> {
    if let Some(file) = xattr_file(path) {
        return Some(XattrTarget::File(file));
    }
    resolve_dir_absolute(path).map(XattrTarget::Dir)
}

/// `XATTR_NAME_CAPS`.
const XATTR_NAME_CAPS: &str = "security.capability";
/// Linux `CAP_SETFCAP` — "set arbitrary capabilities on a file".
pub(crate) const CAP_SETFCAP: u32 = 31;

/// `security/commoncap.c::cap_convert_nscap`'s validation of a
/// `security.capability` value, which `vfs_setxattr` runs (for a non-empty
/// value) after `mnt_want_write` and before `xattr_permission`:
///
/// ```text
/// if (!validheader(size, cap)) return -EINVAL;
/// if (!capable_wrt_inode_uidgid(idmap, inode, CAP_SETFCAP)) return -EPERM;
/// ```
///
/// `validheader` accepts exactly a v2 header in `XATTR_CAPS_SZ_2` (20)
/// bytes or a v3 header in `XATTR_CAPS_SZ_3` (24); a v1 blob, a wrong
/// revision or a wrong size is EINVAL (probed on Linux 6.18).
fn xattr_caps_check(value: &[u8], target: Option<&XattrTarget>, task: u64) -> Result<(), i64> {
    if value.is_empty() {
        return Ok(());
    }
    const VFS_CAP_REVISION_MASK: u32 = 0xFF00_0000;
    let rev = value
        .get(0..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & VFS_CAP_REVISION_MASK);
    let valid = matches!(
        (value.len(), rev),
        (20, Some(0x0200_0000)) | (24, Some(0x0300_0000))
    );
    if !valid {
        return Err(XE_INVAL);
    }
    let permitted = match target {
        Some(t) => {
            let (uid, gid, ..) = t.meta();
            capable_wrt_inode(task, uid, gid, CAP_SETFCAP)
        }
        None => capable(CAP_SETFCAP),
    };
    if permitted {
        Ok(())
    } else {
        Err(XE_PERM)
    }
}

/// The rest of `cap_convert_nscap`: file capabilities belong to a root user,
/// and are stored with that user's id. One set without an id, or with an id of
/// the caller's user namespace, gets the kernel's.
fn caps_from_user(
    task: u64,
    value: alloc::vec::Vec<u8>,
) -> Result<alloc::vec::Vec<u8>, i64> {
    let Some(root) = narf_filesystem::idmap::caps_root(&value) else {
        return Ok(value);
    };
    match uid_from_user(task, root) {
        Some(kroot) if kroot == root => Ok(value),
        Some(kroot) => Ok(narf_filesystem::idmap::caps_with_root(&value, kroot)),
        None => Err(XE_INVAL),
    }
}

/// `cap_inode_getsecurity`: file capabilities as `task` reads them. Those of
/// its own root, or of an ancestor's, have no id; those of another user it can
/// name have that user's.
fn caps_to_user(
    task: u64,
    value: alloc::vec::Vec<u8>,
) -> Result<alloc::vec::Vec<u8>, i64> {
    let Some(kroot) = narf_filesystem::idmap::caps_root(&value) else {
        return Ok(value);
    };
    #[cfg(feature = "container")]
    let root = crate::namespaces::current_user_ns(task).translate_uid_from_host(kroot);
    #[cfg(not(feature = "container"))]
    let root = (kroot != u32::MAX).then_some(kroot);
    match root {
        Some(root) if root != 0 => Ok(narf_filesystem::idmap::caps_with_root(&value, root)),
        _ if rootid_owns_currentns(task, kroot) => {
            Ok(narf_filesystem::idmap::caps_without_root(&value))
        }
        _ => Err(-EOVERFLOW),
    }
}

/// The permission gate for one xattr operation on one inode, in Linux's
/// order: `may_write_xattr`, then `xattr_permission`, then the LSM hook
/// (`security_inode_setxattr` / `_removexattr`, i.e. commoncap).
///
/// The two name classes take different routes in Linux, and conflating
/// them gets the answer wrong in both directions. `do_setxattr` sends the
/// POSIX ACL names to `do_set_acl` -> `vfs_set_acl` -> `set_posix_acl`,
/// whose only check is `inode_owner_or_capable` (EPERM) — write permission
/// on the inode is neither required nor sufficient. Everything else goes
/// through `vfs_setxattr` -> `xattr_permission`, which ends at
/// `inode_permission(idmap, inode, mask)` — except for `security.*` and
/// `system.*`, which it waves through to the LSM / filesystem.
///
/// Reading an ACL has no check at all (`vfs_get_acl` performs none), which
/// matches the mode bits being world-readable through `stat`.
///
/// `target` is `None` for a node NARF can only reach through the
/// side table; the name-only rules still apply to it.
fn xattr_permission_check(
    target: Option<&XattrTarget>,
    name: &str,
    write: bool,
    task: u64,
) -> Result<(), i64> {
    // `fs/xattr.c::may_write_xattr` comes first, before any namespace or
    // ownership question: "we can never set or remove an extended
    // attribute on a read-only filesystem or on an immutable /
    // append-only inode".
    if write {
        let iflags = match target {
            Some(XattrTarget::File(file)) => file.inode_flags(),
            _ => 0,
        };
        if iflags & narf_filesystem::FS_PRIVILEGED_FL != 0 {
            return Err(XE_PERM);
        }
        // "Updating an xattr will likely cause i_uid and i_gid to be written
        // back improperly if their true value is unknown to the vfs."
        let owners = target.map(|target| {
            let (uid, gid, ..) = target.meta();
            (uid, gid)
        });
        if owners.is_some_and(narf_filesystem::has_unmapped_id) {
            return Err(XE_PERM);
        }
    }
    if is_acl_xattr(name) {
        let Some(target) = target else {
            return Ok(());
        };
        if !write {
            return Ok(());
        }
        let (uid, gid, _, is_dir) = target.meta();
        // `set_posix_acl` tests the DEFAULT-on-a-non-directory case FIRST
        // and answers `acl ? -EACCES : 0` without ever consulting the
        // owner. Leaving that arm to the filesystem keeps Linux's
        // precedence, which putting EPERM in front of it would invert.
        let default_on_file = !is_dir && name == narf_filesystem::AclType::Default.xattr_name();
        if !default_on_file && !inode_owner_or_capable(task, uid, gid) {
            return Err(XE_PERM);
        }
        return Ok(());
    }
    // "No restriction for security.* and system.* from the VFS. Decision
    // on these is left to the underlying filesystem / security module."
    // Applying `inode_permission` to them answered EACCES where Linux
    // answers EPERM (a `security.*` write) or ENODATA (a read).
    let vfs_exempt = name.starts_with("security.") || name.starts_with("system.");
    if !vfs_exempt {
        if name.starts_with("trusted.") {
            // "The trusted.* namespace can only be accessed by privileged
            // users." A read answers ENODATA, so a getxattr can never be
            // used to probe for an attribute the caller may not see.
            if !capable(CAP_SYS_ADMIN) {
                return Err(if write { XE_PERM } else { XE_NODATA });
            }
        } else if let Some(target) = target {
            let (uid, gid, perms, is_dir) = target.meta();
            if name.starts_with("user.") {
                // "In the user.* namespace, only regular files and
                // directories can have extended attributes."
                if !target.user_xattr_capable() {
                    return Err(if write { XE_PERM } else { XE_NODATA });
                }
                // "For sticky directories, only the owner and privileged
                // users can write attributes" — so a shared `/tmp` cannot
                // have its entries relabelled by passers-by.
                if write && is_dir && perms & 0o1000 != 0 && !inode_owner_or_capable(task, uid, gid)
                {
                    return Err(XE_PERM);
                }
            }
            // ...ending at `inode_permission(idmap, inode, mask)`: setting
            // an attribute needs WRITE on the inode, reading one needs READ.
            let permitted = narf_filesystem::posix_access_ok_with_acl(
                narf_filesystem::FileOwner {
                    uid,
                    gid,
                    perms,
                    is_dir,
                },
                &accessor_for_inode(task, uid, gid),
                narf_filesystem::AccessRequest {
                    read: !write,
                    write,
                    exec: false,
                },
                target.access_acl().as_ref(),
            );
            if !permitted {
                return Err(XE_ACCES);
            }
        }
    }
    // The LSM hook. With no LSM claiming the name, commoncap decides:
    // `cap_inode_setxattr` / `cap_inode_removexattr` require CAP_SYS_ADMIN
    // to write any `security.*` name other than `security.capability`,
    // which has its own rules ([`xattr_caps_check`] for a set,
    // [`xattr_caps_remove_check`] for a removal). Reads are unrestricted.
    if write && name.starts_with("security.") && name != XATTR_NAME_CAPS && !capable(CAP_SYS_ADMIN)
    {
        return Err(XE_PERM);
    }
    Ok(())
}

/// `cap_inode_removexattr` for `security.capability`:
/// `if (!capable_wrt_inode_uidgid(idmap, inode, CAP_SETFCAP)) return -EPERM;`
fn xattr_caps_remove_check(name: &str, target: Option<&XattrTarget>, task: u64) -> Result<(), i64> {
    if name != XATTR_NAME_CAPS {
        return Ok(());
    }
    let permitted = match target {
        Some(t) => {
            let (uid, gid, ..) = t.meta();
            capable_wrt_inode(task, uid, gid, CAP_SETFCAP)
        }
        None => capable(CAP_SETFCAP),
    };
    if permitted {
        Ok(())
    } else {
        Err(XE_PERM)
    }
}

/// Resolve the file an xattr operation names.
///
/// Deliberately NOT following the final symlink: by the time a path reaches
/// here it has already been through `resolve_vfs_symlink_path`, which did
/// the following (or did not) according to the caller's `at_flags`. Doing it
/// again here would follow a link the `l` forms asked to keep.
///
/// That split is the same one `open` uses, and it is the one that matters
/// for ABSOLUTE symlink targets: only the VFS-level walk can leave the
/// filesystem the link lives on, because only it holds the mount table. The
/// in-filesystem resolver restarts an absolute target at its own mount root,
/// which is correct for what it can see and wrong for anything else.
fn xattr_file(path: &str) -> Option<alloc::sync::Arc<dyn narf_filesystem::FileOps>> {
    // Resolve in the CALLER's mount namespace, not the global registry: a
    // sandboxed service (e.g. the udev worker) names a node through its private
    // namespace (`/run/systemd/mount-rootfs/dev/dri/card0`), which the global
    // registry cannot resolve — so a global-only lookup missed the DRM node and
    // the setxattr fell through to the generic path-keyed xattr table instead of
    // the node's own store. current_resolve_absolute falls back to the global
    // registry for un-namespaced tasks, so this is a no-op for the common case.
    let (root, rel) = current_resolve_absolute(path, |_fs, root, rel| {
        (root, alloc::string::String::from(rel))
    })?;
    match poll_blocking(narf_filesystem::resolve_async_dentry_nofollow(root, &rel)) {
        Some(Ok(file)) => Some(file),
        _ => None,
    }
}

/// `setxattr` / `lsetxattr` / `fsetxattr` core (name/value/size/flags at
/// arg1..arg4; the key path is resolved by the caller).
/// Is `name` one of the two POSIX ACL xattrs?
///
/// Used only to disambiguate `FsError::Unsupported`, which means "no xattr
/// store here" for an ordinary name but "unsupported ACL version" for
/// these two.
fn is_acl_xattr(name: &str) -> bool {
    name == narf_filesystem::AclType::Access.xattr_name()
        || name == narf_filesystem::AclType::Default.xattr_name()
}

/// What `setxattr_copy` produced: the imported name, the copied value and
/// the validated flags.
pub(crate) struct XattrSetArgs {
    name: alloc::string::String,
    value: alloc::vec::Vec<u8>,
    flags: u64,
}

/// `fs/xattr.c::setxattr_copy` (name/value/size/flags at arg1..arg4).
///
/// `path_setxattrat` runs this BEFORE it looks at the pathname or the
/// descriptor, so `fsetxattr(bad_fd, "", ...)` is ERANGE and
/// `setxattr(bad_ptr, "user.a", v, 70000, 0)` is E2BIG (probed on Linux
/// 6.18) — the lookup's EFAULT / ENOENT / EBADF never get a say.
fn xattr_set_copy(ctx: &mut dyn TrapContext) -> Result<XattrSetArgs, i64> {
    let a = *ctx.args();
    let size = a.arg3 as usize;
    let flags = a.arg4;
    // `setxattr_copy` order: flags, then the name, then the value size.
    // Only the two documented bits are legal; note that CREATE|REPLACE
    // TOGETHER is not rejected here — `simple_xattr_set` fails it with
    // EEXIST or ENODATA depending on whether the attribute exists.
    if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
        return Err(XE_INVAL);
    }
    let name = xattr_import_name(a.arg1)?;
    if size > XATTR_SIZE_MAX {
        return Err(XE_2BIG);
    }
    let value = if size == 0 {
        alloc::vec::Vec::new()
    } else {
        // SAFETY: size != 0; copy_from_user_vec range-validates a.arg2.
        unsafe { copy_from_user_vec(a.arg2, size) }.map_err(|_| XE_FAULT)?
    };
    Ok(XattrSetArgs { name, value, flags })
}

fn xattr_set_core(path: alloc::string::String, args: XattrSetArgs, ctx: &mut dyn TrapContext) {
    let XattrSetArgs {
        name,
        mut value,
        flags,
    } = args;
    let task = current_task_id();
    // `filename_setxattr` -> `mnt_want_write` before anything else touches
    // the inode: an attribute is state on the filesystem like any other.
    if let Err(errno) = mnt_want_write(&path) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    // A path can name a file or a directory; both are inodes with xattrs.
    let target = xattr_target(&path);
    // `vfs_setxattr`: `cap_convert_nscap` for `security.capability`, then
    // `xattr_permission` + the LSM hook, then `xattr_resolve_name`.
    let checked = (if name == XATTR_NAME_CAPS {
        xattr_caps_check(&value, target.as_ref(), task)
    } else {
        Ok(())
    })
    .and_then(|()| xattr_permission_check(target.as_ref(), &name, true, task))
    .and_then(|()| xattr_resolve_name(&name));
    if let Err(errno) = checked {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    if name == XATTR_NAME_CAPS {
        value = match caps_from_user(task, value) {
            Ok(value) => value,
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        };
    }
    // `XATTR_CREATE` against a side-tabled value: the attribute exists
    // (the read paths fall back to the side table), so this is EEXIST
    // even when the file's own store has never heard of it and would
    // happily accept the create.
    if flags & XATTR_CREATE != 0 && xattr_side_contains(&path, &name) {
        ctx.set_return(SyscallReturn::ok(XE_EXIST as u64));
        return;
    }
    let stored = match target {
        Some(XattrTarget::File(file)) => poll_blocking(file.set_xattr(&name, &value, flags as u32)),
        Some(XattrTarget::Dir(dir)) => poll_blocking(dir.set_xattr(&name, &value, flags as u32)),
        None => None,
    };
    match stored {
        Some(Ok(())) => {
            // The real store is authoritative now; a side entry left
            // behind would resurrect through the read fallback the
            // moment the real value is removed.
            xattr_side_remove(&path, &name);
            ctx.set_return(SyscallReturn::ok(0));
            return;
        }
        // `XATTR_REPLACE` of a side-tabled value the real store does
        // not hold: the attribute exists, so the replace lands in the
        // side table below instead of failing ENODATA.
        Some(Err(narf_filesystem::FsError::NotFound | narf_filesystem::FsError::NoData))
            if flags & XATTR_REPLACE != 0 && xattr_side_contains(&path, &name) => {}
        // `Unsupported` is ambiguous and the two readings need different
        // answers. For an ORDINARY xattr it means "this filesystem has no
        // xattr store", and falling through to the generic table below is
        // right. For an ACL name it is `posix_acl_fix_xattr_common`'s
        // `a_version != POSIX_ACL_XATTR_VERSION` -> -EOPNOTSUPP, and
        // falling through would STORE the rejected bytes raw — worse than
        // any errno, because a later read would hand back an ACL the
        // kernel refused.
        Some(Err(narf_filesystem::FsError::Unsupported)) if is_acl_xattr(&name) => {
            ctx.set_return(SyscallReturn::ok(XE_OPNOTSUPP as u64));
            return;
        }
        Some(Err(error)) => {
            if let Some(errno) = xattr_errno(error) {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        }
        None => {}
    }
    let key = (path, name);
    let mut g = XATTR_TABLE.lock();
    let m = g.get_or_insert_with(alloc::collections::BTreeMap::new);
    let exists = m.contains_key(&key);
    if flags & XATTR_CREATE != 0 && exists {
        ctx.set_return(SyscallReturn::ok(XE_EXIST as u64));
        return;
    }
    if flags & XATTR_REPLACE != 0 && !exists {
        ctx.set_return(SyscallReturn::ok(XE_NODATA as u64));
        return;
    }
    m.insert(key, value);
    ctx.set_return(SyscallReturn::ok(0));
}

/// `getxattr` / `lgetxattr` / `fgetxattr` core (name at arg1, value at
/// arg2, size at arg3).
fn xattr_get_core(
    path: alloc::string::String,
    name: alloc::string::String,
    ctx: &mut dyn TrapContext,
) {
    let target = xattr_target(&path);
    // `vfs_getxattr`: `xattr_permission(MAY_READ)`, then the handler lookup.
    if let Err(errno) = xattr_permission_check(target.as_ref(), &name, false, current_task_id())
        .and_then(|()| xattr_resolve_name(&name))
    {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    let fetched = match target {
        Some(XattrTarget::File(file)) => poll_blocking(file.get_xattr(&name)),
        Some(XattrTarget::Dir(dir)) => poll_blocking(dir.get_xattr(&name)),
        None => None,
    };
    match fetched {
        Some(Ok(value)) => {
            return xattr_return_value(ctx, &name, value);
        }
        // A real store answering `NotFound` / `NoData` does not settle
        // it: the value may be side-tabled from when the path named a
        // node without a store (overlay copy-up onto a store-backed
        // upper). Fall through to the side table; only a miss there is
        // ENODATA. Same shape as `exec_file_caps_xattr`.
        Some(Err(narf_filesystem::FsError::NotFound | narf_filesystem::FsError::NoData)) => {}
        Some(Err(error)) => {
            if let Some(errno) = xattr_errno(error) {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        }
        None => {}
    }
    let value = match xattr_side_get(&path, &name) {
        Some(v) => v,
        None => {
            ctx.set_return(SyscallReturn::ok(XE_NODATA as u64));
            return;
        }
    };
    xattr_return_value(ctx, &name, value);
}

/// The end of a getxattr of `name`: `value` as the caller is to see it, to the
/// buffer at arg2, whose size is arg3.
fn xattr_return_value(ctx: &mut dyn TrapContext, name: &str, value: alloc::vec::Vec<u8>) {
    let a = *ctx.args();
    let value = if name == XATTR_NAME_CAPS {
        caps_to_user(current_task_id(), value)
    } else {
        Ok(value)
    };
    match value {
        Ok(value) => xattr_copy_value(ctx, a.arg2, a.arg3 as usize, &value),
        Err(errno) => ctx.set_return(SyscallReturn::ok(errno as u64)),
    }
}

fn xattr_copy_value(ctx: &mut dyn TrapContext, ptr: u64, size: usize, value: &[u8]) {
    if size == 0 {
        ctx.set_return(SyscallReturn::ok(value.len() as u64));
    } else if size < value.len() {
        ctx.set_return(errno_ret(ERANGE));
    // SAFETY: `ptr` is the caller's output buffer; `copy_to_user`
    // range-validates and SMAP-brackets the write.
    } else if unsafe { copy_to_user(ptr, value) }.is_err() {
        ctx.set_return(errno_ret(EFAULT)); // EFAULT
    } else {
        ctx.set_return(SyscallReturn::ok(value.len() as u64));
    }
}

/// `listxattr` / `llistxattr` / `flistxattr` core (list at arg1, size at arg2).
fn xattr_list_core(path: alloc::string::String, ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let size = a.arg2 as usize;
    // `vfs_listxattr` makes no permission check at all: only
    // `security_inode_listxattr`, which commoncap does not implement. A
    // mode-000 file owned by someone else still lists (probed on Linux
    // 6.18), so demanding READ here answered EACCES where Linux succeeds.
    let target = xattr_target(&path);
    let listed = match target {
        Some(XattrTarget::File(file)) => poll_blocking(file.list_xattr()),
        Some(XattrTarget::Dir(dir)) => poll_blocking(dir.list_xattr()),
        None => None,
    };
    match listed {
        Some(Ok(mut names)) => {
            // Side-tabled names the real store does not hold are still
            // readable through the get fallback, so they list too —
            // otherwise `getcap` finds a value `listxattr` denies.
            for name in xattr_side_names(&path) {
                if !names
                    .split(|byte| *byte == 0)
                    .any(|listed| listed == name.as_bytes())
                {
                    names.extend_from_slice(name.as_bytes());
                    names.push(0);
                }
            }
            return xattr_copy_value(ctx, a.arg1, size, &names);
        }
        Some(Err(error)) => {
            if let Some(errno) = xattr_errno(error) {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        }
        None => {}
    }
    let mut names: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    {
        let g = XATTR_TABLE.lock();
        if let Some(m) = g.as_ref() {
            for (p, n) in m.keys() {
                if *p == path {
                    names.extend_from_slice(n.as_bytes());
                    names.push(0);
                }
            }
        }
    }
    if size == 0 {
        ctx.set_return(SyscallReturn::ok(names.len() as u64));
        return;
    }
    if size < names.len() {
        ctx.set_return(errno_ret(ERANGE)); // ERANGE
        return;
    }
    // SAFETY: a.arg1 is the user list buffer; copy_to_user range-validates it.
    if !names.is_empty() && unsafe { copy_to_user(a.arg1, &names) }.is_err() {
        ctx.set_return(errno_ret(EFAULT)); // EFAULT
        return;
    }
    ctx.set_return(SyscallReturn::ok(names.len() as u64));
}

/// `removexattr` / `lremovexattr` / `fremovexattr` core (name at arg1).
fn xattr_remove_core(
    path: alloc::string::String,
    name: alloc::string::String,
    ctx: &mut dyn TrapContext,
) {
    let task = current_task_id();
    if let Err(errno) = mnt_want_write(&path) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    let target = xattr_target(&path);
    // `vfs_removexattr`: `xattr_permission(MAY_WRITE)`, the LSM hook, then
    // the handler lookup in `__vfs_removexattr`.
    if let Err(errno) = xattr_permission_check(target.as_ref(), &name, true, task)
        .and_then(|()| xattr_caps_remove_check(&name, target.as_ref(), task))
        .and_then(|()| xattr_resolve_name(&name))
    {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    let removed = match target {
        Some(XattrTarget::File(file)) => poll_blocking(file.remove_xattr(&name)),
        Some(XattrTarget::Dir(dir)) => poll_blocking(dir.remove_xattr(&name)),
        None => None,
    };
    match removed {
        Some(Ok(())) => {
            // Clear any side entry too, or the read fallback would
            // resurrect the value just removed.
            xattr_side_remove(&path, &name);
            ctx.set_return(SyscallReturn::ok(0));
            return;
        }
        // The real store does not hold it, but the side table may
        // (overlay copy-up): removing that entry is the remove, and
        // only a miss in both stores is ENODATA.
        Some(Err(narf_filesystem::FsError::NotFound | narf_filesystem::FsError::NoData)) => {
            if xattr_side_remove(&path, &name) {
                ctx.set_return(SyscallReturn::ok(0));
            } else {
                ctx.set_return(SyscallReturn::ok(XE_NODATA as u64));
            }
            return;
        }
        Some(Err(error)) => {
            if let Some(errno) = xattr_errno(error) {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        }
        None => {}
    }
    let removed = {
        let mut g = XATTR_TABLE.lock();
        g.as_mut().map(|m| m.remove(&(path, name)).is_some())
    };
    if removed == Some(true) {
        ctx.set_return(SyscallReturn::ok(0));
    } else {
        ctx.set_return(SyscallReturn::ok(XE_NODATA as u64));
    }
}

// ── utime / utimes / futimesat / utimensat — real mtime updates ─────
//
// Backed by `FileOps::set_times` (wall-ns since epoch; MemFs stores and
// round-trips it through stat). Filesystems without the method — the
// synthetic ones — keep the old lenient behavior: the path is validated
// and the timestamp silently accepted, so `touch /dev/null`-style
// scripts don't regress. tar -x, cp -p, and make's newer-than checks
// are the consumers that need the real store.

/// Wall-clock now as ns since the epoch (the UTIME_NOW value).
fn wall_now_ns() -> u64 {
    let w = narf_scheduler::narf_time::now_wall();
    (w.secs.max(0) as u64).saturating_mul(1_000_000_000) + w.nanos as u64
}

/// A `timespec[2]` exactly as the caller supplied it — raw `(tv_sec,
/// tv_nsec)` pairs — or `None` for a NULL `times`. Validation is deferred
/// to [`utimes_request`] because Linux validates `tv_nsec` in `vfs_utimes`,
/// AFTER the lookup (probed on Linux 6.18: a bad `tv_nsec` on a missing path
/// is ENOENT, and on a bad descriptor EBADF).
pub(crate) type UtimesSpec = Option<[(i64, i64); 2]>;

pub(crate) const UTIME_NOW: i64 = 0x3FFF_FFFF;
pub(crate) const UTIME_OMIT: i64 = 0x3FFF_FFFE;

/// `fs/utimes.c::vfs_utimes`' reading of the times: `(atime, mtime,
/// touch)`, with `None` for an omitted slot. `touch` is Linux's ATTR_TOUCH
/// — times NULL, or both UTIME_NOW — which is the only form a non-owner
/// with write permission may use. Returns a negative errno.
fn utimes_request(times: UtimesSpec) -> Result<(Option<u64>, Option<u64>, bool), i64> {
    let now = wall_now_ns();
    let Some(t) = times else {
        return Ok((Some(now), Some(now), true));
    };
    // `nsec_valid`: UTIME_NOW / UTIME_OMIT, or 0..=999_999_999.
    let nsec_valid = |n: i64| n == UTIME_NOW || n == UTIME_OMIT || (0..1_000_000_000).contains(&n);
    if !nsec_valid(t[0].1) || !nsec_valid(t[1].1) {
        return Err(-EINVAL);
    }
    // "if (times && times[0].tv_nsec == UTIME_NOW && times[1].tv_nsec ==
    // UTIME_NOW) times = NULL;"
    if t[0].1 == UTIME_NOW && t[1].1 == UTIME_NOW {
        return Ok((Some(now), Some(now), true));
    }
    let slot = |(sec, nsec): (i64, i64)| match nsec {
        UTIME_OMIT => None,
        UTIME_NOW => Some(now),
        n => Some((sec.max(0) as u64).saturating_mul(1_000_000_000) + n as u64),
    };
    Ok((slot(t[0]), slot(t[1]), false))
}

/// `fs/attr.c::may_setattr` + `setattr_prepare` for a timestamp change.
///
/// ```text
/// ATTR_TIMES_SET: IS_IMMUTABLE || IS_APPEND -> -EPERM;
///                 !inode_owner_or_capable   -> -EPERM
/// ATTR_TOUCH:     IS_IMMUTABLE              -> -EPERM;
///                 !inode_owner_or_capable && inode_permission(MAY_WRITE) fails -> -EACCES
/// ```
///
/// So a stranger who can write the file may `touch` it but not set an
/// explicit time (probed on Linux 6.18). NARF checked neither, so any task
/// could back-date any file it could name. Returns a negative errno.
fn utimes_permission(target: &XattrTarget, touch: bool, task: u64) -> Result<(), i64> {
    let iflags = match target {
        XattrTarget::File(file) => file.inode_flags(),
        XattrTarget::Dir(_) => 0,
    };
    let (uid, gid, perms, is_dir) = target.meta();
    if !touch {
        if iflags & narf_filesystem::FS_PRIVILEGED_FL != 0 {
            return Err(-EPERM);
        }
        // `notify_change`, as for a chmod.
        if narf_filesystem::has_unmapped_id((uid, gid)) {
            return Err(-EOVERFLOW);
        }
        return if inode_owner_or_capable(task, uid, gid) {
            Ok(())
        } else {
            Err(-EPERM)
        };
    }
    if iflags & narf_filesystem::FS_IMMUTABLE_FL != 0 {
        return Err(-EPERM);
    }
    if inode_owner_or_capable(task, uid, gid) {
        return Ok(());
    }
    let writable = narf_filesystem::posix_access_ok_with_acl(
        narf_filesystem::FileOwner {
            uid,
            gid,
            perms,
            is_dir,
        },
        &accessor_for_inode(task, uid, gid),
        narf_filesystem::AccessRequest {
            read: false,
            write: true,
            exec: false,
        },
        target.access_acl().as_ref(),
    );
    if writable {
        Ok(())
    } else {
        Err(-EACCES)
    }
}

/// `fs/utimes.c::do_utimes` — the body behind utime / utimes / futimesat /
/// utimensat, with Linux's split:
///
/// ```text
/// if (filename == NULL && dfd != AT_FDCWD) return do_utimes_fd(dfd, times, flags);
/// return do_utimes_path(dfd, filename, times, flags);
/// ```
///
/// `do_utimes_fd`: `flags` must be 0 (EINVAL), then `fdget` (EBADF, and
/// O_PATH descriptors are not handed out), then `vfs_utimes`.
/// `do_utimes_path`: flags check (EINVAL), `user_path_at` (EFAULT / ENOENT
/// / ENOTDIR / EBADF), then `vfs_utimes`: tv_nsec (EINVAL), `mnt_want_write`
/// (EROFS), `notify_change` (EPERM / EACCES).
pub(crate) fn do_utimes(
    ctx: &mut dyn TrapContext,
    dfd: i64,
    path_ptr: u64,
    times: UtimesSpec,
    flags: u64,
) {
    const AT_FDCWD: i64 = -100;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;
    let task = current_task_id();
    let dfd = dfd as i32 as i64;

    if path_ptr == 0 && dfd != AT_FDCWD {
        if flags != 0 {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        let ops = if dfd < 0 {
            None
        } else {
            fd::with_table(task, |t| {
                let entry = t.get(dfd as u32)?;
                if t.status_flags(dfd as u32).unwrap_or(0) & crate::fd::O_PATH != 0 {
                    return None;
                }
                Some(entry.ops.clone())
            })
            .flatten()
        };
        match ops {
            Some(ops) => utimes_fd(ctx, task, dfd as u32, ops, times),
            None => ctx.set_return(errno_ret(EBADF)),
        }
        return;
    }

    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // A NULL pathname here (AT_FDCWD) is `getname(NULL)`: -EFAULT.
    let raw = match copy_user_cstr_checked(path_ptr, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    let raw: &str = if raw.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            ctx.set_return(errno_ret(ENOENT));
            return;
        }
        if dfd == AT_FDCWD {
            "."
        } else if dfd >= 0 {
            // LOOKUP_EMPTY names the descriptor itself; unlike `fdget`, a
            // path lookup accepts an O_PATH descriptor.
            let ops = fd::with_table(task, |t| t.get(dfd as u32).map(|e| e.ops.clone())).flatten();
            match ops {
                Some(ops) => utimes_fd(ctx, task, dfd as u32, ops, times),
                None => ctx.set_return(errno_ret(EBADF)),
            }
            return;
        } else {
            ctx.set_return(errno_ret(EBADF));
            return;
        }
    } else {
        &raw
    };
    let effective = match resolve_at_path(task, dfd, raw) {
        Ok(p) => p,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    let path = resolve_from_pin(task, &effective);
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    let target = resolve_file_absolute_ext(&path, follow)
        .map(XattrTarget::File)
        .or_else(|| resolve_dir_absolute(&path).map(XattrTarget::Dir));
    // A node only `stat` can see (a synthetic filesystem) still exists; it
    // keeps the old lenient accept, since there is nothing to stamp.
    if target.is_none() {
        if let Err(error) = stat_ino_path_dir_aware_ext(&path, follow) {
            ctx.set_return(errno_ret(path_lookup_errno(&path, Some(error))));
            return;
        }
    }
    let (atime, mtime, touch) = match utimes_request(times) {
        Ok(req) => req,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // `vfs_utimes` -> `mnt_want_write`: stamping a timestamp is a write.
    if let Err(errno) = mnt_want_write(&path) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    let mut is_dir = false;
    if let Some(target) = target.as_ref() {
        if let Err(errno) = utimes_permission(target, touch, task) {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
        match target {
            // Filesystems without `set_times` keep the lenient accept: the
            // path was validated, and there is no store to update.
            XattrTarget::File(file) => {
                let _ = poll_blocking(file.set_times_async(atime, mtime));
                is_dir = file.as_dir().is_some();
            }
            XattrTarget::Dir(_) => is_dir = true,
        }
    }
    // inotify: a successful timestamp change is IN_ATTRIB on the path.
    crate::mqueue::notify_attrib(&path, is_dir);
    ctx.set_return(SyscallReturn::ok(0));
}

/// `vfs_utimes` on the file behind a descriptor.
fn utimes_fd(
    ctx: &mut dyn TrapContext,
    task: u64,
    fd: u32,
    ops: alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    times: UtimesSpec,
) {
    let (atime, mtime, touch) = match utimes_request(times) {
        Ok(req) => req,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // Only inodes whose ownership NARF models faithfully are gated: an
    // anonymous object (pipe, socket, eventfd) reports the default (0, 0)
    // owner, which would wrongly refuse its own creator.
    let modelled = matches!(
        ops.stat().mode.file_type,
        narf_filesystem::FileType::File | narf_filesystem::FileType::Dir
    );
    let target = XattrTarget::File(ops);
    if modelled {
        if let Err(errno) = utimes_permission(&target, touch, task) {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    }
    if let XattrTarget::File(ops) = target {
        // set_times is lenient — unsupported FileOps → 0.
        let _ = poll_blocking(ops.set_times_async(atime, mtime));
    }
    // inotify: a timestamp change is IN_ATTRIB on the fd's file.
    crate::mqueue::notify_attrib_fd(task, fd);
    ctx.set_return(SyscallReturn::ok(0));
}

/// The `timeval[2]` shared by utimes(235) and futimesat(261), read and
/// checked the way `do_futimesat` does it — BEFORE the pathname is looked
/// at (probed on Linux 6.18: `utimes(bad_ptr, {usec = 1000000})` is
/// EINVAL):
///
/// ```text
/// if (copy_from_user(&times, utimes, sizeof(times))) return -EFAULT;
/// if (times[0].tv_usec >= 1000000 || times[0].tv_usec < 0 ||
///     times[1].tv_usec >= 1000000 || times[1].tv_usec < 0) return -EINVAL;
/// ```
///
/// The usec check also catches UTIME_NOW / UTIME_OMIT, which only
/// utimensat may use. Returns a positive errno.
pub(crate) fn utimes_read_timeval(tv_ptr: u64) -> Result<UtimesSpec, i64> {
    if tv_ptr == 0 {
        return Ok(None);
    }
    let mut buf = [0u8; 32];
    // SAFETY: non-zero user timeval[2] pointer; copy_from_user
    // range-validates and SMAP-brackets the 32-byte read.
    if unsafe { copy_from_user(&mut buf, tv_ptr) }.is_err() {
        return Err(EFAULT);
    }
    let word = |o: usize| i64::from_ne_bytes(buf[o..o + 8].try_into().unwrap());
    let (s0, u0, s1, u1) = (word(0), word(8), word(16), word(24));
    if !(0..1_000_000).contains(&u0) || !(0..1_000_000).contains(&u1) {
        return Err(EINVAL);
    }
    Ok(Some([(s0, u0 * 1_000), (s1, u1 * 1_000)]))
}

// ── iovec / mm helpers shared by process_madvise and migrate_pages ───
//
// process_vm_readv / process_vm_writev live in `remote_vm.rs`.

/// Read `count` `struct iovec { void *base; size_t len; }` (16 B each).
fn read_iovecs(arr_ptr: u64, count: usize) -> Option<alloc::vec::Vec<(u64, u64)>> {
    let mut out = alloc::vec::Vec::with_capacity(count);
    for i in 0..count {
        let entry = arr_ptr.checked_add((i as u64) * 16)?;
        let mut buf = [0u8; 16];
        // SAFETY: copy_from_user range-validates `entry` and SMAP-brackets
        // the 16-byte iovec read in the caller's address space.
        unsafe { copy_from_user(&mut buf, entry) }.ok()?;
        let base = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        out.push((base, len));
    }
    Some(out)
}

/// Do `a` and `b` share one `mm`? Always true within a thread group
/// (CLONE_THREAD requires CLONE_VM); otherwise compare address spaces, which
/// also covers CLONE_VM-without-CLONE_THREAD children.
pub(crate) fn shares_mm(a: u64, b: u64) -> bool {
    if same_thread_group(a, b) {
        return true;
    }
    match (
        narf_scheduler::address_space_of_live(narf_scheduler::TaskId(a)),
        narf_scheduler::address_space_of_live(narf_scheduler::TaskId(b)),
    ) {
        (Some(x), Some(y)) => Arc::ptr_eq(&x, &y),
        _ => false,
    }
}

/// The `pid` → mm step of migrate_pages(2) / move_pages(2): `pid ?
/// find_task_by_vpid(pid) : current` (-ESRCH), then
/// `ptrace_may_access(PTRACE_MODE_READ_REALCREDS)` (-EPERM). A thread of the
/// caller's own process (a non-leader's tid included) names the caller's mm.
///
/// LINUX-GAP: NARF cannot operate on a foreign mm here, so any task whose mm
/// the caller does not share is refused with -EPERM even when Linux's
/// credential check would let a privileged caller through.
pub(crate) fn resolve_mm_target(caller: u64, pid: i32) -> Result<(), i64> {
    if pid == 0 {
        return Ok(());
    }
    let target = find_task_by_vpid(caller, pid).ok_or(ESRCH)?;
    if !ptrace_may_access(caller, target) || !shares_mm(caller, target) {
        return Err(EPERM);
    }
    Ok(())
}

// ── NUMA memory policy: set_mempolicy / get_mempolicy / mbind ─────────
//
// Memory policy is *enforced*: the per-task default policy and per-range
// (mbind) policies are stored here, and the page-fault path publishes
// the policy in force for the faulting address into
// `narf_memory::mempolicy` so the per-node buddy allocator steers the
// fresh frame to the chosen node (see `publish_mempolicy_for_fault`).
// The mode's low bits select the policy; the high bits carry MPOL_F_*
// flags which we preserve in the stored value so get_mempolicy reflects
// them, but they don't affect allocation steering.

const MPOL_PREFERRED_MANY: u32 = 5;
const MPOL_WEIGHTED_INTERLEAVE: u32 = 6;
const MPOL_F_RELATIVE_NODES: u32 = 1 << 14;
const MPOL_F_STATIC_NODES: u32 = 1 << 15;
const MPOL_F_NUMA_BALANCING: u32 = 1 << 13;
const MPOL_MODE_FLAGS: u32 = MPOL_F_STATIC_NODES | MPOL_F_RELATIVE_NODES | MPOL_F_NUMA_BALANCING;

// Online NUMA node count via a weak hook (userspace avoids a direct
// narf-acpi dep to keep the kernel image under lld's orphan-placement
// threshold — see filesystem/src/sysfs.rs). `narf-frame` provides it.
extern "Rust" {
    fn narf_numa_node_count() -> u32;
    fn narf_cpu_to_node(cpu: u32) -> u32;
    fn narf_phys_to_node(addr: u64) -> u32;
}

#[inline]
fn numa_node_count() -> u32 {
    // SAFETY: narf-frame provides the `#[no_mangle]` definition.
    unsafe { narf_numa_node_count() }.max(1)
}

#[inline]
fn numa_node_for_cpu(cpu: u32) -> u32 {
    // SAFETY: narf-frame provides the `#[no_mangle]` definition.
    unsafe { narf_cpu_to_node(cpu) }
}

#[inline]
fn numa_node_for_phys(phys: u64) -> u32 {
    // SAFETY: narf-frame provides the `#[no_mangle]` definition.
    unsafe { narf_phys_to_node(phys) }
}

fn mapped_phys(as_ref: &AddressSpace, va: u64) -> Option<u64> {
    let page = VirtAddr::new(va & !0xFFF);
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: the live AddressSpace owns `root`; this is a read-only walk.
        unsafe { narf_memory::x86_64::paging::translate(as_ref.root, page) }.map(|p| p.as_u64())
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: the live AddressSpace owns `root`; this is a read-only walk.
        unsafe { narf_memory::aarch64::paging::translate(as_ref.root, page) }.map(|p| p.as_u64())
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (as_ref, page);
        None
    }
}

// get_mempolicy `flags` bits (uapi/linux/mempolicy.h).
const MPOL_F_NODE: u32 = 1 << 0; // return the node id, not the mode
const MPOL_F_ADDR: u32 = 1 << 1; // query the policy at `addr`
const MPOL_F_MEMS_ALLOWED: u32 = 1 << 2; // return the allowed-nodes mask

/// One stored policy: mode (with flags), first-word nodemask, and optional
/// BIND distance anchor installed by set_mempolicy_home_node(2).
#[derive(Copy, Clone)]
struct StoredPolicy {
    mode: u32,
    nodemask: u64,
    home_node: u32,
}

impl StoredPolicy {
    const DEFAULT: Self = Self {
        mode: 0,
        nodemask: 0,
        home_node: u32::MAX,
    };
}

/// Per-task default policy (set_mempolicy).
static MEMPOLICY_TABLE: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u64, StoredPolicy>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

/// Range policies (mbind), keyed by ADDRESS-SPACE identity; each entry
/// covers `[start, start+len)`.
///
/// Linux keeps these in `vma->vm_policy` (`mm/mempolicy.c:1029`), which
/// lives in `mm_struct`. `CLONE_VM` shares that mm outright
/// (`kernel/fork.c:1579-1581`: `mmget(oldmm); mm = oldmm;`), so every
/// thread of a process sees ONE set of range policies, and the set
/// outlives whichever thread happened to call `mbind`. Keying by task id
/// would give each thread a private set and would retire the ranges when
/// that thread exited while its siblings still shared the mm.
///
/// Contrast `MEMPOLICY_TABLE`, which is correctly per-task: `set_mempolicy`
/// writes `current->mempolicy` (`mm/mempolicy.c:1091-1092`) and every clone
/// takes its own copy (`kernel/fork.c:2156`).
#[allow(clippy::type_complexity)]
static MBIND_TABLE: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u64, alloc::vec::Vec<(u64, u64, StoredPolicy)>>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

/// Monotonic fault-path gate. False proves both policy tables have always been
/// empty/default, letting ordinary anonymous faults avoid two IRQ-safe global
/// lock acquisitions. Writers publish true before inserting policy state.
static CUSTOM_MEMPOLICY_POSSIBLE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Whether any task or address space could carry non-default NUMA policy
/// state. Writers publish this before inserting table rows and it never
/// returns to false, so a false load proves every policy/inheritance table is
/// still empty without taking their four global IRQ-safe locks.
#[inline]
fn custom_mempolicy_possible() -> bool {
    CUSTOM_MEMPOLICY_POSSIBLE.load(core::sync::atomic::Ordering::Acquire)
}

/// Linux keeps `il_prev`/`il_weight` in task state. NARF stores the equivalent
/// monotonically increasing sequence position by task ID so CPU migration
/// cannot restart or duplicate an interleave cycle.
static INTERLEAVE_INDEX_TABLE: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u64, u64>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

/// How far the NUMA-balancing scan has walked, keyed by ADDRESS SPACE.
///
/// This is Linux's `mm->numa_next_scan`: the cursor names a position in a
/// particular address space, so it belongs to the mm and every CLONE_VM
/// thread shares one. Keeping it per task made each thread of a process
/// walk the same address space independently, so an N-thread process
/// sampled the same pages N times over and no thread's progress advanced
/// any other's. The number of passes it has made and who touched the sampled
/// pages go with it.
static NUMA_SCAN_CURSOR: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u64, crate::numa_faults::Scan>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

/// Change the scan of an address space, which starts at the floor.
fn with_numa_scan<R>(scope: u64, f: impl FnOnce(&mut crate::numa_faults::Scan) -> R) -> R {
    f(NUMA_SCAN_CURSOR
        .lock()
        .get_or_insert_with(alloc::collections::BTreeMap::new)
        .entry(scope)
        .or_insert(crate::numa_faults::Scan::at(AddressSpace::USER_FIXED_FLOOR)))
}

/// When this task next samples a page (`p->node_stamp`), in ns of its CPU
/// time, keyed by TASK. The period it adds each time is its
/// `numa_scan_period` (`numa_faults::TaskNuma`).
///
/// Linux's `p->numa_scan_period` / `p->node_stamp` really are per task —
/// `init_numa_balancing` staggers a new thread's start against its
/// siblings precisely so that threads sharing one mm do not all scan on
/// the same tick. Pacing is per task; the position is not.
static NUMA_BALANCE_TICKS: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u64, u64>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

/// The first scan is always delayed: a fresh mm gets
/// `numa_next_scan = jiffies + scan_delay`, a new task starts with a
/// `node_stamp` of 0 and waits a period, and a new thread gets a stagger on
/// top. Only an explicit `mbind` asks to start promptly.
const NUMA_TICKS_DELAYED: u64 = 0;
const NUMA_TICKS_PROMPT: u64 = u64::MAX;

fn ensure_numa_balance_state(task: u64) {
    NUMA_BALANCE_TICKS
        .lock()
        .get_or_insert_with(alloc::collections::BTreeMap::new)
        .insert(task, NUMA_TICKS_PROMPT);
    // The cursor belongs to the address space.
    with_numa_scan(mbind_scope(), |_| ());
}

fn start_numa_balance_range(task: u64, cursor: u64) {
    ensure_numa_balance_state(task);
    with_numa_scan(mbind_scope(), |scan| scan.cursor = cursor & !0xFFF);
}

/// Retire an address space's scan cursor, alongside its `mbind` ranges.
pub(crate) fn drop_address_space_numa_cursor(address_space_id: u64) {
    if let Some(m) = NUMA_SCAN_CURSOR.lock().as_mut() {
        m.remove(&address_space_id);
    }
}

fn task_interleave_index(task: u64, advance: bool) -> u64 {
    let mut table = INTERLEAVE_INDEX_TABLE.lock();
    let index = table
        .get_or_insert_with(alloc::collections::BTreeMap::new)
        .entry(task)
        .or_insert(0);
    let current = *index;
    if advance {
        *index = index.wrapping_add(1);
    }
    current
}

fn mpol_mode_valid(mode: u32) -> bool {
    matches!(mode & !MPOL_MODE_FLAGS, 0..=MPOL_WEIGHTED_INTERLEAVE)
}

fn mpol_policy_shape_valid(mode: u32, nodemask: u64) -> bool {
    let flags = mode & MPOL_MODE_FLAGS;
    if flags == (MPOL_F_STATIC_NODES | MPOL_F_RELATIVE_NODES) {
        return false;
    }
    let base = mode & !MPOL_MODE_FLAGS;
    if flags & MPOL_F_NUMA_BALANCING != 0
        && !matches!(base, narf_memory::MPOL_BIND | MPOL_PREFERRED_MANY)
    {
        return false;
    }
    match base {
        narf_memory::MPOL_DEFAULT | narf_memory::MPOL_LOCAL => nodemask == 0 && flags == 0,
        narf_memory::MPOL_PREFERRED => nodemask != 0 || flags == 0,
        narf_memory::MPOL_BIND
        | narf_memory::MPOL_INTERLEAVE
        | MPOL_PREFERRED_MANY
        | MPOL_WEIGHTED_INTERLEAVE => nodemask != 0,
        _ => false,
    }
}

/// Resolve a sampled NUMA hint fault. The backing remains owned while its
/// leaf is absent; this either migrates it to the accessing CPU's allowed
/// node or restores the original mapping.
pub fn handle_numa_hint_fault(va: u64) -> bool {
    let Some(as_ref) = active_user_as() else {
        return false;
    };
    let page = VirtAddr::new(va & !0xFFF);
    if !as_ref.take_numa_hint(page) {
        return false;
    }
    let task = current_task_id();
    let policy = resolve_policy(task, va);
    let allowed = narf_scheduler::task_mems_allowed(task);
    let targets = mpol_effective_nodemask(policy, allowed);
    let cpu = narf_lib::percpu::current_cpu() as u32;
    let local = numa_node_for_cpu(cpu) as usize;
    let node = || {
        let (perms, phys) = as_ref.page_backing(page)?;
        (phys.raw() != 0).then(|| (perms, numa_node_for_phys(phys.raw()) as usize))
    };
    let before = node();
    // `numa_migrate_check` found the page misplaced.
    let misplaced = policy.mode & MPOL_F_NUMA_BALANCING != 0
        && (targets >> local) & 1 != 0
        && before.is_some_and(|(_, node)| node != local);
    if misplaced {
        // SAFETY: the sampled page belongs to the active address space and
        // remains resident/owned while its leaf is temporarily absent.
        let _ = unsafe { as_ref.migrate_page_to_node(page, local) };
    }
    if let (Some((_, before)), Some((perms, node))) = (before, node()) {
        let scope = as_ref.identity();
        let (last, passes) = with_numa_scan(scope, |scan| {
            (scan.touch(page.as_u64(), task, cpu), scan.passes)
        });
        let rss_pages = as_ref.memory_stats().resident_pages;
        let wait = crate::task::with_task_local(task, |t| {
            let touch = crate::numa_faults::Touch {
                node,
                migrated: node != before,
                last: last.map(|(task, _)| task),
                running: last.map_or(0, |(_, cpu)| {
                    narf_scheduler::dbg_cpu_current_task(cpu as usize)
                }),
                passes,
                writable: perms.contains(narf_memory::RegionPerms::WRITE),
                cpu_node: local,
                local: before == local,
                migrate_failed: misplaced && node == before,
                runtime_ns: t.cputime.sample().total_ns(),
                exec_start_ns: t.cputime.exec_start_ns(),
                load_sum: u64::from(t.cputime.load().load_sum),
                rss_pages,
            };
            let visible = task_to_linux_tid_raw(task).unwrap_or(task);
            t.numa.fault(task, visible, &touch, numa_nearest_with_cpus)
        })
        .flatten();
        if let Some(period_ms) = wait {
            let next = narf_scheduler::narf_time::monotonic_ns()
                .saturating_add(u64::from(period_ms) * 1_000_000);
            with_numa_scan(scope, |scan| scan.next_scan_ns = next);
        }
    }
    // migrate_page_to_node's already-local fast path intentionally does not
    // rewrite a leaf. Always remap, also providing rollback after ENOMEM.
    // SAFETY: the hint record proves this active AS retains the page backing.
    unsafe { as_ref.remap_page(page) }.is_ok()
}

/// `mm->numa_scan_seq`.
fn numa_scan_passes(scope: u64) -> u64 {
    (NUMA_SCAN_CURSOR.lock().as_ref())
        .and_then(|scans| scans.get(&scope))
        .map_or(0, |scan| scan.passes)
}

/// `numa_nearest_node(node, N_CPU)`.
fn numa_nearest_with_cpus(node: usize) -> usize {
    extern "Rust" {
        fn narf_node_distance(from: u32, to: u32) -> u32;
    }
    (0..narf_lib::smp::online_count())
        .map(numa_node_for_cpu)
        .min_by_key(|&near| {
            // SAFETY: narf-frame provides the `#[no_mangle]` definition,
            // which takes plain node ids and returns a distance.
            let distance = unsafe { narf_node_distance(node as u32, near) };
            (near as usize != node, distance)
        })
        .map_or(node, |near| near as usize)
}

/// Allocation-free periodic sampler called on timer return to user mode.
/// One page is protected per 256 ticks and the scan cursor advances across
/// VMAs, bounding both IRQ work and hint-fault frequency.
pub fn numa_balance_tick() {
    // Counts-only syscall tracing snapshots on the timer cadence, so selected
    // syscalls need only update their CPU-local counters. The hook defers its
    // actual report to executor context; this timer return may be IRQ context.
    #[cfg(feature = "syscall-trace")]
    crate::syscall::syscall_trace_timer_tick();

    // Perf counter multiplexing no longer rides this user-mode return: like
    // Linux's perf_mux_hrtimer_handler it runs from a per-CPU pinned hrtimer
    // (perf_event.rs), so a task blocked or running in the kernel rotates too.

    // RLIMIT_CPU, sampled where Linux samples process CPU timers. It must
    // run ahead of the NUMA early-return below, which bails for any task
    // without a balancing entry — that is nearly every task, and putting the
    // check after it would have made the limit fire for almost nobody.
    rlimit_cpu_tick(current_task_id());

    const SEARCH_BUDGET: usize = 16;
    let task = current_task_id();
    // Pacing is per task: this tick belongs to THIS thread, and a thread
    // with no entry is not being balanced at all.
    if NUMA_BALANCE_TICKS
        .lock()
        .as_ref()
        .is_none_or(|table| !table.contains_key(&task))
    {
        return;
    }
    // `task_tick_numa`: by CPU time, so that busy threads drive the scan.
    let Some((runtime, period_ms)) = crate::task::with_task_local(task, |t| {
        (t.cputime.sample().total_ns(), t.numa.scan_period())
    }) else {
        return;
    };
    let first = {
        let mut table = NUMA_BALANCE_TICKS.lock();
        let Some(stamp) = table.as_mut().and_then(|t| t.get_mut(&task)) else {
            return;
        };
        let period = u64::from(period_ms) * 1_000_000;
        if *stamp == NUMA_TICKS_PROMPT {
            *stamp = runtime;
            false
        } else if runtime > stamp.saturating_add(period) {
            let first = *stamp == NUMA_TICKS_DELAYED;
            *stamp += period;
            first
        } else {
            return;
        }
    };
    // The position is per address space, so it has to be resolved from the
    // live AS rather than from the task — every CLONE_VM thread advances
    // one shared walk instead of each repeating it.
    let Some(as_ref) = active_user_as() else {
        return;
    };
    let scope = as_ref.identity();
    let period_ms = match first {
        true => {
            let rss = as_ref.memory_stats().resident_pages;
            crate::task::with_task_local(task, |t| t.numa.start_scan(rss)).unwrap_or(period_ms)
        }
        false => period_ms,
    };
    // `task_numa_work`: one thread of the address space per period.
    let now = narf_scheduler::narf_time::monotonic_ns();
    let due = with_numa_scan(scope, |scan| {
        let due = now >= scan.next_scan_ns;
        if due {
            scan.next_scan_ns = now.saturating_add(u64::from(period_ms) * 1_000_000);
        }
        due
    });
    if !due {
        return;
    }
    // "Delay this task enough that another task of this mm will likely win
    // the next time around."
    let tick_ns = 1_000_000_000 / narf_scheduler::narf_time::timer::HZ;
    if let Some(stamp) = NUMA_BALANCE_TICKS
        .lock()
        .as_mut()
        .and_then(|t| t.get_mut(&task))
    {
        *stamp = stamp.saturating_add(2 * tick_ns);
    }
    let mut next = with_numa_scan(scope, |scan| scan.cursor);
    for _ in 0..SEARCH_BUDGET {
        let candidate = as_ref
            .next_numa_hint_candidate(VirtAddr::new(next))
            .or_else(|| {
                // `reset_ptenuma_scan`.
                with_numa_scan(scope, |scan| scan.passes += 1);
                as_ref.next_numa_hint_candidate(VirtAddr::new(AddressSpace::USER_FIXED_FLOOR))
            });
        let Some(candidate) = candidate else {
            return;
        };
        next = candidate.as_u64().saturating_add(4096);
        let policy = resolve_policy(task, candidate.as_u64());
        if policy.mode & MPOL_F_NUMA_BALANCING == 0 {
            continue;
        }
        // SAFETY: candidate was obtained from this live AS's resident table;
        // the method revalidates it under the region lock.
        if unsafe { as_ref.protect_numa_hint_page(candidate) }.unwrap_or(false) {
            with_numa_scan(scope, |scan| scan.cursor = next);
            return;
        }
    }
    with_numa_scan(scope, |scan| {
        scan.cursor = next;
        scan.next_scan_ns = 0;
    });
    // Continue the bounded walk on the next tick until it reaches an
    // eligible policy range; the long interval begins only after a page has
    // actually been sampled. Pacing is this task's, so only this task
    // hurries — its siblings keep their own stagger.
    if let Some(stamp) = NUMA_BALANCE_TICKS
        .lock()
        .as_mut()
        .and_then(|t| t.get_mut(&task))
    {
        *stamp = NUMA_TICKS_PROMPT;
    }
}

/// Resolve a user nodemask against the task's current cpuset constraint.
///
/// STATIC keeps physical node identities. RELATIVE treats each set bit as
/// an ordinal into the allowed-node set, folding ordinals modulo its weight
/// like Linux `nodes_fold` + `nodes_onto`. An empty result after a cpuset
/// rebind falls back to the allowed set.
fn mpol_effective_nodemask(policy: StoredPolicy, allowed: u64) -> u64 {
    let allowed = allowed & ((1u64 << narf_memory::FRAME_MAX_NUMA_NODES) - 1);
    if allowed == 0 || policy.nodemask == 0 {
        return policy.nodemask & allowed;
    }
    let flags = policy.mode & MPOL_MODE_FLAGS;
    let effective = if flags & MPOL_F_RELATIVE_NODES != 0 {
        let weight = allowed.count_ones();
        let mut ordinals = 0u64;
        for bit in 0..64u32 {
            if (policy.nodemask >> bit) & 1 != 0 {
                ordinals |= 1u64 << (bit % weight);
            }
        }
        let mut mapped = 0u64;
        let mut ordinal = 0u32;
        for node in 0..narf_memory::FRAME_MAX_NUMA_NODES as u32 {
            if (allowed >> node) & 1 == 0 {
                continue;
            }
            if (ordinals >> ordinal) & 1 != 0 {
                mapped |= 1u64 << node;
            }
            ordinal += 1;
        }
        mapped
    } else {
        policy.nodemask & allowed
    };
    if effective == 0 {
        allowed
    } else {
        effective
    }
}

fn mpol_initial_nodemask_valid(mode: u32, nodemask: u64, allowed: u64) -> bool {
    nodemask == 0 || mode & MPOL_F_RELATIVE_NODES != 0 || nodemask & allowed != 0
}

/// Identity of the address space that owns `mbind` range policies.
///
/// The same key `mapped_file` and `mseal` use, retired through the same
/// address-space drop hook, so a stale entry can never be inherited by a
/// later address space.
///
/// Zero when no address space is installed. That is the reserved
/// "unassigned" sentinel (`allocate_address_space_id` hands out 1 and up),
/// so it can never collide with a live address space — it exists for the
/// ABI harness, which installs no per-task AS and would otherwise have no
/// stable key to store a binding under and read it back from.
fn mbind_scope() -> u64 {
    current_address_space()
        .map(|space| space.identity())
        .unwrap_or(0)
}

/// Copy the parent's `mbind` range policies into a freshly forked address
/// space.
///
/// `fork(2)` gives the child its own mm whose VMAs carry COPIES of the
/// parent's policies — `dup_mmap` calls `vma_dup_policy`
/// (`mm/mempolicy.c:2802`) for every VMA it duplicates. Without this the
/// child silently reverted to `MPOL_DEFAULT`, so a process that bound a
/// region and then forked had its placement quietly undone in the child.
///
/// `CLONE_VM` does not come through here: it shares the parent's address
/// space outright (`kernel/fork.c:1579`), so it shares the ranges already,
/// which is exactly why they are keyed by address space rather than task.
pub(crate) fn fork_address_space_mbind_ranges(parent_id: u64, child_id: u64) {
    if parent_id == child_id || !custom_mempolicy_possible() {
        return;
    }
    // `dup_mmap` duplicates no `VM_DONTCOPY` VMA, so no policy of one.
    let dont_copy = crate::mapped_file::dont_copy_ranges(parent_id);
    let mut table = MBIND_TABLE.lock();
    let Some(map) = table.as_mut() else {
        return;
    };
    let Some(mut inherited) = map.get(&parent_id).cloned() else {
        return;
    };
    for (base, len) in dont_copy {
        mbind_remove_range(&mut inherited, base, base.saturating_add(len));
    }
    map.insert(child_id, inherited);
}

/// Copy the parent's interleave cursor to a new child.
///
/// `il_prev` is a plain `task_struct` field (`include/linux/sched.h:1355`)
/// that `copy_process` never resets, so `arch_dup_task_struct`'s struct
/// copy carries it to every child — thread or forked process alike. Only
/// `set_mempolicy` resets it, and only when installing an interleave policy
/// (`mm/mempolicy.c:1095`). Starting every child at 0 instead restarted the
/// round-robin, so a forked child re-walked nodes its parent had already
/// used.
pub(crate) fn interleave_index_fork(parent_task: u64, child_task: u64) {
    if parent_task == child_task || !custom_mempolicy_possible() {
        return;
    }
    let mut table = INTERLEAVE_INDEX_TABLE.lock();
    let Some(map) = table.as_mut() else {
        return;
    };
    let Some(inherited) = map.get(&parent_task).copied() else {
        return;
    };
    map.insert(child_task, inherited);
}

/// Seed a new child's NUMA-balancing pacing.
///
/// Only the PACING is seeded here. The scan position lives with the address
/// space now, so the CLONE_VM split `init_numa_balancing()` draws
/// (`kernel/sched/fair.c:3620`) falls out of the keying instead of being
/// re-implemented: a thread shares its parent's scope and therefore its
/// parent's cursor, while a forked child's new scope has no cursor yet and
/// starts at the floor. That is exactly Linux's "keep the position, it
/// lives in the shared mm" versus "reset the mm's scan state".
///
/// The first scan is delayed either way — a fresh mm gets
/// `numa_next_scan = jiffies + scan_delay`, a new thread gets a
/// `node_stamp` stagger — so the child's counter starts at
/// `NUMA_TICKS_DELAYED`.
///
/// A child that inherited nothing was never scanned again: the tick handler
/// early-returns for any task with no pacing entry, so a forked child of a
/// balancing process silently stopped being balanced.
pub(crate) fn numa_balance_fork(parent_task: u64, child_task: u64) {
    if parent_task == child_task || !custom_mempolicy_possible() {
        return;
    }
    let mut table = NUMA_BALANCE_TICKS.lock();
    let Some(map) = table.as_mut() else {
        return;
    };
    if !map.contains_key(&parent_task) {
        return;
    }
    map.insert(child_task, NUMA_TICKS_DELAYED);
}

/// Fused fork inheritance for the three NUMA tables: the task mempolicy
/// ([`mempolicy_fork`]), the interleave cursor ([`interleave_index_fork`]),
/// and the NUMA-balancing pacing ([`numa_balance_fork`]).
///
/// Fork used to call the three separately, paying the
/// `custom_mempolicy_possible()` gate check three times plus three
/// table lock/unlock pairs. The gate is one atomic load, so the saving is
/// the two redundant gate evaluations and the call/lookup repetition, not
/// the lock itself — each table still takes its own lock, in the same
/// order as the separate calls, so no lock-ordering hazard is introduced.
/// The individual functions stay for the abi_mem tests that exercise each
/// table on its own. Semantics are
/// identical: when the gate is closed or a table has no parent row, that
/// row is skipped exactly as the separate call would skip it.
pub(crate) fn numa_fork(parent_task: u64, child_task: u64) {
    if parent_task == child_task || !custom_mempolicy_possible() {
        return;
    }
    {
        let mut table = MEMPOLICY_TABLE.lock();
        if let Some(map) = table.as_mut() {
            if let Some(inherited) = map.get(&parent_task).copied() {
                map.insert(child_task, inherited);
            }
        }
    }
    {
        let mut table = INTERLEAVE_INDEX_TABLE.lock();
        if let Some(map) = table.as_mut() {
            if let Some(inherited) = map.get(&parent_task).copied() {
                map.insert(child_task, inherited);
            }
        }
    }
    {
        let mut table = NUMA_BALANCE_TICKS.lock();
        if let Some(map) = table.as_mut() {
            if map.contains_key(&parent_task) {
                map.insert(child_task, NUMA_TICKS_DELAYED);
            }
        }
    }
    let (Some(parent), Some(child)) = (
        crate::task::task_get(parent_task),
        crate::task::task_get(child_task),
    ) else {
        return;
    };
    if Arc::ptr_eq(&parent.process_cputime, &child.process_cputime) {
        child.numa.start_thread(&parent.numa);
        // `init_numa_balancing` of a new thread: stagger when scans start.
        let users = thread_group_live_count(task_to_pid_raw(parent_task).unwrap_or(parent_task));
        let rss = current_address_space().map_or(0, |space| space.memory_stats().resident_pages);
        let tick_ns = 1_000_000_000 / narf_scheduler::narf_time::timer::HZ;
        let delay = parent.numa.thread_delay_ns(users, rss, tick_ns);
        if let Some(stamp) = NUMA_BALANCE_TICKS
            .lock()
            .as_mut()
            .and_then(|m| m.get_mut(&child_task))
        {
            *stamp = delay;
        }
    }
}

/// Test accessor: the policy stored for `task`, as (mode, nodemask,
/// home_node). `None` when the task has no policy of its own — which is
/// what an un-inherited child looks like.
#[doc(hidden)]
pub fn __test_task_mempolicy(task: u64) -> Option<(u32, u64, u32)> {
    MEMPOLICY_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).copied())
        .map(|p| (p.mode, p.nodemask, p.home_node))
}

// ── Per-task I/O accounting (`/proc/<pid>/io`) ────────────────────────

pub use crate::io_accounting::TaskIoAccounting;

/// Account one read-family syscall.
///
/// `vfs_read` (`fs/read_write.c:533`):
///
/// ```c
/// if (ret > 0) {
///         ...
///         add_rchar(current, ret);
/// }
/// inc_syscr(current);
/// ```
///
/// The asymmetry is the ABI: the byte counter moves only on a positive
/// return, while the syscall counter counts every ATTEMPT — a read that
/// failed, or returned 0 at EOF, still shows up in `syscr`.
pub(crate) fn io_account_read(task: u64, ret: i64) {
    crate::task::with_task_local(task, |owner| owner.io_accounting.read(ret));
}

/// Account one write-family syscall. Same asymmetry as the read side
/// (`fs/read_write.c:622`).
pub(crate) fn io_account_write(task: u64, ret: i64) {
    crate::task::with_task_local(task, |owner| owner.io_accounting.write(ret));
}

/// The bytes half of [`io_account_read`] / [`io_account_write`] alone, for
/// a call re-issued after it parked: Linux sleeps inside its one
/// `vfs_read`/`vfs_write` (`pipe_read`'s wait), so the re-issue is not
/// another syscall, but the bytes it moves are the call's.
pub(crate) fn io_account_reissued(task: u64, read: bool, ret: i64) {
    if ret <= 0 {
        return;
    }
    crate::task::with_task_local(task, |owner| owner.io_accounting.reissued(read, ret));
}

/// Read a task's I/O accounting, for `/proc/<pid>/io`.
pub fn io_accounting_of(task: u64) -> TaskIoAccounting {
    crate::task::with_task_local(task, |owner| owner.io_accounting.snapshot()).unwrap_or_default()
}

/// Bind the inode to a task instance. A retained inode cannot follow PID reuse.
pub fn io_accounting_for_pid(
    pid: u64,
    thread: Option<u64>,
) -> Option<Arc<dyn narf_filesystem::procfs::IoSource>> {
    let _identity = PID_TASK_MUTATION.lock();
    let tid = match thread {
        Some(tid) => linux_tid_to_task_raw(tid).or_else(|| pid_to_task_raw(tid))?,
        None => pid_to_task_raw(pid)?,
    };
    let task = crate::task::task_get(tid)?;
    if task.pid.load(Ordering::Acquire) != pid {
        return None;
    }
    Some(Arc::new(ProcIoTarget {
        task: Arc::downgrade(&task),
        group: thread.is_none(),
    }))
}

#[derive(Debug)]
struct ProcIoTarget {
    task: alloc::sync::Weak<crate::task::Task>,
    group: bool,
}

impl ProcIoTarget {
    fn live_task(&self) -> Option<Arc<crate::task::Task>> {
        let task = self.task.upgrade()?;
        let registered = crate::task::task_get(task.tid)?;
        Arc::ptr_eq(&task, &registered).then_some(task)
    }
}

impl narf_filesystem::procfs::IoSource for ProcIoTarget {
    fn snapshot(&self) -> Result<narf_filesystem::procfs::ProcessIo, narf_filesystem::FsError> {
        use narf_filesystem::FsError;
        let task = self.live_task().ok_or(FsError::NoSuchProcess)?;
        if !ptrace_may_access_mode(current_task_id(), task.tid, PtraceCreds::Fs) {
            return Err(FsError::PermissionDenied);
        }
        Ok(if self.group {
            task.io_group.snapshot()
        } else {
            task.io_accounting.snapshot().with_storage(&task.storage_io)
        })
    }

    fn owners(&self) -> (u32, u32) {
        let Some(task) = self.live_task() else {
            return (0, 0);
        };
        if !crate::proc_task::dumpable(task.tid) {
            // fs/proc/base.c::task_dump_owner uses namespace root when mapped.
            return (
                uid_from_user(task.tid, 0).unwrap_or(0),
                gid_from_user(task.tid, 0).unwrap_or(0),
            );
        }
        let ids = read_uidgid(task.tid);
        (ids.euid, ids.egid)
    }
}

#[doc(hidden)]
pub fn __test_io_accounting_reset() {
    crate::task::with_task_local(current_task_id(), |owner| {
        owner.io_accounting.reset_for_test()
    });
}

/// Test accessor: the interleave cursor stored for `task`, if any.
#[doc(hidden)]
pub fn __test_interleave_index(task: u64) -> Option<u64> {
    INTERLEAVE_INDEX_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).copied())
}

/// Test accessor: advance `task`'s interleave cursor through the real
/// production path, so a test seeds it the way an allocation would.
#[doc(hidden)]
pub fn __test_advance_interleave_index(task: u64) -> u64 {
    task_interleave_index(task, true)
}

/// Test accessor: `task`'s NUMA-balancing `node_stamp`.
#[doc(hidden)]
pub fn __test_numa_balance_ticks(task: u64) -> Option<u64> {
    NUMA_BALANCE_TICKS
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).copied())
}

/// Test accessor: the scan cursor recorded for an address-space scope.
#[doc(hidden)]
pub fn __test_numa_scan_cursor(scope: u64) -> Option<u64> {
    NUMA_SCAN_CURSOR
        .lock()
        .as_ref()
        .and_then(|m| m.get(&scope))
        .map(|scan| scan.cursor)
}

/// Test accessor: the scope the scan cursor would be recorded under now.
#[doc(hidden)]
pub fn __test_numa_scan_scope() -> u64 {
    mbind_scope()
}

/// Test accessor: retire a task's per-task tables, so a test that seeds a
/// fake child tid does not leak it into whatever runs next.
#[doc(hidden)]
pub fn __test_release_task_tables(task: u64) {
    release_task_tables(task);
}

/// Test accessor: the number of `mbind` ranges recorded for an address
/// space scope.
#[doc(hidden)]
pub fn __test_mbind_range_count(scope: u64) -> usize {
    MBIND_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&scope))
        .map(|r| r.len())
        .unwrap_or(0)
}

/// Test accessor: the mode (with flags) and nodemask of the range policy at
/// `at` in `scope`.
#[doc(hidden)]
pub fn __test_mbind_policy_at(scope: u64, at: u64) -> Option<(u32, u64)> {
    MBIND_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&scope))
        .and_then(|ranges| mbind_policy_at(ranges, at))
        .map(|policy| (policy.mode, policy.nodemask))
}

/// Test accessor: the scope `mbind` would record under right now.
#[doc(hidden)]
pub fn __test_mbind_scope() -> u64 {
    mbind_scope()
}

/// Copy the parent's task mempolicy to a new child.
///
/// `copy_process()` does this for EVERY child — `p->mempolicy =
/// mpol_dup(p->mempolicy)` (`kernel/fork.c:2156`), with no CLONE_ flag
/// guarding it, so threads inherit it just as forked processes do. It is a
/// copy, not a share: a later `set_mempolicy(2)` in either task must not
/// disturb the other.
pub(crate) fn mempolicy_fork(parent_task: u64, child_task: u64) {
    if parent_task == child_task || !custom_mempolicy_possible() {
        return;
    }
    let mut table = MEMPOLICY_TABLE.lock();
    let Some(map) = table.as_mut() else {
        return;
    };
    let Some(inherited) = map.get(&parent_task).copied() else {
        return;
    };
    map.insert(child_task, inherited);
}

/// Linux's `__mpol_equal` for two range policies, `None` being a VMA with
/// no `vm_policy` (`MPOL_DEFAULT`, which `mpol_equal` finds equal only to
/// itself): the mode, the mode flags (`MPOL_F_STATIC_NODES`,
/// `MPOL_F_RELATIVE_NODES`, `MPOL_F_NUMA_BALANCING`), the home node, the
/// user's nodemask when a static or relative flag keeps it
/// (`mpol_store_user_nodemask`), and the nodes the policy uses for every
/// mode but `MPOL_LOCAL`. Those nodes are what `mpol_set_nodemask` makes of
/// the user's mask against `allowed`, the caller's cpuset: one node for
/// `MPOL_PREFERRED` (`mpol_new_preferred`), the mask otherwise. A
/// `MPOL_PREFERRED` policy without nodes is `MPOL_LOCAL` (`mpol_new`).
fn mpol_equal(a: Option<StoredPolicy>, b: Option<StoredPolicy>, allowed: u64) -> bool {
    let (a, b) = match (a, b) {
        (None, None) => return true,
        (Some(a), Some(b)) => (a, b),
        _ => return false,
    };
    let mode = |policy: StoredPolicy| match policy.mode & !MPOL_MODE_FLAGS {
        narf_memory::MPOL_PREFERRED if policy.nodemask == 0 => narf_memory::MPOL_LOCAL,
        mode => mode,
    };
    let flags = |policy: StoredPolicy| policy.mode & MPOL_MODE_FLAGS;
    if mode(a) != mode(b) || flags(a) != flags(b) || a.home_node != b.home_node {
        return false;
    }
    if flags(a) & (MPOL_F_STATIC_NODES | MPOL_F_RELATIVE_NODES) != 0 && a.nodemask != b.nodemask {
        return false;
    }
    let nodes = |policy: StoredPolicy| {
        let nodes = mpol_effective_nodemask(policy, allowed);
        if mode(policy) == narf_memory::MPOL_PREFERRED {
            nodes & nodes.wrapping_neg()
        } else {
            nodes
        }
    };
    mode(a) == narf_memory::MPOL_LOCAL || nodes(a) == nodes(b)
}

/// The range policy at `at` in `ranges`.
fn mbind_policy_at(ranges: &[(u64, u64, StoredPolicy)], at: u64) -> Option<StoredPolicy> {
    ranges
        .iter()
        .find(|&&(start, len, _)| at >= start && at - start < len)
        .map(|&(_, _, policy)| policy)
}

/// Take `[start, end)` out of `ranges`, cutting the entries it overlaps.
fn mbind_remove_range(
    ranges: &mut alloc::vec::Vec<(u64, u64, StoredPolicy)>,
    start: u64,
    end: u64,
) {
    if !ranges
        .iter()
        .any(|&(range_start, len, _)| range_start < end && start < range_start.saturating_add(len))
    {
        return;
    }
    let old = core::mem::take(ranges);
    for (range_start, len, policy) in old {
        let range_end = range_start.saturating_add(len);
        if range_start >= end || range_end <= start {
            ranges.push((range_start, len, policy));
            continue;
        }
        if range_start < start {
            ranges.push((range_start, start - range_start, policy));
        }
        if range_end > end {
            ranges.push((end, range_end - end, policy));
        }
    }
}

/// A VMA's policy goes with it (`vma_close` → `mpol_put`), and a new VMA has
/// none: drop the range policies of `[base, base + len)` of an address space
/// after an unmap, a replacing `MAP_FIXED` or `SHM_REMAP` mapping, or a new
/// mapping there. The caller holds the VMA transaction where it can.
pub(crate) fn drop_mbind_range(address_space_id: u64, base: u64, len: u64) {
    if !custom_mempolicy_possible() || len == 0 {
        return;
    }
    if let Some(ranges) = MBIND_TABLE
        .lock()
        .as_mut()
        .and_then(|m| m.get_mut(&address_space_id))
    {
        mbind_remove_range(ranges, base, base.saturating_add(len));
    }
}

/// The range policies through an `mremap` that made `[old_addr, old_addr +
/// old_len)` into `[destination, destination + new_len)`, as Linux's VMA
/// policies go: a shrink drops the tail's; growth in place extends the
/// VMA, so the grown part takes the policy at the old end (`vma_expand`); a
/// move copies the source's policies to the destination (`copy_vma` →
/// `vma_dup_policy`), the grown part again taking the old end's, drops
/// whatever the destination had (`do_munmap` of a `MREMAP_FIXED` target),
/// and drops the source's unless `MREMAP_DONTUNMAP` keeps the source VMA or
/// `old_len == 0` duplicated a shared one. The caller holds the VMA
/// transaction.
pub(crate) fn mremap_mbind_ranges(
    address_space_id: u64,
    old_addr: u64,
    old_len: u64,
    new_len: u64,
    keep_source: bool,
    destination: u64,
) {
    if !custom_mempolicy_possible() {
        return;
    }
    let mut table = MBIND_TABLE.lock();
    let Some(ranges) = table.as_mut().and_then(|m| m.get_mut(&address_space_id)) else {
        return;
    };
    let old_end = old_addr.saturating_add(old_len);
    // The policy of the VMA's last byte, which a grown VMA extends; that of
    // the VMA at `old_addr` for a duplicated shared mapping.
    let tail = mbind_policy_at(ranges, old_end.saturating_sub(1).max(old_addr));
    if destination == old_addr {
        if new_len < old_len {
            mbind_remove_range(ranges, old_addr + new_len, old_end);
        } else if new_len > old_len {
            mbind_remove_range(ranges, old_end, old_addr + new_len);
            if let Some(policy) = tail {
                ranges.push((old_end, new_len - old_len, policy));
            }
        }
    } else {
        let kept = old_len.min(new_len);
        let copied: alloc::vec::Vec<_> = ranges
            .iter()
            .filter_map(|&(start, len, policy)| {
                let from = start.max(old_addr);
                let to = start.saturating_add(len).min(old_addr + kept);
                (from < to).then(|| (destination + (from - old_addr), to - from, policy))
            })
            .collect();
        if !keep_source && old_len != 0 {
            mbind_remove_range(ranges, old_addr, old_end);
        }
        mbind_remove_range(ranges, destination, destination.saturating_add(new_len));
        ranges.extend(copied);
        if new_len > kept {
            if let Some(policy) = tail {
                ranges.push((destination + kept, new_len - kept, policy));
            }
        }
    }
    ranges.sort_by_key(|&(start, _, _)| start);
}

/// Retire an address space's `mbind` range policies. Called from the same
/// teardown that retires its file-backed VMA ownership and its `mseal`
/// seals — range policies die with the mm, not with the thread that
/// happened to call `mbind`.
pub(crate) fn drop_address_space_mbind_ranges(address_space_id: u64) {
    if !custom_mempolicy_possible() {
        return;
    }
    if let Some(m) = MBIND_TABLE.lock().as_mut() {
        m.remove(&address_space_id);
    }
}

/// Resolve the policy in force at user address `va`: a covering mbind range
/// (address-space scoped) wins, else `task`'s default, else DEFAULT.
fn resolve_policy(task: u64, va: u64) -> StoredPolicy {
    if !custom_mempolicy_possible() {
        return StoredPolicy::DEFAULT;
    }
    // Range policies belong to the address space, not the calling thread, so
    // a CLONE_VM sibling resolves the same binding the `mbind` caller set.
    let scope = mbind_scope();
    if let Some(ranges) = MBIND_TABLE.lock().as_ref().and_then(|m| m.get(&scope)) {
        for &(start, len, pol) in ranges.iter() {
            if va >= start && va < start.saturating_add(len) {
                return pol;
            }
        }
    }
    MEMPOLICY_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).copied())
        .unwrap_or(StoredPolicy::DEFAULT)
}

/// The node a `FUTEX2_MPOL` futex hashes to, or `FUTEX_NO_NODE` (-1).
///
/// `kernel/futex/core.c::__futex_key_to_node`. Note what this deliberately
/// does NOT do: it reads only the *VMA* policy (`vma->vm_policy`, installed
/// by `mbind(2)`) and answers `FUTEX_NO_NODE` when the address has none. It
/// never falls back to the task policy the way `resolve_policy` does — a
/// `set_mempolicy(2)` default must not steer futex hashing, or two threads
/// with different task policies would hash the same shared futex word to
/// different buckets and stop seeing each other's wakes.
///
/// Only `MPOL_PREFERRED` (first node of the mask) and the home-node of
/// `MPOL_BIND` / `MPOL_PREFERRED_MANY` name a node; every other mode —
/// including interleave, which by definition names no single node — is
/// `FUTEX_NO_NODE`.
fn futex_mpol_node(va: u64) -> i32 {
    const FUTEX_NO_NODE: i32 = -1;
    if !custom_mempolicy_possible() {
        return FUTEX_NO_NODE;
    }
    let policy = {
        // Keyed by address space, NOT by task: `mbind` ranges belong to the
        // mm and are shared by every CLONE_VM thread. Taking the key as a
        // parameter is what let a caller pass a task id into an
        // address-space-keyed table, so it is derived here instead.
        let scope = mbind_scope();
        let table = MBIND_TABLE.lock();
        let Some(ranges) = table.as_ref().and_then(|m| m.get(&scope)) else {
            return FUTEX_NO_NODE;
        };
        let mut found = None;
        for &(start, len, pol) in ranges.iter() {
            if va >= start && va < start.saturating_add(len) {
                found = Some(pol);
                break;
            }
        }
        match found {
            Some(p) => p,
            None => return FUTEX_NO_NODE,
        }
    };
    match policy.mode & !MPOL_MODE_FLAGS {
        narf_memory::MPOL_PREFERRED => {
            // `first_node(mpol->nodes)`. An empty mask names no node.
            if policy.nodemask == 0 {
                FUTEX_NO_NODE
            } else {
                policy.nodemask.trailing_zeros() as i32
            }
        }
        narf_memory::MPOL_BIND | narf_memory::MPOL_PREFERRED_MANY => {
            if policy.home_node == u32::MAX {
                FUTEX_NO_NODE
            } else {
                policy.home_node as i32
            }
        }
        _ => FUTEX_NO_NODE,
    }
}

/// Publish the current task's mempolicy for the faulting address `va`
/// into the memory crate's per-CPU active slot, so the demand-paging
/// allocator steers the fresh frame. Called by the #PF handler right
/// before `demand_alloc_page`. Returns nothing; the slot is cleared by
/// `clear_mempolicy_for_fault` afterward.
pub fn publish_mempolicy_for_fault(va: u64) {
    let task = current_task_id();
    let policy = resolve_policy(task, va);
    let allowed = narf_scheduler::task_mems_allowed(task);
    let mode = policy.mode & !MPOL_MODE_FLAGS;
    let interleave_index = if matches!(
        mode,
        narf_memory::MPOL_INTERLEAVE | narf_memory::MPOL_WEIGHTED_INTERLEAVE
    ) {
        task_interleave_index(task, true)
    } else {
        0
    };
    narf_memory::mempolicy_set(narf_memory::Mempolicy {
        mode,
        nodemask: mpol_effective_nodemask(policy, allowed),
        allowed,
        home_node: policy.home_node,
        interleave_index,
    });
}

/// Clear the per-CPU active mempolicy after a fault is serviced.
pub fn clear_mempolicy_for_fault() {
    narf_memory::mempolicy_clear();
}

// ── adjtimex / clock_adjtime ─────────────────────────────────────────
//
// The kernel clock-discipline interface. `narf_time::ntp` owns the NTP
// variables and implements `ntp_adjtimex()`; this layer is Linux's syscall
// wrapper plus `do_adjtimex()` — copy `struct __kernel_timex` in, validate it
// (which is where CAP_SYS_TIME is enforced), step the wall clock for
// ADJ_SETOFFSET, then copy the whole struct back.
//
// What this replaces: `modes` was read and thrown away (`let _ = modes`),
// nothing was validated, no capability was checked, and three fields were
// written back as a hard-coded "steady, synchronised clock". So an
// unprivileged `adjtimex({ modes: ADJ_SETOFFSET })` answered TIME_OK —
// chrony/ntpd/hwclock believed they had stepped a clock they were never
// allowed to touch — and a caller reading `offset`, `maxerror`, `constant`
// or `tai` back got whatever its own buffer happened to hold, since the
// kernel never wrote those fields.

/// `struct __kernel_timex` field byte offsets and size (LP64, identical on
/// x86_64 and aarch64). Linux copies the struct whole in and whole out, so a
/// user buffer shorter than `TIMEX_SZ` faults exactly as it does there.
const TIMEX_SZ: usize = 208;
const TIMEX_OFF_MODES: usize = 0;
const TIMEX_OFF_OFFSET: usize = 8;
const TIMEX_OFF_FREQ: usize = 16;
const TIMEX_OFF_MAXERROR: usize = 24;
const TIMEX_OFF_ESTERROR: usize = 32;
const TIMEX_OFF_STATUS: usize = 40;
const TIMEX_OFF_CONSTANT: usize = 48;
const TIMEX_OFF_PRECISION: usize = 56;
const TIMEX_OFF_TOLERANCE: usize = 64;
const TIMEX_OFF_TIME_SEC: usize = 72;
const TIMEX_OFF_TIME_USEC: usize = 80;
const TIMEX_OFF_TICK: usize = 88;
/// `ppsfreq` … `stbcnt`: eight PPS fields, all reported as zero (NARF has no
/// PPS — see the `narf_time::ntp` module docs), `shift` among them.
const TIMEX_OFF_PPSFREQ: usize = 96;
const TIMEX_OFF_TAI: usize = 160;

fn timex_i64(buf: &[u8; TIMEX_SZ], off: usize) -> i64 {
    i64::from_ne_bytes(buf[off..off + 8].try_into().unwrap())
}

fn timex_i32(buf: &[u8; TIMEX_SZ], off: usize) -> i32 {
    i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap())
}

fn timex_put_i64(buf: &mut [u8; TIMEX_SZ], off: usize, v: i64) {
    buf[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

fn timex_put_i32(buf: &mut [u8; TIMEX_SZ], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

/// `kernel/time/timekeeping.c::do_adjtimex()`: validate, then apply. The
/// realtime sample is taken BEFORE an ADJ_SETOFFSET step, so `timex.time`
/// reports the time the request observed rather than the stepped one — the
/// order `__do_adjtimex` uses.
fn adjtimex_apply(txc: &mut narf_time::ntp::Timex) -> Result<i64, i64> {
    narf_time::ntp::validate(txc, capable(CAP_SYS_TIME))?;
    let now = narf_scheduler::narf_time::now_wall();
    if txc.modes & narf_time::ntp::ADJ_SETOFFSET != 0 {
        adjtimex_inject_offset(txc, &now)?;
    }
    Ok(narf_time::ntp::adjtimex(
        txc,
        now.secs,
        i64::from(now.nanos),
    ))
}

/// `kernel/time/timekeeping.c::__timekeeping_inject_offset()` — step the wall
/// clock by `timex.time`, which `ADJ_NANO` reads as nanoseconds and anything
/// else as microseconds. The sub-second field was range-checked in
/// `validate`; what is left is Linux's "make sure the proposed value is
/// valid" check, which here means the stepped wall clock must not go
/// negative (Linux's `timespec64_valid_settod` plus its `wall_to_monotonic`
/// guard, both of which exist to keep a clock read from underflowing).
fn adjtimex_inject_offset(
    txc: &narf_time::ntp::Timex,
    now: &narf_time::WallInstant,
) -> Result<(), i64> {
    let sub_ns = if txc.modes & narf_time::ntp::ADJ_NANO != 0 {
        txc.time_usec
    } else {
        txc.time_usec * 1_000
    };
    let delta_ns = i128::from(txc.time_sec) * 1_000_000_000 + i128::from(sub_ns);
    let now_ns = i128::from(now.secs) * 1_000_000_000 + i128::from(now.nanos);
    if now_ns + delta_ns < 0 {
        return Err(EINVAL);
    }
    let offset_ns = i128::from(narf_scheduler::narf_time::wall_offset_ns()) + delta_ns;
    let offset_ns = match i64::try_from(offset_ns) {
        Ok(v) => v,
        Err(_) => return Err(EINVAL),
    };
    narf_scheduler::narf_time::set_wall_offset_uncapped(offset_ns);
    // Republish to the vDSO vvar so __vdso_clock_gettime(CLOCK_REALTIME)
    // tracks the step without a syscall, as sys_clock_settime does.
    crate::vdso::update_wall_offset(offset_ns);
    Ok(())
}

/// Shared core of `adjtimex(2)` and `clock_adjtime(2)`. Returns the clock
/// state (`TIME_OK` / `TIME_ERROR`) or a negative errno.
///
/// `writeback_on_error` is the one place the two wrappers differ, and it is
/// not cosmetic:
///
/// ```text
/// SYSCALL_DEFINE1(adjtimex, ...)                 SYSCALL_DEFINE2(clock_adjtime, ...)
///     ret = do_adjtimex(&txc);                       err = do_clock_adjtime(id, &ktx);
///     return copy_to_user(txc_p, &txc, ...)          if (err >= 0 && copy_to_user(utx, &ktx, ...))
///            ? -EFAULT : ret;                                return -EFAULT;
/// ```
///
/// `adjtimex` copies the struct back unconditionally, so a refused request
/// whose buffer is unwritable reports EFAULT rather than EPERM; the struct
/// itself is unchanged, because `do_adjtimex` returned before touching it.
/// `clock_adjtime` skips the copy on error and reports the errno.
fn adjtimex_core(timex_ptr: u64, writeback_on_error: bool, clock_gate: Result<(), i64>) -> i64 {
    if timex_ptr == 0 {
        return -EFAULT;
    }
    let mut buf = [0u8; TIMEX_SZ];
    // SAFETY: copy_from_user range-validates the 208-byte read against the
    // user mapping and brackets it with SMAP.
    if unsafe { copy_from_user(&mut buf, timex_ptr) }.is_err() {
        return -EFAULT;
    }
    // `clock_adjtime`'s clock lookup sits in `do_clock_adjtime`, i.e. AFTER
    // the wrapper's `copy_from_user`: a bad clock id with a faulting timex
    // pointer is -EFAULT, not -EINVAL. `adjtimex` has no clock to gate on and
    // passes `Ok(())`.
    if let Err(errno) = clock_gate {
        return -errno;
    }
    let mut txc = narf_time::ntp::Timex {
        modes: u32::from_ne_bytes(
            buf[TIMEX_OFF_MODES..TIMEX_OFF_MODES + 4]
                .try_into()
                .unwrap(),
        ),
        offset: timex_i64(&buf, TIMEX_OFF_OFFSET),
        freq: timex_i64(&buf, TIMEX_OFF_FREQ),
        maxerror: timex_i64(&buf, TIMEX_OFF_MAXERROR),
        esterror: timex_i64(&buf, TIMEX_OFF_ESTERROR),
        status: timex_i32(&buf, TIMEX_OFF_STATUS),
        constant: timex_i64(&buf, TIMEX_OFF_CONSTANT),
        precision: timex_i64(&buf, TIMEX_OFF_PRECISION),
        tolerance: timex_i64(&buf, TIMEX_OFF_TOLERANCE),
        time_sec: timex_i64(&buf, TIMEX_OFF_TIME_SEC),
        time_usec: timex_i64(&buf, TIMEX_OFF_TIME_USEC),
        tick: timex_i64(&buf, TIMEX_OFF_TICK),
        tai: timex_i32(&buf, TIMEX_OFF_TAI),
    };
    let state = match adjtimex_apply(&mut txc) {
        Ok(state) => state,
        Err(errno) => {
            if writeback_on_error {
                // The buffer still holds exactly what was read in.
                // SAFETY: copy_to_user range-validates the 208-byte write and
                // brackets it with SMAP.
                if unsafe { copy_to_user(timex_ptr, &buf) }.is_err() {
                    return -EFAULT;
                }
            }
            return -errno;
        }
    };
    timex_put_i64(&mut buf, TIMEX_OFF_OFFSET, txc.offset);
    timex_put_i64(&mut buf, TIMEX_OFF_FREQ, txc.freq);
    timex_put_i64(&mut buf, TIMEX_OFF_MAXERROR, txc.maxerror);
    timex_put_i64(&mut buf, TIMEX_OFF_ESTERROR, txc.esterror);
    timex_put_i32(&mut buf, TIMEX_OFF_STATUS, txc.status);
    timex_put_i64(&mut buf, TIMEX_OFF_CONSTANT, txc.constant);
    timex_put_i64(&mut buf, TIMEX_OFF_PRECISION, txc.precision);
    timex_put_i64(&mut buf, TIMEX_OFF_TOLERANCE, txc.tolerance);
    timex_put_i64(&mut buf, TIMEX_OFF_TIME_SEC, txc.time_sec);
    timex_put_i64(&mut buf, TIMEX_OFF_TIME_USEC, txc.time_usec);
    timex_put_i64(&mut buf, TIMEX_OFF_TICK, txc.tick);
    // `pps_fill_timex()`'s !CONFIG_NTP_PPS stub zeroes all eight PPS fields,
    // `shift` included; they occupy one contiguous 64-byte run.
    buf[TIMEX_OFF_PPSFREQ..TIMEX_OFF_PPSFREQ + 64].fill(0);
    timex_put_i32(&mut buf, TIMEX_OFF_TAI, txc.tai);
    // SAFETY: copy_to_user range-validates the 208-byte write against the
    // user mapping and brackets it with SMAP.
    if unsafe { copy_to_user(timex_ptr, &buf) }.is_err() {
        return -EFAULT;
    }
    state
}

// ── pidfd_getfd / kcmp ───────────────────────────────────────────────

/// Minimal `TrapContext` proxy that overrides the argument tuple and
/// forwards everything else to the inner context (reshape-and-delegate
/// handlers like openat2): the RIP and user state a park needs, signal
/// delivery, and which ABI the call came through
/// (`syscall::forward_trap_context`).
struct ReshapeArgs<'a> {
    inner: &'a mut dyn TrapContext,
    args: SyscallArgs,
}
impl TrapContext for ReshapeArgs<'_> {
    fn args(&self) -> &SyscallArgs {
        &self.args
    }
    fn set_return(&mut self, ret: SyscallReturn) {
        self.inner.set_return(ret);
    }
    fn pending_return(&self) -> Option<SyscallReturn> {
        self.inner.pending_return()
    }
    crate::syscall::forward_trap_context!(inner);
}

/// `TrapContext` proxy that captures the sub-handler's return value
/// instead of forwarding it (sendmmsg/recvmmsg loop a single
/// sendmsg/recvmsg per message and read each result).
///
/// Unlike the other proxies it deliberately reports RIP 0 and has no user
/// state to save, so the nested call cannot park: re-executing the whole
/// batch is only safe before any message moved, and the outer handler
/// decides that (`park_reexecute_on_fd_until`). It still presents the ABI
/// the call came through.
struct CaptureCtx<'a> {
    inner: &'a mut dyn TrapContext,
    args: SyscallArgs,
    ret_value: u64,
}
impl TrapContext for CaptureCtx<'_> {
    fn args(&self) -> &SyscallArgs {
        &self.args
    }
    fn set_return(&mut self, ret: SyscallReturn) {
        self.ret_value = ret.value;
    }
    fn user_rsp(&self) -> u64 {
        self.inner.user_rsp()
    }
    fn rip(&self) -> u64 {
        0
    }
    fn set_rip(&mut self, _rip: u64) {}
    fn redirect_to_kernel(&mut self, rip: u64, rsp: u64) -> bool {
        self.inner.redirect_to_kernel(rip, rsp)
    }
    fn in_ia32_syscall(&self) -> bool {
        self.inner.in_ia32_syscall()
    }
    fn in_compat_mode(&self) -> bool {
        self.inner.in_compat_mode()
    }
    fn ia32_abi(&self) -> crate::syscall::Ia32Abi {
        self.inner.ia32_abi()
    }
}

/// `struct mmsghdr { struct msghdr msg_hdr; unsigned msg_len; }` is 64
/// bytes on LP64 (msghdr is 56); msg_len sits at offset 56.
const MMSGHDR_SZ: u64 = 64;
const MMSGHDR_MSGLEN_OFF: u64 = 56;

/// Shared core for `preadv`/`pwritev`/`preadv2`/`pwritev2`.
///
/// `fs/read_write.c::do_preadv` / `do_pwritev` ordering:
///
/// ```text
///   if (pos < 0) return -EINVAL;
///   f = fdget(fd); if (!fd_file(f)) return -EBADF;
///   ret = -ESPIPE; if (f->f_mode & FMODE_PREAD) ret = vfs_readv(...);
/// ```
///
/// `pos == -1` is the preadv2/pwritev2 escape hatch that
/// `SYSCALL_DEFINE6(preadv2)` routes to plain `do_readv`/`do_writev`: it uses
/// and advances the shared file position instead of an explicit offset.
/// Delegating keeps a single implementation of the position lock, MAX_RW_COUNT
/// cap, blocking/EAGAIN and partial-progress rules — the previous code read at
/// literal offset `u64::MAX`, so a `preadv2(regular_fd, .., -1, ..)` reported
/// a spurious EOF.
///
/// Every failure now carries the errno Linux would return. The old code
/// collapsed bad fds, faulting iovecs and filesystem errors into a single `-1`,
/// which userspace decodes as EPERM.
fn preadv_pwritev(ctx: &mut dyn TrapContext, is_write: bool, v2: bool) {
    let a = *ctx.args();
    let fd = a.arg0 as u32;
    let iov_ptr = a.arg1;
    let iovcnt = a.arg2 as usize;
    let pos = a.arg3;

    // `pos == -1` is the preadv2/pwritev2 escape hatch that
    // `SYSCALL_DEFINE6(preadv2)` routes to plain `do_readv`/`do_writev`: it
    // uses and advances the shared file position instead of an explicit
    // offset. `preadv`/`pwritev` have no such case, so a negative offset is
    // simply -EINVAL there.
    let use_current_pos = v2 && pos == u64::MAX;

    if !use_current_pos && (pos as i64) < 0 {
        ctx.set_return(errno_ret(EINVAL)); // -EINVAL
        return;
    }

    let task = current_task_id();
    let Some(endpoint) = copy_fd_endpoint(task, fd) else {
        ctx.set_return(errno_ret(EBADF)); // -EBADF
        return;
    };
    // Positioned I/O on a pipe/FIFO/socket is -ESPIPE: streams never carry
    // FMODE_PREAD/FMODE_PWRITE, so consuming their bytes "at an offset" (the
    // old behaviour) silently corrupted the stream position. The `pos == -1`
    // form is exempt — it IS readv/writev, which pipes support.
    if !use_current_pos {
        use narf_filesystem::FileType;
        let ty = endpoint.ops.stat().mode.file_type;
        if ty == FileType::Fifo || ty == FileType::Socket {
            ctx.set_return(errno_ret(ESPIPE)); // -ESPIPE
            return;
        }
    }
    let permitted = if is_write {
        endpoint.writable()
    } else {
        endpoint.readable()
    };
    if !permitted {
        ctx.set_return(errno_ret(EBADF)); // -EBADF
        return;
    }

    // import_rw_iovecs applies IOV_MAX (-EINVAL), access_ok (-EFAULT) and the
    // MAX_RW_COUNT cap to the complete vector before any I/O starts.
    let iovecs = match import_rw_iovecs(iov_ptr, iovcnt) {
        Ok(iovecs) => iovecs,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok((-(errno as i64)) as u64));
            return;
        }
    };
    let count: usize = iovecs.iter().map(|iov| iov.len).sum();
    if count == 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }

    // vfs_readv/vfs_writev: rw_verify_area(pos, tot_len) sits between the
    // `!tot_len` short-circuit and the flag word. The `pos == -1` form checks
    // the shared f_pos (NULL, i.e. skipped, for a stream).
    let verify_pos = if use_current_pos {
        (!endpoint.ops.is_stream()).then(|| endpoint.description.offset())
    } else {
        Some(pos)
    };
    if let Some(verify_pos) = verify_pos {
        if let Err(errno) = rw_verify_area_file(endpoint.ops.as_ref(), verify_pos, count) {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }

    // Only now does the flag word matter. `vfs_readv`/`vfs_writev` reach
    // `kiocb_set_rw_flags` (via do_iter_readv_writev) AFTER the FMODE check,
    // after `import_iovec`, and after the `if (!tot_len) goto out;`
    // short-circuit — so a bad descriptor outranks a bad flag, and an empty
    // vector returns 0 without the flags ever being looked at. Validating the
    // word first, as this handler briefly did, reported -EOPNOTSUPP where
    // Linux reports -EBADF or success.
    if v2 {
        const RWF_HIPRI: u64 = 0x01;
        const RWF_DSYNC: u64 = 0x02;
        const RWF_SYNC: u64 = 0x04;
        const RWF_NOWAIT: u64 = 0x08;
        const RWF_APPEND: u64 = 0x10;
        const RWF_NOAPPEND: u64 = 0x20;
        const RWF_ATOMIC: u64 = 0x40;
        const RWF_DONTCACHE: u64 = 0x80;
        const RWF_NOSIGNAL: u64 = 0x100;
        const RWF_SUPPORTED: u64 = RWF_HIPRI
            | RWF_DSYNC
            | RWF_SYNC
            | RWF_NOWAIT
            | RWF_APPEND
            | RWF_NOAPPEND
            | RWF_ATOMIC
            | RWF_DONTCACHE
            | RWF_NOSIGNAL;
        // arg4 is pos_h, arg5 the rwf_t flag word (`int`, so 32 bits).
        let flags = a.arg5 & 0xffff_ffff;
        if flags != 0 {
            if flags & !RWF_SUPPORTED != 0 {
                ctx.set_return(errno_ret(EOPNOTSUPP)); // -EOPNOTSUPP
                return;
            }
            if flags & RWF_APPEND != 0 && flags & RWF_NOAPPEND != 0 {
                ctx.set_return(errno_ret(EINVAL)); // -EINVAL
                return;
            }
            // NARF has no FMODE_NOWAIT and no atomic-write support, and the
            // kernel answers each of those with -EOPNOTSUPP on a file that
            // cannot provide them. RWF_NOWAIT is not even a gap: tmpfs does
            // not set FMODE_NOWAIT either, so Linux gives -EOPNOTSUPP for the
            // same call on the same kind of memory-backed file.
            if flags & (RWF_NOWAIT | RWF_ATOMIC) != 0 {
                ctx.set_return(errno_ret(EOPNOTSUPP)); // -EOPNOTSUPP
                return;
            }
            // `kiocb_set_rw_flags`: RWF_DONTCACHE needs FOP_DONTCACHE.
            if flags & RWF_DONTCACHE != 0 && !endpoint.ops.supports_dontcache() {
                ctx.set_return(errno_ret(EOPNOTSUPP)); // -EOPNOTSUPP
                return;
            }
            // LINUX-GAP, and deliberately loud. These three change where the
            // bytes land or whether a signal is raised, and NARF cannot
            // express any of them on this path:
            //
            //   RWF_APPEND   `generic_write_checks_count` does
            //                `iocb->ki_pos = i_size_read(inode)`, so the flag
            //                OVERRIDES the explicit offset and writes at EOF.
            //                Accepting it and writing at `pos` anyway puts the
            //                caller's bytes somewhere else entirely.
            //   RWF_NOAPPEND negates the description's O_APPEND for this one
            //                I/O; the `pos == -1` path below delegates to
            //                writev, which honours O_APPEND and cannot be
            //                told not to.
            //   RWF_NOSIGNAL sets IOCB_NOSIGNAL, which is what suppresses the
            //                `send_sig(SIGPIPE, ...)` in `pipe_write` and
            //                `sock_sendmsg`. Ignoring it delivers a signal the
            //                caller explicitly asked to be spared — and the
            //                default action for SIGPIPE kills the process.
            //
            // Silently ignoring any of them is a data-placement or
            // signal-delivery divergence that surfaces far from its cause.
            // -EOPNOTSUPP is a documented answer for a file that cannot honour
            // an RWF_ bit, and callers already branch on it.
            if flags & (RWF_APPEND | RWF_NOAPPEND | RWF_NOSIGNAL) != 0 {
                ctx.set_return(errno_ret(EOPNOTSUPP)); // -EOPNOTSUPP
                return;
            }
            // What remains is honoured below: RWF_DSYNC / RWF_SYNC promise
            // the write reaches stable storage before returning
            // (`generic_write_sync`, in `killable_wait::write`), and
            // RWF_HIPRI is a scheduling hint.
        }
    }

    // A directory has no read_iter: do_loop_readv_writev reaches
    // generic_read_dir -> -EISDIR once the flag word has been accepted.
    if !is_write && endpoint.ops.as_dir().is_some() {
        ctx.set_return(errno_ret(EISDIR));
        return;
    }

    // RWF_DONTCACHE survived the flag checks above, so the file honours it:
    // the transfer is ordinary buffered I/O followed by dropbehind.
    let dontcache = v2 && a.arg5 & 0x80 != 0;
    if use_current_pos {
        // Hand the whole call to readv/writev, which own the position lock,
        // the blocking/EAGAIN rules and partial-progress reporting. They
        // repeat the descriptor and iovec checks above; that is cheap next to
        // the I/O and keeps one implementation of those rules.
        let before = endpoint.description.offset();
        if is_write {
            handler_sys_writev::sys_writev(ctx);
        } else {
            handler_sys_readv::sys_readv(ctx);
        }
        // The range is where the shared position moved. For an O_APPEND
        // write it can start below the bytes written; dropbehind only ever
        // drops clean, unmapped pages, so the wider range costs nothing.
        let after = endpoint.description.offset();
        if dontcache && after > before {
            let _ = poll_blocking(endpoint.ops.drop_behind(before, after - before));
        }
        return;
    }

    // Bounded staging, as in readv/writev: `import_rw_iovecs` caps the whole
    // vector at MAX_RW_COUNT, but a SINGLE iovec may still be far larger than
    // NARF's 16-MiB copy limit, so each one is transferred a chunk at a time.
    const CHUNK: usize = 64 * 1024;
    let mut off = pos;
    let mut total = 0usize;
    // RLIMIT_FSIZE, against the explicit offset. The limit bounds the whole
    // transfer rather than any one iovec, so it becomes a budget on the
    // staged list below: entries past it are dropped and the one straddling
    // it is trimmed, which is how `generic_write_checks` shortening `count`
    // manifests for a vectored write.
    let budget = if is_write {
        if let Err(errno) = swapfile_check(endpoint.ops.as_ref()) {
            ctx.set_return(errno_ret(errno));
            return;
        }
        match fsize_check_write(task, off, count, || {
            endpoint.ops.stat().mode.file_type == narf_filesystem::FileType::File
        }) {
            Ok(c) => c,
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok((-errno) as u64));
                return;
            }
        }
    } else {
        count
    };
    let mut pending: alloc::vec::Vec<ImportedRwIovec> = alloc::vec::Vec::new();
    let mut staged = 0usize;
    'stage: for iovec in &iovecs {
        let mut remaining = *iovec;
        while remaining.len != 0 {
            if staged >= budget {
                break 'stage;
            }
            let step = core::cmp::min(CHUNK, remaining.len).min(budget - staged);
            pending.push(ImportedRwIovec {
                base: remaining.base,
                len: step,
            });
            staged += step;
            remaining.base += step as u64;
            remaining.len -= step;
        }
    }
    // Every entry is now at most CHUNK bytes, so each staging buffer and each
    // guarded copy stays inside the 16-MiB limit.
    for iovec in &pending {
        let outcome = if is_write {
            // SAFETY: import_rw_iovecs validated this source range; the
            // guarded copy still catches a protection change racing it.
            let mut payload = match unsafe { copy_from_user_vec(iovec.base, iovec.len) } {
                Ok(payload) => payload,
                Err(errno) => {
                    if total == 0 {
                        ctx.set_return(SyscallReturn::ok((-(errno as i64)) as u64));
                        return;
                    }
                    break;
                }
            };
            // `generic_perform_write`: killable, see `killable_wait::write`.
            // `killable_wait::write` also tells the file's cached pages.
            let sync = crate::killable_wait::WriteSync::of_description(
                endpoint.description.status_flags(),
            )
            .with_sb_flags(endpoint.description.sb_flags())
            .with_rwf(if v2 { a.arg5 } else { 0 });
            match crate::killable_wait::write(&endpoint.ops, off, &mut payload, sync) {
                Ok(outcome) => outcome.unwrap_or(Err(narf_filesystem::FsError::WouldBlock)),
                Err(crate::killable_wait::Killed) => {
                    ctx.set_return(errno_ret(EINTR));
                    return;
                }
            }
        } else {
            let mut staging = alloc::vec![0u8; iovec.len];
            // `filemap_read`: killable, see `killable_wait::read`.
            let read = match crate::killable_wait::read(
                &endpoint.ops,
                off,
                &mut staging,
                iovec.len,
                endpoint.read_options(),
            ) {
                Ok(read) => read.unwrap_or(Err(narf_filesystem::FsError::WouldBlock)),
                Err(crate::killable_wait::Killed) => {
                    ctx.set_return(errno_ret(EINTR));
                    return;
                }
            };
            match read {
                Ok(n) if n <= staging.len() => {
                    // SAFETY: validated destination; guarded against a racing
                    // unmap between import and copy.
                    match unsafe { copy_to_user(iovec.base, &staging[..n]) } {
                        Ok(()) => Ok(n),
                        Err(errno) => {
                            if total == 0 {
                                ctx.set_return(SyscallReturn::ok((-(errno as i64)) as u64));
                                return;
                            }
                            break;
                        }
                    }
                }
                other => other,
            }
        };
        match outcome {
            Ok(0) => break,
            Ok(n) if n <= iovec.len => {
                total += n;
                off = off.saturating_add(n as u64);
                if n < iovec.len {
                    break; // short transfer / EOF
                }
            }
            // A FileOps reporting more bytes than the buffer holds is a driver
            // bug; Linux's iterators can never exceed the iov length.
            Ok(_) => {
                if total == 0 {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
                break;
            }
            Err(narf_filesystem::FsError::WouldBlock) if total == 0 => {
                ctx.set_return(errno_ret(EAGAIN));
                return;
            }
            Err(narf_filesystem::FsError::BrokenPipe) => {
                raise_signal_pending(task, 13); // SIGPIPE even after a prefix
                if total == 0 {
                    ctx.set_return(errno_ret(EPIPE));
                    return;
                }
                break;
            }
            Err(error) => {
                if total == 0 {
                    ctx.set_return(SyscallReturn::ok((-copy_fs_errno(error)) as u64));
                    return;
                }
                break;
            }
        }
    }

    if is_write && total != 0 {
        crate::mqueue::notify_modify_fd(task, fd);
    }
    // Dropbehind is best effort: the transfer already happened and is what
    // the caller is told about.
    if dontcache && total != 0 {
        let _ = poll_blocking(endpoint.ops.drop_behind(pos, total as u64));
    }
    ctx.set_return(SyscallReturn::ok(total as u64));
}

// ── FB syscalls ────────────────────────────────────────────────────
//
// Five syscalls (Connect/Info/RingMap/FlushWait/Disconnect) form the
// userspace framebuffer surface. The kernel-side narf-fb crate
// installs a vtable here at boot; without it, all five calls return
// InvalidOp. This indirection keeps narf-userspace independent of
// narf-fb's transitive dependencies (graphics drivers).

/// Vtable installed by narf-fb. Each fn pointer is the kernel-side
/// implementation of one syscall.
///
/// Contract:
/// - `connect(pid, scanout_id) -> Option<handle>` — `0` is reserved as
///   "invalid handle" so `Option<NonZeroU64>` shape is encoded as
///   `0 = None, n = Some(n)` on the wire.
/// - `info(handle, out: &mut [u32; 6])` — fills `width, height,
///   stride_bytes, format, scanout_id, _resv`. Returns `false` on
///   bad handle.
/// - `ring_map(handle) -> Option<phys>` — kernel returns the ring's
///   phys, the syscall handler does the user-VA mapping.
/// - `flush_wait(handle) -> Option<u64>` — drain count snapshot, or
///   `None` on bad handle.
/// - `disconnect(handle) -> bool` — `true` on success.
#[derive(Copy, Clone)]
pub struct FbSyscallVtable {
    pub connect: fn(pid: u64, scanout_id: u64) -> u64,
    pub info: fn(handle: u64, out: &mut [u32; 6]) -> bool,
    pub ring_map: fn(handle: u64) -> u64,
    pub flush_wait: fn(handle: u64) -> u64,
    pub disconnect: fn(handle: u64) -> bool,
}

impl core::fmt::Debug for FbSyscallVtable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FbSyscallVtable").finish_non_exhaustive()
    }
}

static FB_VTABLE: core::sync::atomic::AtomicPtr<FbSyscallVtable> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Install the narf-fb-supplied syscall vtable. Idempotent — last
/// install wins. The static lives for the kernel's lifetime, so
/// callers should pass a `&'static FbSyscallVtable`.
pub fn install_fb_syscall_vtable(v: &'static FbSyscallVtable) {
    FB_VTABLE.store(
        v as *const FbSyscallVtable as *mut FbSyscallVtable,
        core::sync::atomic::Ordering::Release,
    );
}

#[doc(hidden)]
pub fn __fb_vtable_for_test() -> Option<&'static FbSyscallVtable> {
    let p = FB_VTABLE.load(core::sync::atomic::Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: install_fb_syscall_vtable requires a 'static input.
        Some(unsafe { &*p })
    }
}

fn fb_vtable() -> Option<&'static FbSyscallVtable> {
    let p = FB_VTABLE.load(core::sync::atomic::Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: install_fb_syscall_vtable requires a 'static input.
        Some(unsafe { &*p })
    }
}

/// Kernel-FB-console ownership tracker. First Connect detaches
/// the console hook (saving the prior); last Disconnect restores
/// it. Refcount is the count of live FB handles seen by the
/// syscall layer — sub-handle reaping (e.g. the FB driver
/// silently expiring a handle) doesn't decrement it; a
/// Disconnect syscall does. That mirrors the userspace-driven
/// connect/disconnect lifecycle.
mod fb_console_owner {
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// Saved FB hook value (the `usize` returned by
    /// `narf_console::take_fb_hook`). Only meaningful when the
    /// refcount is non-zero.
    static SAVED: AtomicUsize = AtomicUsize::new(0);
    /// Active FB-handle count.
    static REFS: AtomicUsize = AtomicUsize::new(0);

    pub fn on_connect() {
        // Refcount transition 0 → 1 takes the hook. fetch_add
        // returns the prior value; only the thread that observed
        // a 0 may swap the hook out, ensuring exactly one save
        // per take/restore pair.
        if REFS.fetch_add(1, Ordering::AcqRel) == 0 {
            let prior = narf_console::take_fb_hook();
            SAVED.store(prior, Ordering::Release);
        }
    }

    pub fn on_disconnect() {
        // Refcount transition 1 → 0 restores the hook. fetch_sub
        // returns the prior value; only the 1 → 0 thread reads
        // SAVED. Defend against unbalanced calls by saturating
        // at 0 — never underflow.
        let prev = REFS.load(Ordering::Acquire);
        if prev == 0 {
            return;
        }
        if REFS.fetch_sub(1, Ordering::AcqRel) == 1 {
            let saved = SAVED.swap(0, Ordering::AcqRel);
            narf_console::restore_fb_hook(saved);
        }
    }
}

// ── Shmem syscalls ─────────────────────────────────────────────────
//
// Three syscalls (Create / Map / Destroy) form the shared-memory
// surface. The narf-shmem crate installs a vtable here at boot;
// without it, all three calls return InvalidOp.

#[derive(Copy, Clone)]
pub struct ShmemSyscallVtable {
    pub create: fn(pid: u64, len: u64) -> u64,
    /// Create an unnamed MAP_SHARED object. Returned frames each carry one
    /// creator reference which the caller releases after VMA publication.
    pub create_anonymous: fn(len: u64, out: &mut alloc::vec::Vec<u64>) -> bool,
    /// Largest supported handle, used for SysV SHMMAX/SHMALL reporting.
    pub max_len: fn() -> u64,
    pub len_of: fn(handle: u64) -> u64,
    pub frames: fn(handle: u64, out: &mut alloc::vec::Vec<u64>) -> bool,
    pub destroy: fn(handle: u64) -> bool,
    pub pid_of: fn(handle: u64) -> u64,
    /// True only for registry-owned movable RAM, never device/DMA mappings.
    pub owns_frame: fn(phys: u64) -> bool,
    /// True when SHM_LOCK has made this registry frame unevictable.
    pub frame_locked: fn(phys: u64) -> bool,
    /// Charge and lock a whole handle, enforcing the caller's per-user limit.
    pub lock: fn(
        handle: u64,
        user_ns: u64,
        uid: u32,
        limit: u64,
        bypass: bool,
    ) -> Result<(), ShmemLockError>,
    /// Unlock a whole handle and release its stored user charge.
    pub unlock: fn(handle: u64) -> bool,
    /// Atomically replace one registry backing entry after all aliases moved.
    pub replace_frame: fn(old_phys: u64, new_phys: u64) -> bool,
    /// Retain one mapping reference, returning false when this registry does
    /// not own the frame.
    pub retain_frame: fn(phys: u64) -> bool,
    /// Release one mapping reference, returning false when this registry does
    /// not own the frame.
    pub release_frame: fn(phys: u64) -> bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShmemLockError {
    NotFound,
    Limit,
}

impl core::fmt::Debug for ShmemSyscallVtable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShmemSyscallVtable").finish_non_exhaustive()
    }
}

static SHMEM_VTABLE: core::sync::atomic::AtomicPtr<ShmemSyscallVtable> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

pub fn install_shmem_syscall_vtable(v: &'static ShmemSyscallVtable) {
    SHMEM_VTABLE.store(
        v as *const ShmemSyscallVtable as *mut ShmemSyscallVtable,
        core::sync::atomic::Ordering::Release,
    );
}

/// Test hook — swap the installed shmem vtable, returning the previous one
/// so a case can put it back.
///
/// The "no shmem backend" arms of `shmget`/`shmat`/`shmctl` are unreachable
/// in a booted kernel, where `install_shmem_syscall_vtable` runs at init.
/// They are still worth answering correctly — each used to return
/// `invalid_op()`, i.e. 0 in the register the Linux ABI reads, so `shmget`
/// reported segment id 0 and `shmat` reported an attach at address 0 — and
/// an arm nothing can reach is an arm nothing can check. This makes them
/// reachable from a test and nowhere else.
#[doc(hidden)]
pub fn __test_swap_shmem_vtable(
    next: Option<&'static ShmemSyscallVtable>,
) -> Option<&'static ShmemSyscallVtable> {
    let raw = match next {
        Some(v) => v as *const ShmemSyscallVtable as *mut ShmemSyscallVtable,
        None => core::ptr::null_mut(),
    };
    let prev = SHMEM_VTABLE.swap(raw, core::sync::atomic::Ordering::AcqRel);
    if prev.is_null() {
        None
    } else {
        // SAFETY: only ever stored from a `&'static` input, by
        // `install_shmem_syscall_vtable` or this function.
        Some(unsafe { &*prev })
    }
}

/// The largest segment the shmem backing can hold — `shm_ctlmax`'s default
/// and its hard ceiling, since a tuned `shmmax` above it cannot be honoured
/// by the allocator. `0` before the shmem registry is installed.
pub fn shm_backing_max_len() -> u64 {
    shmem_vtable().map_or(0, |v| (v.max_len)())
}

fn shmem_vtable() -> Option<&'static ShmemSyscallVtable> {
    let p = SHMEM_VTABLE.load(core::sync::atomic::Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: install_shmem_syscall_vtable requires a 'static input.
        Some(unsafe { &*p })
    }
}

pub fn retain_external_shared_frame(phys: u64) {
    if narf_filesystem::mmap_relocation::retain_alias(phys) {
        return;
    }
    if narf_filesystem::page_cache::retain_mapped_folio(phys) {
        return;
    }
    if let Some(vtable) = shmem_vtable() {
        if (vtable.retain_frame)(phys) {
            return;
        }
    }
    let _ = crate::mapped_file::retain_external_unclaimed(phys);
}

pub fn release_external_shared_frame(phys: u64) {
    if narf_filesystem::mmap_relocation::release_alias(phys) {
        return;
    }
    if narf_filesystem::page_cache::release_mapped_folio(phys) {
        return;
    }
    if let Some(vtable) = shmem_vtable() {
        if (vtable.release_frame)(phys) {
            return;
        }
    }
    let _ = crate::mapped_file::release_external_unclaimed(phys);
}

// ── FirmwareInstall — arg0=name_ptr, arg1=name_len,
//                       arg2=bytes_ptr, arg3=bytes_len ──────────────
//
// Install (or replace) a firmware blob at `BlobSource::HotInstall`
// priority. The userspace daemon shape mirrors `sys_shmem_*`:
// the kernel holds the registry-authority cap; the syscall is
// implicitly cap-gated through `trusted_loader_authority()` which
// returns `None` until the kernel boot path stages it. Until the
// per-task firmware-loader cap-table lands (Stage-7 follow-up),
// any task can call this — the trailer signature check inside
// `firmware::sys_install` is the actual gate (production builds
// without `firmware-allow-unsigned` reject anything that isn't
// signed by a trusted firmware signer).

// ── Munmap — arg0=base, arg1=len ───────────────────────────────────

// ── Batch 18: address-space-wide locking, secret memory, NUMA ────────

/// Linux errno for an address-space refusal inside `mprotect(2)`'s VMA walk
/// (`mm/mprotect.c::do_mprotect_pkey` / `mprotect_fixup`):
/// - a hugetlb VMA split off its huge-page boundary is -EINVAL
///   (`hugetlb_vm_op_split`, mm/hugetlb.c);
/// - everything else is -ENOMEM: a hole in the range, the map-count limit on
///   a split (`split_vma`, mm/vma.c), or an allocation failure.
fn mprotect_errno(error: narf_memory::AddressSpaceError) -> i64 {
    match error {
        narf_memory::AddressSpaceError::AlignmentMismatch => EINVAL,
        _ => ENOMEM,
    }
}

/// Shared core for `mprotect(2)` and `pkey_mprotect(2)`: translate the
/// POSIX `prot` bits to `RegionPerms` and apply them to `[base, base+len)`.
///
/// POSIX prot bit layout (mirrored from narf-libc::sys):
///   PROT_NONE = 0, PROT_READ = 1, PROT_WRITE = 2, PROT_EXEC = 4.
/// PROT_NONE (`prot == 0`) is NOT coerced to READ — Linux installs an
/// unreadable region that faults on access; `materialize` keys off
/// `prot_only().0 == 0` to leave PTEs absent.
/// Apply a protection change to `[base, base+len)`.
///
/// On failure returns the POSIX-positive errno the caller should negate for
/// userspace (Linux parity, so glibc/malloc can branch on the exact code):
///   - **ENOMEM (12)** — the request covers an empty or gapped range
///     (`mprotect_range`/`jit_mprotect`/`change_perms_range`'s error).
///   - **EACCES (13)** — an MDWE refusal, or a JIT-gated transition (the
///     RW→RX flip or a W|X end state) the caller has no JIT capability for.
///   - **EINVAL (22)** — a split off a huge-page boundary
///     (`mprotect_errno`), or of a mapping whose driver refuses splits.
///
/// `do_mprotect_pkey` walks the range's VMAs in address order and stops at
/// the first error, leaving the VMAs before it changed. That only shows here
/// for a mapping whose driver's `vm_ops->may_split` refuses every split
/// (`perf_mmap_may_split`): `mprotect_fixup` leaves such a VMA alone when its
/// flags would not change, and otherwise its split is EINVAL after that VMA's
/// own `VM_MAYWRITE` and MDWE checks and the change of the VMAs before it.
///
/// Linux makes those checks and changes under one `mmap_write_lock`. The
/// address space takes its VMA transaction inside each change here, so the
/// whole call holds [`crate::mapped_file::with_unsplittable_lock`] instead:
/// a CLONE_VM sibling cannot map or move a perf ring into the range's ends
/// between the check and the change that would cut it.
fn mprotect_core(
    as_ref: &Arc<AddressSpace>,
    base: VirtAddr,
    len: u64,
    prot: u32,
    key: Option<u8>,
) -> Result<(), i64> {
    let _quiesced = as_ref.quiesce_swap();
    crate::mapped_file::with_unsplittable_lock(as_ref.identity(), || {
        mprotect_unsplit(as_ref, base, len, prot, key)
    })
}

/// [`mprotect_core`] with the address space's unsplittable mappings held in
/// place.
fn mprotect_unsplit(
    as_ref: &Arc<AddressSpace>,
    base: VirtAddr,
    len: u64,
    prot: u32,
    key: Option<u8>,
) -> Result<(), i64> {
    let start = base.as_u64();
    let end = start + len;
    let cuts = crate::mapped_file::unsplittable_cuts(as_ref.identity(), start, end);
    if cuts[0].is_none() {
        return mprotect_apply(as_ref, base, len, prot, key);
    }
    let (perms, execute_only) = mprotect_perms(as_ref, prot, key);
    let task = current_task_id();
    let mut next = start;
    for cut in cuts.into_iter().flatten() {
        let lo = cut.base.max(start);
        let hi = cut.base.saturating_add(cut.len).min(end);
        if next < lo {
            mprotect_apply(as_ref, VirtAddr::new(next), lo - next, prot, key)?;
        }
        if !crate::mapped_file::protection_allowed(as_ref.identity(), lo, hi - lo, prot) {
            return Err(EACCES);
        }
        let Some(old) = as_ref
            .perms_intersecting(VirtAddr::new(lo), hi - lo)
            .first()
            .copied()
        else {
            return Err(ENOMEM);
        };
        if mdwe_denies(task, old, perms.prot_only()) {
            return Err(EACCES);
        }
        // `if (newflags == oldflags)`: the protection bits and, as
        // `__arch_override_mprotect_pkey` picks it, the key.
        let new_key = match key {
            Some(key) => key,
            None => {
                let execute_only = execute_only.filter(|&key| key != 0);
                if perms == RegionPerms::EXEC {
                    execute_only.unwrap_or(old.pkey())
                } else if old.prot_only() == RegionPerms::EXEC && execute_only == Some(old.pkey()) {
                    0
                } else {
                    old.pkey()
                }
            }
        };
        if old.prot_only() != perms.prot_only() || new_key != old.pkey() {
            return Err(EINVAL);
        }
        next = hi;
    }
    if next < end {
        mprotect_apply(as_ref, VirtAddr::new(next), end - next, prot, key)?;
    }
    Ok(())
}

/// The `RegionPerms` of `mprotect`'s `prot` and the address space's
/// execute-only key (allocated for a `PROT_EXEC`-only request without one,
/// as `execute_only_pkey` does).
fn mprotect_perms(
    as_ref: &Arc<AddressSpace>,
    prot: u32,
    key: Option<u8>,
) -> (RegionPerms, Option<u8>) {
    let mut perms = RegionPerms(0);
    if prot & 0b001 != 0 {
        perms = perms | RegionPerms::READ;
    }
    if prot & 0b010 != 0 {
        perms = perms | RegionPerms::WRITE;
    }
    if prot & 0b100 != 0 {
        perms = perms | RegionPerms::EXEC;
    }
    let execute_only = if key.is_none() && perms == RegionPerms::EXEC {
        Some(execute_only_pkey(as_ref))
    } else {
        as_ref.protection_keys().execute_only()
    };
    (perms, execute_only)
}

/// [`mprotect_core`] for a range no unsplittable mapping is cut by.
fn mprotect_apply(
    as_ref: &Arc<AddressSpace>,
    base: VirtAddr,
    len: u64,
    prot: u32,
    key: Option<u8>,
) -> Result<(), i64> {
    if !crate::mapped_file::protection_allowed(as_ref.identity(), base.as_u64(), len, prot) {
        return Err(EACCES);
    }
    let (perms, execute_only) = mprotect_perms(as_ref, prot, key);
    let protection = narf_memory::pkeys::Protection::from(perms).with_keys(key, execute_only);
    // Wave-66: the linux-compat `mprotect_range` rejects W|X and splits a
    // region cleanly when the request covers only a slice; the legacy
    // `change_perms_range` is whole-region only.
    {
        // W^X. `CapKind::Jit` gates both JIT shapes: the **RW → RX flip**
        // (SpiderMonkey) and a **W|X end state** (V8 makes its whole code
        // range RWX with one `pkey_mprotect` and CHECK-fails on anything but
        // ENOMEM). A task that can write a page and then make it executable
        // has the same power as one holding RWX, so the two take the same
        // capability. Linux grants both unless MDWE is set, which is checked
        // first below.
        //
        // Classified before any mutation so a capability-gated request is
        // never partially applied by the ungated path first.
        //
        // Classified over *every* intersecting region, not a single covering
        // one. Requiring one region to span the whole request narrowed
        // `mprotect(2)` to single-region ranges: a range crossing two adjacent
        // mappings, or one an earlier `mprotect` had already split, returned
        // `Err` where it used to succeed. The fold takes the strictest verdict
        // any region produces, so a request that would flip even one RW region
        // to RX needs the capability and one that would produce W|X anywhere is
        // refused — while an all-`Allow` range behaves exactly as before.
        //
        // An empty set means nothing is mapped in the range; that is
        // `mprotect_range`'s error to report, and routing it there keeps the
        // pre-existing errno rather than inventing one here.
        let intersecting = as_ref.perms_intersecting(base, len);
        // `mm/mprotect.c`, inside the per-VMA loop and before any change is
        // applied:
        //
        //     if (map_deny_write_exec(vma->vm_flags, newflags)) {
        //             error = -EACCES;
        //             break;
        //     }
        //
        // MDWE sits ABOVE the W^X policy below and refuses both JIT shapes
        // the JIT capability would otherwise permit: a W|X end state, and a
        // mapping that is not currently executable BECOMING executable (the
        // RW->RX flip). A sandbox that asked for MDWE and still got either
        // was told it was protected when it was not.
        //
        // Checked over every intersecting region, like the classification
        // below, so a range crossing one already-executable and one
        // non-executable mapping is refused rather than half-applied.
        let task = current_task_id();
        if intersecting
            .iter()
            .any(|old| mdwe_denies(task, *old, perms.prot_only()))
        {
            return Err(EACCES);
        }
        let transition =
            narf_memory::wx::classify_mprotect_range(intersecting.into_iter(), perms.prot_only());
        match transition {
            // W^X refusals, whatever the caller holds → EACCES.
            narf_memory::wx::WxTransition::DenyWX | narf_memory::wx::WxTransition::DenyXtoWX => {
                Err(EACCES)
            }
            narf_memory::wx::WxTransition::NeedsCapJit => {
                let Some(cap) = narf_memory::wx::jit_cap_default_policy(current_task_id()) else {
                    // No JIT capability for the RW→RX flip → EACCES.
                    return Err(EACCES);
                };
                narf_memory::wx::jit_mprotect(&cap, as_ref, base, len, protection).map_err(|e| {
                    match e {
                        // W^X / revoked capability: a policy denial, as MDWE's
                        // `error = -EACCES` (mm/mprotect.c).
                        narf_memory::wx::WxError::DenyWX
                        | narf_memory::wx::WxError::DenyXtoWX
                        | narf_memory::wx::WxError::CapRevoked => EACCES,
                        narf_memory::wx::WxError::Unmapped => ENOMEM,
                        narf_memory::wx::WxError::AddressSpace(e) => mprotect_errno(e),
                    }
                })
            }
            narf_memory::wx::WxTransition::Allow => as_ref
                .mprotect_range(base, len, protection)
                .map_err(mprotect_errno),
        }
    }
}

// ── Signal-induced termination ────────────────────────────────────
//
// Counterpart to `sys_exit_task`: stages a WIFSIGNALED-shaped wstatus
// for the parent's wait4 to observe, then drives the same exit path
// `sys_exit_task` uses. Called from `default_signal_delivery` and
// `default_sync_signal_delivery` when a pending signal has no installed
// user handler and the POSIX default action is Terminate / CoreDump.
//
// Behaviour:
//   - When a UserTaskFuture is in flight (the normal user-mode case),
//     save user state, mark EXIT_REASON_EXITED, tail-call the exit hook
//     → longjmps back into UserTaskFuture::poll → fans out exit
//     observers → on_child_exit drains the staged wstatus into the
//     parent's pending-exits queue.
//   - Without a polling future installed (kernel-only test contexts),
//     the staged wstatus is still recorded and we mark the syscall's
//     return as Ok(0); test harnesses fire `notify_task_exited`
//     manually.
/// The answer a memory syscall gives when it finds no address space to
/// operate on.
///
/// Every one of `mmap`/`munmap`/`mprotect`/`mremap`/`madvise`/`mlock*`/
/// `munlock*`/`mincore`/`mbind`/`migrate_pages`/`move_pages`/
/// `pkey_mprotect`/`process_madvise` used to answer this with
/// `SyscallReturn::invalid_op()`, whose `value` — the register the Linux ABI
/// returns — is 0. Every one of them therefore reported that an operation
/// which did not happen had succeeded. For most that is merely a lie; for
/// `mmap` and `mremap` it is a lie shaped like an address, since 0 is a
/// plausible mapping result and libc only screens for MAP_FAILED.
///
/// -ENOMEM is what Linux documents for these calls when the address range
/// cannot be served: "addresses in the specified range are not currently
/// mapped" (`madvise`, `mincore`, `mprotect`), "some of the specified
/// address range does not correspond to mapped pages" (`mlock`), and
/// ENOMEM generally for `mmap`/`mremap`.
///
/// Linux has no equivalent state — a task running a syscall always has an
/// `mm` — so this is not a path a booted NARF reaches either; it is the
/// kernel-test harness, which deliberately establishes a no-AS baseline.
/// That makes the arm unreachable in production and permanently reachable in
/// tests, which is the combination that lets a wrong answer sit unnoticed.
fn no_address_space() -> SyscallReturn {
    errno_ret(ENOMEM) // -ENOMEM
}

pub(crate) fn terminate_current_task(
    ctx: &mut dyn TrapContext,
    task: u64,
    signum: u32,
    core_dumped: bool,
) {
    // `do_group_exit`: the process does not exit if another thread's exec got
    // here first. That only ends this thread.
    if !crate::group_exec::begin_group_exit(task) {
        exit_condemned_thread(ctx);
        return;
    }
    // A fatal signal is `do_group_exit(signum)` → `do_exit`: the tracer's
    // PTRACE_EVENT_EXIT stop comes first (skipped for SIGKILL, see
    // `ptrace_report_exit`).
    crate::ptrace::ptrace_report_exit(ctx, encode_signaled_status(signum, core_dumped));
    let pid = task_to_pid_raw(task).unwrap_or(task);
    #[cfg(feature = "syscall-trace")]
    if crate::syscall::syscall_trace_target_task() {
        use core::fmt::Write;
        let comm = proc_comm_of(pid).unwrap_or_else(|| alloc::string::String::from("?"));
        let _ = writeln!(
            narf_console::ConsoleOnlyWriter,
            "[process-exit] kind=signal tid={} pid={} comm={} signal={} core_dumped={} ip={:x}",
            task,
            pid,
            comm,
            signum,
            core_dumped,
            ctx.rip()
        );
    }
    // [PROBE] Light (cgevt_trace-gated) twin of the above for the systemd
    // session-bringup investigation: if `systemd --user` (or an "(sd-*)" helper)
    // is killed by a signal rather than exit_group()ing, record WHICH signal —
    // pairs with the USEREXIT line in sys_exit_group so a flapping user@N.service
    // reports its cause on the console without the syscall-trace firehose.
    #[cfg(feature = "cgroup")]
    if narf_filesystem::cgroupfs::cgevt_trace_enabled() {
        let comm = proc_comm_of(pid).unwrap_or_default();
        let cg = narf_filesystem::cgroupfs::cgroup_path_of(pid);
        if comm == "systemd" || comm.starts_with("(sd") || cg.contains("user-957") {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "USEREXIT pid={} tid={} comm={} killed_by_signal={} core_dumped={} ip={:x} cg={}",
                pid,
                task,
                comm,
                signum,
                core_dumped,
                ctx.rip(),
                cg
            );
        }
    }
    stage_pending_termination(pid, encode_signaled_status(signum, core_dumped));
    // Robust-futex owner-died walk — must run HERE, in the dying task's
    // own trap context (its user AS is still active for the user-memory
    // reads/writes), before any teardown.
    futex_exit_release(task);
    // A fatal (default Terminate/CoreDump) signal kills the ENTIRE thread
    // group in Linux (get_signal -> do_group_exit), not just the faulting
    // thread. Zap every live sibling so a fault in ONE worker thread of a
    // multithreaded process (e.g. a Qt/kwin render thread dereferencing bad
    // memory) tears the whole process down instead of leaving the leader a
    // hung zombie that `kill -0` still reports alive.
    zap_thread_group(task, pid);

    if let (Some(uctx), Some(hook)) = (
        crate::user_task::current_user_task(),
        crate::user_task::exit_hook(),
    ) {
        // SAFETY: same contract as sys_exit_task — uctx is valid for
        // the lifetime of the in-flight polling routine on this CPU,
        // and the hook never returns.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            let uc = &*uctx;
            ctx.save_user_state(uc.state.get() as *mut u8);
            if core_dumped {
                let mut fp = [0u8; crate::syscall::USER_FP_BYTES];
                let fp = ctx.user_fp_state(&mut fp).then_some(&fp);
                crate::coredump::write_coredump(task, signum, &*uc.state.get(), fp);
            }
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_EXITED;
            if narf_scheduler::stackful::user_own_stack_enabled() {
                // own-stack: the poll's EXIT_REASON_EXITED trap-back half is
                // dead, so run its exit bookkeeping HERE before we diverge:
                // flip the refcounted task to ZOMBIE (it stays resolvable,
                // carrying its exit status, until the parent reaps) and fan
                // out exit observers — `on_child_exit` drains the staged
                // wstatus and WAKES a wait4-parked parent. Without this the
                // parent never wakes (the lost-wakeup idle-halt). Then mark
                // complete + kernel_switch out.
                crate::group_exec::finish_exit(ctx, pid, task);
            }
            hook(uctx);
        }
        // unreachable
    }

    if core_dumped {
        if let Some(uctx) = crate::user_task::current_user_task() {
            // SAFETY: uctx is valid.
            unsafe {
                let uc = &*uctx;
                ctx.save_user_state(uc.state.get() as *mut u8);
                let mut fp = [0u8; crate::syscall::USER_FP_BYTES];
                let fp = ctx.user_fp_state(&mut fp).then_some(&fp);
                crate::coredump::write_coredump(task, signum, &*uc.state.get(), fp);
            }
        }
    }
    // Test / no-polling-future path: caller (the signal hook) is
    // responsible for not re-entering user mode. Smokes drive
    // `notify_task_exited` directly to verify the status threading.
}

// ── ExitTask — redirect to a kernel-registered landing ─────────────

/// `exit_group(2)` — terminate the whole thread group (Linux
/// `do_group_exit`). Zap every OTHER live thread in the caller's group
/// (SIGKILL pending + wake; they self-terminate on their next delivery
/// point — trap return worst case) and set the group-exiting flag so
/// wait4 reports the group's exit code, then fall through to exit the
/// caller. For a single-threaded process this is exactly `exit`.
/// Tear down the whole thread group of `tid` (visible `pid`): flag it
/// group-exiting and zap every OTHER live CLONE_THREAD sibling with a
/// pending SIGKILL + wake (they self-terminate on their next delivery
/// point — trap return worst case). Shared by `exit_group(2)` and the
/// fatal-signal path: in Linux a default Terminate/CoreDump signal kills
/// the ENTIRE thread group (`get_signal` -> `do_group_exit`), not just
/// the faulting thread.
pub(crate) fn zap_thread_group(tid: u64, pid: u64) {
    if let Some(t) = crate::task::task_get(tid) {
        t.group_exiting
            .store(true, core::sync::atomic::Ordering::Release);
    }
    for s in live_siblings(tid, pid) {
        zap_thread(s);
        signal_wake_up(s, true);
    }
}

/// The threads of process `pid` other than `tid` that have not exited.
fn live_siblings(tid: u64, pid: u64) -> alloc::vec::Vec<u64> {
    thread_group_members(pid)
        .into_iter()
        .filter(|&task| {
            task != tid
                && crate::task::with_task_ref(task, |t| {
                    t.state.load(Ordering::Acquire) == crate::task::TASK_RUNNING
                })
                .unwrap_or(false)
        })
        .collect()
}

/// Linux `zap_other_threads`, for an exec by `tid`: SIGKILL every other thread
/// that has none pending yet. The group itself is not exiting.
pub(crate) fn zap_other_threads(tid: u64, pid: u64) {
    for s in live_siblings(tid, pid) {
        if signal_pending_private(s) & sig_bit(9) == 0 {
            zap_thread(s);
            signal_wake_up(s, true);
        }
    }
}

/// Whether [`zap_other_threads`] has a thread left to kill.
pub(crate) fn has_unzapped_thread(tid: u64, pid: u64) -> bool {
    live_siblings(tid, pid)
        .into_iter()
        .any(|s| signal_pending_private(s) & sig_bit(9) == 0)
}

fn maybe_deliver_signal_before_yield(ctx: &mut dyn TrapContext, syscall_no: u32) -> bool {
    let task = current_task_id();
    // Private and group-shared: a shared signal this thread does not block
    // interrupts its wait just like a thread-directed one. Ask the SAME
    // predicate the delivery hook selects with (`signal_pending_for_delivery`
    // gates a group-shared signal on this thread having been chosen for it):
    // the raw `pending & !mask` test said "interrupt" for a shared signal the
    // hook would then decline to deliver, so pause/sigsuspend returned -EINTR
    // with no handler run and the caller looped (`sigsuspend` → EINTR →
    // `sigsuspend` ...) without ever reaping its child.
    if has_interrupting_signal(task) {
        if let Some(hook) = signal_delivery_hook() {
            // EINTR
            ctx.set_return(errno_ret(EINTR));
            hook(ctx, syscall_no);
            return true;
        }
    }
    false
}

// ── Yield — cooperative scheduler hand-back ────────────────────────

// ── restart_syscall — kernel-injected syscall continuation ─────────
//
// Linux ABI: `restart_syscall(void)` — x86_64 219 / aarch64 128. It is
// NOT meant to be called by userspace directly; the kernel injects it
// (rewriting the trap's syscall number) to resume a blocking syscall
// that was interrupted by a signal whose handler ran, when that syscall
// needs an *absolute* rearm point that a plain SA_RESTART RIP-rewind
// would corrupt (e.g. a relative `nanosleep` that must resume with the
// remaining, not the original, timeout). Linux backs this with a
// per-task `restart_block` (`current->restart_block.fn`) that points at
// the specific resume routine; when nothing set one, the block points
// at `do_no_restart_syscall`, which simply returns -EINTR.
//
// NARF's restart model has NO per-task restart_block. SA_RESTART is
// implemented purely by REWINDING the user RIP by 2 (the `syscall`
// instruction width) in `deliver_signal_into_state`
// (`state.rip.wrapping_sub(2)` — see syscall.rs), so an interrupted
// restartable syscall simply re-executes its original trap from scratch;
// the blocking syscalls that must not re-arm from scratch (nanosleep,
// clock_nanosleep, ...) are excluded from the restartable set in
// `is_restartable_syscall` and instead surface -EINTR / an abbreviated
// result to userspace. There is therefore no saved syscall to
// re-invoke here.
//
// We faithfully mirror Linux's no-restart-block case: `restart_syscall`
// with nothing pending returns -EINTR (errno 4), exactly as
// `do_no_restart_syscall` does. This keeps the wire number dispatchable
// (so a libc that emits it, or a trace replay, sees the canonical
// result) without inventing a restart-block subsystem that NARF's
// RIP-rewind model does not need.

// ── RingKick — drain the shared SQ, post completions to the CQ ────
//
// Slow-path counterpart to a UIPI/UMWAIT-driven async dispatcher.
// User code submits + calls `RingKick` + spins on the CQ until the
// real wake side-channel lands.

// ── GetPid / GetPpid — POSIX-shaped task-id surface ────────────────

// ── clone3(2) + set_tid_address — pthread bring-up surface ─────────
//
// Wave-65. Gated behind the `linux-compat` crate feature so non-
// Linux-shaped consumers (the testbin runner, kernel-internal task
// shapes) don't pull in the per-thread bookkeeping below.
//
// clone3(2) takes a single user pointer to `struct clone_args`
// (Linux kernel uapi/linux/sched.h). The kernel reads the flags +
// stack + tls + tid-pointer fields and routes:
//
//   - CLONE_VM       child shares parent's Arc<AddressSpace>.
//   - CLONE_THREAD   child joins the parent's thread group; its
//                    user-visible TGID is the parent's, while its
//                    TID is a fresh scheduler TaskId. Without this
//                    bit the child is treated as a process (fresh
//                    ProcessId allocation).
//   - CLONE_FS       root + cwd shared (`fs_fork`).
//   - CLONE_FILES    fd table shared (skip fd::fork).
//   - CLONE_SIGHAND  sigaction table shared (skip sigaction_fork).
//   - CLONE_SETTLS   args.tls programmed into the architecture's user TLS
//                    register on first dispatch (IA32_FS_BASE / TPIDR_EL0).
//   - CLONE_PARENT_SETTID writes the child TID into *args.parent_tid.
//   - CLONE_CHILD_CLEARTID stashes args.child_tid in a per-task slot;
//                    on thread exit, the kernel writes 0 there and
//                    FUTEX_WAKEs one waiter.
//
// Namespace flags are applied in the clone inheritance section below.
//
// set_tid_address(tidptr) sets the calling task's CLOSE_CHILD_CLEARTID
// slot in the same per-task table; returns the caller's TID.
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_VM: u64 = 0x0000_0100;
/// `CLONE_VFORK`: the parent is suspended until the child `execve`s or exits.
/// glibc/musl `posix_spawn` and `vfork()` set this (with CLONE_VM) and run the
/// child on a caller-provided stack while sharing the parent's address space;
/// the parent MUST NOT resume — and thus must not mutate/free that shared AS
/// (e.g. munmap the child's stack) — until the child releases the mm. Linux
/// keeps the parent in TASK_KILLABLE across this window.
const CLONE_VFORK: u64 = 0x0000_4000;
/// `CLONE_PIDFD`: mint a pidfd on the child, installed in the PARENT's fd
/// table (the child does not inherit it — Linux allocates it after
/// `copy_files`), number written through `clone_args.pidfd`. glibc's
/// `pidfd_spawn` — the ONLY executor-spawn path systemd 258 uses — sets it.
const CLONE_PIDFD: u64 = 0x0000_1000;
/// `CLONE_CLEAR_SIGHAND` (clone3-only): the child starts with every signal
/// disposition SIG_DFL instead of a copy of the parent's table. glibc's
/// `posix_spawn`/`pidfd_spawn` passes it unconditionally (2.38+).
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
/// `CLONE_INTO_CGROUP` (clone3-only): `clone_args.cgroup` is an O_PATH
/// directory fd on cgroupfs; the child starts life in that cgroup instead
/// of inheriting the parent's. glibc `posix_spawn` with
/// `POSIX_SPAWN_SETCGROUP` (systemd's per-service spawn) sets it.
/// Consumed only under the `cgroup` feature (accepted-and-inherit otherwise).
#[cfg_attr(not(feature = "cgroup"), allow(dead_code))]
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// Place a `clone3(CLONE_INTO_CGROUP)` child in the cgroup named by the O_PATH
/// directory fd `cgroup_fd` in `parent_task`'s fd table (systemd opens it with
/// `open(cgroup, O_PATH|O_DIRECTORY|O_CLOEXEC)` for pidfd_spawn /
/// POSIX_SPAWN_SETCGROUP). Resolves the fd to its recorded open path, strips the
/// live cgroupfs mount prefix, and attaches `child_pid`.
///
/// The result is a positive Linux errno. Invalid/non-cgroup descriptors are
/// EBADF; a cgroup removed after open is ENODEV; permission/controller vetoes
/// retain their corresponding errno. The clone caller aborts and rolls back
/// the allocated PID and any reserved pidfd on error, like
/// cgroup_css_set_fork() before wake_up_new_task().
#[cfg(feature = "cgroup")]
fn place_clone_into_cgroup(
    parent_task: u64,
    cgroup_fd: u32,
    child_linux_id: u64,
    thread: bool,
) -> Result<(), u64> {
    let full = crate::mqueue::fd_path(parent_task, cgroup_fd).ok_or(9u64)?; // EBADF
    let rel = cgroup_rel_path(&full).ok_or(9u64)?; // not a cgroupfs fd
    let result = if thread {
        let parent_tgid = task_to_pid_raw(parent_task).unwrap_or(parent_task);
        let parent_tid = task_to_linux_tid_raw(parent_task).unwrap_or(parent_tgid);
        narf_filesystem::cgroupfs::attach_thread_by_path(
            &rel,
            parent_tid,
            parent_tgid,
            child_linux_id,
        )
    } else {
        narf_filesystem::cgroupfs::attach_by_path(&rel, child_linux_id)
    }
    .map_err(|error| {
        match error {
            narf_filesystem::FsError::NotFound => 19,         // ENODEV
            narf_filesystem::FsError::PermissionDenied => 13, // EACCES
            narf_filesystem::FsError::Busy => 16,             // EBUSY
            narf_filesystem::FsError::BadFd => 9,             // EBADF
            narf_filesystem::FsError::Unsupported => 95,      // EOPNOTSUPP
            _ => 22,                                          // EINVAL
        }
    });
    if narf_filesystem::cgroupfs::cgevt_trace_enabled() {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "CGATTACH pid={} full={} rel={} result={:?}",
            child_linux_id,
            full,
            rel,
            result
        );
    }
    result
}

/// Resolve an absolute path that lands inside a mounted cgroup2/cgroupfs to its
/// cgroup-relative path (everything below the cgroupfs mount point).
///
/// cgroup2 is NOT fixed at `/sys/fs/cgroup`: it can be mounted anywhere, more
/// than once, and — under a chroot — the recorded path is host-view
/// (`/mnt/sys/fs/cgroup/...`). So this consults the live mount table and strips
/// the LONGEST matching `cgroup2`/`cgroupfs` mount prefix rather than assuming a
/// literal path. Returns `None` when `abs` is not under any cgroupfs mount (the
/// clone caller reports EBADF). The mount table is in the caller's mount
/// namespace, which is the space the cgroup fd was opened in.
#[cfg(feature = "cgroup")]
pub(crate) fn cgroup_rel_path(abs: &str) -> Option<alloc::string::String> {
    current_mount_list_with_names()
        .into_iter()
        .filter(|(mnt, name)| {
            (name.as_str() == "cgroup2" || name.as_str() == "cgroupfs")
                && (abs == mnt.as_str()
                    || (abs.starts_with(mnt.as_str())
                        && abs.as_bytes().get(mnt.len()) == Some(&b'/')))
        })
        .max_by_key(|(mnt, _)| mnt.len())
        .map(|(mnt, _)| {
            let rel = &abs[mnt.len()..];
            if rel.is_empty() {
                alloc::string::String::from("/")
            } else {
                alloc::string::String::from(rel)
            }
        })
}

/// Test seam for [`place_clone_into_cgroup`] — exercises the clone3
/// CLONE_INTO_CGROUP placement without spawning a real user task.
#[cfg(feature = "cgroup")]
#[doc(hidden)]
pub fn place_clone_into_cgroup_for_test(parent_task: u64, cgroup_fd: u32, child_pid: u64) -> bool {
    place_clone_into_cgroup(parent_task, cgroup_fd, child_pid, false).is_ok()
}
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_PARENT: u64 = 0x0000_8000;
const CLONE_FS: u64 = 0x0000_0200;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_FILES: u64 = 0x0000_0400;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_SIGHAND: u64 = 0x0000_0800;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_THREAD: u64 = 0x0001_0000;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_SYSVSEM: u64 = 0x0004_0000;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_SETTLS: u64 = 0x0008_0000;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

// Per-task CLONE_CHILD_CLEARTID slot. Keyed by scheduler TaskId raw
// — the consumer (`fire_clear_child_tid_on_exit`) is invoked from
// the exit-observer fan-out which receives the dying task's pid (=
// TaskId for a CLONE_THREAD child, = ProcessId for a fork()'d
// process; both cases route through `notify_task_exited(pid_raw)`
// which uses `this.process.pid.raw()`).
//
// `register_pid_task_mapping` already records the (ProcessId,
// TaskId) bindings sys_fork installs; for CLONE_THREAD children
// the kernel records the same TaskId on both sides so the lookup
// from exit-side `pid_raw` to "is there a clear_child_tid?" works
// uniformly.
/// Per-task clear_child_tid entry: user address, address-space root phys, and
/// private-futex namespace. Stashing both address-space identities at
/// registration time lets the exit observer write the word and wake the exact
/// `FUTEX_PRIVATE` queue after the scheduler has reaped the task's slot.
#[derive(Copy, Clone)]
struct ClearChildTidEntry {
    uaddr: u64,
    #[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
    as_root: narf_memory::PhysAddr,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    futex_namespace: u64,
    /// The key `mm_release`'s `do_futex(tidptr, FUTEX_WAKE, 1, ...)` — a
    /// SHARED op — resolves to: `(mm, address)` + `FUT_OFF_MMSHARED` for the
    /// usual private mapping, the object key for a `MAP_SHARED` one.
    /// Resolved at registration, while the mm can still be consulted.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    shared_key: FutexKey,
}

/// The SHARED-op key of the ctid word `uaddr` in `space` (see
/// [`ClearChildTidEntry::shared_key`]). Outside the owning task's syscall the
/// page cannot be faulted in, so a non-resident or unmapped word falls back
/// to the mm key — what Linux would compute for a private mapping.
fn clear_child_tid_shared_key(space: &Arc<AddressSpace>, uaddr: u64) -> FutexKey {
    futex_shared_key_in(space, uaddr, false).unwrap_or_else(|_| {
        futex_key(
            futex_namespace_for_address_space(space) | FUTEX_NS_MMSHARED,
            uaddr,
        )
    })
}

static CLEAR_CHILD_TID: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, ClearChildTidEntry>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Initialise the clear_child_tid table. Called once at boot
/// alongside the other per-task state tables; idempotent.
pub fn clear_child_tid_init() {
    let mut g = CLEAR_CHILD_TID.lock();
    if g.is_none() {
        *g = Some(BTreeMap::new());
    }
}

fn set_clear_child_tid(task_id_raw: u64, uaddr: u64) {
    let (as_root, futex_namespace, shared_key) = current_address_space()
        .map(|space| {
            (
                space.root,
                futex_namespace_for_address_space(&space),
                clear_child_tid_shared_key(&space, uaddr),
            )
        })
        .unwrap_or((narf_memory::PhysAddr::new(0), 0, futex_key(0, uaddr)));
    set_clear_child_tid_with_as(task_id_raw, uaddr, as_root, futex_namespace, shared_key);
}

fn set_clear_child_tid_with_as(
    task_id_raw: u64,
    uaddr: u64,
    as_root: narf_memory::PhysAddr,
    futex_namespace: u64,
    shared_key: FutexKey,
) {
    let mut g = CLEAR_CHILD_TID.lock();
    if g.is_none() {
        *g = Some(BTreeMap::new());
    }
    if let Some(m) = g.as_mut() {
        if uaddr == 0 {
            m.remove(&task_id_raw);
        } else {
            m.insert(
                task_id_raw,
                ClearChildTidEntry {
                    uaddr,
                    as_root,
                    futex_namespace,
                    shared_key,
                },
            );
        }
    }
}

/// The `clear_child_tid` user address recorded for `task_id_raw`, or 0 when
/// none is armed — `current->clear_child_tid` for `PR_GET_TID_ADDRESS`.
pub(crate) fn clear_child_tid_of(task_id_raw: u64) -> u64 {
    CLEAR_CHILD_TID
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task_id_raw).map(|e| e.uaddr))
        .unwrap_or(0)
}

#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
fn take_clear_child_tid(task_id_raw: u64) -> Option<ClearChildTidEntry> {
    let mut g = CLEAR_CHILD_TID.lock();
    g.as_mut().and_then(|m| m.remove(&task_id_raw))
}

/// Test-only: install a clear_child_tid entry with an explicit private-futex
/// namespace and no AS root (the exit path then skips the word write but still
/// fires the wake), modelling a real thread whose private namespace is a live
/// AddressSpace Arc pointer (always nonzero in production). The word is taken
/// to sit in a private mapping, so its SHARED-op key is the mm key
/// (`futex_namespace | FUT_OFF_MMSHARED`, see
/// [`__test_futex_mmshared_namespace`]).
#[doc(hidden)]
pub fn __test_set_clear_child_tid_scoped(task_id_raw: u64, uaddr: u64, futex_namespace: u64) {
    set_clear_child_tid_with_as(
        task_id_raw,
        uaddr,
        narf_memory::PhysAddr::new(0),
        futex_namespace,
        futex_key(futex_namespace | FUTEX_NS_MMSHARED, uaddr),
    );
}

/// Test-only: the namespace a SHARED futex op on a PRIVATE mapping of the mm
/// whose private namespace is `private_ns` is keyed under.
#[doc(hidden)]
pub fn __test_futex_mmshared_namespace(private_ns: u64) -> u64 {
    private_ns | FUTEX_NS_MMSHARED
}

/// Diagnostic / test-only — inspect a task's clear_child_tid slot
/// without consuming it. Returns just the uaddr; AS root is
/// internal bookkeeping.
#[doc(hidden)]
pub fn __test_peek_clear_child_tid(task_id_raw: u64) -> Option<u64> {
    let g = CLEAR_CHILD_TID.lock();
    g.as_ref()
        .and_then(|m| m.get(&task_id_raw).map(|e| e.uaddr))
}

/// Force-clear the entire clear_child_tid table for test isolation.
#[doc(hidden)]
pub fn __test_reset_clear_child_tid() {
    *CLEAR_CHILD_TID.lock() = Some(BTreeMap::new());
}

/// Exit-observer body invoked from `notify_task_exited` for every
/// dying user task. If the task registered a clear_child_tid (via
/// `set_tid_address` or `clone3(CLONE_CHILD_CLEARTID)`), zero the
/// user word and fire FUTEX_WAKE on it so any pthread_join sleeper
/// observes the exit.
///
/// Called inside the polling future's exit fan-out, AFTER the user
/// state's longjmp has popped us back to kernel context but BEFORE
/// the AS Arc is dropped — for CLONE_THREAD children, the AS Arc is
/// shared with the parent so it stays mapped. The writes use the
/// kernel-side identity map via `paging::translate` to avoid
/// requiring an `activate()` (the user task's AS was active at longjmp and the
/// trap-exit path restored the kernel address-space context before reaching us;
/// we don't want to switch user roots again
/// just for one qword write).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn fire_clear_child_tid_on_exit(_pid_raw: u64, tid_raw: u64) {
    // The clear_child_tid table is keyed by TaskId (= tid_raw),
    // NOT by visible pid. For CLONE_THREAD children, pid_raw is
    // the parent's pid (shared via the thread group) while tid_raw
    // is the child's unique scheduler TaskId — which is what
    // `set_clear_child_tid_with_as` recorded.
    let entry = match take_clear_child_tid(tid_raw) {
        Some(e) if e.uaddr != 0 => e,
        _ => return,
    };
    let uaddr = entry.uaddr;
    // ORDER IS LOAD-BEARING: write the child-tid word to 0 BEFORE bumping the
    // futex counter + waking waiters. pthread_join FUTEX_WAITs while
    // `*child_tid == old_tid`; when we wake it, it re-reads the word and must
    // already see 0, or it re-parks and only the ~10 ms wheel fallback rescues
    // it (a lost-wake-shaped join stall). This mirrors a mutex unlock (write
    // the word, THEN wake) — the reverse of the previous order here.
    //
    // Write zero into *uaddr via the page tables of the AS the task ran in
    // (its PML4 phys was stashed at clone time, so this works even after the
    // scheduler reaps the slot). Best-effort: if the AS was already torn down
    // (or the word crosses a page / doesn't resolve), skip the write but still
    // fire the wake below — the counter bump covers any waiter on this uaddr.
    let root = entry.as_root;
    // Linux uses `put_user`: the word's page may be in swap, or still shared
    // copy-on-write, and only a fault puts either right.
    let written = root.as_u64() != 0
        && current_address_space()
            .filter(|space| space.root == root)
            .is_some_and(|space| {
                let access = narf_memory::RemoteAccess {
                    write: true,
                    force: false,
                    expand_stack: None,
                };
                let zero = narf_memory::RemoteBuf::Write(&[0u8; 4]);
                // SAFETY: the exiting task's own live address space.
                unsafe { space.access_remote(uaddr, zero, access) == 4 }
            });
    if root.as_u64() != 0 && !written {
        let page = uaddr & !0xFFFu64;
        let off = uaddr & 0xFFFu64;
        // A 4-byte futex word crossing a page boundary is structurally invalid
        // (futex words must be naturally aligned) — skip the write only.
        if off + 4 <= 4096 {
            // SAFETY: `root` is the exited task's recorded page-table root
            // (non-zero, checked above); `translate` walks it read-only to
            // resolve the page-aligned user `page` to its current phys frame.
            // SAFETY: Valid memory or trusted environment
            #[cfg(target_arch = "x86_64")]
            let translated = unsafe {
                narf_memory::x86_64::paging::translate(root, narf_memory::VirtAddr::new(page))
            };
            #[cfg(target_arch = "aarch64")]
            // SAFETY: same live recorded root and read-only translation walk as
            // the x86_64 branch above.
            let translated = unsafe {
                narf_memory::aarch64::paging::translate(root, narf_memory::VirtAddr::new(page))
            };
            if let Some(phys) = translated {
                // SAFETY: the AS Arc keeps the backing frame alive. Use the
                // kernel direct-map accessor so this remains valid through
                // TTBR0 changes on aarch64 and for high RAM on x86_64.
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    *narf_memory::PhysAddr::new(phys.as_u64() + off).kernel_mut_ptr::<u32>() = 0;
                }
            }
        }
    }

    // NOW bump the counter (lost-wakeup gen guard) AND fire every parked waiter
    // on this uaddr — AFTER the word write above, so a joiner's wake→re-read
    // observes the cleared (0) word and proceeds instead of re-parking.
    //
    // Wake BOTH namespaces. Linux's mm_release fires the exit wake as
    // `do_futex(tidptr, FUTEX_WAKE, 1, ...)` with NO FUTEX_PRIVATE_FLAG
    // (kernel/fork.c) — i.e. SHARED (`entry.shared_key`) — and glibc's pthread_join
    // (`lll_futex_wait` on `__default_pthread_attr`-cleared child_tid) and
    // musl's `__tl_lock` both wait SHARED on that word. Waking only the
    // recorded private namespace therefore missed every glibc/musl joiner and
    // degraded each join to the ~10 ms timer backstop (a lost-wake-shaped
    // stall). Keep the private wake too so any private waiter on the word is
    // still served; over-waking a namespace with no waiter is a cheap no-op.
    let key = futex_key(entry.futex_namespace, uaddr);
    futex_bump_counter_key(key);
    // Wake ONE waiter per namespace — Linux parity and load-bearing for
    // musl. mm_release fires `do_futex(tidptr, FUTEX_WAKE, 1, ...)`
    // (kernel/fork.c): musl points CLONE_CHILD_CLEARTID at its GLOBAL
    // `__thread_list_lock`, so every concurrently-exiting thread parks on
    // this ONE word and the exit wake is a lock HANDOFF. Waking u32::MAX
    // here woke every parked sibling per exit (measured ~69/exit in a
    // 1000-thread exit storm); one won the lock and the rest re-parked —
    // an O(n²) thundering herd that was ~70% of NARF's per-exit cost.
    // SPREAD (non-urgent) wake: the wakee is usually the NEXT exiting
    // thread; see `futex_wake_one_key_spread` for why a direct handoff
    // here re-serializes the whole exit storm.
    let _ = futex_wake_one_key_spread(key);
    // The Linux wake itself: SHARED, keyed the way `get_futex_key` keys the
    // word for a shared op — per-mm (FUT_OFF_MMSHARED) for a private
    // mapping, by object for a MAP_SHARED one. NOT a global by-address key:
    // that let one process's thread exit consume a wake meant for another
    // process's waiter at the same address.
    if entry.shared_key != key {
        futex_bump_counter_key(entry.shared_key);
        let _ = futex_wake_one_key_spread(entry.shared_key);
    }
}

/// `futex_exit_release`: `task`, the current task, is about to leave its address
/// space for good. Whoever waits for one of its futexes gets it.
pub(crate) fn futex_exit_release(task: u64) {
    crate::robust_list::exit(task);
    // The test harness has no exit hook. Its task goes on after its "exit".
    if crate::user_task::current_user_task().is_some() && crate::user_task::exit_hook().is_some() {
        crate::futex_pi::exit(task);
    } else {
        crate::futex_pi::release_owned(task);
    }
}

/// `exec_mm_release`: `task`, the current task, leaves the address space of the
/// program it replaces. Its robust futexes there are marked as its exit would
/// mark them, and its child-tid word is cleared and a waiter woken if anybody
/// else uses that address space (`mm_release`).
pub(crate) fn exec_mm_release(task: u64) {
    crate::robust_list::exit(task);
    crate::futex_pi::release_owned(task);
    let shared = current_address_space().is_some_and(|mm| mm.scheduler_user_tasks() > 1);
    if shared {
        fire_clear_child_tid_on_exit(task, task);
    } else {
        let _ = take_clear_child_tid(task);
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn fire_clear_child_tid_on_exit(_pid_raw: u64, _tid_raw: u64) {
    // Other arches do not yet have a user-task clone path.
}

/// Register the clear_child_tid observer (THREAD-scoped: fires per
/// exiting thread — pthread_join waits on the per-`tid` clear_child_tid
/// futex). Idempotent and safe to call before `clear_child_tid_init`
/// (the observer no-ops on an unpopulated table).
pub fn install_clear_child_tid_observer() {
    crate::user_task::register_thread_exit_observer(fire_clear_child_tid_on_exit);
}

/// Linux `struct clone_args` — uapi shape from <linux/sched.h>.
/// All fields are u64 on the wire; the kernel reads only the
/// subset we honour.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    // Linux CLONE_ARGS_SIZE_VER1 (set_tid) + VER2 (cgroup) tail. We copy
    // only as many bytes as the user provided (the second arg to clone3
    // is the struct size), so a VER0 (64-byte) caller leaves these zero.
    /// `set_tid` array pointer — requested PIDs, innermost namespace first.
    set_tid: u64,
    /// `set_tid` array length.
    set_tid_size: u64,
    /// CLONE_INTO_CGROUP target: an O_PATH dir fd on cgroupfs.
    cgroup: u64,
}

#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CLONE_ARGS_MIN: usize = core::mem::size_of::<CloneArgs>();

// ── CLONE_VFORK: parent suspended until the child execs or exits ──────
//
// Maps a live vfork child's visible pid → the parent task id parked in the
// clone syscall. The parent installs an entry before parking; the child's
// `execve`/exit path calls `vfork_child_release`, which drops the entry and
// wakes the parent. While an entry is present the parent stays parked, so it
// cannot resume and mutate the shared address space (e.g. munmap the child's
// stack) out from under a still-running CLONE_VM child — the race that SIGSEGV'd
// every glibc `posix_spawn` service child under systemd.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
static VFORK_WAIT: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u64>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn vfork_wait_register(child_pid: u64, parent_task: u64) {
    let mut g = VFORK_WAIT.lock();
    g.get_or_insert_with(BTreeMap::new)
        .insert(child_pid, parent_task);
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn vfork_is_pending(child_pid: u64) -> bool {
    VFORK_WAIT
        .lock()
        .as_ref()
        .is_some_and(|m| m.contains_key(&child_pid))
}

/// Called from the child's `execve` and exit paths: if this child had a vfork
/// parent parked on it, drop the entry and wake the parent. `child_pid` is the
/// child's visible pid. Idempotent (only the first exec/exit releases).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn vfork_child_release(child_pid: u64) {
    let parent = {
        let mut g = VFORK_WAIT.lock();
        g.as_mut().and_then(|m| m.remove(&child_pid))
    };
    if let Some(parent_task) = parent {
        wake_signal(parent_task);
    }
}

/// Park a `CLONE_VFORK` parent until its child has committed exec or started
/// exit. The row must already have been published with [`vfork_wait_register`]
/// before the child became runnable; this helper supplies only the wait half.
///
/// This is shared by clone(2)/clone3(2) and the legacy vfork(2) entry point so
/// their wake and ptrace `PTRACE_EVENT_VFORK_DONE` ordering cannot drift.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn vfork_parent_wait(ctx: &mut dyn TrapContext, child_pid: u64, parent_task: u64) {
    let Some(uctx) = crate::user_task::current_user_task() else {
        return;
    };
    if narf_scheduler::stackful::user_own_stack_enabled() {
        // SAFETY: the in-flight parent's poller-pinned context is exclusively
        // owned by this syscall until `own_stack_park` resumes it.
        let uc = unsafe { &*uctx };
        // SAFETY: `uc.state` and `exit_reason` are this task's live save slots.
        unsafe {
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
        }
        // TASK_KILLABLE: `park_should_block` sleeps on this, not on the
        // interruptible signal rule (see `UserTaskCtx::vfork_wait_child`).
        uc.vfork_wait_child
            .store(child_pid, core::sync::atomic::Ordering::Release);
        loop {
            // Arm before inspecting the row: vfork_child_release removes the
            // row before waking us, so this closes the final check-to-sleep
            // race.
            uc.sleep_deadline_ns
                .store(u64::MAX, core::sync::atomic::Ordering::Release);
            if !vfork_is_pending(child_pid) {
                break;
            }
            if signal_pending_bits(parent_task) & sig_bit(9) != 0 {
                // SIGKILL aborts TASK_KILLABLE waits. Remove the stale row so
                // a recycled child pid cannot wake the dying parent.
                VFORK_WAIT.lock().as_mut().map(|m| m.remove(&child_pid));
                break;
            }
            crate::user_task::own_stack_park();
        }
        uc.vfork_wait_child
            .store(0, core::sync::atomic::Ordering::Release);
        uc.sleep_deadline_ns
            .store(0, core::sync::atomic::Ordering::Release);
    }
    #[cfg(target_arch = "aarch64")]
    if !narf_scheduler::stackful::user_own_stack_enabled() {
        if let Some(hook) = crate::user_task::yield_hook() {
            // The aarch64 polling-future executor returns through the legacy
            // yield hook instead of own_stack_park.
            // SAFETY: syscall dispatch owns the live user context until the
            // yield hook saves it and resumes this continuation.
            let uc = unsafe { &*uctx };
            uc.sleep_deadline_ns
                .store(u64::MAX, core::sync::atomic::Ordering::Release);
            if vfork_is_pending(child_pid) {
                // SAFETY: `uc` is live for this poll and the hook resumes the
                // saved syscall continuation after vfork_child_release wakes it.
                unsafe {
                    ctx.save_user_state(uc.state.get() as *mut u8);
                    *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
                    hook(uctx);
                }
            }
            uc.sleep_deadline_ns
                .store(0, core::sync::atomic::Ordering::Release);
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn current_user_tls_base() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    let value = {
        // SAFETY: IA32_FS_BASE is architectural and readable at CPL0.
        unsafe { narf_arch::x86_64::msr::rdmsr(narf_arch::x86_64::IA32_FS_BASE) }
    };
    #[cfg(target_arch = "aarch64")]
    let value = {
        let value: u64;
        // SAFETY: TPIDR_EL0 is the live EL0 thread pointer and is readable
        // from EL1 without changing architectural state.
        unsafe {
            core::arch::asm!(
                "mrs {value}, TPIDR_EL0",
                value = out(reg) value,
                options(nomem, nostack, preserves_flags),
            );
        }
        value
    };
    #[cfg(target_arch = "x86_64")]
    return (value != 0).then_some(value);
    #[cfg(target_arch = "aarch64")]
    Some(value)
}

/// Validate the Linux-visible clone contract before allocating or publishing
/// any child state. The returned value is a positive errno number.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn validate_clone_args(ca: &CloneArgs, legacy: bool, requested_tids: &[i32]) -> Result<(), u64> {
    const EINVAL: u64 = crate::errno::EINVAL as u64;
    const CLONE_DETACHED: u64 = 0x0040_0000;
    const CLONE_PARENT: u64 = 0x0000_8000;
    const CLONE_NEWNS: u64 = 0x0002_0000;
    const CLONE_NEWIPC: u64 = 0x0800_0000;
    const CLONE_NEWUSER: u64 = 0x1000_0000;
    const CLONE_NEWPID: u64 = 0x2000_0000;

    if !legacy && ca.exit_signal > 64 {
        return Err(EINVAL);
    }
    if ca.set_tid_size > 32
        || (ca.set_tid == 0 && ca.set_tid_size != 0)
        || (ca.set_tid != 0 && ca.set_tid_size == 0)
    {
        return Err(EINVAL);
    }
    if ca.flags & CLONE_INTO_CGROUP != 0 && ca.cgroup > i32::MAX as u64 {
        return Err(EINVAL);
    }
    if !legacy {
        // clone3 reserves the low signal bits (the signal lives in
        // exit_signal) and currently defines only bits 0..=33.
        const CLONE3_KNOWN_FLAG_BITS: u64 = (1u64 << 34) - 1;
        if ca.flags & (0x7f | CLONE_DETACHED) != 0 || ca.flags & !CLONE3_KNOWN_FLAG_BITS != 0 {
            return Err(EINVAL);
        }
        if (ca.stack == 0) != (ca.stack_size == 0) {
            return Err(EINVAL);
        }
    }
    if ca.stack.checked_add(ca.stack_size).is_none() {
        return Err(EINVAL);
    }
    if !legacy && ca.stack != 0 && ca.stack + ca.stack_size > crate::handlers::USER_VA_LIMIT {
        // Linux clone3 reports a failed access_ok(stack, stack_size) as
        // EINVAL, not EFAULT.
        return Err(EINVAL);
    }
    if ca.flags & CLONE_THREAD != 0 && ca.flags & CLONE_SIGHAND == 0 {
        return Err(EINVAL);
    }
    if ca.flags & CLONE_SIGHAND != 0 && ca.flags & CLONE_VM == 0 {
        return Err(EINVAL);
    }
    if ca.flags & CLONE_FS != 0 && ca.flags & (CLONE_NEWNS | CLONE_NEWUSER) != 0 {
        return Err(EINVAL);
    }
    if ca.flags & CLONE_NEWIPC != 0 && ca.flags & CLONE_SYSVSEM != 0 {
        return Err(EINVAL);
    }
    if ca.flags & CLONE_THREAD != 0 && ca.flags & (CLONE_NEWUSER | CLONE_NEWPID) != 0 {
        return Err(EINVAL);
    }
    #[cfg(feature = "container")]
    if ca.flags & CLONE_THREAD != 0
        && !crate::pid_ns::active_matches_for_children(current_task_id())
    {
        return Err(EINVAL);
    }
    if ca.flags & CLONE_SIGHAND != 0 && ca.flags & CLONE_CLEAR_SIGHAND != 0 {
        return Err(EINVAL);
    }
    if !legacy && ca.flags & (CLONE_THREAD | CLONE_PARENT) != 0 && ca.exit_signal != 0 {
        return Err(EINVAL);
    }
    if ca.flags & CLONE_PIDFD != 0
        && ca.flags & CLONE_PARENT_SETTID != 0
        && ca.pidfd == ca.parent_tid
    {
        return Err(EINVAL);
    }
    if ca.flags & CLONE_PIDFD != 0 && ca.flags & CLONE_DETACHED != 0 {
        return Err(EINVAL);
    }
    if requested_tids.len() != ca.set_tid_size as usize {
        return Err(EINVAL);
    }
    #[cfg(feature = "container")]
    {
        let levels =
            crate::pid_ns::clone_pid_levels(current_task_id(), ca.flags & CLONE_NEWPID != 0)?;
        if requested_tids.len() > levels {
            return Err(EINVAL);
        }
    }
    #[cfg(not(feature = "container"))]
    if requested_tids.len() > 1 {
        return Err(EINVAL);
    }
    if requested_tids
        .iter()
        .any(|&tid| tid <= 0 || tid as u64 >= crate::pid_max())
    {
        return Err(EINVAL);
    }
    Ok(())
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn clone_parent_link(parent_task: u64, flags: u64, requested_signal: u8) -> Result<ChildLink, u64> {
    if flags & CLONE_PARENT == 0 {
        return Ok(ChildLink {
            parent: parent_task,
            exit_signal: requested_signal,
        });
    }

    // Linux copy_process reuses current->real_parent and inherits the
    // caller's group-leader exit_signal. A namespace init has no reusable
    // parent and Linux rejects CLONE_PARENT with EINVAL.
    if signal_unkillable(parent_task) {
        return Err(EINVAL as u64);
    }
    let parent_pid = task_to_pid_raw(parent_task).unwrap_or(parent_task);
    child_link_get(parent_pid).ok_or(EINVAL as u64)
}

#[doc(hidden)]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn __test_clone_parent_link(
    parent_task: u64,
    flags: u64,
    requested_signal: u8,
) -> Result<(u64, u8), u64> {
    clone_parent_link(parent_task, flags, requested_signal)
        .map(|link| (link.parent, link.exit_signal))
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
/// The architecture TLS register (`FS_BASE` / `TPIDR_EL0`) a clone's child
/// starts with.
///
/// `CLONE_SETTLS` means "use exactly this value", including zero: libc passes a
/// real thread pointer for a new thread, and a child asked to start with a null
/// TLS pointer must get null rather than silently inheriting its parent's —
/// inheriting would give two threads the same TLS block, which is corruption
/// that surfaces far from here. Without the flag the child inherits the live
/// register, which the user-task poller restores before EL0 entry.
fn child_tls_base(flags: u64, tls: u64) -> Option<u64> {
    if (flags & CLONE_SETTLS) != 0 {
        Some(tls)
    } else {
        current_user_tls_base()
    }
}

/// The segment state a fork/clone child starts with: the parent's TLS
/// descriptors and DS/ES/FS/GS selectors (Linux `copy_thread` after
/// `save_fsgs`; `dup_task_struct` already copied `thread.tls_array`). A
/// 64-bit task has them too — `set_thread_area` through `int 0x80` is open
/// to it. Empty on aarch64, which has no segments.
fn child_user_segments() -> crate::UserSegments {
    #[cfg(target_arch = "x86_64")]
    {
        crate::compat32::tls::current_segments()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        crate::UserSegments::default()
    }
}

/// Test hook for [`child_tls_base`]: `CLONE_SETTLS` is implemented but was
/// covered by nothing, so a regression in it would have stayed silent until a
/// threaded program ran.
#[doc(hidden)]
pub fn __test_clone_tls_base(flags: u64, tls: u64) -> Option<u64> {
    child_tls_base(flags, tls)
}

fn do_clone3(ctx: &mut dyn TrapContext, ca: CloneArgs, legacy: bool, requested_tids: &[i32]) {
    use crate::process::DEFAULT_USER_STACK_BYTES;
    let flags = ca.flags;
    if let Err(errno) = validate_clone_args(&ca, legacy, requested_tids) {
        ctx.set_return(SyscallReturn::ok((-(errno as i64)) as u64));
        return;
    }
    if (flags & CLONE_PIDFD != 0
        && validate_user_range(ca.pidfd, core::mem::size_of::<i32>()).is_err())
        || (flags & CLONE_PARENT_SETTID != 0
            && validate_user_range(ca.parent_tid, core::mem::size_of::<i32>()).is_err())
    {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let parent_pid = current_task_id();
    let child_wait_link = if flags & CLONE_THREAD == 0 {
        match clone_parent_link(parent_pid, flags, ca.exit_signal as u8) {
            Ok(link) => Some(link),
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok((-(errno as i64)) as u64));
                return;
            }
        }
    } else {
        None
    };

    let parent_as = match current_address_space() {
        Some(a) => a,
        None => {
            // A Linux process cannot clone without an mm/task context. Treat
            // failure to resolve that context like task-state allocation.
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
    };

    // Per-uid RLIMIT_NPROC. kernel.threads-max below bounds the whole
    // MACHINE; this bounds ONE user, so a single unprivileged account cannot
    // consume every task that bound allows.
    //
    // Ahead of the address-space work on purpose: `copy_process` runs
    // `copy_creds` — and this check — long before `copy_mm`, so a process
    // over its limit gets -EAGAIN rather than the -ENOMEM an AS failure
    // would report. The two errnos mean very different things to a caller
    // deciding whether to retry.
    if nproc_fork_would_exceed(current_task_id()) {
        ctx.set_return(errno_ret(EAGAIN));
        return;
    }
    // `copy_process`: `if (data_race(nr_threads >= max_threads)) return
    // -EAGAIN;` — kernel.threads-max, threads included (every clone mints a
    // user task), binding every uid, root included.
    if !narf_scheduler::user_nproc_available() {
        ctx.set_return(errno_ret(EAGAIN));
        return;
    }
    // `cgroup_can_fork` → `pids_can_fork`, threads included: the child would
    // take a level of the parent's cgroup past pids.max. A CLONE_INTO_CGROUP
    // child joins its target instead, whose controllers decide at placement.
    #[cfg(feature = "cgroup")]
    if flags & CLONE_INTO_CGROUP == 0 {
        let task = current_task_id();
        let tgid = task_to_pid_raw(task).unwrap_or(task);
        let tid = task_to_linux_tid_raw(task).unwrap_or(tgid);
        if !narf_filesystem::cgroupfs::can_fork(tgid, tid) {
            ctx.set_return(errno_ret(EAGAIN));
            return;
        }
    }
    // `sched_fork`: `if (dl_prio(p->prio)) return -EAGAIN;` — threads
    // included; a SCHED_DEADLINE reservation cannot be duplicated.
    if sched_fork_denied(current_task_id()) {
        ctx.set_return(errno_ret(EAGAIN));
        return;
    }

    // The child's thread state (Linux `copy_thread`): the parent's segment
    // state and FS/GS bases, with CLONE_SETTLS applied — through `set_new_tls`,
    // which for an i386 call (`in_ia32_syscall()`) installs the `struct
    // user_desc` at `tls` in the child's TLS slots (`do_set_thread_area(p, -1,
    // utls, 0)`) rather than taking it as an FS base. A bad descriptor fails
    // the clone; it is checked here, before any child state exists, so that
    // failure has nothing to undo.
    #[cfg(target_arch = "x86_64")]
    let (child_segs, child_fs_base, child_gs_base) = {
        let mut segs = child_user_segments();
        // SAFETY: CPL0 syscall context, kernel GS live.
        let mut gs_base = unsafe { narf_arch::x86_64::user_mode::user_gs_base() };
        if ctx.in_ia32_syscall() && flags & CLONE_SETTLS != 0 {
            let mut fs_base = current_user_tls_base();
            let ret =
                crate::compat32::tls::clone_settls(&mut segs, &mut gs_base, &mut fs_base, ca.tls);
            if ret != 0 {
                ctx.set_return(SyscallReturn::ok(ret as u64));
                return;
            }
            (segs, fs_base, gs_base)
        } else {
            (segs, child_tls_base(flags, ca.tls), gs_base)
        }
    };
    #[cfg(not(target_arch = "x86_64"))]
    let (child_segs, child_fs_base, child_gs_base) =
        (child_user_segments(), child_tls_base(flags, ca.tls), 0u64);

    // CLONE_VM: share AS via Arc::clone. Without it, this would be a
    // full fork — but pthread always passes CLONE_VM so the no-VM
    // path is uncommon. We support both: no-VM falls back to
    // `clone_for_fork` (sys_fork's path).
    let share_vm = (flags & CLONE_VM) != 0;
    let share_thread = (flags & CLONE_THREAD) != 0;
    let share_fs = (flags & CLONE_FS) != 0;
    let _share_files = (flags & CLONE_FILES) != 0;
    let share_sighand = (flags & CLONE_SIGHAND) != 0;
    let share_sysvsem = (flags & CLONE_SYSVSEM) != 0;
    // No-VM (fork-shaped) path: redirect to sys_fork's machinery.
    // The clone_args fields not consumed by fork are accepted-and-
    // ignored on this branch (Linux behaviour: clone3 without
    // CLONE_VM produces a process, not a thread, and TLS / tid
    // pointers are still honoured but in a separate AS).
    let child_as = if share_vm {
        // The AS is now (potentially) resident on several CPUs at once —
        // PTE mutations must broadcast cross-CPU TLB shootdowns from here
        // on (single-threaded ASes skip them; see `vm_shared`'s docs).
        parent_as.mark_vm_shared();
        parent_as.clone()
    } else {
        // SAFETY: paging is live and `parent_as` is the caller's current
        // AddressSpace; clone_for_fork duplicates its region table for the child.
        // SAFETY: Valid memory or trusted environment
        let dup = match unsafe { parent_as.clone_for_fork() } {
            Ok(a) => a,
            Err(_) => {
                // COW dup allocation failed → ENOMEM.
                ctx.set_return(errno_ret(ENOMEM));
                return;
            }
        };
        // dup_mmap leaves VM_DONTCOPY VMAs out of the child.
        if crate::mapped_file::finish_fork_address_space(&dup).is_err() {
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
        // Leave ordinary child leaves uninstalled, matching `sys_fork`'s lazy
        // COW path. The first child access demand-faults the already-retained
        // `Region::phys` frame as read-only and a later write splits it. This is
        // especially important for clone callers with large resident mappings:
        // constructing page tables for untouched child pages made clone cost
        // proportional to the parent's resident set. Private huge mappings are
        // still copied and installed eagerly by `clone_for_fork` because they
        // have no base-page demand-fault path.
        // `clone_for_fork` has already write-protected only the present parent
        // leaves whose backing became newly shared.
        let dup = alloc::sync::Arc::new(dup);
        narf_memory::ksm::fork(&parent_as, &dup);
        narf_memory::as_origin::note_arc(&dup);
        dup
    };
    // Reserve the pidfd number before allocating a PID or publishing child
    // state. Linux pidfd_prepare makes descriptor exhaustion fail the entire
    // clone with EMFILE, and put_user failure aborts with EFAULT. A reservation
    // also closes the CLONE_FILES sibling race between a free-fd probe and the
    // eventual install.
    let reserved_pidfd = if flags & CLONE_PIDFD != 0 {
        let reserved =
            crate::fd::with_table_alloc(parent_pid, |table| table.reserve_fds(1)).flatten();
        let Some(fd) = reserved.and_then(|fds| fds.first().copied()) else {
            ctx.set_return(errno_ret(EMFILE)); // EMFILE
            return;
        };
        let fd_bytes = (fd as i32).to_ne_bytes();
        // SAFETY: the output range passed the structural check above; the
        // guarded copy detects an actually unmapped page.
        if unsafe { copy_to_user(ca.pidfd, &fd_bytes) }.is_err() {
            let _ = crate::fd::with_table(parent_pid, |table| {
                table.release_reserved(&[fd]);
            });
            ctx.set_return(errno_ret(EFAULT)); // EFAULT
            return;
        }
        Some(fd)
    } else {
        None
    };
    // Stack: for `clone3(2)`, `ca.stack` points at the LOW end
    // of the user-provided stack region and `ca.stack_size` is
    // the byte length; the child's initial SP is the top
    // (`stack + stack_size`). For the legacy `clone(2)` syscall
    // (sys_clone synthesises a CloneArgs), `ca.stack` is ALREADY
    // the top and `ca.stack_size` is 0 — `stack + 0` recovers
    // the top. The combined check is therefore just "stack
    // pointer is non-zero".
    // A THREAD (CLONE_VM: shares the parent's address space) must bring
    // its own stack — reusing the parent's would collide. A fork-shaped
    // clone (no CLONE_VM) instead COW-copies the whole AS, so `stack == 0`
    // is valid and means "resume the child on the (COW) parent stack at
    // the parent's SP" — exactly what glibc's fork() passes
    // (`clone(SIGCHLD|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID, stack=0)`).
    let rsp = if ca.stack != 0 {
        // Overflow was rejected by validate_clone_args.
        ca.stack + ca.stack_size
    } else {
        // Fork: inherit the parent's user SP (child runs on its COW copy).
        ctx.user_rsp()
    };

    // Entry: clone3 doesn't carry an explicit entry PC in
    // clone_args. The child resumes at the parent's saved trap-
    // frame PC (the instruction after the clone3 syscall) with
    // a rewritten return value of 0 — same shape as fork(). User code
    // dispatches "am I the child? if so, call my start_routine"
    // off the zero return value (relibc's pthread_create does
    // exactly this).
    let child_state: Option<crate::user_task::UserState> = {
        use core::mem::MaybeUninit;
        let mut s = MaybeUninit::<crate::user_task::UserState>::zeroed();
        // SAFETY: `s` is a zeroed UserState-sized buffer; save_user_state writes a
        // full UserState trap-frame snapshot into it, fully initializing the bytes.
        // SAFETY: Valid memory or trusted environment
        let ok = unsafe { ctx.save_user_state(s.as_mut_ptr() as *mut u8) };
        if ok {
            // SAFETY: save_user_state returned true above, so `s` holds a fully
            // initialized UserState.
            // SAFETY: Valid memory or trusted environment
            let mut snap = unsafe { s.assume_init() };
            #[cfg(target_arch = "x86_64")]
            {
                snap.rax = 0;
            }
            #[cfg(target_arch = "aarch64")]
            {
                snap.x[0] = 0;
                snap.x[1] = 0;
            }
            // Plant the user-supplied SP. The parent's trap-frame
            // SP stays in the parent's snapshot (its set_return
            // path writes its own return register later); the
            // child's snapshot gets the freshly-allocated thread
            // stack.
            #[cfg(target_arch = "x86_64")]
            {
                snap.rsp = rsp;
            }
            #[cfg(target_arch = "aarch64")]
            {
                snap.sp = rsp;
            }
            Some(snap)
        } else {
            None
        }
    };

    #[cfg(feature = "container")]
    let prepared_user_ns = if flags & crate::namespaces::CLONE_NEWUSER != 0 {
        let parent_user_ns = crate::namespaces::current_user_ns(parent_pid);
        let owner_ids = read_uidgid(parent_pid);
        let owner_host_uid = owner_ids.euid;
        let owner_host_gid = owner_ids.egid;
        let parent_could_setfcap = task_ns_capable(parent_pid, &parent_user_ns, CAP_SETFCAP);
        Some(
            crate::namespaces::UserNamespace::new_child_with_credentials(
                parent_user_ns,
                owner_host_uid,
                owner_host_gid,
                parent_could_setfcap,
                user_ns_limits(parent_pid),
            ),
        )
    } else {
        None
    };
    // `copy_namespaces` owns every namespace this clone creates by ONE user
    // namespace, the child credential's:
    //
    //     struct user_namespace *user_ns = task_cred_xxx(tsk, user_ns);
    //     ...
    //     new_ns = create_new_namespaces(flags, tsk, user_ns, tsk->fs);
    //
    // `copy_creds` ran first and, under CLONE_NEWUSER, bound that credential
    // to the namespace prepared above. Taking the CREATING task's instead —
    // the parent's — left a `clone(CLONE_NEWUSER | CLONE_NEWNS)` child
    // without CAP_SYS_ADMIN over its own mount namespace, so bubblewrap's
    // first mount in it was -EPERM. The PID namespace takes the same owner
    // through `pid_owner` below; UTS/IPC/net read the child's installed
    // credential, which is this namespace too.
    #[cfg(feature = "container")]
    let child_ns_owner: Option<alloc::sync::Arc<dyn narf_filesystem::NsOwner>> =
        match prepared_user_ns.as_ref() {
            Some(user_ns) => Some(user_ns.clone()),
            None => ns_owner_for(parent_pid),
        };
    #[cfg(not(feature = "container"))]
    let child_ns_owner = ns_owner_for(parent_pid);
    // `copy_namespaces` gates every namespace other than a user namespace on
    // CAP_SYS_ADMIN over that same credential's user namespace:
    //
    //     if (likely(!(flags & (CLONE_NS_ALL & ~CLONE_NEWUSER)))) { ... }
    //     else if (!ns_capable(user_ns, CAP_SYS_ADMIN))
    //             return -EPERM;
    //
    // Under CLONE_NEWUSER the credential holds the full set
    // `set_cred_user_ns` grants inside the namespace it now belongs to, so
    // the test passes by construction — that is how an unprivileged
    // bubblewrap gets its mount namespace. Otherwise it is the parent's
    // credential in the parent's own namespace. Linux decides this after
    // `copy_mm` and before `alloc_pid`, so a refused clone consumes no PID.
    {
        const CLONE_NS_ALL_EXCEPT_USER: u64 = 0x0000_0080 // CLONE_NEWTIME
            | 0x0002_0000 // CLONE_NEWNS
            | 0x0200_0000 // CLONE_NEWCGROUP
            | 0x0400_0000 // CLONE_NEWUTS
            | 0x0800_0000 // CLONE_NEWIPC
            | 0x2000_0000 // CLONE_NEWPID
            | 0x4000_0000; // CLONE_NEWNET
        #[cfg(feature = "container")]
        let in_new_user_ns = prepared_user_ns.is_some();
        #[cfg(not(feature = "container"))]
        let in_new_user_ns = false;
        if flags & CLONE_NS_ALL_EXCEPT_USER != 0
            && !in_new_user_ns
            && !task_capable_in_own_ns(parent_pid, CAP_SYS_ADMIN)
        {
            if let Some(fd) = reserved_pidfd {
                let _ = crate::fd::with_table(parent_pid, |table| {
                    table.release_reserved(&[fd]);
                });
            }
            ctx.set_return(errno_ret(EPERM));
            return;
        }
        // A build without the namespace bundle has no time namespace (see
        // sys_unshare): after the CAP_SYS_ADMIN gate, `copy_time_ns` without
        // CONFIG_TIME_NS is -EINVAL, and no child is created.
        #[cfg(not(feature = "container"))]
        if flags & 0x0000_0080 != 0 {
            if let Some(fd) = reserved_pidfd {
                let _ = crate::fd::with_table(parent_pid, |table| {
                    table.release_reserved(&[fd]);
                });
            }
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
    }
    #[cfg(feature = "container")]
    let pid_plan = {
        let new_pid = flags & crate::namespaces::CLONE_NEWPID != 0;
        let pid_owner = new_pid.then(|| {
            prepared_user_ns
                .clone()
                .unwrap_or_else(|| crate::namespaces::current_user_ns(parent_pid))
        });
        match crate::pid_ns::prepare_clone(parent_pid, requested_tids, new_pid, pid_owner) {
            Ok(plan) => plan,
            Err(errno) => {
                if let Some(fd) = reserved_pidfd {
                    let _ = crate::fd::with_table(parent_pid, |table| {
                        table.release_reserved(&[fd]);
                    });
                }
                ctx.set_return(SyscallReturn::ok((-(errno as i64)) as u64));
                return;
            }
        }
    };

    // ucount enforcement on the clone path (#4120): charge every
    // namespace this clone creates against the creator's real uid
    // and the max_*_namespaces sysctls, as unshare does; refusal
    // is -ENOSPC and no child is created.
    #[cfg(feature = "container")]
    if !crate::ns_ucount::charge_for_flags(read_uidgid(parent_pid).uid, flags) {
        if let Some(fd) = reserved_pidfd {
            let _ = crate::fd::with_table(parent_pid, |table| {
                table.release_reserved(&[fd]);
            });
        }
        pid_plan.rollback();
        ctx.set_return(errno_ret(28)); // ENOSPC
        return;
    }

    // `copy_time_ns` and `timens_on_fork`: the time namespaces that the child
    // starts with. Its memory has the clock page of the one its parent is in,
    // and gets that of its own here, before anything runs there.
    #[cfg(feature = "container")]
    let child_time_ns = match crate::time_ns::prepare_child(
        parent_pid,
        flags,
        prepared_user_ns
            .clone()
            .or_else(|| crate::namespaces::user_ns_of(parent_pid)),
        read_uidgid(parent_pid).uid,
        &child_as,
    ) {
        Ok(slots) => slots,
        Err(errno) => {
            if let Some(fd) = reserved_pidfd {
                let _ = crate::fd::with_table(parent_pid, |table| {
                    table.release_reserved(&[fd]);
                });
            }
            pid_plan.rollback();
            // The time namespace has given its own charge back.
            crate::ns_ucount::release_for_flags(
                read_uidgid(parent_pid).uid,
                flags & !crate::time_ns::CLONE_NEWTIME,
            );
            ctx.set_return(errno_ret(errno));
            return;
        }
    };

    #[cfg(feature = "container")]
    let allocated_linux_id = pid_plan.outer();
    #[cfg(feature = "container")]
    let child_ns_pid = pid_plan.parent_visible();

    #[cfg(not(feature = "container"))]
    let allocated_linux_id = {
        // Linux performs the set_tid capability check from alloc_pid(), after
        // copy_mm(). Keep it beside PID allocation so an earlier address-space
        // allocation failure retains Linux's ENOMEM precedence.
        if !requested_tids.is_empty() && !capable(CAP_CHECKPOINT_RESTORE) && !capable(CAP_SYS_ADMIN)
        {
            if let Some(fd) = reserved_pidfd {
                let _ = crate::fd::with_table(parent_pid, |table| {
                    table.release_reserved(&[fd]);
                });
            }
            ctx.set_return(errno_ret(EPERM));
            return;
        }
        let allocated = match requested_tids.first().copied() {
            Some(requested) => crate::alloc_pid_specific(requested as u64).map(|pid| pid.raw()),
            None => {
                let pid = crate::alloc_pid().raw();
                if pid == 0 {
                    Err(EAGAIN as u64)
                } else {
                    Ok(pid)
                }
            }
        };
        match allocated {
            Ok(pid) => pid,
            Err(errno) => {
                if let Some(fd) = reserved_pidfd {
                    let _ = crate::fd::with_table(parent_pid, |table| {
                        table.release_reserved(&[fd]);
                    });
                }
                ctx.set_return(SyscallReturn::ok((-(errno as i64)) as u64));
                return;
            }
        }
    };

    let child_visible_pid = if share_thread {
        // Parent's getpid() lookup — fall back to parent_pid if unregistered.
        task_to_pid_raw(parent_pid).unwrap_or(parent_pid)
    } else {
        allocated_linux_id
    };
    // Linux resolves and authorizes CLONE_INTO_CGROUP before publishing the
    // child. Do the same immediately after PID allocation: on failure the PID
    // and pre-reserved pidfd are still private and can be rolled back exactly.
    #[cfg(feature = "cgroup")]
    let clone_into_cgroup_placed = if flags & CLONE_INTO_CGROUP != 0 {
        match place_clone_into_cgroup(
            parent_pid,
            ca.cgroup as u32,
            allocated_linux_id,
            share_thread,
        ) {
            Ok(()) => true,
            Err(errno) => {
                #[cfg(feature = "container")]
                {
                    pid_plan.rollback();
                    // `child_time_ns` gives its own charge back.
                    crate::ns_ucount::release_for_flags(
                        read_uidgid(parent_pid).uid,
                        flags & !crate::time_ns::CLONE_NEWTIME,
                    );
                }
                #[cfg(not(feature = "container"))]
                crate::release_pid(crate::ProcessId(allocated_linux_id));
                if let Some(fd) = reserved_pidfd {
                    let _ = crate::fd::with_table(parent_pid, |table| {
                        table.release_reserved(&[fd]);
                    });
                }
                ctx.set_return(SyscallReturn::ok((-(errno as i64)) as u64));
                return;
            }
        }
    } else {
        false
    };
    if !share_thread {
        crate::sysvipc::clone_sem_undo(
            task_to_pid_raw(parent_pid).unwrap_or(parent_pid),
            child_visible_pid,
            share_sysvsem,
        );
    }

    // Parent-of bookkeeping MUST be published BEFORE the child is spawned (a
    // new *process*; threads are not waitpid-reapable). `spawn_user_process*`
    // makes the child runnable, and under SMP it can run `ptrace(TRACEME)` on
    // another CPU before this handler finishes — TRACEME reads this same
    // PARENT_OF map and returns EINVAL (registering no tracer) if the row is
    // absent, degrading the child's `raise(SIGSTOP)` to a job-control stop that
    // a plain waitpid never reaps (the SMP strace_smoke flake). Publishing here
    // closes the window (was previously set only after all the inheritance work
    // below, well past the point the spawned child could already be running).
    if !share_thread {
        let link = child_wait_link.expect("non-thread clone must have a wait-parent link");
        parent_of_set_with_signal(child_visible_pid, link.parent, link.exit_signal);
    }

    // CLONE_VFORK: register the parent as suspended on this child BEFORE the
    // child is spawned/made runnable. Under SMP (or an immediate exec) the
    // child can run and release before this handler reaches the park below;
    // publishing here means the park's `vfork_is_pending` check either finds
    // the entry (child not yet done → park) or finds it already dropped (child
    // released → proceed) — no lost-wake window either way.
    if flags & CLONE_VFORK != 0 {
        vfork_wait_register(child_visible_pid, parent_pid);
    }
    // Publish the remaining per-mm compatibility state before the child
    // becomes runnable. File/device VMA owners were already cloned atomically
    // by memory's fork hook while the parent VMA transaction was held.
    if !share_vm {
        // A child with its OWN mm carries copies of the parent's mbind range
        // policies (`dup_mmap` -> `vma_dup_policy`). A CLONE_VM child shares
        // the address space, and therefore the ranges, already.
        fork_address_space_mbind_ranges(parent_as.identity(), child_as.identity());
    }

    // CLONE_PIDFD: mint the shared exit-state BEFORE the child is spawned.
    // `pidfd::notify_exit` only flips entries that already exist in the
    // table — under SMP (or an exec-then-crash child) the child can exit
    // before this handler finishes, and a late mint would never observe
    // that exit (POLLIN never fires; systemd would supervise a ghost).
    // The fd itself is installed after the child's fd-table fork below.
    let pidfd_state = if reserved_pidfd.is_some() {
        // tid=0: the child task does not exist yet (this mints BEFORE the
        // spawn, on purpose). `set_tid` publishes the leader TaskId once the
        // child is spawned below; until then the `exited` flag alone drives
        // readiness, which the tiny mint→spawn window can only ever set true.
        Some(crate::pidfd::mint_for(allocated_linux_id, 0, true))
    } else {
        None
    };
    // Diagnostic: pid the CLONE_PIDFD pidfd is minted under. Compare with the
    // PIDFD-EXIT line for the same process's exit — a mismatch (or a
    // pidfd_found=false there) is the reap-hang root cause.
    #[cfg(feature = "cgroup")]
    if narf_filesystem::cgroupfs::cgevt_trace_enabled() && flags & CLONE_PIDFD != 0 && ca.pidfd != 0
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "PIDFD-MINT child_visible_pid={}",
            allocated_linux_id
        );
    }

    let proc = crate::UserProcess {
        pid: crate::ProcessId(child_visible_pid),
        address_space: child_as.clone(),
        entry: crate::EntryPoint(narf_memory::VirtAddr::new(0)),
        stack_top: narf_memory::VirtAddr::new(rsp),
        // Computed above with the segment state: the parent's bases, which a
        // 64-bit CLONE_SETTLS replaces FS of and an i386 one may replace
        // either of (whichever selector names the slot it rewrites).
        fs_base: child_fs_base,
        gs_base: child_gs_base,
        entry_arg: None,
        loaded_mappings: alloc::vec::Vec::new(),
        // Zero sentinel, like `entry` above: a cloned task resumes from
        // saved (rip, rsp) and nothing re-derives addresses from the
        // program bias. The image itself is the parent's, already mapped
        // in the shared/copied AS.
        program_bias: 0,
        // The caller's mode (`copy_thread` copies its saved CS) and the
        // segment state computed above.
        ia32: ctx.in_compat_mode(),
        segs: child_segs,
    };
    let _ = DEFAULT_USER_STACK_BYTES;

    // Snapshot the AS root phys before the Arc is moved into the
    // scheduler — needed by the exit-observer to write the
    // clear_child_tid futex word after the slot is reaped.
    let child_as_root = child_as.root;
    let child_futex_namespace = futex_namespace_for_address_space(&child_as);
    let child_ctid_shared_key = clear_child_tid_shared_key(&child_as, ca.child_tid);
    // A new thread joins the group — bump `signal->live` BEFORE the
    // child is spawned/enqueued. Under SMP another CPU can pick up and
    // EXIT the child the instant it's runnable; a not-yet-counted first
    // sibling would then `dec` from absent→group_dead and reap the whole
    // still-live process out from under its main thread. Linux
    // increments in copy_process under tasklist_lock, pre-wake. No
    // fallible step separates this from the spawn, so it can't leak.
    if share_thread {
        thread_group_live_inc(child_visible_pid);
    }
    // Reserve and register the child now, but do not enqueue it until all
    // inherited state below has been installed.  A vfork/posix_spawn child may
    // execute its first `execveat(AT_EMPTY_PATH)` immediately, so publishing
    // it before `fd::fork` is an SMP-visible ENOENT race.
    let mut child_spec = narf_scheduler::TaskSpec::user_task();
    let inherited = narf_scheduler::inheritable_task_affinity(narf_scheduler::TaskId(parent_pid));
    if let Some(allowed) = inherited {
        child_spec.affinity.allowed = allowed;
    }
    handler_sys_fork::trace_fork_affinity(
        parent_pid,
        child_spec.affinity.allowed,
        inherited.is_some(),
    );
    if share_thread {
        // `CLONE_THREAD` shares the parent's mm and usually its hottest data.
        // Keep Linux's clone wake-affinity shape: start the sibling on the
        // creating CPU instead of consuming the global new-process round-robin
        // preference. This is only a soft hint (`allowed` remains unchanged),
        // so an idle CPU can still steal the thread when that is beneficial.
        let parent_cpu = narf_scheduler::CpuId(narf_lib::percpu::current_cpu() as u32);
        if child_spec.affinity.allowed.contains(parent_cpu) {
            child_spec.affinity.preferred = Some(parent_cpu);
        }
    } else {
        // A clone that creates a process follows the same initial-placement
        // policy as fork. Linux passes WF_FORK to wake_up_new_task() for both
        // and balances across the allowed scheduling domain. Keeping the
        // generic AP-only user-task preference here can stall a burst when
        // every AP is occupied by a parent entering __WCLONE wait4 and no
        // child is initially queued on the idle BSP; eventual stealing is not
        // a first-run liveness guarantee. Include every online allowed CPU, as
        // the fork path does. The hint remains soft and ordinary stealing
        // remains available after first placement.
        if let Some(cpu) = handler_sys_fork::fork_cpu(child_spec.affinity.allowed) {
            child_spec.affinity.preferred = Some(cpu);
        }
    }
    let mut pending_child = match child_state {
        Some(state) => crate::user_task::prepare_user_process_resume(
            proc,
            state,
            handler_sys_fork::parent_user_fp(ctx),
            child_spec,
        ),
        None => crate::user_task::prepare_user_process_initial(proc, child_spec),
    };
    let child_tid = pending_child.task_id();
    // Inherit policy before publishing the PID/TID. A remote setter must
    // not have an accepted update overwritten by late fork inheritance.
    sched_fork(parent_pid, child_tid.raw());
    // Copy before publishing the child's PID, so a cross-task prlimit cannot
    // update default limits only to have inheritance overwrite that update.
    // CLONE_THREAD already shares its constructor-selected process object.
    rlimit_fork(parent_pid, child_tid.raw());
    #[cfg(feature = "container")]
    pid_plan.install(child_tid.raw());
    proc_identity_fork(parent_pid, child_tid.raw());
    // Publish the pidfd's target leader TaskId now that the child task exists.
    // Linux records set_child_tid in copy_process and performs the best-effort
    // put_user from schedule_tail, after switching to the child's mm and before
    // its first return to userspace. Arm the prepared future before publication
    // so its first poll can do the same in the active child address space.
    if flags & CLONE_CHILD_SETTID != 0 && ca.child_tid != 0 {
        pending_child.set_child_tid(ca.child_tid);
    }
    if let Some(st) = &pidfd_state {
        st.set_tid(child_tid.raw());
    }

    // Register the (visible-pid → TaskId) binding. For
    // CLONE_THREAD children visible_pid == parent's pid, so the
    // mapping is "child TaskId → parent's PID" — gettid returns
    // the TaskId raw, getpid translates TaskId → PID.
    if share_thread {
        #[cfg(feature = "cgroup")]
        if !clone_into_cgroup_placed {
            let parent_tgid = task_to_pid_raw(parent_pid).unwrap_or(parent_pid);
            let parent_tid = task_to_linux_tid_raw(parent_pid).unwrap_or(parent_tgid);
            narf_filesystem::cgroupfs::fork_thread_inherit(
                parent_tid,
                parent_tgid,
                allocated_linux_id,
            );
        }
        register_thread_task_mapping(allocated_linux_id, child_tid.raw(), child_visible_pid);
    } else {
        register_pid_task_mapping(child_visible_pid, child_tid.raw());
        // A clone() that creates a new process (not a thread) joins
        // the parent's cgroup. Threads share the process's membership
        // and are never placed individually in the base feature.
        //
        // CLONE_INTO_CGROUP was resolved and committed before any child state
        // became visible. Ordinary clones inherit here; explicitly placed
        // children retain the already-committed target membership.
        #[cfg(feature = "cgroup")]
        if !clone_into_cgroup_placed {
            // cgroup membership is keyed by ProcessId — look the parent up by
            // its ProcessId, not the raw TaskId (see sys_fork). The child
            // starts in the cloning THREAD's cgroup, which may be threaded.
            let parent_tgid = task_to_pid_raw(parent_pid).unwrap_or(parent_pid);
            narf_filesystem::cgroupfs::fork_inherit_thread(
                task_to_linux_tid_raw(parent_pid).unwrap_or(parent_tgid),
                parent_tgid,
                child_visible_pid,
            );
        }
        // cgroup-namespace inheritance, and CLONE_NEWCGROUP → the child
        // gets a fresh cgroup-ns rooted at its current cgroup.
        #[cfg(all(feature = "cgroup", feature = "container"))]
        {
            const CLONE_NEWCGROUP: u64 = 0x0200_0000;
            narf_filesystem::cgroupfs::fork_inherit_ns(parent_pid, child_visible_pid);
            if flags & CLONE_NEWCGROUP != 0 {
                // `copy_cgroup_ns(flags, user_ns, ...)` gets the same
                // `user_ns` as every other constructor in
                // `create_new_namespaces`: the child credential's, i.e. the
                // new user namespace under CLONE_NEWUSER.
                narf_filesystem::cgroupfs::unshare_cgroup_ns_owned_by(
                    child_visible_pid,
                    child_ns_owner.clone(),
                );
            }
        }
    }

    // A thread and a process alike start with the parent's credential, but
    // for the keyrings of the thread and the process.
    crate::keyring::settle(parent_pid);
    cred_fork(parent_pid, child_tid.raw());
    crate::keyring::fork(child_tid.raw(), share_thread);
    // Linux copy_io(): CLONE_IO shares the caller's existing io_context;
    // otherwise a present context is copied. This includes ioprio state.
    const CLONE_IO: u64 = 0x8000_0000;
    ioprio_fork(parent_pid, child_tid.raw(), flags & CLONE_IO != 0);

    // fd table: CLONE_FILES (every pthread) SHARES one table with the parent —
    // an fd opened by any thread is visible to all, and close/dup affect all
    // (Linux semantics weston's worker threads rely on). Without CLONE_FILES
    // (fork) the child gets an independent COPY.
    if _share_files {
        crate::fd::share(parent_pid, child_tid.raw());
    } else {
        crate::fd::fork(parent_pid, child_tid.raw());
    }

    // CLONE_PIDFD: publish the already-reserved descriptor only after the
    // child's fd-table copy. A non-CLONE_FILES child therefore cannot inherit
    // it; a CLONE_FILES child sees it through the intentionally shared table,
    // matching Linux copy_files followed by pidfd_prepare.
    if let (Some(st), Some(reserved_fd)) = (pidfd_state, reserved_pidfd) {
        let file: alloc::sync::Arc<dyn narf_filesystem::FileOps> =
            alloc::sync::Arc::new(crate::pidfd::PidFdFile::new(st));
        let installed = crate::fd::with_table(parent_pid, |table| {
            table.install_reserved_batch(alloc::vec![(
                reserved_fd,
                crate::fd::FdEntry {
                    ops: file,
                    offset: 0,
                    flags: crate::fd::FD_CLOEXEC,
                    // "if (clone_flags & CLONE_THREAD) flags |= PIDFD_THREAD;"
                    status_flags: if share_thread {
                        crate::pidfd::PIDFD_THREAD
                    } else {
                        0
                    },
                },
                0,
            )])
        }) == Some(true);
        assert!(installed, "reserved clone pidfd slot disappeared");
    }

    // A child (process or thread) inherits its parent's process group,
    // session, and controlling terminal (POSIX). pgid inheritance is what
    // keeps a forked foreground job in the terminal's foreground pgrp so
    // it does NOT trip the SIGTTIN/SIGTTOU background-access check on its
    // first console read; a job-control shell moves it out via setpgid.
    // One fused call: one pass over the three job-control tables (see
    // `job_control_fork`).
    job_control_fork(parent_pid, child_tid.raw());

    // `copy_fs`: CLONE_FS shares the parent's root + cwd (a chdir or chroot
    // by either is seen by both); otherwise the child gets a copy. Without
    // the copy, a process exec'd inside a chroot couldn't fork+exec further
    // binaries from the chrooted rootfs.
    fs_fork(parent_pid, child_tid.raw(), share_fs);
    // `personality` lives in task_struct, which `copy_process` duplicates for
    // every child regardless of CLONE_FS.
    personality_fork(parent_pid, child_tid.raw());
    // no_new_privs, securebits and dumpable: see `prctl_fork`.
    prctl_fork(parent_pid, child_tid.raw());
    // `copy_seccomp`: every child shares its parent's filter chain.
    crate::seccomp::fork(parent_pid, child_tid.raw());
    // `copy_process` duplicates the task mempolicy for EVERY child
    // (`kernel/fork.c:2156`) — no CLONE_ flag guards it, so a thread
    // inherits it exactly as a forked process does. The interleave cursor
    // rides along the same way, and only the NUMA-balancing pacing is
    // seeded. One fused call: a single gate check, then one pass over the
    // three NUMA tables (see `numa_fork`).
    numa_fork(parent_pid, child_tid.raw());

    // Namespace inheritance + CLONE_NEW* layering. A child — thread OR
    // process — shares the parent's namespaces (Linux copy_*ns), unless
    // clone3 requested a fresh one via CLONE_NEW*. The per-task NS
    // tables are keyed per task id; threads share the process's ns.
    //
    // Mount namespaces are part of the Linux-compat syscall surface even
    // without the optional container feature. A fork/clone child inherits the
    // parent's current mount namespace by reference, just as Linux's
    // copy_mnt_ns() does. This must happen for threads too: the per-task map
    // needs an entry even though the namespace object itself is shared.
    mount_ns_inherit(parent_pid, child_tid.raw());

    // CLONE_NEWNS is not contingent on the optional container bundle: systemd
    // uses clone(CLONE_NEWNS|SIGCHLD) to construct its generator and service
    // sandboxes. It receives a distinct snapshot, while a regular clone keeps
    // the inherited Arc above.
    const CLONE_NEWNS: u64 = 0x0002_0000;
    if !share_thread && flags & CLONE_NEWNS != 0 {
        install_mount_namespace(
            child_tid.raw(),
            snapshot_current_mount_namespace(child_ns_owner),
        );
    }

    #[cfg(feature = "container")]
    {
        let child = child_tid.raw();
        let parent_task = current_task_id();
        // UTS / NET / IPC / User: shared by ref, then CLONE_NEW* mints
        // a fresh one for the child. The user namespace goes first: the
        // `unshare_*` constructors below stamp the CHILD's credential
        // namespace as owner, which must already be `child_ns_owner`.
        crate::namespaces::inherit_into_child(parent_task, child);
        if flags & crate::namespaces::CLONE_NEWUSER != 0 {
            set_cred_user_ns(
                child,
                prepared_user_ns
                    .clone()
                    .expect("CLONE_NEWUSER prepared a child user namespace"),
            );
        }
        if flags & crate::namespaces::CLONE_NEWUTS != 0 {
            crate::namespaces::unshare_uts(child);
        }
        if flags & crate::namespaces::CLONE_NEWNET != 0 {
            crate::namespaces::unshare_net(child);
        }
        if flags & crate::namespaces::CLONE_NEWIPC != 0 {
            crate::namespaces::unshare_ipc(child);
        }
        if let Some(slots) = child_time_ns {
            crate::time_ns::install(child, slots);
        }
    }

    // The program break is ADDRESS-SPACE state: a real fork inherits it in
    // `clone_for_fork`, and CLONE_VM threads share it because they share the AS.
    // No per-task copy is needed or wanted (per-task keying let a fresh thread
    // answer brk(0) with the arena base and poison glibc's __curbrk).
    // Signal-handler table: CLONE_SIGHAND (mandatory for CLONE_THREAD)
    // SHARES the parent's live sighand — a handler installed by any
    // thread is visible to the whole group (Linux sighand_struct
    // semantics; musl's setxid/cancellation machinery depends on it —
    // before this, a pthread had an EMPTY handler table and any signal
    // sent to it took the default action and killed it). Everything
    // else deep-copies (fork semantics).
    // The signal MASK is inherited by every clone flavour (Linux
    // copy_process copies blocked unconditionally). A new thread that
    // started with an empty mask would take signals its creator had
    // deliberately blocked — so every branch below seeds it, and the
    // fork branch takes the fused `signal_fork` (handler deep-copy +
    // mask seed in one step).
    if (flags & CLONE_CLEAR_SIGHAND) != 0 && !share_sighand && !share_thread {
        // clone3 CLONE_CLEAR_SIGHAND: the child starts with every
        // disposition SIG_DFL. Simply don't copy the parent's table —
        // an absent SIGACTION_TABLE entry IS the all-default table
        // (delivery falls back to default actions; sys_rt_sigaction
        // lazily allocates on first write). glibc posix_spawn passes
        // this on every spawn to close the handler-inheritance race.
        signal_mask_fork(parent_pid, child_tid.raw());
    } else if share_sighand || share_thread {
        sigaction_share(parent_pid, child_tid.raw());
        signal_mask_fork(parent_pid, child_tid.raw());
    } else {
        signal_fork(parent_pid, child_tid.raw());
    }

    // CLONE_PARENT_SETTID: write child TID to *parent_tid in the
    // parent's AS (still active here — we haven't returned to the
    // user yet, so the parent's CR3 is in place from before the
    // trap entry).
    if (flags & CLONE_PARENT_SETTID) != 0 && ca.parent_tid != 0 {
        #[cfg(feature = "container")]
        let parent_tid_value = child_ns_pid;
        #[cfg(not(feature = "container"))]
        let parent_tid_value = allocated_linux_id;
        let tid_bytes = (parent_tid_value as u32).to_ne_bytes();
        // SAFETY: `ca.parent_tid` is the user *parent_tid pointer (non-zero, checked);
        // the parent's CR3 is still active here. copy_to_user range-validates it and
        // SMAP-brackets the 4-byte write.
        // SAFETY: Valid memory or trusted environment
        let _ = unsafe { copy_to_user(ca.parent_tid, &tid_bytes) };
    }

    // CLONE_CHILD_CLEARTID: stash for the exit-observer to consume.
    // Pass the child's AS root phys so the observer can write the
    // futex word even after the scheduler reaps the slot — by then
    // `address_space_of` returns None, but the Arc we hold in
    // `child_as` keeps the page tables alive.
    if (flags & CLONE_CHILD_CLEARTID) != 0 && ca.child_tid != 0 {
        set_clear_child_tid_with_as(
            child_tid.raw(),
            ca.child_tid,
            child_as_root,
            child_futex_namespace,
            child_ctid_shared_key,
        );
    }

    // Parent-of bookkeeping for wait4 was published above, BEFORE the spawn.
    // Threads are not waitpid-reapable, but perf inheritance still observes
    // them as tasks in the parent's process.
    let parent_visible_pid = task_to_pid_raw(parent_pid).unwrap_or(parent_pid);
    crate::perf_event::on_fork(
        parent_visible_pid,
        if share_thread {
            parent_visible_pid
        } else {
            child_visible_pid
        },
        parent_pid,
        child_tid.raw(),
    );

    // Return: parent sees child TID (== visible-pid for !THREAD,
    // == TaskId.raw() for THREAD where TID and PID diverge). For a new
    // process the pid is translated into the parent's namespace
    // (`child_ns_pid`); in the root namespace that equals the outer pid.
    #[cfg(feature = "container")]
    let ret_val = child_ns_pid;
    #[cfg(not(feature = "container"))]
    let ret_val = if share_thread {
        allocated_linux_id
    } else {
        child_visible_pid
    };
    // This is the publication point for the child. Everything keyed by its
    // TaskId, including the copied fd table used by the immediate executor
    // fexecve, has been installed above.
    if !share_thread {
        shm_fork_process(&parent_as, &child_as, child_visible_pid, share_vm);
    }
    // ptrace auto-attach (TRACEFORK/VFORK/CLONE or CLONE_PTRACE) before the
    // child can run; the parent's event stop after it is running.
    let ptrace_trace =
        crate::ptrace::attach_new_child(parent_pid, child_tid.raw(), flags, ca.exit_signal);
    if share_thread {
        // `task_join_group_stop`: a thread born into a stopping or stopped
        // process stops with it.
        crate::jobctl::join(parent_pid, child_tid.raw());
    }
    #[cfg(feature = "cgroup")]
    if share_thread {
        cgroup_post_fork(
            child_tid.raw(),
            allocated_linux_id,
            task_to_pid_raw(parent_pid).unwrap_or(parent_pid),
        );
    } else {
        cgroup_post_fork(child_tid.raw(), child_visible_pid, child_visible_pid);
    }
    #[cfg(feature = "container")]
    if pid_plan.is_closed() {
        raise_group_signal(child_tid.raw(), 9, GroupSigInfo::Kernel);
    }
    pending_child.spawn();
    ctx.set_return(SyscallReturn::ok(ret_val));
    const CLONE: u32 = Syscall::Clone.raw();
    const CLONE3: u32 = Syscall::Clone3.raw();
    let nr = u64::from(if legacy { CLONE } else { CLONE3 });
    crate::ptrace::report_clone_event(ctx, ptrace_trace, child_tid.raw(), ret_val, nr);

    // CLONE_VFORK: suspend the parent here until the child execs or exits
    // (Linux TASK_KILLABLE). The child holds the shared address space; letting
    // the parent resume now would let it mutate/free that AS (e.g. munmap the
    // child's stack) out from under the still-running child. The entry was
    // registered pre-spawn, so if the child already released we fall straight
    // through. Own-stack park: infinite deadline, woken by `vfork_child_release`
    // → `wake_signal`; SIGKILL (pending bit 9) still breaks the wait.
    if flags & CLONE_VFORK != 0 {
        vfork_parent_wait(ctx, child_visible_pid, parent_pid);
        // `if (!wait_for_vfork_done(p, &vfork)) ptrace_event_pid(
        // PTRACE_EVENT_VFORK_DONE, pid);` — a no-op unless traced with
        // PTRACE_O_TRACEVFORKDONE.
        crate::ptrace::report_vfork_done(ctx, child_tid.raw(), ret_val, nr);
    }
}

// ── arch_prctl(2) — x86_64 thread-pointer install ──────────────────
//
// musl's `__init_libc` calls `arch_prctl(ARCH_SET_FS, tls_self_ptr)`
// near the top of process startup; without a real handler it returns
// ENOSYS, musl `a_crash()`es via `ud2`, and the binary dies before
// `main`. Sub-codes per `arch/x86/include/uapi/asm/prctl.h`:
//
//   ARCH_SET_GS = 0x1001    (not yet wired — return EINVAL)
//   ARCH_SET_FS = 0x1002    (WRMSR IA32_FS_BASE)
//   ARCH_GET_FS = 0x1003    (RDMSR + copy_to_user the u64)
//   ARCH_GET_GS = 0x1004    (not yet wired — return EINVAL)
//
// SET_FS persistence across preemption: this writes the live MSR
// only. The polling future at `user_task.rs:815` re-asserts
// `process.fs_base` on every `Initial`-state poll, so a task that
// gets preempted across timer ticks would have its arch_prctl-set
// FS_BASE clobbered. For a short-lived binary (hello_musl) this
// isn't observable; a longer-running one needs a per-task slot the
// poll path consults — wired alongside thread support.

// ── fork(2) — duplicate-process counterpart to sys_clone ───────────
//
// Where sys_clone shares the parent's `Arc<AddressSpace>` so a new
// task runs alongside in the same memory map (POSIX threads),
// sys_fork allocates a fresh AS, copies every region's pages by
// value via `AddressSpace::clone_for_fork`, and spawns the child
// against the duplicate. The child's first poll calls
// `enter_user_mode_resume` against a snapshot of the parent's
// trap frame with `rax = 0`, so the child wakes up at the
// instruction *after* its `int 0x80` and reads the POSIX "child
// got 0 from fork()" return value. Returns the child's tid to
// the parent.
//
// Inheritance: AS (copied), fd table (copied via `fd::fork`), cwd
// (copied via `cwd_fork`), brk (inherited on the AS by `clone_for_fork`), sigaction
// handlers (copied via `sigaction_fork`), trap-frame state (copied
// via `TrapContext::save_user_state`, with rax mutated to 0 in
// the child).
//
// COW: `clone_for_fork` shares the parent's frames with the
// child via `narf_memory::frame::cow::inc_ref` and strips WRITE
// on both regions. The first user-mode write faults; the trap
// handler in `frame::<arch>::trap` calls `cow_split_on_write` +
// `remap_page` to allocate a private frame, memcpy the bytes,
// and restore WRITE on the faulting AS. Large brk heaps no
// longer pay an up-front memcpy at fork time.

/// Legacy FIFO wake bridge. A named-pipe read or write changes the buffer state,
/// and a peer using the old longjmp execution model parks only on the global
/// I/O-waiter registry. It therefore still needs the generation bump + broadcast
/// below.
///
/// Own-stack tasks instead arm the FIFO's durable per-fd `Readiness` cell before
/// parking. `Readiness::set` fires that exact slot waker, whose raw wake path
/// marks the task runnable, publishes it as next-buddy, and sends a remote
/// reschedule IPI when needed. Broadcasting through all 32 global I/O-waker
/// shards after that targeted wake is redundant and makes independent FIFOs
/// contend on one generation cache line, so the production own-stack path skips
/// this compatibility bridge.
///
/// Downcast-gated to FIFOs, so sockets / pipes / regular files pay only a
/// vtable type check.
pub(crate) fn wake_fifo_io_waiters(ops: &dyn narf_filesystem::FileOps) {
    if !narf_scheduler::stackful::user_own_stack_enabled()
        && ops
            .as_any()
            .and_then(|any| any.downcast_ref::<narf_filesystem::fifo::FifoHandle>())
            .is_some()
    {
        narf_net::readiness::notify(0);
    }
}

// ── waitpid / wait4 — parent observes child exit status ────────────
//
// POSIX wait4(pid, &status, options, &rusage):
//   pid  > 0  → wait for that specific child
//   pid == -1 → any child
//   pid == 0  → any child in same process group (we map to -1)
//   pid < -1  → any child in pgid -pid (we map to -1)
// options bit 0 = WNOHANG (return 0 immediately if no exited
// child rather than blocking).
//
// Wire shape (`Syscall::Wait4 = 180`, four args):
//   arg0 = pid (signed, fits in u64 via wrap)
//   arg1 = status user-pointer (may be 0 to discard)
//   arg2 = options (low bit = WNOHANG)
//   arg3 = rusage user-pointer (zeroed today, no per-process
//          resource accounting)
//
// Return value:
//   ok(child_pid)  on a successful reap
//   ok(0)          on WNOHANG with no exited child
//   invalid_op     on no children to wait for (POSIX ECHILD;
//                  we don't have multiple errno values yet)

/// child_pid → parent_pid lookup. Set by fork; consumed by the
/// exit observer to find the parent's pending-exits queue.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct ChildLink {
    parent: u64,
    exit_signal: u8,
}

static PARENT_OF: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, ChildLink>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
/// Counts needed to answer Linux wait-class eligibility without walking every
/// live process. `sigchld` is the ordinary-child subset; `total - sigchld` is
/// the clone-child subset selected by `__WCLONE`.
#[derive(Copy, Clone, Default)]
struct ParentChildCounts {
    total: u32,
    sigchld: u32,
}

/// Number and class of unreaped children owned by each parent TaskId. Linux
/// keeps intrusive per-task children lists; this compact companion index gives
/// NARF an O(log parents) eligibility check instead of an O(all live tasks)
/// `PARENT_OF` scan on every no-event wait call.
const PARENT_CHILD_COUNT_SHARDS: usize = 64;

#[repr(align(64))]
struct ParentChildCountShard {
    counts: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, ParentChildCounts>>>,
}

impl ParentChildCountShard {
    const fn new() -> Self {
        Self {
            counts: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

static PARENT_CHILD_COUNTS: [ParentChildCountShard; PARENT_CHILD_COUNT_SHARDS] =
    [const { ParentChildCountShard::new() }; PARENT_CHILD_COUNT_SHARDS];

#[inline]
fn parent_child_count_shard(parent: u64) -> usize {
    parent as usize & (PARENT_CHILD_COUNT_SHARDS - 1)
}

fn parent_child_counts_init() {
    for shard in &PARENT_CHILD_COUNTS {
        *shard.counts.lock() = Some(BTreeMap::new());
    }
}

/// parent_pid → list of (child_pid, status) pairs not yet reaped.
/// status is the POSIX-shaped 32-bit value:
///   - Normal exit (WIFEXITED): low 7 bits == 0, byte 1 holds the
///     exit code → `status = exit_code << 8`.
///   - Signal-killed (WIFSIGNALED): low 7 bits hold the signum
///     (non-zero, not 0x7f), bit 7 is WCOREDUMP →
///     `status = signum | (core ? 0x80 : 0)`.
///
/// task_pid → queued `(child_pid, wstatus)` exit records awaiting wait4.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct PendingExit {
    child_pid: u64,
    status: i32,
    exit_signal: u8,
    ptraced: bool,
}

type PendingExitMap = BTreeMap<u64, alloc::vec::Vec<PendingExit>>;
const PENDING_EXIT_SHARDS: usize = 64;

#[repr(align(64))]
struct PendingExitShard {
    map: narf_lib::sync::IrqSafeSpinLock<Option<PendingExitMap>>,
}

impl PendingExitShard {
    const fn new() -> Self {
        Self {
            map: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

static PENDING_EXITS: [PendingExitShard; PENDING_EXIT_SHARDS] =
    [const { PendingExitShard::new() }; PENDING_EXIT_SHARDS];

#[inline]
fn pending_exit_shard(parent: u64) -> usize {
    parent as usize & (PENDING_EXIT_SHARDS - 1)
}

fn pending_exits_init() {
    for shard in &PENDING_EXITS {
        *shard.map.lock() = Some(BTreeMap::new());
    }
}

// ── Job control: stop / continue ───────────────────────────────────
//
// The stops of a process and the traps of its threads are kept on the tasks
// (`crate::jobctl`), as Linux keeps them in `signal_struct` and
// `task_struct::jobctl`, and a wait looks there (`wait_task_stopped`,
// `wait_task_continued`). What is kept here is only where a waiter is to look:
// the children and tracees that a stop, a trap or a continue was reported for
// (`do_notify_parent_cldstop`), so that a wait does not walk all of them.
const JOB_CONTROL_SHARDS: usize = 64;

#[inline]
fn job_control_shard(id: u64) -> usize {
    id as usize & (JOB_CONTROL_SHARDS - 1)
}

/// A child, or a tracee, that a waiter is to look at.
#[derive(Copy, Clone)]
struct StopContEvent {
    child_pid: u64,
    exit_signal: u8,
    /// The waiter traces it: it sees the thread's traps, not the process's
    /// stop.
    ptraced: bool,
    /// What to report for a child that has no task, which only tests make.
    wstatus: i32,
    is_continued: bool,
}

/// One per child and waiter. The node stays when the waiter has looked, so
/// that the next report does not allocate.
#[derive(Default)]
struct StopContSlot {
    event: Option<StopContEvent>,
}

/// waiter → child pid → slot.
type StopContMap = BTreeMap<u64, BTreeMap<u64, StopContSlot>>;

#[repr(align(64))]
struct StopContShard {
    map: narf_lib::sync::IrqSafeSpinLock<Option<StopContMap>>,
}

impl StopContShard {
    const fn new() -> Self {
        Self {
            map: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

static PENDING_STOPCONT: [StopContShard; JOB_CONTROL_SHARDS] =
    [const { StopContShard::new() }; JOB_CONTROL_SHARDS];

fn job_control_init() {
    for shard in &PENDING_STOPCONT {
        *shard.map.lock() = Some(BTreeMap::new());
    }
}

/// wait4/waitid `options` bits (Linux uapi).
const WUNTRACED: u32 = 2;
const WCONTINUED: u32 = 8;
const WEXITED: u32 = 4;
const WNOWAIT: u32 = 0x0100_0000;
const __WNOTHREAD: u32 = 0x2000_0000;
const __WALL: u32 = 0x4000_0000;
const __WCLONE: u32 = 0x8000_0000;
const SIGCHLD: u8 = 17;
/// SIGCHLD `si_code`s of stops.
const CLD_TRAPPED: i32 = 4;
const CLD_STOPPED: i32 = 5;
const CLD_CONTINUED: i32 = 6;

/// True if `task` is stopped: in a stop of its process (`TASK_STOPPED`) or in
/// a trap (`TASK_TRACED`).
pub fn is_task_stopped(task: u64) -> bool {
    crate::jobctl::flags(task) & (crate::jobctl::STOPPED | crate::jobctl::TRACED) != 0
}

#[inline]
fn prefer_resumed_child_handoff(online: &narf_lib::cpumask::CpuMask) -> bool {
    online.count() > 1
}

/// Raw pending-signal bitmask for `task` (no mask applied). Used by
/// the poll loop to let SIGKILL break a job-control stop.
pub fn signal_pending_bits(task: u64) -> u64 {
    signal_pending_of(task)
}

/// Drop the given signals from pending set `task`, siginfo included
/// (`flush_sigqueue_mask`).
pub(crate) fn clear_pending_signal_bits(task: u64, mask: u64) {
    let mut left = signal_bits_get(&SIGNAL_PENDING, task) & mask;
    while left != 0 {
        let signum = sig_from_bit(left);
        left &= !sig_bit(signum);
        purge_sigqueue(task, signum);
    }
}

/// SIGCHLD siginfo for a child exit, as Linux `do_notify_parent` builds it
/// from the wait status: CLD_DUMPED / CLD_KILLED carry the terminating
/// signal in `si_status`, CLD_EXITED the exit code; `si_pid` is the child in
/// the parent's pid namespace. `si_status` rides in the payload value.
pub(crate) fn sigchld_exit_info(parent: u64, child_pid: u64, status: i32) -> QueuedSiginfo {
    const CLD_EXITED: i32 = 1;
    const CLD_KILLED: i32 = 2;
    const CLD_DUMPED: i32 = 3;
    let (code, si_status) = if status & 0x80 != 0 {
        (CLD_DUMPED, status & 0x7f)
    } else if status & 0x7f != 0 {
        (CLD_KILLED, status & 0x7f)
    } else {
        (CLD_EXITED, (status >> 8) & 0xff)
    };
    let pid = report_pid_to(parent, child_pid) as u32;
    let info = QueuedSiginfo::generic(code, si_status as u32 as u64, pid);
    info.with_user_of(task_of_child(child_pid), parent)
}

/// The task of a child, or of a traced thread, that wait reports as `pid`. A
/// zombie has one until it is released.
fn task_of_child(pid: u64) -> u64 {
    linux_tid_to_task_raw(pid)
        .or_else(|| pid_to_task_raw(pid))
        .unwrap_or(pid)
}

/// WIFSTOPPED-shaped wstatus carrying `sig` as WSTOPSIG.
fn stopped_wstatus(sig: u32) -> i32 {
    ((sig as i32) << 8) | 0x7f
}

/// WIFCONTINUED-shaped wstatus.
const CONTINUED_WSTATUS: i32 = 0xffff;

#[inline]
fn get_wait_recipient(child_pid: u64) -> Option<(u64, bool, u8)> {
    if let Some(tracer_pid) = crate::ptrace::get_task_tracer(child_pid) {
        let tracer_task = linux_tid_to_task_raw(tracer_pid)
            .or_else(|| pid_to_task_raw(tracer_pid))
            .unwrap_or(tracer_pid);
        let exit_signal = child_link_get(child_pid).map_or(SIGCHLD, |link| link.exit_signal);
        Some((tracer_task, true, exit_signal))
    } else {
        child_link_get(child_pid).map(|link| (link.parent, false, link.exit_signal))
    }
}

/// `do_notify_parent_cldstop`: tell the parent of `task`'s process, or with
/// `tracer` the tracer of the thread `task`, that it stopped, trapped or
/// continued: `why` is CLD_STOPPED, CLD_TRAPPED or CLD_CONTINUED. A report to
/// the tracer names the thread; one to the parent names the process.
///
/// The parent gets a SIGCHLD unless it ignores SIGCHLD or asked for none with
/// SA_NOCLDSTOP, and its waits are woken either way.
pub(crate) fn notify_cldstop(task: u64, tracer: Option<u64>, why: i32) {
    let (parent, child_pid, ptraced) = match tracer {
        Some(tracer) => (tracer, crate::ptrace::tid_to_pid(task), true),
        None => {
            let pid = task_to_pid_raw(task).unwrap_or(task);
            let Some(parent) = parent_of_get(pid) else {
                return;
            };
            (parent, pid, false)
        }
    };
    let exit_signal = child_link_get(child_pid).map_or(SIGCHLD, |link| link.exit_signal);
    let trapped = crate::task::with_task_ref(task, |t| t.exit_code.load(Ordering::Acquire))
        .unwrap_or(0) as u32;
    let group = crate::jobctl::group_stop(task).code;
    let (wstatus, si_status) = match why {
        CLD_CONTINUED => (CONTINUED_WSTATUS, 18),
        CLD_TRAPPED => (stopped_wstatus(trapped), trapped & 0x7f),
        _ => (stopped_wstatus(group), group & 0x7f),
    };
    let event = StopContEvent {
        child_pid,
        exit_signal,
        ptraced,
        wstatus,
        is_continued: why == CLD_CONTINUED,
    };
    publish_cldstop(parent, event, why, si_status, task);
}

/// `parent` is to look at the child of `event` in its next wait. True if it
/// had not looked at the last one yet.
fn stage_stopcont(parent: u64, event: StopContEvent) -> bool {
    let mut g = PENDING_STOPCONT[job_control_shard(parent)].map.lock();
    g.as_mut().is_some_and(|m| {
        let slot = m
            .entry(parent)
            .or_default()
            .entry(event.child_pid)
            .or_default();
        let replaced = slot.event.is_some();
        slot.event = Some(event);
        replaced
    })
}

/// The group stop of the process of `task` was completed by a trap that only
/// its tracer heard of, a thread of the parent's own process: `ptrace_stop`
/// sends the real parent its own CLD_STOPPED only when the tracer is another
/// process. A wait of the parent still finds the process stopped, as
/// `wait_task_stopped` looks at `SIGNAL_STOP_STOPPED` and not at a SIGCHLD;
/// unless the parent's process traces the leader too, which hides the group
/// stop from it (`wait_consider_task`).
pub(crate) fn record_group_stop(task: u64) {
    let pid = task_to_pid_raw(task).unwrap_or(task);
    let Some(parent) = parent_of_get(pid) else {
        return;
    };
    let leader = pid_to_task_raw(pid).unwrap_or(pid);
    if crate::ptrace::tracer_task_of(leader).is_some_and(|tracer| same_thread_group(tracer, parent))
    {
        return;
    }
    let event = StopContEvent {
        child_pid: pid,
        exit_signal: child_link_get(pid).map_or(SIGCHLD, |link| link.exit_signal),
        ptraced: false,
        wstatus: stopped_wstatus(crate::jobctl::group_stop(task).code),
        is_continued: false,
    };
    let _ = stage_stopcont(parent, event);
    wake_wait_child_group(parent);
}

/// The second half of [`notify_cldstop`]: `parent` is to look at the child of
/// `event`, and gets a SIGCHLD with `why` and `si_status` from `task`.
fn publish_cldstop(parent: u64, event: StopContEvent, why: i32, si_status: u32, task: u64) {
    let child_pid = event.child_pid;
    let replaced = stage_stopcont(parent, event);
    // `send_signal_locked` drops an unblocked default-ignored SIGCHLD in
    // `prepare_signal`, unless a tracer may want it; keep it when blocked (so
    // sigpending/signalfd can observe it) or traced.
    let action = sigaction_lookup_full(parent, SIGCHLD as usize);
    let explicitly_suppressed =
        action.is_some_and(|action| action.handler == 1 || action.flags & SA_NOCLDSTOP != 0);
    let default_ignored = action.is_none_or(|action| action.handler == 0);
    let default_must_queue = default_ignored
        && (signal_mask_of(parent) & sig_bit(u32::from(SIGCHLD)) != 0
            || crate::ptrace::is_traced(parent));
    if !explicitly_suppressed && (!default_ignored || default_must_queue) {
        // To the parent PROCESS's shared set (`PIDTYPE_TGID`).
        let pid = report_pid_to(parent, child_pid) as u32;
        let info =
            QueuedSiginfo::generic(why, u64::from(si_status), pid).with_user_of(task, parent);
        let _ = raise_group_signal(parent, 17, GroupSigInfo::Queued(info));
    }
    // The producer has lapped the waiter's look at this child. Ask the
    // ordinary executor path to cede at syscall exit so the consumer can catch
    // up, the same bounded cooperative backpressure used for full realtime-
    // signal queues.
    if replaced {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        narf_scheduler::stackful::request_syscall_backpressure_yield();
    }
    wake_wait_child_group(parent);
    // A synchronous producer→waiter handoff: if the parent is runnable on this
    // CPU, select it at this syscall exit (Linux's wakeup-preemption shape).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    narf_scheduler::stackful::note_urgent_wake_preempt(parent);
}

/// The tracer `tracer` detached from the thread `child_pid`: it has nothing
/// more to look at there.
pub(crate) fn forget_trap_report(tracer: u64, child_pid: u64) {
    let mut g = PENDING_STOPCONT[job_control_shard(tracer)].map.lock();
    if let Some(slot) = g
        .as_mut()
        .and_then(|m| m.get_mut(&tracer))
        .and_then(|states| states.get_mut(&child_pid))
    {
        if slot.event.is_some_and(|event| event.ptraced) {
            slot.event = None;
        }
    }
}

/// What a wait reports of a stop, a trap or a continue.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WaitStatus {
    pub wstatus: i32,
    /// The waiter traces the thread, and this is its trap: CLD_TRAPPED.
    pub trapped: bool,
}

impl WaitStatus {
    /// The status of an exit.
    pub const fn exited(wstatus: i32) -> Self {
        Self {
            wstatus,
            trapped: false,
        }
    }
}

/// `wait_task_stopped` and `wait_task_continued` for the thread or process of
/// `task`: in the tracer's view its trap, in the parent's the stop of its
/// process if the wait asked for stops; then a continue if it asked for that.
/// `take` consumes what it reports.
fn live_stopcont(task: u64, ptrace_view: bool, options: u32, take: bool) -> Option<WaitStatus> {
    if ptrace_view || options & WUNTRACED != 0 {
        let code = if ptrace_view {
            crate::jobctl::trap_code(task, take)
        } else {
            crate::jobctl::stop_code(task, take)
        };
        if let Some(code) = code {
            return Some(WaitStatus {
                wstatus: stopped_wstatus(code),
                trapped: ptrace_view,
            });
        }
    }
    (options & WCONTINUED != 0 && crate::jobctl::continued(task, take)).then_some(WaitStatus {
        wstatus: CONTINUED_WSTATUS,
        trapped: false,
    })
}

/// Pop a matching stop/continue notification for `parent`, honouring
/// the wait `options` (WUNTRACED selects stops, WCONTINUED selects
/// continues) and the `want` pid filter. Returns `(child_pid,
/// wstatus)` WITHOUT releasing the PID.
/// Does an exited/candidate child `child_pid` (an outer ProcessId) satisfy a
/// wait request? `want_pgid` != 0 selects a PROCESS-GROUP-scoped wait
/// (`waitpid(0)` / `waitpid(-pgid)` / `waitid(P_PGID)`): the child matches iff
/// its process group (its still-live PGID_TABLE entry — cleared only by
/// `release_reaped_task` at the real reap) equals the TASK-space `want_pgid`.
/// Otherwise `want_pid` decides: > 0 a specific outer pid, <= 0 any child.
/// Linux `kernel/exit.c` `eligible_pid` / `__WNOTHREAD` filtering. (#29)
fn wait_child_matches(
    child_pid: u64,
    want_pid: i64,
    want_pgid: u64,
    exit_signal: u8,
    ptraced: bool,
    options: u32,
) -> bool {
    if want_pgid != 0 {
        let child_task = pid_to_task_raw(child_pid).unwrap_or(child_pid);
        if read_pgid(child_task) != want_pgid {
            return false;
        }
    } else if want_pid > 0 && child_pid != want_pid as u64 {
        return false;
    }

    // Linux kernel/exit.c::eligible_child: a tracer and __WALL see both
    // classes. Otherwise __WCLONE selects children whose termination signal
    // is not SIGCHLD, while an ordinary wait selects only SIGCHLD children.
    if ptraced || options & __WALL != 0 {
        return true;
    }
    (exit_signal != SIGCHLD) == (options & __WCLONE != 0)
}

/// Task IDs whose child lists are visible to the waiter. Linux walks every
/// thread in the caller's thread group unless __WNOTHREAD is set.
///
/// Keep the caller separate from the optional group snapshot. An empty `Vec`
/// owns no allocation, so the dominant single-threaded wait/wake path does not
/// allocate merely to yield one TaskId. This matters for job-control workloads:
/// stress-ng `wait` executes this path for every SIGSTOP/SIGCONT transition.
struct WaitParentIds {
    waiter: u64,
    members: alloc::vec::Vec<u64>,
}

impl WaitParentIds {
    #[inline]
    fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        core::iter::once(self.waiter).chain(
            self.members
                .iter()
                .copied()
                .filter(|&task| task != self.waiter),
        )
    }

    #[inline]
    fn contains(&self, task: u64) -> bool {
        task == self.waiter || self.members.contains(&task)
    }
}

fn wait_parent_ids(waiter: u64, options: u32) -> WaitParentIds {
    let members = if options & __WNOTHREAD == 0 && has_multithreaded_groups() {
        let waiter_tgid = task_to_pid_raw(waiter).unwrap_or(waiter);
        if thread_group_live_count(waiter_tgid) > 1 {
            thread_group_members(waiter_tgid)
        } else {
            alloc::vec::Vec::new()
        }
    } else {
        alloc::vec::Vec::new()
    };
    WaitParentIds { waiter, members }
}
/// Wake every thread that may legally consume this parent's child event.
fn wake_wait_child_group(parent: u64) {
    for waiter in wait_parent_ids(parent, 0).iter() {
        crate::user_task::wake_wait_child(waiter);
    }
}

/// Select (or peek) one exited child from any child list visible to the
/// caller's thread group. Keeping the creator TaskId as the queue key retains
/// exact __WNOTHREAD behavior while the default path matches Linux's
/// group-wide wait.
fn reap_pending_exit(
    parents: &WaitParentIds,
    want_pid: i64,
    want_pgid: u64,
    options: u32,
    peek: bool,
) -> Option<PendingExit> {
    for parent in parents.iter() {
        let mut shard = PENDING_EXITS[pending_exit_shard(parent)].map.lock();
        let Some(m) = shard.as_mut() else {
            continue;
        };
        let Some(q) = m.get_mut(&parent) else {
            continue;
        };
        let Some(idx) = q.iter().position(|entry| {
            wait_child_matches(
                entry.child_pid,
                want_pid,
                want_pgid,
                entry.exit_signal,
                entry.ptraced,
                options,
            )
        }) else {
            continue;
        };
        if peek {
            return Some(q[idx]);
        }
        let entry = q.remove(idx);
        drop(shard);
        if entry.ptraced {
            TRACED_ZOMBIES.fetch_sub(1, Ordering::Relaxed);
            hand_back_traced_zombie(parents, entry);
        }
        return Some(entry);
    }
    None
}

/// Zombies a tracer reaped on behalf of a real parent that still has to see
/// them: their pid, task and parent link stay alive for that second wait.
static HANDED_BACK: narf_lib::sync::IrqSafeSpinLock<BTreeMap<u64, ()>> =
    narf_lib::sync::IrqSafeSpinLock::new(BTreeMap::new());

/// `wait_task_zombie`, a tracer reaping a traced zombie it did not create:
///
/// ```text
/// if (ptrace) {
///         ...
///         __ptrace_unlink(p);
///         /* If parent wants a zombie, don't release it now. */
///         state = EXIT_ZOMBIE;
///         if (do_notify_parent(p, p->exit_signal))
///                 state = EXIT_DEAD;
/// }
/// ```
///
/// The tracer's wait returns the status, and the zombie goes back to its real
/// parent with a fresh exit notification. Without this a traced child's exit
/// was consumed by the tracer alone: `strace -f` of a program that waits for
/// its own children hung that program in waitpid forever.
///
/// A CLONE_THREAD tracee has no real parent link and is released as before;
/// a tracer that is also the real parent (in the waiting thread group) gets
/// the single notification it already had.
fn hand_back_traced_zombie(reaper: &WaitParentIds, entry: PendingExit) {
    let child = entry.child_pid;
    let _tasklist = TASKLIST.lock();
    let Some(link) = child_link_get(child) else {
        return;
    };
    if reaper.contains(link.parent) {
        return;
    }
    // Set before the parent can wait for the child. `state = EXIT_DEAD` if the
    // parent does not care: the tracer's reap then releases it.
    HANDED_BACK.lock().insert(child, ());
    let entry = PendingExit {
        child_pid: child,
        status: entry.status,
        exit_signal: link.exit_signal,
        ptraced: false,
    };
    if notify_parent_of_exit(link.parent, entry) {
        HANDED_BACK.lock().remove(&child);
    }
}

/// After a reap: was this zombie handed back to its real parent by
/// [`hand_back_traced_zombie`]? Then the tracer's reap must not release its
/// pid, task or parent link — the real parent's wait will.
pub(crate) fn take_handed_back(child_pid: u64) -> bool {
    HANDED_BACK.lock().remove(&child_pid).is_some()
}

/// Test hook: as if a tracer had reaped `child_pid`.
#[doc(hidden)]
pub(crate) fn __test_mark_handed_back(child_pid: u64) {
    HANDED_BACK.lock().insert(child_pid, ());
}

fn reap_stopcont(
    parents: &WaitParentIds,
    want: i64,
    want_pgid: u64,
    options: u32,
) -> Option<(u64, WaitStatus)> {
    let take = options & WNOWAIT == 0;
    for owner in parents.iter() {
        let mut shard = PENDING_STOPCONT[job_control_shard(owner)].map.lock();
        let Some(states) = shard.as_mut().and_then(|m| m.get_mut(&owner)) else {
            continue;
        };
        for slot in states.values_mut() {
            let Some(event) = slot.event else {
                continue;
            };
            if !wait_child_matches(
                event.child_pid,
                want,
                want_pgid,
                event.exit_signal,
                event.ptraced,
                options,
            ) {
                continue;
            }
            let task = task_of_child(event.child_pid);
            if crate::task::with_task_ref(task, |_| ()).is_none() {
                // No task to look at: the report as it was made.
                let found = if event.is_continued {
                    options & WCONTINUED != 0
                } else {
                    event.ptraced || options & WUNTRACED != 0
                };
                if !found {
                    continue;
                }
                if take {
                    slot.event = None;
                }
                return Some((
                    event.child_pid,
                    WaitStatus {
                        wstatus: event.wstatus,
                        trapped: event.ptraced && !event.is_continued,
                    },
                ));
            }
            let tracer = crate::ptrace::tracer_task_of(task);
            let ptrace_view = if event.ptraced {
                // A tracer that has let go of it since sees nothing.
                if !tracer.is_some_and(|tracer| parents.contains(tracer)) {
                    slot.event = None;
                    continue;
                }
                true
            } else {
                // `wait_consider_task`: a child traced by its real parent's
                // own process is waited for as a tracee.
                tracer.is_some_and(|tracer| same_thread_group(tracer, owner))
            };
            if let Some(status) = live_stopcont(task, ptrace_view, options, take) {
                return Some((event.child_pid, status));
            }
            if live_stopcont(task, ptrace_view, WUNTRACED | WCONTINUED, false).is_none() {
                // Nothing there any more for any wait.
                slot.event = None;
            }
        }
    }
    // `wait_consider_task` over the waiter's `ptraced` list: the continue is
    // the process's (`wait_task_continued`), and the tracer of any of its
    // threads takes it, not only the parent or the tracer of the leader that
    // SIGCHLD told.
    if options & WCONTINUED != 0 {
        for key in crate::ptrace::tracees_of(|tracer| parents.contains(tracer)) {
            if wait_child_matches(key, want, want_pgid, SIGCHLD, true, options)
                && crate::jobctl::continued(task_of_child(key), take)
            {
                return Some((
                    key,
                    WaitStatus {
                        wstatus: CONTINUED_WSTATUS,
                        trapped: false,
                    },
                ));
            }
        }
    }
    None
}

/// Live threads of `task`'s thread group (`task` itself included even when
/// the registry has no row for it, as in syscall-unit fixtures).
pub(crate) fn live_group_members(task: u64) -> alloc::vec::Vec<u64> {
    let pid = task_to_pid_raw(task).unwrap_or(task);
    let mut members: alloc::vec::Vec<u64> = thread_group_members(pid)
        .into_iter()
        .filter(|&t| {
            crate::task::task_get(t)
                .is_some_and(|task| task.state.load(Ordering::Acquire) == crate::task::TASK_RUNNING)
        })
        .collect();
    if !members.contains(&task) {
        members.push(task);
    }
    members
}

/// `prepare_signal`'s job-control half, for every send to the thread `task` or
/// to its process, whether the signal is then ignored, blocked or handled: a
/// stop signal takes back SIGCONT, and SIGCONT takes back the stop signals and
/// ends a stop (`crate::jobctl::prepare_continue`). True if SIGCONT ended a
/// stop or cut one short. The parent hears of it from the next thread of the
/// process to look at its signals ([`notify_continued`]).
fn signal_stopcont_interaction(task: u64, signum: u32) -> bool {
    match signum {
        19..=22 => {
            crate::jobctl::prepare_stop(task);
            false
        }
        18 => crate::jobctl::prepare_continue(task) != crate::jobctl::Continued::Nothing,
        _ => false,
    }
}

/// `get_signal`'s look at `SIGNAL_CLD_MASK`: SIGCONT ended a stop of the
/// process of the running thread `task`, which tells the parent, and the
/// tracer of the leader if that is not in the parent's process.
pub(crate) fn notify_continued(task: u64) {
    let Some(why) = crate::jobctl::take_notify(task) else {
        return;
    };
    notify_cldstop(task, None, why);
    let pid = task_to_pid_raw(task).unwrap_or(task);
    let leader = pid_to_task_raw(pid).unwrap_or(task);
    let Some(tracer) = crate::ptrace::tracer_task_of(leader) else {
        return;
    };
    if parent_of_get(pid).is_none_or(|parent| !same_thread_group(parent, tracer)) {
        notify_cldstop(leader, Some(tracer), why);
    }
}

/// Linux `wants_signal`: could `t` take `signum` now? It must not block it
/// (a thread parked in rt_sigtimedwait on it counts as not blocking, as Linux
/// temporarily unblocks the waited set), must be alive and not exiting, and —
/// except for SIGKILL — not stopped.
fn wants_signal(t: u64, signum: u32) -> bool {
    let Some(task) = crate::task::task_get(t) else {
        return false;
    };
    if task.state.load(Ordering::Acquire) != crate::task::TASK_RUNNING
        || task.group_exiting.load(Ordering::Acquire)
    {
        return false;
    }
    let bit = sig_bit(signum);
    if signal_mask_of(t) & bit != 0 {
        let waiting = crate::user_task::with_user_task_ctx(t, |u| {
            u.sigwait_set.load(Ordering::Acquire) & bit != 0
        })
        .unwrap_or(false);
        if !waiting {
            return false;
        }
    }
    signum == 9 || !is_task_stopped(t)
}

/// Linux `complete_signal` for a signal just added to `target`'s group shared
/// set: wake ONE thread that wants it — `target` itself first, else any other
/// thread of the group. When no thread wants it (all block it), it stays
/// queued until one unblocks it or sigwaits for it.
pub(crate) fn complete_group_signal(target: u64, signum: u32) {
    let chosen = if wants_signal(target, signum) {
        Some(target)
    } else {
        let pid = task_to_pid_raw(target).unwrap_or(target);
        let mut found = None;
        for_each_group_member(pid, |t| {
            if t != target && wants_signal(t, signum) {
                found = Some(t);
                return false;
            }
            true
        });
        found
    };
    if let Some(t) = chosen {
        signal_wake_up(t, true);
        narf_scheduler::kick_task(t);
    }
}

/// Linux `retarget_shared_pending`: `task` stops being able to take the
/// signals in `newly_unwanted` (it blocked them, or it is exiting). Wake
/// another thread for any of them that are pending in the shared set.
pub(crate) fn retarget_shared_pending(task: u64, newly_unwanted: u64) {
    let shared = signal_pending_shared(task) & newly_unwanted;
    if shared == 0 {
        return;
    }
    let members = live_group_members(task);
    let mut rest = shared;
    while rest != 0 {
        let signum = sig_from_bit(rest);
        rest &= !sig_bit(signum);
        if let Some(t) = members
            .iter()
            .copied()
            .find(|&t| t != task && wants_signal(t, signum))
        {
            signal_wake_up(t, true);
            narf_scheduler::kick_task(t);
        }
    }
}

/// task_pid → wstatus staged by the signal-delivery path when a
/// signal with a Terminate/CoreDump default action is about to kill
/// the task. The exit observer (`on_child_exit`) drains this and
/// pushes the encoded status into PENDING_EXITS so wait4 sees
/// `WIFSIGNALED + WTERMSIG(signum)`.
///
/// Absent entry → on_child_exit records `0` (normal exit).
///
/// Each entry also records whether it is a GROUP status. Linux
/// `wait_task_zombie` reports `signal->group_exit_code` once the group exited
/// as a whole (`SIGNAL_GROUP_EXIT`: exit_group, a fatal signal) and otherwise
/// the leader's own `exit_code`; a non-leader thread's exit(2) code is never
/// reported.
static PENDING_TERMINATION: narf_lib::sync::IrqSafeSpinLock<
    Option<BTreeMap<u64, PendingTermination>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

#[derive(Clone, Copy)]
struct PendingTermination {
    status: i32,
    group: bool,
}

/// [`narf_power::orderly::MappedPageSync`]: see `wait_init`.
fn mapped_page_sync(
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = ()> + Send>> {
    alloc::boxed::Box::pin(crate::mapped_file::sync_all_files_async())
}

pub fn wait_init() {
    // Once per boot: wait_init runs again on every test reset, and the pump
    // registry has a fixed number of slots.
    static SYSRQ_PUMP_REGISTERED: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);
    if !SYSRQ_PUMP_REGISTERED.swap(true, Ordering::AcqRel) {
        narf_scheduler::sleep_pumps::register(sysrq_pump);
        // `wake_up_klogd`'s irq_work: a printk can commit a record from any
        // context, so the `/dev/kmsg` poller wake runs from the executor's
        // pump (idle, or at least every ~1 ms when busy).
        narf_scheduler::sleep_pumps::register(narf_console::klog::flush_kmsg_wakeups);
    }
    // The orderly power-off (power button with no logind, thermal trip)
    // runs `kernel.poweroff_cmd` through this usermode helper, as Linux
    // `__orderly_poweroff` does. `reboot(2)` itself does not sync: userspace
    // has synced and remounted read-only before it calls it. Idempotent.
    narf_power::orderly::install_usermode_helper(crate::umh::call_usermodehelper_exec);
    // The forced fallback's emergency sync writes the unwritten mapped pages
    // through this hook before it syncs the filesystems.
    narf_power::orderly::install_mapped_page_sync(mapped_page_sync);
    *PARENT_OF.lock() = Some(BTreeMap::new());
    parent_child_counts_init();
    crate::ptrace::ptrace_init();
    pending_exits_init();
    job_control_init();
    *PENDING_TERMINATION.lock() = Some(BTreeMap::new());
    pid_task_map_init();
    // THREAD-scoped (every thread exit): release this thread's fd-table
    // ref + job-control state, then sweep its per-task tables and
    // orphanize its children. Both key on `tid`; the reap below keys on
    // `pid`, so they're independent of ordering.
    crate::user_task::register_thread_exit_observer(on_thread_exit);
    // Perf snapshots final user + kernel software-clock time before the master
    // table sweep and the task's release. Register it ahead of that sweep; the
    // retired total then remains readable after every inherited task exits.
    crate::user_task::register_thread_exit_observer(crate::perf_event::on_thread_exit);
    crate::user_task::register_thread_exit_observer(task_tables_exit_observer);
    // Writeback throttle: release the exiting thread's per-task throttle
    // slot, so its dirty-page accounting does not linger for the next
    // task to claim the slot (see `dirty_throttle::release_task_throttle`).
    crate::user_task::register_thread_exit_observer(throttle_exit_observer);
    // PROCESS-scoped (last thread of the group only): hand the process
    // to its parent (wait4 reap + SIGCHLD + waker) or auto-release if
    // orphaned. Gated on `group_dead` so a multi-threaded exit_group
    // reaps the pid exactly once (was per-thread → double `release_pid`,
    // the OCI teardown #UD).
    crate::user_task::register_process_exit_observer(process_tables_exit_observer);
    crate::user_task::register_process_exit_observer(crate::perf_event::on_process_exit);
    crate::user_task::register_process_exit_observer(shm_process_exit);
    crate::user_task::register_process_exit_observer(shared_pending_process_exit);
    crate::user_task::register_process_exit_observer(release_exiting_process_mm);
    #[cfg(feature = "container")]
    crate::user_task::register_process_exit_observer(zap_pid_ns_processes);
    crate::user_task::register_process_exit_observer(on_child_exit);
    crate::user_task::register_wait_child_check(wait_child_check_fn);
    crate::user_task::wait_child_waker_init();
    // Abnormal slot drops (budget kill / revoked cap) must run the same
    // exit teardown as a normal exit — without this hook the dropped
    // task's refcounted `Task` would stay RUNNING forever and its exit
    // observers (fd teardown, SIGCHLD, parent wake) would never fire.
    narf_scheduler::set_slot_reap_hook(crate::task::slot_reap_handler);
    signal_waker_init();
    io_waker_init();
    // Wake epoll/poll waiters the instant inbound TCP data lands,
    // rather than at their next wheel deadline. Latency-only; safe to
    // install unconditionally (no-op until a task parks on net I/O).
    narf_net::readiness::set_hook(wake_io_waiters);
    crate::pidfd::init();
    // Wave-65: clone3 CLONE_CHILD_CLEARTID + set_tid_address(2)
    // bookkeeping. The table holds per-task user-pointer slots;
    // the exit observer reads them on thread exit and fires the
    // pthread_join futex wake. Gated so a no-linux-compat build
    // doesn't carry the observer.
    {
        clear_child_tid_init();
        install_clear_child_tid_observer();
    }
    // cgroup-v2: drop a process's membership when it exits so the
    // `populated` state of its cgroup chain can fall to 0 — the edge
    // an init system's empty-cgroup notification keys on. Also wire the
    // freeze/kill hooks so cgroup.freeze / cgroup.kill deliver real
    // signals through the signal subsystem.
    #[cfg(feature = "cgroup")]
    {
        crate::user_task::register_process_exit_observer(cgroup_exit_observer);
        narf_filesystem::cgroupfs::install_kill_hook(cgroup_kill_hook);
        narf_filesystem::cgroupfs::install_freeze_hook(cgroup_freeze_hook);
    }
    // Let the layers below the syscall boundary ask Linux's `capable()`
    // question. `narf_filesystem::caller_capable` has existed, and failed
    // closed, with nothing installed to answer it — so every caller read
    // "not privileged" unconditionally. That is safe but not correct: the
    // sites asking are deciding whether to SKIP an enforcement a privileged
    // process is entitled to skip, so the answer being permanently false
    // means CAP_SYS_TTY_CONFIG could never configure a VT, CAP_SYS_ADMIN
    // could never override a PTY's exclusive mode or write to another
    // terminal's input queue, and CAP_SYS_RESOURCE could never override a
    // btrfs quota. Each of those is a capability that was checked and could
    // not be held.
    //
    // The hook hands over the QUESTION, not a credential — a driver can ask
    // whether the calling process holds a capability without being given
    // anything it could use for something else.
    narf_filesystem::install_caller_capable_hook(capable);
    // Share the process-global NsId counter with the filesystem crate so
    // a MountNamespace minted there (snapshot_global) draws an id from
    // the same space as every other namespace flavour.
    #[cfg(feature = "container")]
    narf_filesystem::install_ns_id_alloc_hook(crate::namespaces::alloc_ns_id);
    // And the namespace tree, for the same reason: a MountNamespace or
    // CgroupNamespace minted below this layer belongs in the SAME tree as
    // every other flavour, or `listns` would report a partial system.
    #[cfg(feature = "container")]
    narf_filesystem::install_ns_tree_hooks(
        crate::namespaces::ns_tree_add,
        crate::namespaces::ns_tree_remove,
    );
    // Then the initial namespaces themselves, as Linux registers
    // `init_user_ns` and friends at boot. AFTER the hooks, or a namespace
    // materialised here would never reach the tree.
    #[cfg(feature = "container")]
    crate::namespaces::init_namespaces();
}

/// Exit-observer that removes an exiting *process* from its cgroup.
/// Fires for every task, but only acts on the process leader (when the
/// dying TaskId is the one bound to the pid) so a short-lived worker
/// thread exiting doesn't prematurely vacate the whole process's
/// membership.
#[cfg(feature = "cgroup")]
fn cgroup_exit_observer(pid: u64, _tid: u64) {
    // PROCESS-scoped: fires once, on `group_dead`. No leader-guard —
    // the group-dead gate already ensures a single call, and the last
    // thread of the group need not be the registered leader (a
    // `pid_to_task_raw(pid) == tid` check would then wrongly skip it).
    narf_filesystem::cgroupfs::task_exited(pid);
}

/// `cgroup.kill` hook — SIGKILL (9) the named process.
#[cfg(feature = "cgroup")]
fn cgroup_kill_hook(pid: u64) {
    if let Some(task) = pid_to_task_raw(pid) {
        // cgroup v2 `cgroup.kill` kills whole processes. It is the writer who
        // does (`send_sig(SIGKILL, task, 0)`), not the kernel.
        let _ = raise_group_signal(task, 9, GroupSigInfo::Sender(SI_USER));
    }
}

/// `cgroup.freeze` hook: `cgroup_freeze_task` for ONE thread, named by its
/// Linux tid (a leader's tid is its pid). The cgroup v2 freezer is not job
/// control: it sends no SIGSTOP or SIGCONT, the parent hears nothing, and
/// the other threads of the process stay as they are, since in a threaded
/// subtree they may sit in other cgroups. cgroupfs calls this for every
/// thread whose effective frozen state changes.
#[cfg(feature = "cgroup")]
fn cgroup_freeze_hook(tid: u64, freeze: bool) {
    // A thread not yet published (clone places it before its tid is mapped)
    // is caught by `cgroup_post_fork` before it first runs.
    if let Some(task) = linux_tid_to_task_raw(tid).or_else(|| pid_to_task_raw(tid)) {
        crate::jobctl::set_cgroup_freeze(task, freeze);
    }
}

/// `cgroup_post_fork`'s freezer part: a new thread or process whose cgroup
/// is frozen starts frozen, before it runs a user instruction. Called after
/// its ids are published and before it is spawned.
#[cfg(feature = "cgroup")]
pub(crate) fn cgroup_post_fork(child_task: u64, child_tid: u64, child_tgid: u64) {
    if narf_filesystem::cgroupfs::thread_frozen(child_tid, child_tgid) {
        crate::jobctl::set_cgroup_freeze(child_task, true);
    }
}

#[doc(hidden)]
pub fn __test_wait_reset() {
    *PARENT_OF.lock() = Some(BTreeMap::new());
    parent_child_counts_init();
    pending_exits_init();
    job_control_init();
    *PENDING_TERMINATION.lock() = Some(BTreeMap::new());
    pid_task_map_init();
    crate::user_task::__test_wait_child_waker_reset();
}

/// Encode a POSIX wstatus for a signal-induced termination.
/// Low 7 bits = signum, bit 7 = WCOREDUMP.
#[inline]
pub fn encode_signaled_status(signum: u32, core_dumped: bool) -> i32 {
    let lo = (signum & 0x7f) as i32;
    let core = if core_dumped { 0x80 } else { 0 };
    lo | core
}

/// Stage the GROUP termination status for process `task` (exit_group, a
/// fatal signal, a scheduler kill) — Linux `do_group_exit`'s
/// `group_exit_code`. The exit observer drains it when the last thread exits
/// and reports it to wait4. The first group exit wins (SIGSEGV racing
/// SIGTERM: the signal that actually killed the task; a second exit_group
/// while one is in flight reuses the first code), and it replaces any status
/// a thread's plain exit(2) staged earlier.
pub fn stage_pending_termination(task: u64, status: i32) {
    // A CLONE_VFORK child that exits WITHOUT exec'ing (e.g. posix_spawn's child
    // _exit on exec failure, or a kill) must still release the parent suspended
    // in do_clone3's vfork park — otherwise the parent waits forever. `task` is
    // the visible pid here (every caller passes a pid). Idempotent with the
    // execve release. No-op when the pid isn't a vfork child.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    vfork_child_release(task);
    let mut g = PENDING_TERMINATION.lock();
    if let Some(m) = g.as_mut() {
        let slot = m.entry(task).or_insert(PendingTermination {
            status,
            group: true,
        });
        if !slot.group {
            *slot = PendingTermination {
                status,
                group: true,
            };
        }
    }
}

/// Stage a thread's plain exit(2) code for process `pid`. Only the group
/// leader's code can become the process status (`wait_task_zombie` reads the
/// leader's `exit_code` when no group exit happened), and never over a group
/// status. Recording every thread's code — first one wins — reported a
/// worker thread's `exit(0)` as the status of a process that then called
/// `_exit(1)`.
pub(crate) fn stage_thread_exit_termination(pid: u64, tid: u64, status: i32) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    vfork_child_release(pid);
    if pid_to_task_raw(pid).is_some_and(|leader| leader != tid) {
        return;
    }
    let mut g = PENDING_TERMINATION.lock();
    if let Some(m) = g.as_mut() {
        m.entry(pid).or_insert(PendingTermination {
            status,
            group: false,
        });
    }
}

pub(crate) fn take_pending_termination(task: u64) -> Option<i32> {
    let mut g = PENDING_TERMINATION.lock();
    g.as_mut().and_then(|m| m.remove(&task)).map(|t| t.status)
}

/// `is_global_init` in `do_exit`: the code that the system's init has exited
/// with, if `tid` was the last thread of it (`group_dead`). That is the status of
/// the process (`signal->group_exit_code`) or else what the thread passed to
/// exit(2). The init of a pid namespace has another pid outside, and its exit is
/// for [`zap_pid_ns_processes`].
pub(crate) fn exit_code_of_system_init(pid: u64, tid: u64, group_dead: bool) -> Option<i32> {
    if pid != INIT_PID || !group_dead {
        return None;
    }
    let group = PENDING_TERMINATION
        .lock()
        .as_ref()
        .and_then(|m| m.get(&pid))
        .filter(|t| t.group && t.status != 0)
        .map(|t| t.status);
    group
        .or_else(|| crate::task::with_task_ref(tid, |t| t.exit_code.load(Ordering::Acquire)))
        .or(Some(0))
}

/// Stage a SIGKILL wstatus for a task the SCHEDULER destroyed without
/// running its exit path (budget kill / revoked cap — the abnormal
/// slot-drop). Called by `crate::task::slot_reap_handler` so wait4
/// reports the abrupt death like a kill(2) would.
pub(crate) fn stage_killed_termination(pid: u64) {
    stage_pending_termination(pid, encode_signaled_status(9, false));
}

/// Callback invoked by `UserTaskFuture::poll` when `wait_child_pending`
/// is set: tries to drain one matching entry from the parent's pending-
/// exits queue.
///
/// Returns the reaped child pid (> 0) on success, 0 if the queue holds no
/// matching entry, or -ECHILD if none can come any more.  If `status_ptr != 0`, writes the POSIX
/// wstatus into the user-space pointer (same as `sys_wait4` does on the
/// fast path).
fn wait_child_check_fn(
    parent_id: u64,
    want_pid: i64,
    options: u32,
    out_status: *mut WaitStatus,
) -> i64 {
    // A process-group-scoped blocking wait (waitpid(0)/(-pgid)/P_PGID) stored
    // its TASK-space target pgid on the parked task's UserTaskCtx; the sync
    // paths pass it as an argument, but this poll-side reap re-derives it from
    // the same task. 0 = no pgid filter (specific-pid / any-child wait). (#29)
    let want_pgid = crate::user_task::current_user_task()
        .map(|u| {
            // SAFETY: the poll routine holds the parked task's UserTaskCtx
            // pinned; we only read one atomic field.
            unsafe { (*u).wait_child_want_pgid.load(Ordering::Acquire) }
        })
        .unwrap_or(0);
    // Job-control stop/continue notification FIRST. Linux reaps a child's
    // state changes in order — a stop or continue is reported before the
    // child's later exit — so a `waitpid(WCONTINUED)` after `kill(SIGCONT)`
    // must see the continue even if the child has since run to exit (which
    // it can do quickly now that signals are delivered on every syscall
    // return). reap_stopcont only matches when WUNTRACED/WCONTINUED is set
    // and a report is queued, so a plain wait falls straight through to the
    // exit reap below. These do NOT release the PID: the child is alive (or
    // its exit is still queued for the next wait).
    let parents = wait_parent_ids(parent_id, options);
    if let Some((child_pid, status)) = reap_stopcont(&parents, want_pid, want_pgid, options) {
        if !out_status.is_null() {
            // SAFETY: `out_status` is a kernel-side slot owned by the poll
            // routine's stack frame for the duration of this call.
            unsafe {
                *out_status = status;
            }
        }
        return child_pid as i64;
    }
    // Real exit reap (releases the child PID) — unless the parked waitid
    // asked WNOWAIT, which only PEEKS: the entry stays queued so a later
    // real wait can reap it (same semantics as the sys_waitid fast path).
    let peek = options & WNOWAIT != 0;
    let entry = reap_pending_exit(&parents, want_pid, want_pgid, options, peek);
    if let Some(entry) = entry {
        let child_pid = entry.child_pid;
        let status = entry.status;
        // Hand the raw wstatus back to the caller (the poll routine),
        // which writes either the wait4 wstatus `int` or the waitid
        // `siginfo_t` into user space depending on which syscall parked.
        if !out_status.is_null() {
            // SAFETY: `out_status` is a kernel-side slot owned by the poll
            // routine's stack frame for the duration of this call.
            unsafe {
                *out_status = WaitStatus::exited(status);
            }
        }
        if peek {
            // WNOWAIT: reported without consuming — no accounting, no
            // task/pid release; those belong to the eventual real reap.
            return child_pid as i64;
        }
        // Charge the reaped child's CPU time to the parent (RUSAGE_CHILDREN
        // / tms.cutime/cstime). Same fold as the synchronous reap path in
        // sys_wait4; this covers the blocking wait4 + waitid path.
        let _ = account_reaped_child(parent_id, child_pid);
        // Cleanup is deferred to `finish_wait_child`: it must first translate
        // this outer PID through the waiter's still-live namespace binding.
        return child_pid as i64;
    }
    // `do_wait`'s `notask_error`: the last child may be gone without a wait,
    // if this process ignores SIGCHLD, or another thread waited for it.
    if no_child_left(&parents, want_pid, want_pgid, options) {
        -ECHILD
    } else {
        0
    }
}

/// Write the result of a completed child reap into user space and
/// return the value the syscall should place in the result register.
/// For `wait4` this writes the wstatus `int` to `status_ptr` and
/// returns the reaped pid; for `waitid` it writes a `siginfo_t` and
/// returns 0. Called from the poll routine (which owns the saved
/// register frame) for the blocking path.
pub(crate) fn finish_wait_child(
    status_ptr: u64,
    is_waitid: bool,
    options: u32,
    reaped: i64,
    found: WaitStatus,
) -> u64 {
    let status = found.wstatus;
    // Blocking wait4's rusage out-param: this runs AS THE PARENT on both
    // reap routes (the UserTaskFuture poll and own_stack_wait_child), so
    // the staged pointer + the child's exit-time snapshot meet here.
    // Both are consumed unconditionally so nothing goes stale.
    let parent = current_task_id();
    let rusage_ptr = take_wait_rusage_ptr(parent);
    // `reaped` is the outer ProcessId — keep it for the ProcessId-keyed rusage
    // snapshot, but report the child in the PARENT's namespace view to
    // userspace (si_pid / wait4 rax).
    let child_pid = reaped as u64;
    let is_terminal = status != CONTINUED_WSTATUS && status & 0xff != 0x7f;
    let peek = options & WNOWAIT != 0;
    // The child is still registered: its release is deferred to the caller.
    // Most waitpid calls pass no rusage pointer.
    let rusage = match rusage_ptr {
        0 => Rusage::default(),
        _ => rusage_both_of_pid(child_pid),
    };
    let reaped_visible = report_pid_to(parent, reaped as u64) as i64;
    let result = if is_waitid {
        // Linux waitid copies rusage before siginfo.
        if rusage_ptr != 0 && write_rusage(rusage_ptr, &rusage).is_err() {
            errno_ret(EFAULT).value
        } else if status_ptr != 0 {
            let si = encode_waitid_siginfo(parent, child_pid, found);
            // SAFETY: `status_ptr` is the user `siginfo_t*` (non-zero);
            // copy_to_user range-validates the 128-byte write.
            if unsafe { copy_to_user(status_ptr, &si) }.is_err() {
                errno_ret(EFAULT).value
            } else {
                0
            }
        } else {
            0
        }
    } else {
        // Linux wait4 copies wstatus before rusage.
        let status_fault = if status_ptr != 0 {
            // SAFETY: `status_ptr` is the user wstatus `int*` (non-zero);
            // copy_to_user range-validates the 4-byte write.
            unsafe { copy_to_user(status_ptr, &status.to_ne_bytes()) }.is_err()
        } else {
            false
        };
        let rusage_fault =
            !status_fault && rusage_ptr != 0 && write_rusage(rusage_ptr, &rusage).is_err();
        if status_fault || rusage_fault {
            errno_ret(EFAULT).value
        } else {
            reaped_visible as u64
        }
    };
    if is_terminal && !peek && !take_handed_back(child_pid) {
        // The exit was consumed before the user copies. Always finish the reap,
        // including on EFAULT, but only after namespace-visible PID reporting.
        release_reaped_task(child_pid);
        crate::release_pid(crate::ProcessId(child_pid));
        parent_of_remove(child_pid);
    }
    result
}

/// Per-task-own-stack blocking wait4/waitid: reap-or-park loop that returns the
/// reaped result via `set_return` (NOT a re-execute — wait can't pre-bake its
/// result). Reads its args from the UserTaskCtx (stored by the caller before the
/// park), registers the slot-waker so `on_child_exit` re-polls us, and
/// `kernel_switch`es out via `yield_current_stackful` until a child is reapable.
/// The own-stack analog of `UserTaskFuture::poll`'s wait_child arm.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn own_stack_wait_child(ctx: &mut dyn TrapContext) {
    let parent = current_task_id();
    let uctx = match crate::user_task::current_user_task() {
        Some(u) => u,
        None => {
            // No task context means this is a kernel-test/non-executor call,
            // not a completed wait. Returning success leaves userspace with a
            // zeroed siginfo_t, which systemd interprets as an unknown child
            // state. Linux reports ECHILD when no eligible child exists.
            ctx.set_return(errno_ret(ECHILD)); // ECHILD
            return;
        }
    };
    // SAFETY: in-flight task's poller-pinned UserTaskCtx; single-CPU access.
    let uc = unsafe { &*uctx };
    let want_pid = uc
        .wait_child_want_pid
        .load(core::sync::atomic::Ordering::Acquire);
    let options = uc
        .wait_child_options
        .load(core::sync::atomic::Ordering::Acquire);
    let status_ptr = uc
        .wait_child_status_ptr
        .load(core::sync::atomic::Ordering::Acquire);
    let is_waitid = uc
        .wait_child_is_waitid
        .load(core::sync::atomic::Ordering::Acquire);
    let abandon = |ctx: &mut dyn TrapContext| {
        let _ = take_wait_rusage_ptr(parent);
        uc.wait_child_pending
            .store(false, core::sync::atomic::Ordering::Release);
        let infop = if is_waitid { status_ptr } else { 0 };
        handler_sys_waitid::waitid_set_error(ctx, infop, ECHILD);
    };
    loop {
        // wait4 sleeps TASK_FREEZABLE: a freeze point before each check.
        crate::user_task::refrigerator(uctx);
        let mut status = WaitStatus::default();
        let reaped =
            crate::user_task::call_wait_child_check(parent, want_pid, options, &mut status);
        if reaped > 0 {
            let rax = finish_wait_child(status_ptr, is_waitid, options, reaped, status);
            uc.wait_child_pending
                .store(false, core::sync::atomic::Ordering::Release);
            ctx.set_return(SyscallReturn::ok(rax));
            return;
        }
        if reaped < 0 {
            return abandon(ctx);
        }
        let waker = match narf_scheduler::stackful::current_stackful_waker() {
            Some(w) => w,
            None => {
                // No executor (kernel-test harness) — degrade to one proceed,
                // and CLEAR the routing flag: the uctx lives on the refcounted
                // registry entry, which in the harness OUTLIVES this syscall
                // (setup() reuses the existing task 99 entry), so a flag left
                // set here misroutes the task's NEXT blocking syscall — e.g.
                // `own_stack_block` sent a later `pause(2)` down this wait4
                // path, where this arm overwrote pause's baked -EINTR with 0.
                // Every real-executor exit from this loop already clears it.
                // Drop the staged rusage pointer too (same staleness class).
                let _ = take_wait_rusage_ptr(parent);
                uc.wait_child_pending
                    .store(false, core::sync::atomic::Ordering::Release);
                ctx.set_return(errno_ret(ECHILD)); // ECHILD
                return;
            }
        };
        crate::user_task::register_wait_child_waker(parent, waker.clone());
        // wait4 is signal-interruptible (Linux). Register a SIGNAL waker too so
        // an asynchronously-raised signal — e.g. the parent's own ITIMER_REAL
        // SIGALRM that stops its CPU-bound workers, fired from the timer tick
        // (`timer_tick_raise_due_signals`) while we block here — wakes this
        // loop even though no child has exited. Without it the owner of a
        // setitimer(ITIMER_REAL) blocked in wait4 never takes its SIGALRM: the
        // kernel cause of the SMP chroot_run / stress-ng hang.
        crate::handlers::register_signal_waker(parent, waker);
        // Re-check after registering (a child may have exited in the window).
        let mut status2 = WaitStatus::default();
        let reaped2 =
            crate::user_task::call_wait_child_check(parent, want_pid, options, &mut status2);
        if reaped2 > 0 {
            crate::user_task::drop_wait_child_waker(parent);
            let rax = finish_wait_child(status_ptr, is_waitid, options, reaped2, status2);
            uc.wait_child_pending
                .store(false, core::sync::atomic::Ordering::Release);
            ctx.set_return(SyscallReturn::ok(rax));
            return;
        }
        if reaped2 < 0 {
            crate::user_task::drop_wait_child_waker(parent);
            return abandon(ctx);
        }
        // A deliverable signal is pending — abandon the wait with EINTR. The
        // syscall-return path (the caller returns straight after this) runs
        // the signal-delivery hook, so the handler executes and the syscall
        // returns -EINTR; musl's waitpid loop then re-issues the wait.
        if has_interrupting_signal(parent) {
            crate::user_task::drop_wait_child_waker(parent);
            // Abandoning the wait — drop the staged rusage pointer so a
            // later wait4/pause can't consume a stale one.
            let _ = take_wait_rusage_ptr(parent);
            uc.wait_child_pending
                .store(false, core::sync::atomic::Ordering::Release);
            // Deliver the pending signal NOW. The own-stack syscall return
            // (`dispatch_syscall` + its sysret asm) runs NO delivery hook, so
            // unlike the trap-return paths we must set up the handler frame
            // here: `maybe_deliver_signal_before_yield` bakes -EINTR into the
            // saved state and invokes the signal-delivery hook, so the handler
            // runs on this sysret and the syscall returns -EINTR (musl's
            // waitpid loop then re-issues the wait). If no hook is installed
            // (test contexts) fall back to a bare -EINTR.
            if !maybe_deliver_signal_before_yield(ctx, SYSCALL_NUM_NONE) {
                ctx.set_return(errno_ret(EINTR)); // -EINTR
            }
            return;
        }
        // SAFETY: CPL0 on our own kernel stack, a stackful task is current.
        unsafe {
            // Mark the park so the kernel-time bracket skips this
            // syscall's fold (see UserTaskCtx::parked_in_syscall).
            (*uctx).park_site.store(
                core::panic::Location::caller() as *const _ as usize,
                core::sync::atomic::Ordering::Relaxed,
            );
            (*uctx)
                .parked_in_syscall
                .store(true, core::sync::atomic::Ordering::Release);
            narf_scheduler::stackful::yield_current_stackful();
            // Running again: parked on nothing until the next park.
            (*uctx)
                .parked_in_syscall
                .store(false, core::sync::atomic::Ordering::Release);
            (*uctx)
                .park_site
                .store(0, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Per-task-own-stack dispatch for a blocking-syscall park site (the own-stack
/// replacement for the `yield_hook()` longjmp). Routes wait4/waitid to the
/// reap-or-park loop and every other park (sleep/nanosleep/pause/console/futex/
/// net-I/O/job-stop) to `own_stack_park`, which registers the slot-waker and
/// `kernel_switch`es out. Returns when the condition clears; the caller then
/// `return`s and the sysret tail either re-executes the syscall (rewound RIP)
/// or returns the baked/reaped result.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn own_stack_block(ctx: &mut dyn TrapContext) {
    own_stack_block_routed(ctx, true, || false);
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn own_stack_block_futex(ctx: &mut dyn TrapContext, wait: &FutexQ) {
    own_stack_block_routed(ctx, true, || wait.has_woken());
}

/// [`own_stack_block`] that also ends once `completed` is true, which whoever
/// makes it so follows with a wake.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn own_stack_block_until(ctx: &mut dyn TrapContext, completed: impl Fn() -> bool) {
    own_stack_block_routed(ctx, true, completed);
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn own_stack_block_routed(
    ctx: &mut dyn TrapContext,
    allow_wait: bool,
    completed: impl Fn() -> bool,
) {
    let is_wait = allow_wait
        && crate::user_task::current_user_task().is_some_and(|uctx| {
            // SAFETY: in-flight task's poller-pinned UserTaskCtx; single-CPU access.
            unsafe {
                // Every blocking park funnels through here — mark the syscall
                // restart-pending so the exit trap can distinguish a rewound
                // will-re-execute frame from a completed one when it delivers a
                // signal (see `syscall_parked_restarting`).
                (*uctx)
                    .syscall_parked_restarting
                    .store(true, core::sync::atomic::Ordering::Release);
                // A fresh park is `-ERESTARTSYS` until its handler says
                // otherwise (after this returns), so no kind outlives one park.
                (*uctx).syscall_restart_kind.store(
                    crate::user_task::SYSCALL_RESTART_SYS,
                    core::sync::atomic::Ordering::Release,
                );
                (*uctx)
                    .wait_child_pending
                    .load(core::sync::atomic::Ordering::Acquire)
            }
        });
    if is_wait {
        own_stack_wait_child(ctx);
    } else {
        crate::user_task::own_stack_park_until(completed);
    }
}

/// Have the park that is about to start end at `deadline`, if there is one.
pub(crate) fn park_until(uc: &crate::user_task::UserTaskCtx, deadline: Option<SleepTarget>) {
    match deadline {
        Some(target) => target.park(uc),
        None => uc.sleep_deadline_ns.store(u64::MAX, Ordering::Release),
    }
}

/// How [`wait_event_interruptible`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitEnd {
    Done,
    /// The deadline passed first.
    TimedOut,
    /// `signal_pending(current)`, for the caller to answer with one of the
    /// restart errnos ([`restart_interrupted_syscall`]).
    Interrupted,
    /// No user task on a stack of its own to sleep with: the test harness.
    NoStack,
}

/// `wait_event_interruptible_timeout`: sleep in the middle of a system call
/// until `done`, until `deadline`, or until a signal. `arm` stores the waker
/// where whoever makes `done` true will fire it; it runs before the last check
/// of `done`, so no wake is lost and no timer has to make up for one.
pub(crate) fn wait_event_interruptible(
    ctx: &mut dyn TrapContext,
    deadline: Option<SleepTarget>,
    done: impl Fn() -> bool,
    arm: impl Fn(&core::task::Waker),
) -> WaitEnd {
    let task = current_task_id();
    loop {
        if done() {
            return WaitEnd::Done;
        }
        if deadline.is_some_and(SleepTarget::passed) {
            return WaitEnd::TimedOut;
        }
        // The raw pending set, as in [`futex_block`].
        if is_signal_pending(task) {
            return WaitEnd::Interrupted;
        }
        let uctx = crate::user_task::current_user_task();
        let waker = narf_scheduler::stackful::current_stackful_waker();
        let (Some(uctx), Some(waker)) = (uctx, waker) else {
            return WaitEnd::NoStack;
        };
        arm(&waker);
        // SAFETY: the in-flight task's poller-pinned context, live for this
        // trap; the saved state is written by its own task only.
        unsafe {
            let uc = &*uctx;
            // Nothing that an earlier park waited for may end this one.
            uc.futex_uaddr.store(0, Ordering::Release);
            uc.futex_namespace.store(0, Ordering::Release);
            park_until(uc, deadline);
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            own_stack_block_routed(ctx, false, &done);
            uc.sleep_deadline_ns.store(0, Ordering::Release);
        }
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn own_stack_block(_ctx: &mut dyn TrapContext) {
    unreachable!("own-stack is not supported on this architecture");
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn own_stack_block_until(_ctx: &mut dyn TrapContext, _completed: impl Fn() -> bool) {
    unreachable!("own-stack is not supported on this architecture");
}

/// Park the current task on net-I/O readiness (with the legacy 1 ms
/// timer-wheel backstop) and RIP-rewind so the in-flight syscall RE-EXECUTES
/// with its original arguments on resume.
///
/// Returns `true` when the task parked — the caller must `return` WITHOUT
/// setting a return value (the syscall has not completed; it will re-run).
/// Returns `false` when there is no executor (kernel-test context) and the
/// caller must fall back to a synchronous result.
pub(crate) fn park_reexecute_on_io(ctx: &mut dyn TrapContext) -> bool {
    let deadline = narf_scheduler::narf_time::monotonic_ns().saturating_add(1_000_000);
    park_reexecute_on_io_until(ctx, deadline, false)
}

/// [`park_reexecute_on_io`] with an explicit wake deadline: the
/// park still ends early on a readiness notify (peer_wait shape,
/// #4094), the deadline is only the backstop / SO_SNDTIMEO bound.
pub(crate) fn park_reexecute_on_io_deadline(ctx: &mut dyn TrapContext, deadline: u64) -> bool {
    park_reexecute_on_io_until(ctx, deadline, false)
}

/// Whether this syscall can park its task and re-execute (the precondition
/// [`park_reexecute_on_io_until`] checks): false in kernel-test and nested
/// contexts, which have to wait in place instead.
pub(crate) fn can_park_reexecute() -> bool {
    crate::user_task::current_user_task().is_some()
        && crate::epoll::can_park_with_task_context(
            narf_scheduler::stackful::user_own_stack_enabled(),
            crate::user_task::yield_hook().is_some(),
        )
}

/// Common net-I/O park setup. A durable per-fd [`Readiness`] arm passes
/// `u64::MAX` with `durable_io_wait`: its arm-vs-set lock closes the lost-wake
/// window, so a periodic retry would only create timer interrupts and spurious
/// syscall re-execution. Providers without such a cell retain
/// [`park_reexecute_on_io`]'s bounded backstop.
fn park_reexecute_on_io_until(
    ctx: &mut dyn TrapContext,
    deadline: u64,
    durable_io_wait: bool,
) -> bool {
    use core::sync::atomic::Ordering;
    let Some(uctx) = crate::user_task::current_user_task() else {
        return false;
    };
    let own_stack = narf_scheduler::stackful::user_own_stack_enabled();
    let hook = crate::user_task::yield_hook();
    if !crate::epoll::can_park_with_task_context(own_stack, hook.is_some()) {
        return false;
    }
    // Rewind past the architecture's syscall instruction so re-entry
    // re-runs this syscall with its original args (`syscall`/`int 0x80`
    // are 2 bytes; AArch64 `svc` is one fixed-width 4-byte instruction).
    #[cfg(target_arch = "x86_64")]
    const SYSCALL_INSN_LEN: u64 = 2;
    #[cfg(target_arch = "aarch64")]
    const SYSCALL_INSN_LEN: u64 = 4;
    let resume_rip = ctx.rip().wrapping_sub(SYSCALL_INSN_LEN);
    ctx.set_rip(resume_rip);
    // SAFETY: `uctx` is the live per-task UserTaskCtx from
    // current_user_task(); we hold the only reference while setting the
    // deadline + saving the RIP-rewound CPU state before handing the task to
    // the active executor model.
    unsafe {
        let uc = &*uctx;
        uc.sleep_deadline_ns.store(deadline, Ordering::Release);
        // Clear a stale futex_uaddr so this park can't mis-route into
        // the futex branch; snapshot the readiness generation for the
        // check→park lost-wake guard.
        uc.futex_uaddr.store(0, Ordering::Release);
        uc.net_io_wait.store(true, Ordering::Release);
        // Not an epoll park: a stale `epoll_wait_fd` from an interrupted
        // epoll_wait would route this park's recheck to that epoll instance.
        uc.epoll_wait_fd.store(0, Ordering::Release);
        uc.durable_io_wait.store(durable_io_wait, Ordering::Release);
        uc.epoll_park_gen
            .store(narf_net::readiness::generation(), Ordering::Release);
        ctx.save_user_state(uc.state.get() as *mut u8);
        *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
        if own_stack {
            own_stack_block(ctx);
            // `own_stack_block` returns only after the park has ended. It
            // normally clears the marker itself; cover the arm-raced-ready
            // path too so a later generic I/O wait cannot inherit it.
            uc.durable_io_wait.store(false, Ordering::Release);
            return true;
        }
        if let Some(hook) = hook {
            hook(uctx);
        }
    }
    false // The precondition above guarantees the legacy hook is present.
}

/// Sleep until `owner`'s readiness cell shows `interest` or `deadline`
/// passes, queued with the task's own wait entry.
///
/// Linux `wait_event_interruptible_exclusive`, and `DEFINE_WAIT` with
/// `prepare_to_wait_exclusive` (kernel/sched/wait.c): the entry belongs to the
/// task (`UserTaskCtx::io_wait_node`), is queued exclusive, and the wake that
/// selects it takes it off the cell (`autoremove_wake_function`). Queueing
/// allocates nothing and clones no waker, and later events do not wake a task
/// that is already runnable.
///
/// The return value is that of [`park_reexecute_on_fd_until`]. `None` when
/// there is no entry to wait with (the test harness, a task without its own
/// stack, an object `owner` does not cover); the caller then waits with a
/// keyed registration.
pub(crate) fn park_on_wait_entry(
    ctx: &mut dyn TrapContext,
    owner: impl FnOnce() -> Option<alloc::sync::Arc<dyn narf_lib::readiness::ReadinessOwner>>,
    interest: u32,
    deadline: u64,
) -> Option<bool> {
    if ctx.rip() == 0 {
        return None;
    }
    let uctx = crate::user_task::current_user_task()?;
    let waker = narf_scheduler::stackful::current_stackful_waker()?;
    let owner = owner()?;
    // SAFETY: the running task's own context, pinned for its life.
    let node = unsafe { (*uctx).io_wait_node.as_ref() };
    Some(
        match node.prepare(owner, current_task_id(), interest, true, waker) {
            Poll::Ready(_) => {
                #[cfg(target_arch = "x86_64")]
                const SYSCALL_INSN_LEN: u64 = 2;
                #[cfg(target_arch = "aarch64")]
                const SYSCALL_INSN_LEN: u64 = 4;
                ctx.set_rip(ctx.rip().wrapping_sub(SYSCALL_INSN_LEN));
                true
            }
            Poll::Pending => {
                let parked = park_reexecute_on_io_until(ctx, deadline, true);
                node.finish();
                parked
            }
        },
    )
}

/// Park a blocking syscall on one descriptor's durable readiness cell, then
/// re-execute the syscall from its original user arguments.  The readiness arm
/// happens before the task becomes unrunnable, so a peer that frees space in
/// that window cannot lose the wake.  Descriptors that have not migrated to a
/// durable cell retain the existing generation-guarded I/O park.
pub(crate) fn park_reexecute_on_fd(
    ctx: &mut dyn TrapContext,
    ops: &dyn narf_filesystem::FileOps,
    interest: u32,
) -> bool {
    park_reexecute_on_fd_until(ctx, ops, interest, u64::MAX)
}

/// [`park_reexecute_on_fd`] with a wake deadline (absolute monotonic ns):
/// the task resumes — and re-executes the syscall — on readiness OR when
/// `deadline` passes, whichever is first. `u64::MAX` waits for readiness
/// only.
pub(crate) fn park_reexecute_on_fd_until(
    ctx: &mut dyn TrapContext,
    ops: &dyn narf_filesystem::FileOps,
    interest: u32,
    deadline: u64,
) -> bool {
    // CaptureCtx deliberately reports RIP 0 for a nested sendmsg used by
    // sendmmsg.  The outer handler must decide whether re-execution is safe
    // after accounting for any messages it already transmitted.
    if ctx.rip() == 0 {
        return false;
    }
    let task = current_task_id();
    let Some(waker) = narf_scheduler::stackful::current_stackful_waker() else {
        // Legacy longjmp execution has no stackful waker, but it does have the
        // generation-guarded park path. Preserve blocking semantics there;
        // returning false would make a blocking stream send spuriously surface
        // EAGAIN whenever own-stack mode is disabled.
        return park_reexecute_on_io(ctx);
    };
    match ops.arm_readiness_exclusive(task, interest, &waker) {
        Some(Poll::Ready(_)) => {
            ops.disarm_readiness(task);
            #[cfg(target_arch = "x86_64")]
            const SYSCALL_INSN_LEN: u64 = 2;
            #[cfg(target_arch = "aarch64")]
            const SYSCALL_INSN_LEN: u64 = 4;
            ctx.set_rip(ctx.rip().wrapping_sub(SYSCALL_INSN_LEN));
            true
        }
        Some(Poll::Pending) => {
            // The provider checked the level and installed this task's waker
            // under the same per-fd lock used by `Readiness::set`.
            // There is no lost-wake window to poll with a 1 ms timer.
            let parked = park_reexecute_on_io_until(ctx, deadline, true);
            ops.disarm_readiness(task);
            parked
        }
        None => park_reexecute_on_io(ctx),
    }
}

/// Continue a syscall in place after [`park_reexecute_on_fd_until`] returned
/// `true`.  That return means the park has already ended on this task's own
/// stack (or the descriptor was ready at arm time), with RIP still rewound
/// onto the syscall instruction.  Undo the rewind and drop the
/// restart-pending marker so the handler can keep its local progress and
/// finish with a real return value.  The exit trap then sees a completed
/// frame: a signal that arrived during the park is delivered over that
/// result instead of turning the frame into `-EINTR` or a restart (Linux
/// `unix_stream_sendmsg` / `tcp_sendmsg_locked` return the bytes already
/// queued when `sock_intr_errno` ends their wait).  The legacy longjmp park
/// never returns here; its callers keep re-execution state instead.
pub(crate) fn resume_parked_syscall_in_place(ctx: &mut dyn TrapContext) {
    #[cfg(target_arch = "x86_64")]
    const SYSCALL_INSN_LEN: u64 = 2;
    #[cfg(target_arch = "aarch64")]
    const SYSCALL_INSN_LEN: u64 = 4;
    ctx.set_rip(ctx.rip().wrapping_add(SYSCALL_INSN_LEN));
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: the in-flight task's poller-pinned ctx; atomic store only.
        unsafe {
            (*uctx)
                .syscall_parked_restarting
                .store(false, core::sync::atomic::Ordering::Release);
        }
    }
}

/// Encode a `siginfo_t` (128 bytes, x86_64/aarch64 layout) describing a
/// child state change for `waitid(2)` by `parent`. Fills si_signo = SIGCHLD,
/// si_code (CLD_EXITED / CLD_KILLED / CLD_DUMPED / CLD_STOPPED / CLD_TRAPPED /
/// CLD_CONTINUED), si_pid, si_uid, and si_status decoded from the POSIX
/// wstatus: for a stop the whole code (`wait_task_stopped`), so that a tracer
/// sees the event of a trap. The child is not released yet.
pub(crate) fn encode_waitid_siginfo(parent: u64, child_pid: u64, found: WaitStatus) -> [u8; 128] {
    const SIGCHLD: i32 = 17;
    const CLD_EXITED: i32 = 1;
    const CLD_KILLED: i32 = 2;
    const CLD_DUMPED: i32 = 3;
    let wstatus = found.wstatus;
    let mut si = [0u8; 128];
    let (code, code_status) = if wstatus == CONTINUED_WSTATUS {
        // WIFCONTINUED: 0xffff. si_status = SIGCONT.
        (CLD_CONTINUED, 18)
    } else if wstatus & 0xff == 0x7f {
        // WIFSTOPPED: low byte 0x7f, the code from bit 8.
        let code = if found.trapped {
            CLD_TRAPPED
        } else {
            CLD_STOPPED
        };
        (code, (wstatus >> 8) & 0xffff)
    } else if wstatus & 0x7f == 0 {
        // WIFEXITED: low 7 bits zero; exit code in bits 8..16.
        (CLD_EXITED, (wstatus >> 8) & 0xff)
    } else {
        // WIFSIGNALED: low 7 bits = signum, bit 7 = core-dumped.
        let signum = wstatus & 0x7f;
        let code = if wstatus & 0x80 != 0 {
            CLD_DUMPED
        } else {
            CLD_KILLED
        };
        (code, signum)
    };
    // si_signo @0, si_errno @4 (0), si_code @8, then the union: si_pid
    // @16, si_uid @20, si_status @24 on the LP64 siginfo layout.
    si[0..4].copy_from_slice(&SIGCHLD.to_ne_bytes());
    si[8..12].copy_from_slice(&code.to_ne_bytes());
    si[16..20].copy_from_slice(&(report_pid_to(parent, child_pid) as i32).to_ne_bytes());
    let uid = uid_to_user(parent, read_uidgid(task_of_child(child_pid)).uid);
    si[20..24].copy_from_slice(&uid.to_ne_bytes());
    si[24..28].copy_from_slice(&code_status.to_ne_bytes());
    si
}

/// Test hook: directly register a parent-of relationship without going
/// through `sys_fork`.  Used by smokes that verify wait4 routing against
/// synthetic task IDs that never ran through the scheduler.
#[doc(hidden)]
pub fn __test_inject_parent_of(child: u64, parent: u64) {
    // Initialise the tables if they haven't been yet (test may call
    // this before wait_init — initialise on demand).
    {
        let mut g = PARENT_OF.lock();
        if g.is_none() {
            *g = Some(BTreeMap::new());
        }
    }
    parent_of_set(child, parent);
    {
        let mut g = PENDING_EXITS[pending_exit_shard(parent)].map.lock();
        if g.is_none() {
            *g = Some(BTreeMap::new());
        }
    }
}

/// Test hook: stage an exited-child entry in `parent`'s pending-exits
/// queue without running a real task exit — what `on_child_exit` does
/// when a child terminates. Lets waitid/wait4 smokes exercise the reap
/// (and WNOWAIT peek) paths against a synthetic zombie.
#[doc(hidden)]
pub fn __test_stage_pending_exit(parent: u64, child: u64, status: i32) {
    let exit_signal = child_link_get(child).map_or(SIGCHLD, |link| link.exit_signal);
    __test_stage_pending_exit_with_signal(parent, child, status, exit_signal);
}

#[doc(hidden)]
pub fn __test_stage_pending_exit_with_signal(
    parent: u64,
    child: u64,
    status: i32,
    exit_signal: u8,
) {
    let mut g = PENDING_EXITS[pending_exit_shard(parent)].map.lock();
    if g.is_none() {
        *g = Some(BTreeMap::new());
    }
    if let Some(m) = g.as_mut() {
        m.entry(parent)
            .or_insert_with(alloc::vec::Vec::new)
            .push(PendingExit {
                child_pid: child,
                status,
                exit_signal,
                ptraced: false,
            });
    }
}

/// Drop every staged pending-exit for `parent`. Teardown counterpart to
/// `__test_stage_pending_exit` for tests whose asserted path (e.g. an ECHILD
/// early-return) intentionally does NOT reap the entry it staged.
pub fn __test_clear_pending_exits(parent: u64) {
    let mut g = PENDING_EXITS[pending_exit_shard(parent)].map.lock();
    if let Some(m) = g.as_mut() {
        m.remove(&parent);
    }
}

/// Stage the current waitable stopped/continued state for a synthetic child.
/// This uses the production publication path so ABI tests cover Linux-style
/// replacement rather than manipulating the backing map directly.
#[doc(hidden)]
pub fn __test_stage_stopcont(parent: u64, child: u64, wstatus: i32, is_continued: bool) {
    parent_of_set(child, parent);
    let Some((parent, ptraced, exit_signal)) = get_wait_recipient(child) else {
        return;
    };
    let event = StopContEvent {
        child_pid: child,
        exit_signal,
        ptraced,
        wstatus,
        is_continued,
    };
    let (why, si_status) = if is_continued {
        (CLD_CONTINUED, 18)
    } else if ptraced {
        (CLD_TRAPPED, ((wstatus >> 8) & 0x7f) as u32)
    } else {
        (CLD_STOPPED, ((wstatus >> 8) & 0x7f) as u32)
    };
    publish_cldstop(parent, event, why, si_status, task_of_child(child));
}

/// Number of children with an unconsumed job-control state for `parent`.
#[doc(hidden)]
pub fn __test_stopcont_state_count(parent: u64) -> usize {
    PENDING_STOPCONT[job_control_shard(parent)]
        .map
        .lock()
        .as_ref()
        .and_then(|map| map.get(&parent))
        .map_or(0, |states| {
            states.values().filter(|slot| slot.event.is_some()).count()
        })
}

/// Exercise the production stopped-state transition without entering the
/// scheduler park path. Returns true only for the first insertion.
#[doc(hidden)]
pub fn __test_mark_task_stopped(task: u64, signum: u32) -> bool {
    if crate::task::task_get(task).is_none() {
        let pid = task_to_pid_raw(task).unwrap_or(task);
        let _ = crate::task::Task::new_registered(task, pid);
    }
    let newly = crate::jobctl::flags(task) & crate::jobctl::STOPPED == 0;
    crate::jobctl::__test_update(task, 0, crate::jobctl::STOPPED);
    crate::jobctl::__test_set_group(
        task,
        crate::jobctl::GroupStop {
            stopped: true,
            code: signum,
            ..Default::default()
        },
    );
    newly
}

/// Apply the production SIGCONT state transition. Returns true only when the
/// task was actually stopped and a continued report was published.
#[doc(hidden)]
pub fn __test_continue_stopped_task(task: u64) -> bool {
    let continued = signal_stopcont_interaction(task, 18);
    notify_continued(task);
    continued
}

/// Pure topology half of the resumed-child handoff policy.
#[doc(hidden)]
pub fn __test_prefer_resumed_child_handoff(online_cpu_bits: u64) -> bool {
    prefer_resumed_child_handoff(&narf_lib::cpumask::CpuMask::from_u64(online_cpu_bits))
}

fn adjust_parent_child_count(old: Option<ChildLink>, new: Option<ChildLink>) {
    if old == new {
        return;
    }

    // Reclassifying a child without reparenting changes only the SIGCHLD
    // subset and can be committed under one shard lock.
    if let (Some(old), Some(new)) = (old, new) {
        if old.parent == new.parent {
            if old.exit_signal != new.exit_signal {
                let mut shard = PARENT_CHILD_COUNTS[parent_child_count_shard(old.parent)]
                    .counts
                    .lock();
                if let Some(counts) = shard.get_or_insert_with(BTreeMap::new).get_mut(&old.parent) {
                    if old.exit_signal == SIGCHLD {
                        counts.sigchld = counts.sigchld.saturating_sub(1);
                    }
                    if new.exit_signal == SIGCHLD {
                        counts.sigchld = counts.sigchld.saturating_add(1);
                    }
                }
            }
            return;
        }
    }

    if let Some(old) = old {
        let mut shard = PARENT_CHILD_COUNTS[parent_child_count_shard(old.parent)]
            .counts
            .lock();
        let m = shard.get_or_insert_with(BTreeMap::new);
        let remove = if let Some(counts) = m.get_mut(&old.parent) {
            if counts.total <= 1 {
                true
            } else {
                counts.total -= 1;
                if old.exit_signal == SIGCHLD {
                    counts.sigchld = counts.sigchld.saturating_sub(1);
                }
                false
            }
        } else {
            false
        };
        if remove {
            m.remove(&old.parent);
        }
    }
    if let Some(new) = new {
        let mut shard = PARENT_CHILD_COUNTS[parent_child_count_shard(new.parent)]
            .counts
            .lock();
        let m = shard.get_or_insert_with(BTreeMap::new);
        let counts = m.entry(new.parent).or_default();
        counts.total = counts.total.saturating_add(1);
        if new.exit_signal == SIGCHLD {
            counts.sigchld = counts.sigchld.saturating_add(1);
        }
    }
}

#[inline]
fn parent_child_count(parent: u64) -> u32 {
    PARENT_CHILD_COUNTS[parent_child_count_shard(parent)]
        .counts
        .lock()
        .as_ref()
        .and_then(|m| m.get(&parent).map(|counts| counts.total))
        .unwrap_or(0)
}

#[inline]
fn parent_child_counts(parent: u64) -> ParentChildCounts {
    PARENT_CHILD_COUNTS[parent_child_count_shard(parent)]
        .counts
        .lock()
        .as_ref()
        .and_then(|m| m.get(&parent).copied())
        .unwrap_or_default()
}
fn parent_of_set(child: u64, parent: u64) {
    parent_of_set_with_signal(child, parent, SIGCHLD);
}

/// Mirror a `PARENT_OF` row into the child's `Task::parent_pid` (the
/// `getppid` fast path — see `task::cache_parent_pid`). Runs AFTER the
/// row is published and the `PARENT_OF` lock is released: the lookup
/// takes the pid/task locks, which must never nest under `PARENT_OF`.
/// No-op when the child has no registered `Task` yet (a fork/clone
/// child is not spawned until after its row is published — its first
/// `getppid` fills the mirror from the row instead) or the parent has
/// no registered pid (test stubs fall back to the raw TaskId, exactly
/// as the `getppid` slow path does).
fn mirror_parent_of_row(child_visible_pid: u64, parent_task: u64) {
    let parent_outer = task_to_pid_raw(parent_task).unwrap_or(parent_task);
    if let Some(child_task) = pid_to_task_raw(child_visible_pid) {
        crate::task::cache_parent_pid(child_task, parent_outer);
    }
}

fn parent_of_set_with_signal(child: u64, parent: u64, exit_signal: u8) {
    {
        let mut links = PARENT_OF.lock();
        if let Some(m) = links.as_mut() {
            let new = ChildLink {
                parent,
                exit_signal,
            };
            let old = m.insert(child, new);
            adjust_parent_child_count(old, Some(new));
        }
    }
    mirror_parent_of_row(child, parent);
}

#[inline]
fn child_link_get(child: u64) -> Option<ChildLink> {
    PARENT_OF
        .lock()
        .as_ref()
        .and_then(|m| m.get(&child).copied())
}

pub(crate) fn parent_of_get(child: u64) -> Option<u64> {
    child_link_get(child).map(|link| link.parent)
}

/// `parent_of_get` for the timer trap, which can interrupt a CPU already
/// holding `PARENT_OF`. Returns `None` on contention rather than
/// deadlocking the machine under observation.
#[cfg(feature = "unix-latency-trace")]
pub(crate) fn parent_of_get_try(child: u64) -> Option<u64> {
    let g = PARENT_OF.try_lock()?;
    g.as_ref()
        .and_then(|m| m.get(&child).map(|link| link.parent))
}

#[doc(hidden)]
pub fn __test_parent_link(child: u64) -> Option<(u64, u8)> {
    child_link_get(child).map(|link| (link.parent, link.exit_signal))
}

#[doc(hidden)]
pub fn __test_parent_of_set_with_signal(child: u64, parent: u64, exit_signal: u8) {
    parent_of_set_with_signal(child, parent, exit_signal);
}

/// Drop the child→parent record once the child has been reaped (or is an
/// orphan being auto-released). Lets `has_living_child` correctly report
/// ECHILD after the last child is reaped — without this, stale entries make
/// `wait4` think children still exist and block forever.
/// `task->children`: the processes that `task` itself created and that were not
/// waited for yet, in the order of their pids.
pub(crate) fn children_of(task: u64) -> alloc::vec::Vec<u64> {
    let links = PARENT_OF.lock();
    links.as_ref().map_or_else(alloc::vec::Vec::new, |map| {
        map.iter()
            .filter(|(_, link)| link.parent == task)
            .map(|(&child, _)| child)
            .collect()
    })
}

fn parent_of_remove(child: u64) {
    let removed = {
        let mut links = PARENT_OF.lock();
        match links.as_mut().and_then(|m| m.remove(&child)) {
            Some(old) => {
                adjust_parent_child_count(Some(old), None);
                true
            }
            None => false,
        }
    };
    // Mirror the drop: a task with no parent row reads getppid() as 0.
    // Only when a row actually went away — a row that never existed
    // leaves an unfilled mirror alone so the first getppid still
    // consults `PARENT_OF`.
    if removed {
        if let Some(child_task) = pid_to_task_raw(child) {
            crate::task::cache_parent_pid(child_task, 0);
        }
    }
}

/// `release_task()` half of a reap: drop the task-registry reference for
/// the reaped child so the `Arc<Task>` (and its `UserTaskCtx`) can free
/// once the executor slot's ref is gone too. Called from every path that
/// fully reaps a child pid (sync wait4/waitid, the blocking reap check,
/// and the orphan auto-release). Resolves pid→tid through the fork-time
/// mapping — still intact at reap time because nothing removes it before
/// this point.
pub(crate) fn release_reaped_task(child_pid: u64) {
    if let Some(tid) = pid_to_task_raw(child_pid) {
        // Only release a task that actually ran its exit path. A
        // CLONE_THREAD sibling's exit stages a reap entry under the
        // SHARED tgid, and `pid_to_task_raw(tgid)` resolves to the
        // group LEADER — releasing the leader while it still runs
        // would strand every self-lookup it makes afterwards.
        if let Some(t) = crate::task::task_get(tid) {
            if t.state.load(Ordering::Acquire) == crate::task::TASK_ZOMBIE {
                // A zombie remains addressable by its PID in every namespace
                // until wait4/waitid reaps it. Releasing this binding in
                // on_child_exit made systemd's later waitid(P_PID, inner_pid)
                // unable to translate the inner PID to `child_pid`, so the
                // queued exit was never consumed. Drop the namespace slot at
                // the same reap boundary as PID_TO_TASK/TASK_TO_PID.
                #[cfg(feature = "container")]
                {
                    if let Some(ns) = crate::pid_ns::ns_of(tid) {
                        ns.release_outer(child_pid);
                    }
                    crate::pid_ns::clear_ns(tid);
                }
                crate::task::release_task(tid);
                // Reap-time pid↔tid unbinding. PIDs are recycled after the
                // cyclic allocator wraps, so a surviving PID_TO_TASK row would
                // point the pid's NEXT owner-lookup at this dead tid —
                // signals/waits misrouted to a corpse — and the stale
                // TASK_TO_PID row would translate this dead tid to a
                // pid someone else now owns. Removed only at reap:
                // the zombie window still needs both directions
                // (kill(pid) on a zombie, wstatus threading).
                {
                    let _mutation = PID_TASK_MUTATION.lock();
                    if let Some(m) = PID_TO_TASK[pid_task_shard(child_pid)].map.lock().as_mut() {
                        if m.get(&child_pid) == Some(&tid) {
                            m.remove(&child_pid);
                        }
                    }
                    if let Some(m) = TASK_TO_PID[pid_task_shard(tid)].map.lock().as_mut() {
                        m.remove(&tid);
                    }
                    tgid_member_remove(tid, child_pid);
                }
            }
        }
    }
}

// ── Exit-time per-task table sweep (release_task_tables) ────────────
//
// One master teardown for every tid-keyed table, run from the exit-
// observer fan-out. Before this existed, cleanup was bolted on
// table-by-table and ~40 tables were missed entirely — every exited
// task leaked its signal state, credentials, cwd, scheduling params,
// wakers, and timers forever (tids are monotonic, so nothing ever
// overwrote the stale rows), and pid-keyed leftovers were actively
// dangerous once the pid recycled.
//
// Tables deliberately NOT swept here:
//   - CLEAR_CHILD_TID       — `fire_clear_child_tid_on_exit` takes it
//                             (observer order must not matter),
//   - TASK_STOPPED          — on_child_exit already removes it,
//   - PENDING_TERMINATION   — drained by on_child_exit (wstatus),
//   - CPU time              — lives on the Task until reap (account_reaped_child),
//   - PID_TO_TASK/TASK_TO_PID — needed through the zombie window,
//                             removed at reap (release_reaped_task),
//   - fd table              — fd::detach (on_child_exit) owns it.
fn release_task_tables(tid: u64) {
    #[cfg(feature = "container")]
    crate::namespaces::release_task(tid);
    // JIT (W^X) grant. Revoking bumps the object's epoch, so any capability
    // copy that escaped this table fails its next `check_live` — the grant
    // cannot outlive the task that was given it.
    narf_memory::wx::revoke_jit(tid);
    // Signal state.
    pending_signal_bits_remove(tid);
    signal_bits_remove(&SIGNAL_READABLE_GEN, tid);
    signal_bits_remove(&SIGNAL_RAISE_GEN, tid);
    signal_bits_remove(&SIGNAL_MASK, tid);
    task_map_remove(&SIGACTION_TABLE, tid);
    if let Some(m) = SIG_ALTSTACK.lock().as_mut() {
        m.remove(&tid);
    }
    if let Some(m) = SIGQUEUE_INFO[sigqueue_bucket(tid)].values.lock().as_mut() {
        m.retain(|&(t, _), _| t != tid);
    }
    if let Some(m) = SIGRETURN_STACK.lock().as_mut() {
        m.remove(&tid);
    }
    let _ = take_suspend_saved_mask(tid);

    // Parked-waker registrations. All wakers are Arc<WakeCell>, so a
    // stale entry is "only" a leak + a spurious wake — but under task
    // churn (threads dying while parked) the growth is unbounded.
    drop_signal_waker(tid);
    drop_io_waiter(tid);
    crate::user_task::drop_wait_child_waker(tid);
    futex_drop_task_waiters(tid);
    for shard in TCB_OWNER.iter() {
        if let Some(m) = shard.lock().as_mut() {
            m.retain(|_, owner| *owner != tid);
        }
    }

    // Per-task knobs. The credential is the Task's and stays until reap.
    crate::cred::forget_unbound(tid);
    if let Some(set) = NPROC_EXCEEDED.lock().as_mut() {
        set.remove(&tid);
    }
    let living_group = leader_of_living_group(tid);
    match &living_group {
        Some(group) => group.rows_kept.store(true, Ordering::Release),
        None => release_process_tables(tid),
    }
    crate::seccomp::release_task(tid);
    crate::sud::release_task(tid);
    #[cfg(target_arch = "x86_64")]
    crate::ptrace::debugreg::release(tid);
    #[cfg(not(target_arch = "x86_64"))]
    crate::ptrace::hwdebug::release(tid);
    if let Some(m) = NICE_TABLE.lock().as_mut() {
        if m.remove(&tid).is_some() {
            NICE_CUSTOM_ROWS.fetch_sub(1, Ordering::Release);
        }
    }
    sched_state_release(tid, living_group.is_some());

    // Filesystem view.
    fs_release(tid);
    task_map_remove(&PERSONALITY_TABLE, tid);
    remove_mount_namespace(tid);

    // Memory policy. `MBIND_TABLE` is deliberately NOT retired here: range
    // policies are keyed by address space and die with it
    // (`drop_address_space_mbind_ranges`), because CLONE_VM siblings still
    // share them after this thread exits.
    if custom_mempolicy_possible() {
        if let Some(m) = MEMPOLICY_TABLE.lock().as_mut() {
            m.remove(&tid);
        }
        if let Some(m) = INTERLEAVE_INDEX_TABLE.lock().as_mut() {
            m.remove(&tid);
        }
        // Pacing is per task. The scan CURSOR is deliberately not retired here:
        // it belongs to the address space and outlives any one thread, exactly
        // as the `mbind` ranges beside it do.
        if let Some(m) = NUMA_BALANCE_TICKS.lock().as_mut() {
            m.remove(&tid);
        }
    }
    // I/O counters are owned by Task and retire with its final reference.
    narf_scheduler::clear_task_mems_allowed(tid);

    // Task-owned /proc snapshots; release shared bytes after the owner lock.
    crate::proc_identity::clear(tid);
    ioprio_release(tid);
    // A task that the executor dropped while it waited for a lock still has
    // its request queued. The locks belong to its descriptor table and its open
    // file descriptions.
    crate::fd::locks::forget_task(tid);

    // Terminal + locks + misc.
    if let Some(m) = TASK_TERMIOS.lock().as_mut() {
        m.remove(&tid);
    }
    #[cfg(feature = "native-ring")]
    let bootstrap = BOOTSTRAP_TABLE.lock().as_mut().and_then(|m| m.remove(&tid));
    #[cfg(feature = "native-ring")]
    if let Some(entry) = bootstrap {
        entry.session.close();
    }
    // The owner-died walk already ran in the task's own exit context
    // (`robust_list::exit`); this is for a task that ended without one.
    crate::robust_list::forget(tid);
    crate::futex_pi::forget_task(tid);

    // Linux kernel-AIO contexts: drop any io_setup'd contexts the task
    // never io_destroy'd, so a forgetful process doesn't leak them.
    aio::release_task_aio(tid);

    // Console signal routing: if the dying task was the recorded
    // foreground reader, ^C/^Z must stop resolving to its corpse.
    let _ = FOREGROUND_TASK.compare_exchange(
        tid,
        0,
        core::sync::atomic::Ordering::AcqRel,
        core::sync::atomic::Ordering::Relaxed,
    );
}

/// The group of `tid`, if `tid` is a leader that exits while other threads of
/// its process live on.
fn leader_of_living_group(tid: u64) -> Option<Arc<crate::group_exec::GroupExec>> {
    let pid = task_to_pid_raw(tid)?;
    // Counted until its observers have run, `tid` included.
    if thread_group_live_count(pid) < 2 || pid_to_task_raw(pid) != Some(tid) {
        return None;
    }
    crate::group_exec::of(tid)
}

/// The part of [`release_task_tables`] that belongs to the process: rows that
/// Linux keeps in `signal_struct` or the `mm`, or reads from the leader for as
/// long as the process lives, zombie or not. They are keyed by the leader, so
/// when it exits before its other threads they stay until the last of those is
/// gone (`process_tables_exit_observer`). Other threads hold copies that go
/// with them.
fn release_process_tables(tid: u64) {
    if let Some(m) = PGID_TABLE.lock().as_mut() {
        m.remove(&tid);
    }
    if let Some(m) = SID_TABLE.lock().as_mut() {
        m.remove(&tid);
    }
    if let Some(m) = CTTY_TABLE.lock().as_mut() {
        m.remove(&tid);
    }
    if let Some(m) = PRCTL_TABLE.lock().as_mut() {
        m.remove(&tid);
    }
    if let Some(m) = TASK_START_NS.lock().as_mut() {
        m.remove(&tid);
    }
}

/// `find_alive_thread`: the first thread of process `pid` but `dying` that is not
/// exiting yet (`PF_EXITING`, NARF's TASK_ZOMBIE flip at the top of the exit path).
/// An exiting one has run, or is about to run, its own reparenting; handing it
/// children would strand them under a thread that never looks again.
fn find_alive_thread(pid: u64, dying: u64) -> Option<u64> {
    let alive = |task: u64| {
        task != dying
            && crate::task::task_get(task)
                .is_some_and(|t| t.state.load(Ordering::Acquire) == crate::task::TASK_RUNNING)
    };
    pid_to_task_raw(pid)
        .filter(|&leader| alive(leader))
        .or_else(|| {
            thread_group_members(pid)
                .into_iter()
                .find(|&task| alive(task))
        })
}

/// `pid_ns->child_reaper`: a thread of the init process of `task`'s pid
/// namespace. None if init is exiting, or if there is none, as in tests.
fn child_reaper(task: u64) -> Option<u64> {
    #[cfg(feature = "container")]
    let init = match crate::pid_ns::ns_of(task) {
        Some(ns) => ns.inner_to_outer(INIT_PID)?,
        None => INIT_PID,
    };
    #[cfg(not(feature = "container"))]
    let init = INIT_PID;
    find_alive_thread(init, task)
}

/// `task_pid(a)->level == task_pid(b)->level`, of a process and an ancestor.
fn same_pid_ns(a: u64, b: u64) -> bool {
    #[cfg(feature = "container")]
    {
        crate::pid_ns::current_pid_ns(a).id() == crate::pid_ns::current_pid_ns(b).id()
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = (a, b);
        true
    }
}

/// The part of `find_new_reaper` for a process without another thread: its
/// nearest ancestor in its pid namespace that asked for orphans with
/// PR_SET_CHILD_SUBREAPER, or else the namespace's init. With None nobody can
/// wait for the children: the caller releases them as they exit.
///
/// The walk is bounded, for a cycle in the table must not wedge an exit.
fn find_process_reaper(dying: u64) -> Option<u64> {
    let mut pid = task_to_pid_raw(dying).unwrap_or(dying);
    for _ in 0..4096 {
        let Some(parent) = parent_of_get(pid) else {
            break;
        };
        if !same_pid_ns(dying, parent) {
            break;
        }
        pid = task_to_pid_raw(parent).unwrap_or(parent);
        if read_prctl(process_state_key(parent)).child_subreaper {
            if let Some(thread) = find_alive_thread(pid, dying) {
                return Some(thread);
            }
        }
    }
    child_reaper(dying)
}

/// How many zombies wait for their tracer. An exiting thread without children only
/// looks for some while there are any.
static TRACED_ZOMBIES: AtomicUsize = AtomicUsize::new(0);

/// Put the zombie `entry` where a wait of `parent` finds it. With `may_autoreap`,
/// a parent that ignores SIGCHLD or set SA_NOCLDWAIT does not get it: the child is
/// nobody's any more, and the caller has to release it if this returns true.
fn queue_zombie(parent: u64, entry: PendingExit, may_autoreap: bool) -> bool {
    if may_autoreap && !entry.ptraced && entry.exit_signal == SIGCHLD {
        let action = sigaction_lookup_full(parent, SIGCHLD as usize);
        if action.is_some_and(|a| a.handler == 1 || a.flags & SA_NOCLDWAIT != 0) {
            parent_of_remove(entry.child_pid);
            return true;
        }
    }
    if let Some(m) = PENDING_EXITS[pending_exit_shard(parent)]
        .map
        .lock()
        .as_mut()
    {
        m.entry(parent).or_default().push(entry);
        if entry.ptraced {
            TRACED_ZOMBIES.fetch_add(1, Ordering::Relaxed);
        }
    }
    false
}

/// Send `parent` the exit signal of the zombie `entry`, and wake its waits. One
/// that sleeps may find its child, or that no child is left.
fn signal_parent_of_exit(parent: u64, entry: &PendingExit) {
    // `do_notify_parent` -> `__send_signal_locked(sig, &info, tsk->parent,
    // PIDTYPE_TGID)`: the exit signal goes to the parent PROCESS's shared
    // pending set, and any of its threads that does not block it takes it
    // (fish's worker threads block SIGCHLD; its main thread handles it).
    // The group raise also runs the generation-time ignore rule
    // (`prepare_signal`), and its notify fires every signalfd of the group
    // (systemd reaps through a signalfd on its epoll set). It leaves a blocked
    // signal pending, though, and an ignored SIGCHLD is not even sent.
    let ignored = entry.exit_signal == SIGCHLD
        && !entry.ptraced
        && sigaction_lookup_full(parent, SIGCHLD as usize).is_some_and(|a| a.handler == 1);
    if entry.exit_signal != 0 && !ignored {
        let info = sigchld_exit_info(parent, entry.child_pid, entry.status);
        let signum = u32::from(entry.exit_signal);
        let _ = raise_group_signal(parent, signum, GroupSigInfo::Queued(info));
    }
    wake_wait_child_group(parent);
}

/// `do_notify_parent`, but for the pidfd: tell `parent` of the zombie `entry`.
/// True if the parent does not care; then the caller has to release the child.
/// `TASKLIST` is held, so a release must wait until it is not.
fn notify_parent_of_exit(parent: u64, entry: PendingExit) -> bool {
    let autoreap = queue_zombie(parent, entry, true);
    signal_parent_of_exit(parent, &entry);
    autoreap
}

/// `release_task` of children that nobody waits for.
fn release_unwaited(children: &[u64]) {
    for &child in children {
        release_reaped_task(child);
        crate::release_pid(crate::ProcessId(child));
    }
}

/// Test hook: run the orphanize pass for a synthetic parent without
/// going through a real task exit.
#[doc(hidden)]
pub fn __test_orphanize_children_of(parent_tid: u64) {
    orphanize_children_of(parent_tid);
}

/// `forget_original_parent`: find the children of an exiting thread another
/// parent.
fn orphanize_children_of(parent_tid: u64) {
    if crate::ptrace::any_tracees() {
        let _tasklist = TASKLIST.lock();
        crate::ptrace::exit_ptrace(parent_tid);
    }
    // A short-lived leaf is the dominant fork/clone case. Without this index
    // every exit scanned the global ChildLink map; stress-ng queues thousands
    // of clones before reaping, making teardown O(n²).
    if parent_child_count(parent_tid) == 0 && TRACED_ZOMBIES.load(Ordering::Relaxed) == 0 {
        return;
    }
    // Releases of auto-reaped zombies run after the lock is dropped: dropping
    // a Task can re-enter the exit observers, which take this lock.
    let release_after;
    {
        let _tasklist = TASKLIST.lock();
        let thread_reaper =
            task_to_pid_raw(parent_tid).and_then(|pid| find_alive_thread(pid, parent_tid));
        let reaper = thread_reaper.or_else(|| find_process_reaper(parent_tid));
        release_after = move_children(parent_tid, reaper, thread_reaper.is_none(), true);
    }
    release_unwaited(&release_after);
}

/// Make `reaper` the parent of every child of `parent_tid`, living or not yet
/// reaped. The caller holds `TASKLIST`. `reset_exit_signal` says the reaper is
/// another process. `dying` says `parent_tid` is exiting, so that its children
/// get their PR_SET_PDEATHSIG; it is false for a thread whose exec goes on as
/// the group leader's task. Returns the pids to release when there is no
/// reaper.
fn move_children(
    parent_tid: u64,
    reaper: Option<u64>,
    reset_exit_signal: bool,
    dying: bool,
) -> alloc::vec::Vec<u64> {
    let mut release_after: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    // Already-exited, never-reaped children move to the selected reaper. A
    // same-thread-group transfer preserves the clone exit signal; an external
    // reparent resets it to SIGCHLD, exactly like Linux reparent_leader.
    let stale: alloc::vec::Vec<PendingExit> = {
        let mut g = PENDING_EXITS[pending_exit_shard(parent_tid)].map.lock();
        g.as_mut()
            .and_then(|m| m.remove(&parent_tid))
            .unwrap_or_default()
    };
    let mut moved = false;
    for mut entry in stale {
        let child = entry.child_pid;
        if dying && entry.ptraced {
            // `__ptrace_detach` of a zombie: it was the dying tracer's to look
            // at first. Now its parent learns of it.
            TRACED_ZOMBIES.fetch_sub(1, Ordering::Relaxed);
            entry.ptraced = false;
            let Some(link) = child_link_get(child) else {
                // A thread, which has no parent.
                if !take_handed_back(child) {
                    release_after.push(child);
                }
                continue;
            };
            entry.exit_signal = link.exit_signal;
            if link.parent != parent_tid {
                let dead = if same_thread_group(link.parent, parent_tid) {
                    wake_wait_child_group(link.parent);
                    queue_zombie(link.parent, entry, true)
                } else {
                    notify_parent_of_exit(link.parent, entry)
                };
                if dead {
                    release_after.push(child);
                }
                continue;
            }
        }
        let Some(reaper) = reaper else {
            parent_of_remove(child);
            release_after.push(child);
            continue;
        };
        if reset_exit_signal {
            entry.exit_signal = SIGCHLD;
        }
        parent_of_set_with_signal(child, reaper, entry.exit_signal);
        if !reset_exit_signal {
            // Another thread of the same process can wait for it as before: no
            // need to tell anyone.
            let _ = queue_zombie(reaper, entry, false);
            moved = true;
        } else if notify_parent_of_exit(reaper, entry) {
            release_after.push(child);
        }
    }
    if let Some(reaper) = reaper.filter(|_| moved) {
        wake_wait_child_group(reaper);
    }

    // Preserve queued stop/continue reports across reparenting too.
    let stopcont = PENDING_STOPCONT[job_control_shard(parent_tid)]
        .map
        .lock()
        .as_mut()
        .and_then(|m| m.remove(&parent_tid))
        .unwrap_or_default();
    if let Some(r) = reaper {
        if !stopcont.is_empty() {
            if let Some(m) = PENDING_STOPCONT[job_control_shard(r)].map.lock().as_mut() {
                m.entry(r).or_default().extend(stopcont);
            }
            wake_wait_child_group(r);
        }
    }

    // Still-running children: deliver each one's PR_SET_PDEATHSIG before the
    // rows move, then retarget them to the selected reaper.
    let children: alloc::vec::Vec<u64> = {
        let g = PARENT_OF.lock();
        g.as_ref()
            .map(|m| {
                m.iter()
                    .filter(|(_, link)| link.parent == parent_tid)
                    .map(|(&c, _)| c)
                    .collect()
            })
            .unwrap_or_default()
    };
    for child_pid in &children {
        let child_tid = pid_to_task_raw(*child_pid).unwrap_or(*child_pid);
        let sig = read_prctl(child_tid).pdeathsig;
        // `group_send_sig_info(t->pdeath_signal, SEND_SIG_NOINFO, t,
        // PIDTYPE_TGID)`: from the parent, which needs the permission for it.
        if dying && sig != 0 && check_kill_permission(parent_tid, sig, child_tid).is_ok() {
            let info = QueuedSiginfo::from_task(parent_tid, child_tid, SI_USER);
            let _ = raise_group_signal(child_tid, sig, GroupSigInfo::Queued(info));
        }
    }
    match reaper {
        Some(r) => {
            for child_pid in children {
                if let Some(link) = child_link_get(child_pid) {
                    parent_of_set_with_signal(
                        child_pid,
                        r,
                        if reset_exit_signal {
                            SIGCHLD
                        } else {
                            link.exit_signal
                        },
                    );
                }
            }
        }
        None => {
            for child_pid in children {
                parent_of_remove(child_pid);
            }
        }
    }
    release_after
}

/// `de_thread`: "we have changed execution domain", so the process tells its
/// parent of its exit with SIGCHLD, whatever clone(2) asked for.
pub(crate) fn exec_reset_exit_signal(pid: u64) {
    if child_link_get(pid).is_none_or(|link| link.exit_signal == SIGCHLD) {
        return;
    }
    let _tasklist = TASKLIST.lock();
    if let Some(link) = child_link_get(pid) {
        parent_of_set_with_signal(pid, link.parent, SIGCHLD);
    }
}

/// `task`, which is not its group's leader, execs: everything that belongs to
/// the thread passes to the leader's task, which goes on as this thread
/// (`crate::group_exec`). The leader has exited, so it has no thread state of
/// its own and starts like a new clone — but it is the same thread, so what
/// `copy_process` resets for a child is kept: the parent-death signal, the
/// policy under `reset_on_fork`, and pending signals. What belongs to the
/// process has stayed with the leader.
pub(crate) fn exec_adopt_thread(task: u64, leader: u64) {
    let pid = task_to_pid_raw(task).unwrap_or(task);
    let (Some(from), Some(to)) = (crate::task::task_get(task), crate::task::task_get(leader))
    else {
        return;
    };
    sched_exec_adopt(task, leader);
    let ids = [task, leader].map(narf_scheduler::TaskId);
    if ids
        .iter()
        .any(|&id| narf_scheduler::inheritable_task_affinity(id).is_some())
    {
        if let Some(allowed) = narf_scheduler::task_affinity(ids[0]) {
            let _ = narf_scheduler::set_task_affinity(ids[1], allowed);
        }
    }
    narf_scheduler::set_task_mems_allowed(leader, narf_scheduler::task_mems_allowed(task));
    for (from, to) in [
        (&from.uctx.timer_slack_ns, &to.uctx.timer_slack_ns),
        (
            &from.uctx.default_timer_slack_ns,
            &to.uctx.default_timer_slack_ns,
        ),
    ] {
        to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
    }
    crate::speculation::inherit(&to, from.spec_flags.load(Ordering::Acquire));
    // What the leader was doing when it was killed.
    let polled = core::mem::take(&mut *to.poll_files.lock());
    let selected = to.select_park.lock().take();
    drop((polled, selected));
    cred_fork(task, leader);
    ioprio_fork(task, leader, true);
    crate::fd::share(task, leader);
    fs_fork(task, leader, true);
    personality_fork(task, leader);
    let thread = read_prctl(task);
    modify_prctl(leader, |s| {
        *s = PrctlState {
            child_subreaper: s.child_subreaper,
            ..thread
        };
    });
    crate::seccomp::fork(task, leader);
    numa_fork(task, leader);
    to.numa.take_over(&from.numa);
    mount_ns_inherit(task, leader);
    #[cfg(feature = "container")]
    crate::namespaces::inherit_into_child(task, leader);
    proc_identity_fork(task, leader);
    sigaction_share(task, leader);
    signal_mask_fork(task, leader);
    exec_move_private_pending(task, leader);
    // The thread goes on as the leader, traced as it was, with its stops.
    crate::ptrace::exec_transfer(task_to_linux_tid_raw(task).unwrap_or(task), pid);
    crate::jobctl::exec_transfer(task, leader);
    crate::perf_event::exec_transfer(task, leader);
    TRACED_THREAD_EXIT.lock().remove(&leader);
    // The leader's own exit(2) status is not the process's any more.
    if let Some(m) = PENDING_TERMINATION.lock().as_mut() {
        if m.get(&pid).is_some_and(|staged| !staged.group) {
            m.remove(&pid);
        }
    }
    // From here on the leader is a thread of the group again. Counted before
    // this thread leaves it, or the group would be dead in between; running
    // before the children arrive, or a child's exit would find no parent.
    thread_group_live_inc(pid);
    to.state.store(crate::task::TASK_RUNNING, Ordering::Release);
    let _tasklist = TASKLIST.lock();
    let release = move_children(task, Some(leader), false, false);
    debug_assert!(release.is_empty());
}

/// Run a pending Magic SysRq command (`narf_input::evdev::take_sysrq_request`)
/// outside interrupt context. Only `t` (show task states) is implemented.
fn sysrq_pump() {
    const KEY_T: u16 = 20;
    if narf_input::evdev::take_sysrq_request() == Some(KEY_T) {
        sysrq_show_tasks();
    }
}

/// Linux SysRq-T (`show_state`): one line per task with its state and, for a
/// task parked in a syscall, which syscall and arguments it is blocked in.
/// Costs nothing until requested, so it can be used on a wedged system
/// without changing its timing.
pub fn sysrq_show_tasks() {
    use core::fmt::Write as _;
    let mut w = narf_console::Writer;
    let tasks = crate::task::snapshot_identities();
    let _ = writeln!(w, "sysrq: show task states ({} tasks)", tasks.len());
    for (tid, pid) in tasks {
        let mut comm = [0u8; 16];
        let n = proc_comm_of_task_into(tid, &mut comm);
        let comm = core::str::from_utf8(&comm[..n]).unwrap_or("?");
        match crate::user_task::with_user_task_ctx(tid, |u| u.blocked_syscall()) {
            Some(Some(r)) => {
                let name = crate::syscall::syscall_name(r[0] as u32).unwrap_or("?");
                let _ = writeln!(
                    w,
                    "sysrq: tid={tid} pid={pid} comm={comm} BLOCKED-IN {name}({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})",
                    r[1],
                    r[2],
                    r[3],
                    r[4],
                    r[5],
                    r[6],
                );
            }
            Some(None) => {
                let _ = writeln!(w, "sysrq: tid={tid} pid={pid} comm={comm} RUNNING");
            }
            None => {
                let _ = writeln!(
                    w,
                    "sysrq: tid={tid} pid={pid} comm={comm} (kernel/no user context)"
                );
            }
        }
    }
    let _ = writeln!(w, "sysrq: end of task states");
}

/// Exit observer running AFTER `on_child_exit` (parent notification
/// must see the dying task's pgid/sid intact): the master per-task
/// teardown. `_pid` is the visible pid; all swept tables key on tid.
fn task_tables_exit_observer(_pid: u64, tid: u64) {
    // `exit_notify` -> `forget_original_parent` reparents the children while
    // the dying thread is still whole; its signal state goes later, in
    // `release_task`. The other order left a window in which a child that
    // exited still resolved its parent to this thread, whose sigaction rows
    // were already gone: SIGCHLD then took the SIG_DFL generation-time
    // discard and never reached the surviving threads.
    orphanize_children_of(tid);
    crate::keyring::forget(tid);
    release_task_tables(tid);
}

/// Exit observer for the LAST thread of a group: drop the process-wide rows a
/// leader left behind when it exited first.
pub(crate) fn process_tables_exit_observer(pid: u64, tid: u64) {
    let kept = crate::task::with_task_ref(tid, |t| {
        t.group_exec.rows_kept.swap(false, Ordering::AcqRel)
    })
    .unwrap_or(false);
    if kept {
        release_process_tables(pid_to_task_raw(pid).unwrap_or(tid));
    }
}

/// Exit observer for a thread: release its writeback throttle slot, so the
/// next task to claim the slot starts with fresh accounting instead of the
/// dead task's dirtied-page count and pause history.
fn throttle_exit_observer(_pid: u64, tid: u64) {
    narf_filesystem::writeback::dirty_throttle::release_task_throttle(tid);
}

/// Exit observer for the LAST thread of a group: release the group's
/// POSIX timers (`exit_itimers` at `group_dead`) and its shared pending set
/// (Linux frees `signal->shared_pending` with the signal_struct, not per
/// thread — a sibling's exit must leave process-directed signals pending for
/// the survivors). Keyed through `pid` because the last thread need not be the
/// leader and its own tables are already swept. Runs before `on_child_exit`,
/// which may release the pid of an orphan.
fn shared_pending_process_exit(pid: u64, tid: u64) {
    let leader = pid_to_task_raw(pid).unwrap_or(tid);
    crate::posix_timer::release_process_timers(leader);
    release_shared_pending(leader);
}

/// Linux `exit_mm` → `mmput` for a process's last thread, before its parent
/// is notified (`exit_notify` comes after `exit_mm`): the thread's user
/// reference on its address space goes now, in its own context, and when it
/// is the last user of that space — no other thread, no `CLONE_VM` process,
/// no accessor holding `mmget` — `exit_mmap` returns every mapping and page
/// table here. A parent woken to launch its next child therefore observes
/// the memory back, and the teardown never runs later in the executor where
/// the dead task's slot is dropped.
///
/// `notify_task_exited` invokes process observers only after the last
/// thread's robust-futex, clear-child-tid and rusage user-memory accesses
/// have finished; registered after SysV/process signal cleanup and before
/// `on_child_exit`.
fn release_exiting_process_mm(_pid: u64, tid: u64) {
    narf_scheduler::exit_mm(narf_scheduler::TaskId(tid));
}

/// `zap_pid_ns_processes`: if the process that ended is the init of a pid
/// namespace, the whole namespace ends with it. Once the parent sees the end of
/// init, nothing of a container runs any more.
///
/// The children of init are nobody's by now ([`find_process_reaper`] finds no
/// init), so they leave no zombies. A zombie whose parent or tracer is outside of
/// the namespace holds init up until it is waited for, as on Linux.
#[cfg(feature = "container")]
pub(crate) fn zap_pid_ns_processes(pid: u64, tid: u64) {
    let Some(ns) = crate::pid_ns::ns_of(tid) else {
        return;
    };
    if ns.inner_to_outer(INIT_PID) != Some(pid) {
        return;
    }
    for other in ns.close() {
        // A thread's pid finds no process. It gets the signal with its leader's.
        if other != pid {
            let _ = kill_process(other, 9, GroupSigInfo::Kernel);
        }
    }
    ns.wait_for_others([pid, task_to_linux_tid_raw(tid).unwrap_or(pid)]);
    // `current->signal->group_exit_code = pid_ns->reboot`
    let reboot = ns.reboot.load(Ordering::Acquire);
    if reboot != 0 {
        if let Some(m) = PENDING_TERMINATION.lock().as_mut() {
            let status = encode_signaled_status(reboot, false);
            m.insert(
                pid,
                PendingTermination {
                    status,
                    group: true,
                },
            );
        }
    }
}

/// Test-only: run the AIO-context exit sweep for `tid` (the
/// `release_task_tables` path a real task exit triggers), so a smoke can
/// verify a process that skips `io_destroy` has its contexts reclaimed.
#[doc(hidden)]
pub fn __test_release_task_aio(tid: u64) {
    aio::release_task_aio(tid);
}

/// Test-only: bitmask of per-task tables still holding rows for `tid`.
/// Bit assignments documented inline; 0 = fully swept.
#[doc(hidden)]
pub fn __test_task_table_residue(tid: u64) -> u32 {
    let mut r = 0u32;
    let has = |present: bool, bit: u32| if present { bit } else { 0 };
    r |= has(signal_bits_contains(&SIGNAL_PENDING, tid), 1 << 0);
    r |= has(signal_bits_contains(&SIGNAL_MASK, tid), 1 << 1);
    r |= has(task_map_get(&SIGACTION_TABLE, tid).is_some(), 1 << 2);
    r |= has(dbg_has_signal_waker(tid), 1 << 3);
    r |= has(
        IO_WAKERS[io_waker_shard(tid)]
            .lock()
            .as_ref()
            .is_some_and(|s| s.wakers.contains_key(&tid)),
        1 << 4,
    );
    r |= has(futex_has_task_waiter(tid), 1 << 5);
    r |= has(
        crate::proc_identity::read(tid, |state| state.argv.is_some()).unwrap_or(false),
        1 << 6,
    );
    r |= has(
        crate::proc_identity::read(tid, |state| state.comm.is_some()).unwrap_or(false),
        1 << 7,
    );
    r |= has(
        PARENT_OF
            .lock()
            .as_ref()
            .is_some_and(|m| m.values().any(|link| link.parent == tid)),
        1 << 8,
    );
    r |= has(
        PENDING_STOPCONT[job_control_shard(tid)]
            .map
            .lock()
            .as_ref()
            .is_some_and(|m| m.contains_key(&tid)),
        1 << 9,
    );
    r |= has(FOREGROUND_TASK.load(Ordering::Acquire) == tid, 1 << 10);
    r |= has(crate::robust_list::__test_is_registered(tid), 1 << 11);
    r
}

/// Test-only: `parent_of_set` passthrough (the real fn is file-private).
#[doc(hidden)]
pub fn __test_parent_of_set(child: u64, parent: u64) {
    parent_of_set(child, parent);
}

/// Test-only: seed a robust-list head for `tid` without a TrapContext.
#[doc(hidden)]
pub fn __test_set_robust_list(tid: u64, head: u64, len: u64) {
    crate::robust_list::register(tid, head, len);
}

/// Test-only: run the exit-time robust walk directly.
#[doc(hidden)]
pub fn __test_robust_walk(tid: u64) {
    crate::robust_list::exit(tid);
}

/// Test-only: set the console foreground task slot.
#[doc(hidden)]
pub fn __test_set_foreground_task(tid: u64) {
    FOREGROUND_TASK.store(tid, Ordering::Release);
}

/// Does `parent` still have at least one unreaped LIVING child matching
/// `want` (>0 = that exact visible pid; <=0 = any child)? Zombies are handled
/// by the `PENDING_EXITS` reap path, so this only gates the block-vs-ECHILD
/// decision once no matching exit is queued: a true result means "a child is
/// still running, block for it"; false means "no such child — return ECHILD".
fn has_living_child(parents: &WaitParentIds, want: i64, want_pgid: u64, options: u32) -> bool {
    let is_parent = if want_pgid == 0 && want > 0 {
        // A specific-pid wait needs one direct child-link lookup, not a scan of
        // every process in the system.
        child_link_get(want as u64).is_some_and(|link| {
            parents.contains(link.parent)
                && wait_child_matches(want as u64, want, 0, link.exit_signal, false, options)
        })
    } else if want_pgid == 0 {
        // Any-child waits are the stress-ng steady state. The publication-time
        // class counts make this proportional to the waiter's thread group,
        // matching Linux's per-parent child lists rather than O(all tasks).
        parents.iter().any(|parent| {
            let counts = parent_child_counts(parent);
            if options & __WALL != 0 {
                counts.total != 0
            } else if options & __WCLONE != 0 {
                counts.total != counts.sigchld
            } else {
                counts.sigchld != 0
            }
        })
    } else {
        // Process-group selection still needs each child's PGID. This is not
        // the hot path and retains the exact Linux filter semantics.
        let links = PARENT_OF.lock();
        links.as_ref().is_some_and(|map| {
            map.iter().any(|(&child, link)| {
                parents.contains(link.parent)
                    && wait_child_matches(child, want, want_pgid, link.exit_signal, false, options)
            })
        })
    };
    if is_parent {
        return true;
    }
    let traced_child = parents
        .iter()
        .any(|candidate| crate::ptrace::is_tracer_of_any(candidate, want));
    traced_child
}

/// No child of `parents` can ever satisfy this wait, and none has: -ECHILD.
///
/// An exit takes the tracer's link away before it queues the zombie, so what looks
/// like no child is looked at again under the lock that the exit holds.
fn no_child_left(parents: &WaitParentIds, want: i64, want_pgid: u64, options: u32) -> bool {
    if has_living_child(parents, want, want_pgid, options) {
        return false;
    }
    let _tasklist = TASKLIST.lock();
    !has_living_child(parents, want, want_pgid, options)
        && reap_pending_exit(parents, want, want_pgid, options, true).is_none()
}

// ── ProcessId ↔ TaskId translation ────────────────────────────────
//
// `sys_fork` mints a fresh ProcessId (from `alloc_pid()`) and a fresh
// TaskId (from `spawn_user()`). Any code that receives a ProcessId
// (e.g. a user-visible fork return value or a /proc path) but needs
// the internal TaskId (e.g. scheduler lookups, fd-table accesses) must
// translate through this table.

const PID_TASK_SHARDS: usize = 32;

#[repr(align(64))]
struct PidTaskMapShard {
    map: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u64>>>,
}

impl PidTaskMapShard {
    const fn new() -> Self {
        Self {
            map: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

/// ProcessId.raw() → TaskId.raw(), sharded by ProcessId.
static PID_TO_TASK: [PidTaskMapShard; PID_TASK_SHARDS] =
    [const { PidTaskMapShard::new() }; PID_TASK_SHARDS];

/// TaskId.raw() → ProcessId.raw(), sharded by TaskId.
static TASK_TO_PID: [PidTaskMapShard; PID_TASK_SHARDS] =
    [const { PidTaskMapShard::new() }; PID_TASK_SHARDS];
/// Scheduler TaskId -> Linux TID for non-leader threads.
static TASK_TO_LINUX_TID: [PidTaskMapShard; PID_TASK_SHARDS] =
    [const { PidTaskMapShard::new() }; PID_TASK_SHARDS];
/// Linux TID -> scheduler TaskId for non-leader threads.
static LINUX_TID_TO_TASK: [PidTaskMapShard; PID_TASK_SHARDS] =
    [const { PidTaskMapShard::new() }; PID_TASK_SHARDS];
/// Serializes the cold registration/removal paths with whole-registry
/// snapshots. Point lookups intentionally bypass it and take one shard only.
pub(crate) static PID_TASK_MUTATION: narf_lib::sync::IrqSafeSpinLock<()> =
    narf_lib::sync::IrqSafeSpinLock::new(());

/// Reverse index of [`TASK_TO_PID`]: visible pid (tgid) → the set of member
/// TaskIds. Maintained alongside every `TASK_TO_PID` write so that
/// "enumerate the threads of group `pid`" — needed on every thread exit
/// (`find_thread_group_reaper`), group teardown (`zap_thread_group`), reap
/// (`collect_reap_parents`) and group-signal — is O(live group size) instead
/// of the O(all-tasks) locked full-registry snapshot it used to be. That
/// snapshot (`task_pid_snapshot`) holds the global [`PID_TASK_MUTATION`] for
/// its whole O(N) build, so under a process with hundreds of threads
/// (plasmashell's Qt pools) all 16 CPUs convoyed on it — an all-CPU CPL=0
/// kernel spin that froze the CachyOS desktop right after login.
///
/// Removal is best-effort: a dead TaskId may transiently linger in a set, so
/// consumers MUST re-check liveness (they already do, via `signal_target_exists`
/// / `task_get`). The invariant that matters is NO FALSE NEGATIVE: every live
/// member is present, because every `TASK_TO_PID` insert routes through
/// [`set_task_pid_locked`].
static TGID_MEMBERS: narf_lib::sync::IrqSafeSpinLock<
    Option<BTreeMap<u64, alloc::collections::BTreeSet<u64>>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

fn tgid_member_add(task: u64, tgid: u64) {
    TGID_MEMBERS
        .lock()
        .get_or_insert_with(BTreeMap::new)
        .entry(tgid)
        .or_default()
        .insert(task);
}

fn tgid_member_remove(task: u64, tgid: u64) {
    let mut g = TGID_MEMBERS.lock();
    if let Some(map) = g.as_mut() {
        if let Some(set) = map.get_mut(&tgid) {
            set.remove(&task);
            if set.is_empty() {
                map.remove(&tgid);
            }
        }
    }
}

/// Set `TASK_TO_PID[task] = tgid` AND keep the [`TGID_MEMBERS`] reverse index
/// in sync (moving the task between groups if its tgid changed — the rare
/// exec-de-thread case). Caller holds [`PID_TASK_MUTATION`]; the shard lock and
/// the index lock are always taken in this order (PID_TASK_MUTATION →
/// TGID_MEMBERS), and the reader [`thread_group_members`] takes only the index
/// lock, so there is no lock-order cycle.
fn set_task_pid_locked(task: u64, tgid: u64) {
    let old = TASK_TO_PID[pid_task_shard(task)]
        .map
        .lock()
        .get_or_insert_with(BTreeMap::new)
        .insert(task, tgid);
    if old != Some(tgid) {
        if let Some(o) = old {
            tgid_member_remove(task, o);
        }
        tgid_member_add(task, tgid);
        rlimit_refresh_task_binding_locked(task);
    }
}

/// Visit every member TaskId of thread group `tgid` in ascending order until
/// `f` returns false. Alloc-free and IRQ-safe: members are copied out of the
/// index lock in fixed-size batches, so `f` runs with no lock held (it may take
/// the task registry or signal-table locks without a lock-order cycle).
pub(crate) fn for_each_group_member(tgid: u64, mut f: impl FnMut(u64) -> bool) {
    const BATCH: usize = 32;
    let mut after: Option<u64> = None;
    loop {
        let mut batch = [0u64; BATCH];
        let mut n = 0;
        {
            let g = TGID_MEMBERS.lock();
            let Some(set) = g.as_ref().and_then(|m| m.get(&tgid)) else {
                return;
            };
            let lower = match after {
                None => core::ops::Bound::Unbounded,
                Some(last) => core::ops::Bound::Excluded(last),
            };
            for &t in set.range((lower, core::ops::Bound::Unbounded)).take(BATCH) {
                batch[n] = t;
                n += 1;
            }
        }
        for &t in &batch[..n] {
            if !f(t) {
                return;
            }
        }
        if n < BATCH {
            return;
        }
        after = Some(batch[n - 1]);
    }
}

/// Live-or-zombie member TaskIds of thread group `tgid`, O(group size).
/// May include a task that has since exited (best-effort removal); callers
/// re-check liveness. Replaces `task_pid_snapshot().filter(pid == tgid)`.
pub(crate) fn thread_group_members(tgid: u64) -> alloc::vec::Vec<u64> {
    TGID_MEMBERS
        .lock()
        .as_ref()
        .and_then(|m| m.get(&tgid))
        .map(|s| s.iter().copied().collect())
        .unwrap_or_default()
}

/// Test-only: drop a task's TASK_TO_PID row and its [`TGID_MEMBERS`] entry, so a
/// unit test that seeds synthetic (task, tgid) pairs can leave the live registry
/// as it found it.
#[doc(hidden)]
pub fn __test_forget_task_pid(task: u64) {
    let _mutation = PID_TASK_MUTATION.lock();
    let old = TASK_TO_PID[pid_task_shard(task)]
        .map
        .lock()
        .as_mut()
        .and_then(|m| m.remove(&task));
    if let Some(tgid) = old {
        tgid_member_remove(task, tgid);
        rlimit_refresh_task_binding_locked(task);
    }
}

/// Test-only: register a synthetic `CLONE_THREAD` sibling exactly as the clone
/// path does (`register_thread_task_mapping`): `task` joins thread group `tgid`
/// under Linux tid `linux_tid`. Undo with [`__test_forget_thread`].
#[doc(hidden)]
pub fn __test_register_thread(linux_tid: u64, task: u64, tgid: u64) {
    register_thread_task_mapping(linux_tid, task, tgid);
}

/// Test-only: drop every identity row [`__test_register_thread`] created.
#[doc(hidden)]
pub fn __test_forget_thread(task: u64) {
    let linux_tid = {
        let _mutation = PID_TASK_MUTATION.lock();
        TASK_TO_LINUX_TID[pid_task_shard(task)]
            .map
            .lock()
            .as_mut()
            .and_then(|m| m.remove(&task))
    };
    if let Some(linux_tid) = linux_tid {
        if let Some(m) = LINUX_TID_TO_TASK[pid_task_shard(linux_tid)]
            .map
            .lock()
            .as_mut()
        {
            m.remove(&linux_tid);
        }
    }
    __test_forget_task_pid(task);
}

#[inline]
fn pid_task_shard(id: u64) -> usize {
    (id as usize) & (PID_TASK_SHARDS - 1)
}

/// Snapshot all process mappings while holding every shard in ascending
/// order. Group-wide signal and /proc walks need one coherent registry view;
/// point lookups and mutations take only their key's shard.
fn pid_task_snapshot() -> alloc::vec::Vec<(u64, u64)> {
    let _mutation = PID_TASK_MUTATION.lock();
    let mut snapshot = alloc::vec::Vec::new();
    for shard in PID_TO_TASK.iter() {
        if let Some(map) = shard.map.lock().as_ref() {
            snapshot.extend(map.iter().map(|(&pid, &task)| (pid, task)));
        }
    }
    snapshot.sort_unstable_by_key(|&(pid, _)| pid);
    snapshot
}

pub fn pid_task_map_init() {
    let _mutation = PID_TASK_MUTATION.lock();
    for shard in PID_TO_TASK.iter() {
        *shard.map.lock() = Some(BTreeMap::new());
    }
    for shard in TASK_TO_PID.iter() {
        *shard.map.lock() = Some(BTreeMap::new());
    }
    for shard in TASK_TO_LINUX_TID.iter() {
        *shard.map.lock() = Some(BTreeMap::new());
    }
    for shard in LINUX_TID_TO_TASK.iter() {
        *shard.map.lock() = Some(BTreeMap::new());
    }
    *TGID_MEMBERS.lock() = Some(BTreeMap::new());
    rlimit_refresh_bindings_locked();
}

pub fn pid_task_map_reset() {
    let _mutation = PID_TASK_MUTATION.lock();
    for shard in PID_TO_TASK.iter() {
        *shard.map.lock() = None;
    }
    for shard in TASK_TO_PID.iter() {
        *shard.map.lock() = None;
    }
    for shard in TASK_TO_LINUX_TID.iter() {
        *shard.map.lock() = None;
    }
    for shard in LINUX_TID_TO_TASK.iter() {
        *shard.map.lock() = None;
    }
    *TGID_MEMBERS.lock() = None;
    rlimit_refresh_bindings_locked();
}

/// Register a (ProcessId → TaskId) mapping. Called by `sys_fork` and
/// boot spawn_one for every user task that gets a user-visible ProcessId.
/// Records both directions simultaneously so all translations are O(1).
pub fn register_pid_task_mapping(pid_raw: u64, task_raw: u64) {
    let _mutation = PID_TASK_MUTATION.lock();
    // Capture the incoming leader's owner before changing its group. A real
    // exec/de-thread preserves its shared process limits; a replacement leader
    // from another process retains that process's existing keyed object.
    let preferred = crate::task::task_get(task_raw).map(|task| task.rlimit_owner());
    let limits = rlimit_registry_owner(task_raw, preferred);
    set_task_pid_locked(task_raw, pid_raw);
    // Self-initialize: the map may be `None` if `wait_init` hasn't run
    // yet (early boot, or the kernel-test harness which boots straight
    // into the smoke runner). Without this a `fork` registration would
    // silently no-op and every later pid→task translation would miss.
    PID_TO_TASK[pid_task_shard(pid_raw)]
        .map
        .lock()
        .get_or_insert_with(BTreeMap::new)
        .insert(pid_raw, task_raw);
    for_each_group_member(pid_raw, |member| {
        rlimit_bind_task_locked(member, limits.clone());
        true
    });
}

pub fn register_task_to_pid(task_raw: u64, pid_raw: u64) {
    let _mutation = PID_TASK_MUTATION.lock();
    set_task_pid_locked(task_raw, pid_raw);
}

/// Register all Linux identity views for a non-leader thread. Linux TIDs and
/// process IDs share one allocator; TaskId remains scheduler-private.
fn register_thread_task_mapping(tid_raw: u64, task_raw: u64, tgid_raw: u64) {
    let _mutation = PID_TASK_MUTATION.lock();
    set_task_pid_locked(task_raw, tgid_raw);
    TASK_TO_LINUX_TID[pid_task_shard(task_raw)]
        .map
        .lock()
        .get_or_insert_with(BTreeMap::new)
        .insert(task_raw, tid_raw);
    LINUX_TID_TO_TASK[pid_task_shard(tid_raw)]
        .map
        .lock()
        .get_or_insert_with(BTreeMap::new)
        .insert(tid_raw, task_raw);
}

#[doc(hidden)]
pub fn __test_register_thread_mapping(tid_raw: u64, task_raw: u64, tgid_raw: u64) {
    register_thread_task_mapping(tid_raw, task_raw, tgid_raw);
}

/// Linux tid of a non-leader thread task (`None` for leaders/kernel
/// tasks). Installed into the scheduler at boot so a threaded-cgroup
/// cpu config keyed by tid can win over the process config.
pub fn task_to_linux_tid_raw(task_raw: u64) -> Option<u64> {
    TASK_TO_LINUX_TID[pid_task_shard(task_raw)]
        .map
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task_raw).copied())
}

pub(crate) fn linux_tid_to_task_raw(tid_raw: u64) -> Option<u64> {
    LINUX_TID_TO_TASK[pid_task_shard(tid_raw)]
        .map
        .lock()
        .as_ref()
        .and_then(|m| m.get(&tid_raw).copied())
}
/// Exit status of traced non-leader threads that left through `exit(2)`,
/// keyed by TaskId, for [`notify_tracer_of_thread_exit`]. A thread taken down
/// by its group's exit reports the group's status instead.
static TRACED_THREAD_EXIT: narf_lib::sync::IrqSafeSpinLock<BTreeMap<u64, i32>> =
    narf_lib::sync::IrqSafeSpinLock::new(BTreeMap::new());

/// Record a traced thread's own exit status (`exit(2)` of one thread).
pub(crate) fn note_traced_thread_exit(tid: u64, wstatus: i32) {
    let linux_tid = task_to_linux_tid_raw(tid).unwrap_or(tid);
    if crate::ptrace::is_task_traced(linux_tid) {
        TRACED_THREAD_EXIT.lock().insert(tid, wstatus);
    }
}

/// `exit_notify` → `do_notify_parent` for a traced CLONE_THREAD tracee: its
/// tracer sees the thread's exit through `wait(__WALL)` (strace's
/// `+++ exited with N +++` per thread) and gets SIGCHLD. Linux then
/// releases the thread when the tracer reaps it; NARF releases it now, so the
/// queued entry is marked handed-back and the tracer's reap releases nothing.
/// The thread's ptrace rows go with it, or a tracer would keep waiting for a
/// tracee that no longer exists instead of getting ECHILD.
fn notify_tracer_of_thread_exit(pid: u64, tid: u64) {
    let Some(linux_tid) = task_to_linux_tid_raw(tid) else {
        return;
    };
    let Some(tracer) = crate::ptrace::get_task_tracer(linux_tid) else {
        TRACED_THREAD_EXIT.lock().remove(&tid);
        return;
    };
    let tracer_task = linux_tid_to_task_raw(tracer)
        .or_else(|| pid_to_task_raw(tracer))
        .unwrap_or(tracer);
    let status = TRACED_THREAD_EXIT.lock().remove(&tid).unwrap_or_else(|| {
        PENDING_TERMINATION
            .lock()
            .as_ref()
            .and_then(|m| m.get(&pid).map(|t| t.status))
            .unwrap_or(0)
    });
    crate::ptrace::release_process(linux_tid);
    HANDED_BACK.lock().insert(linux_tid, ());
    let entry = PendingExit {
        child_pid: linux_tid,
        status,
        exit_signal: SIGCHLD,
        ptraced: true,
    };
    let _ = notify_parent_of_exit(tracer_task, entry);
}

/// Release a finished non-leader thread from the task registry. Linux does
/// not expose CLONE_THREAD siblings as wait4-reapable zombies; retaining them
/// until the process exits leaks one Task/TCB allocation per pthread and makes
/// sustained thread churn progressively slower.
pub(crate) fn release_exited_thread_task(pid: u64, tid: u64) {
    match pid_to_task_raw(pid) {
        Some(leader_tid) if leader_tid == tid => return,
        Some(_) => {}
        None => {
            // When the last exiting thread of a group is a non-leader
            // `CLONE_THREAD` sibling (e.g. an orphan auto-reaped in
            // `PROCESS_EXIT_OBSERVERS`), `PID_TO_TASK[pid]` is cleared before
            // `release_exited_thread_task` runs. Only non-leader siblings have a
            // `TASK_TO_LINUX_TID` entry (leaders use `pid` directly), so only
            // bail early when `tid` has no `TASK_TO_LINUX_TID` mapping; otherwise
            // its task slot, outer TID, pidfd exit, and `cgroup.threads` leak.
            if task_to_linux_tid_raw(tid).is_none() {
                return;
            }
        }
    }
    notify_tracer_of_thread_exit(pid, tid);
    crate::task::release_task(tid);
    let _mutation = PID_TASK_MUTATION.lock();
    let linux_tid = TASK_TO_LINUX_TID[pid_task_shard(tid)]
        .map
        .lock()
        .as_mut()
        .and_then(|m| m.remove(&tid));
    if let Some(linux_tid) = linux_tid {
        // A PIDFD_THREAD pidfd on this thread now reports its exit.
        crate::pidfd::notify_thread_exit(linux_tid);
        #[cfg(feature = "cgroup")]
        narf_filesystem::cgroupfs::thread_exited(linux_tid);
        if let Some(m) = LINUX_TID_TO_TASK[pid_task_shard(linux_tid)]
            .map
            .lock()
            .as_mut()
        {
            if m.get(&linux_tid) == Some(&tid) {
                m.remove(&linux_tid);
            }
        }
        #[cfg(feature = "container")]
        {
            if let Some(ns) = crate::pid_ns::ns_of(tid) {
                ns.release_outer(linux_tid);
            }
            crate::pid_ns::clear_ns(tid);
        }
        crate::release_pid(crate::ProcessId(linux_tid));
    }
    if let Some(m) = TASK_TO_PID[pid_task_shard(tid)].map.lock().as_mut() {
        m.remove(&tid);
    }
    tgid_member_remove(tid, pid);
}

/// Linux `signal->live`: per-thread-group (per-`pid`) count of live
/// threads. Only ever holds entries for MULTI-threaded groups — a
/// single-threaded process is never inserted (its implicit count is 1)
/// and reports `group_dead` on its sole exit. The last thread to
/// decrement to zero is `group_dead` and runs the process-scoped exit
/// observers exactly once (see `user_task::notify_task_exited`).
const THREAD_GROUP_LIVE_SHARDS: usize = 64;

#[repr(align(64))]
struct ThreadGroupLiveShard {
    groups: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u32>>>,
}

impl ThreadGroupLiveShard {
    const fn new() -> Self {
        Self {
            groups: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

static THREAD_GROUP_LIVE: [ThreadGroupLiveShard; THREAD_GROUP_LIVE_SHARDS] =
    [const { ThreadGroupLiveShard::new() }; THREAD_GROUP_LIVE_SHARDS];

#[inline]
fn thread_group_live_shard(pid: u64) -> &'static ThreadGroupLiveShard {
    &THREAD_GROUP_LIVE[(pid as usize) & (THREAD_GROUP_LIVE_SHARDS - 1)]
}

/// Number of keys across [`THREAD_GROUP_LIVE`]. Most workloads, including the
/// stress-ng wait workers, contain only single-threaded fork children. Let
/// those paths prove that no group expansion is possible with one atomic load
/// instead of taking a shard lock and the pid↔task map lock on every
/// wait/wake operation.
static MULTITHREADED_GROUPS: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn has_multithreaded_groups() -> bool {
    MULTITHREADED_GROUPS.load(Ordering::Acquire) != 0
}

/// A `CLONE_THREAD` child joined thread-group `pid`. The group's
/// implicit main thread counts as 1, so the first extra thread makes
/// the tracked count 2; each subsequent thread adds one.
pub fn thread_group_live_inc(pid: u64) {
    let mut g = thread_group_live_shard(pid).groups.lock();
    let m = g.get_or_insert_with(BTreeMap::new);
    let new_group = !m.contains_key(&pid);
    let e = m.entry(pid).or_insert(1);
    *e = e.saturating_add(1);
    if new_group {
        MULTITHREADED_GROUPS.fetch_add(1, Ordering::Release);
    }
}

/// A thread of group `pid` exited. Returns `true` iff it was the LAST
/// live thread (`group_dead`) — the caller then runs process-scoped
/// teardown exactly once. An untracked group (single-threaded, never
/// `inc`'d) is implicitly its own last thread and returns `true`.
/// Decrement the live count and also report whether this pid belonged to a
/// tracked multi-threaded group. The second result lets exit cleanup avoid a
/// process-registry lookup for ordinary single-threaded fork children.
pub(crate) fn thread_group_live_dec_state(pid: u64) -> (bool, bool) {
    let mut g = thread_group_live_shard(pid).groups.lock();
    let Some(m) = g.as_mut() else {
        return (true, false);
    };
    match m.get_mut(&pid) {
        None => (true, false),
        Some(n) if *n <= 1 => {
            m.remove(&pid);
            let previous = MULTITHREADED_GROUPS.fetch_sub(1, Ordering::Release);
            debug_assert!(previous != 0, "multi-threaded group count underflow");
            (true, true)
        }
        Some(n) => {
            *n -= 1;
            (false, true)
        }
    }
}

pub fn thread_group_live_dec(pid: u64) -> bool {
    thread_group_live_dec_state(pid).0
}

/// Live-thread count of thread-group `pid`. Single-threaded groups are
/// never tracked (their implicit count is 1), so an absent entry reads as
/// 1. Backs /proc/[pid]/status `Threads:` and stat field 20.
pub fn thread_group_live_count(pid: u64) -> u64 {
    if !has_multithreaded_groups() {
        return 1;
    }
    let g = thread_group_live_shard(pid).groups.lock();
    g.as_ref()
        .and_then(|m| m.get(&pid).copied())
        .map(|n| n as u64)
        .unwrap_or(1)
        .max(1)
}

/// Test-only: reset the live-thread accounting.
#[doc(hidden)]
pub fn __test_thread_group_live_reset() {
    for shard in &THREAD_GROUP_LIVE {
        *shard.groups.lock() = Some(BTreeMap::new());
    }
    MULTITHREADED_GROUPS.store(0, Ordering::Release);
}

/// Translate a user-visible ProcessId to the scheduler TaskId. Returns
/// `None` when the pid was never registered (kernel-internal tasks,
/// boot tasks spawned before the table was inited, etc.).
pub fn pid_to_task_raw(pid_raw: u64) -> Option<u64> {
    PID_TO_TASK[pid_task_shard(pid_raw)]
        .map
        .lock()
        .as_ref()
        .and_then(|m| m.get(&pid_raw).copied())
}

/// Translate a scheduler TaskId to the user-visible ProcessId registered
/// at fork/spawn time. Returns `None` when the task has no registered
/// ProcessId (kernel-only tasks, test stubs).
/// The system call a stackful task is parked in, for the scheduler's
/// park-with-CPU-local-state report (`set_park_syscall_hook`): fills
/// `syscall` with `[nr, arg0..arg5, user_sp, user_pc]` and returns true, or
/// returns false when the task is not a user task in a system call or its
/// registry shard is contended.
///
/// Runs on the parking task's own stack just before it switches out, so the
/// registry is only `try_lock`ed, no reference is cloned and nothing
/// allocates.
pub fn park_syscall_frame(task_raw: u64, syscall: &mut [u64; 9]) -> bool {
    crate::task::try_with_task(task_raw, |task| task.uctx.blocked_syscall_frame())
        .flatten()
        .map(|frame| *syscall = frame)
        .is_some()
}

pub fn task_to_pid_raw(task_raw: u64) -> Option<u64> {
    if let Some((pid, _uid, _gid)) = crate::task::current_cached_identity(task_raw) {
        return Some(pid);
    }
    TASK_TO_PID[pid_task_shard(task_raw)]
        .map
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task_raw).copied())
}

/// Exit observer registered by `wait_init`. Called when a polled
/// user task transitions to Exited:
///
///   1. Pushes (child_pid, status) onto the parent's pending-exits
///      queue so a future wait4 can reap it.
///   2. Sets SIGCHLD (17) pending on the parent so the parent's
///      signal handler (if installed) is invoked on the next trap
///      return.  POSIX 2017 §2.4.3: "If a process is stopped or
///      terminated by a signal, SIGCHLD shall be generated for its
///      parent process."
///
/// Status: the user-supplied exit code from sys_exit_task is not yet
/// threaded through EXIT_REASON_EXITED to here — normal exits record
/// 0 (WIFEXITED with WEXITSTATUS=0). Signal-induced exits go through
/// `stage_pending_termination` (set by `default_signal_delivery` /
/// `default_sync_signal_delivery` when no handler is installed and
/// the default action is Terminate/CoreDump); we drain it here and
/// publish the WIFSIGNALED-shaped wstatus to wait4.
/// THREAD-scoped exit observer: per-`tid` teardown that runs for EVERY
/// exiting thread (not just the group's last). Keyed on the scheduler
/// TaskId, so a `CLONE_THREAD` sibling releases its OWN fd-table ref
/// and job-control state; the shared fd table (one `Arc` per thread)
/// frees when the last sibling detaches.
fn on_thread_exit(_pid: u64, tid: u64) {
    // A task that ran its own exit gave its descriptor table up there
    // (`group_exec::finish_exit`). One that the executor dropped did not, and
    // has no stack to wait on a filesystem with.
    crate::fd::detach_dropped(tid);
    // Linux `exit_signals`: an exiting thread no longer holds up a group stop,
    // and shared signals it could have taken go to a sibling
    // (`retarget_shared_pending(tsk, ~blocked)`). If it was the last thread
    // the stop waited for, the parent hears of the stop now.
    if crate::jobctl::exit_signals(tid) {
        notify_cldstop(tid, None, CLD_STOPPED);
    }
    retarget_shared_pending(tid, !signal_mask_of(tid));
}

/// Translate an outer ProcessId into `observer_task`'s PID-namespace view for
/// REPORTING to userspace — clone/fork/wait return values, `si_pid`, getppid,
/// `/proc/<pid>/stat` PPid, pidfd fdinfo, cgroup.procs, SO_PEERCRED. Identity
/// in the root namespace (and, cheaply, in non-`container` builds where the
/// namespace tables are never populated). Centralises the `cfg` gate so the
/// dozens of reporting sites stay uncluttered and can't drift apart.
#[inline]
pub(crate) fn report_pid_to(observer_task: u64, outer: u64) -> u64 {
    #[cfg(feature = "container")]
    {
        crate::pid_ns::self_inner_pid(observer_task, outer)
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = observer_task;
        outer
    }
}

/// Translate a pid ARRIVING from userspace (wait `want_pid`, kill/tgkill
/// target, pidfd_open arg) from `caller_task`'s namespace view into the outer
/// ProcessId the kernel keys on. `None` means the inner pid is not bound in the
/// caller's namespace (→ ESRCH/ECHILD). Identity (`Some(inner)`) in the root
/// namespace / non-`container` builds.
#[inline]
pub(crate) fn accept_pid_from(caller_task: u64, inner: u64) -> Option<u64> {
    #[cfg(feature = "container")]
    {
        crate::pid_ns::resolve_inner_pid(caller_task, inner)
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = caller_task;
        Some(inner)
    }
}

/// Resolve an outer ProcessId — the identity `ProcPidDir` and every per-pid
/// `/proc` hook are handed — to the scheduler TaskId that TaskId-keyed per-task
/// state (fd table, comm, argv, exe, cwd, root, environ/auxv) is stored under.
/// A thread's tid is as good (`/proc/<tid>`, `/proc/<pid>/task/<tid>`).
/// Identity when nothing has the number (already a TaskId, or a bare number). ProcessId-keyed tables (PARENT_OF,
/// thread-group counts, brk) use the ProcessId directly and must NOT go through
/// this. Mirrors the `tid = pid_to_task_raw(pid)` step in `proc_task_info`.
#[inline]
pub(crate) fn proc_pid_to_tid(pid: u64) -> u64 {
    pid_to_task_raw(pid)
        .or_else(|| linux_tid_to_task_raw(pid))
        .unwrap_or(pid)
}

/// PROCESS-scoped exit observer: per-`pid` reap that runs EXACTLY ONCE,
/// on the group's last thread (`group_dead`). Notifies pidfd watchers,
/// and hands the zombie process to its parent
/// (wait4 reap entry + SIGCHLD + waker) — or, if orphaned, releases the
/// task and returns the PID. Running this per thread double-freed the
/// PID pool and the parent's reap queue (the OCI teardown #UD).
/// Linux `tasklist_lock`, for the one pair of paths that must not interleave:
/// a dying thread reparenting its children (`forget_original_parent`, held for
/// write) and a child's exit resolving its parent, publishing its zombie and
/// signalling that parent (`exit_notify` -> `do_notify_parent`, held too).
/// Without it a child could resolve the dying thread, then publish its reap
/// entry after the dying thread had already moved its list to the new
/// reaper — a zombie no surviving thread can wait for. Nothing that can
/// re-enter either path (a task or pid release) runs under it.
static TASKLIST: narf_lib::sync::IrqSafeSpinLock<()> = narf_lib::sync::IrqSafeSpinLock::new(());

pub(crate) fn on_child_exit(child_pid: u64, child_tid: u64) {
    // `child_tid` is consumed only by the cgroup-gated PIDFD-EXIT probe
    // below; keep it live for the no-cgroup build.
    #[cfg(not(feature = "cgroup"))]
    let _ = child_tid;
    // Capture ptrace routing before release_process removes the tracee row.
    // Linux reports a traced zombie to its tracer first, irrespective of its
    // clone-child exit-signal class.
    // Held from resolving the parent to signalling it (`exit_notify` holds
    // tasklist_lock across `do_notify_parent`), so the parent cannot reparent
    // this child or vanish in between.
    let tasklist = TASKLIST.lock();
    let wait_recipient = get_wait_recipient(child_pid);
    // Namespace and pid↔task cleanup is deferred to release_reaped_task so a
    // zombie's inner PID remains resolvable until wait4/waitid consumes it.
    crate::ptrace::release_process(child_pid);

    // pidfd exit-notification (`pidfd::notify_exit`, Wave-61) is DELIBERATELY
    // deferred: for a PARENTED child it fires only AFTER the PENDING_EXITS reap
    // entry is published below (see the ordering note there). Publishing the
    // pidfd POLLIN before the reapable entry let a systemd-style reaper — which
    // supervises pidfd_spawn children with an EPOLLONESHOT pidfd, so epoll
    // delivers the exit exactly ONCE and disarms — consume its single wake
    // against an empty PENDING_EXITS: `waitid(P_PIDFD)` found nothing, the
    // oneshot never re-fired, and the child stayed an unreaped zombie forever,
    // hanging the boot behind that service's start job (observed as ~15 stuck
    // zombies under a parked `epoll_wait`, each pidfd `last_mask=POLL_IN`,
    // disarmed, with a now-present reap entry). Only reachable with working
    // cross-CPU IPIs (x2APIC), where the notify's resched runs the reaper on
    // another CPU inside the notify→push window.
    let (parent, ptraced, natural_exit_signal) = match wait_recipient {
        Some(recipient) => recipient,
        None => {
            // No registered parent — orphan. No reap entry will ever be pushed,
            // so there is nothing to order the pidfd notify against: notify any
            // pidfd_open()'d watchers now, drain the staged status so a re-used
            // pid doesn't see stale state, release the refcounted Task, and
            // return the PID to the pool immediately since no one will reap it.
            drop(tasklist);
            let _ = crate::pidfd::notify_exit(child_pid);
            let _ = take_pending_termination(child_pid);
            release_reaped_task(child_pid);
            crate::release_pid(crate::ProcessId(child_pid));
            return;
        }
    };
    // A ptrace recipient gets SIGCHLD and can wait on either child class.
    // Otherwise preserve the signal recorded at fork/clone publication.
    let exit_signal = if ptraced {
        SIGCHLD
    } else {
        natural_exit_signal
    };
    let status = take_pending_termination(child_pid).unwrap_or(0);
    let entry = PendingExit {
        child_pid,
        status,
        exit_signal,
        ptraced,
    };
    // (1) Reap entry — for wait4.
    let autoreap = queue_zombie(parent, entry, true);
    // (1b) NOW that the reapable entry is published, notify pidfd watchers. This
    // MUST follow the PENDING_EXITS push (it does not precede it): a reaper woken
    // by this pidfd POLLIN — systemd watches pidfd_spawn children EPOLLONESHOT,
    // one delivery then disarm — must find the entry when it calls
    // `waitid(P_PIDFD)`, or the oneshot is spent and never re-fires. Ordered
    // exactly like the SIGCHLD and wait4 wakes below (all post-push).
    let _pidfd_found = crate::pidfd::notify_process_exit(
        child_pid,
        pid_to_task_raw(child_pid).unwrap_or(child_tid),
    );
    // Diagnostic: a `pidfd_found=false` for a comm systemd pidfd_spawn'd means
    // the pidfd was minted under a DIFFERENT pid than the exit reports (its
    // POLLIN-on-exit never fires; systemd supervises a ghost). Pairs with the
    // PIDFD-MINT line at the CLONE_PIDFD site.
    #[cfg(feature = "cgroup")]
    if narf_filesystem::cgroupfs::cgevt_trace_enabled() {
        use core::fmt::Write as _;
        let comm = proc_comm_of_task(child_tid).unwrap_or_else(|| alloc::string::String::from("?"));
        let _ = writeln!(
            narf_console::Writer,
            "PIDFD-EXIT child_pid={} child_tid={} comm={} pidfd_found={}",
            child_pid,
            child_tid,
            comm,
            _pidfd_found
        );
    }
    // (2) Deliver the clone-selected parent signal. An exit_signal of zero
    // deliberately sends no signal, while the zombie remains waitable via
    // __WCLONE. Linux do_notify_parent follows the same rule.
    // (3) Wake any parent task parked in a blocking wait4.
    signal_parent_of_exit(parent, &entry);
    drop(tasklist);
    if autoreap {
        release_unwaited(&[child_pid]);
    }
}

// ── Per-task pgid table ────────────────────────────────────────────
//
// POSIX setpgid / getpgid manage process-group ids. NARF doesn't
// schedule per-process-group (no session leader semantics today),
// but consumer code (job-control shells, init systems) calls
// setpgid(0, 0) early to become a group leader and expects the
// value to round-trip across getpgid.
//
// Default pgid = pid (each task is its own group leader). Setting
// pgid = 0 in setpgid means "use the target's pid" per POSIX —
// we resolve that in the handler.

static PGID_TABLE: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u64>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

pub fn pgid_init() {
    *PGID_TABLE.lock() = Some(BTreeMap::new());
}

#[doc(hidden)]
pub fn __test_pgid_reset() {
    *PGID_TABLE.lock() = Some(BTreeMap::new());
    crate::task::__test_reset_process_group_ids();
}

/// Test-only: map `task` into process group `pgid` directly (bypassing
/// the setpgid syscall plumbing) so a test can assemble a multi-member
/// foreground group.
#[doc(hidden)]
pub fn __test_set_pgid(task: u64, pgid: u64) {
    let mut g = PGID_TABLE.lock();
    let m = g.get_or_insert_with(BTreeMap::new);
    m.insert(task, pgid);
    crate::task::set_process_group_id(process_state_key(task), pgid);
}

fn read_pgid(target: u64) -> u64 {
    let g = PGID_TABLE.lock();
    g.as_ref()
        .and_then(|m| m.get(&target).copied())
        .unwrap_or(target) // default: pgid == pid
}

// ── pid-space translation at the pgid/sid/tty userspace boundary ───
//
// The kernel keeps pgid/sid/tty-foreground state in TASK-ID space
// (PGID_TABLE, SID_TABLE, console_tty::fg_pgrp are all keyed by /
// valued in TaskId). But `getpid()` reports the *visible* pid
// (task→ProcessId, then PID-namespace translation) — see `sys_getpid`.
// So when a process does `tcsetpgrp(getpid())` / `setpgid` / reads
// `getpgrp()`, the userspace value is a visible pid while the kernel
// table is a task id. Under the `container` feature those two spaces
// diverge (e.g. getty task 14 ↔ visible pid 2), and the mismatch makes
// `tty_background_access` see a foreground leader as "background" and
// SIGTTIN-stop it — which hung getty at the login read.
//
// These two helpers translate at the syscall boundary so the internal
// tables stay task-id-keyed while userspace consistently sees visible
// pids. In the non-container build the two spaces coincide and both are
// the identity (getpid returns the task id), so behaviour is unchanged.
#[cfg(feature = "container")]
pub(crate) fn pgid_to_user(task_space_id: u64) -> u64 {
    if task_space_id == 0 {
        return 0;
    }
    let outer = task_to_pid_raw(task_space_id).unwrap_or(task_space_id);
    report_pid_to(current_task_id(), outer)
}
#[cfg(not(feature = "container"))]
#[inline]
pub(crate) fn pgid_to_user(task_space_id: u64) -> u64 {
    // Non-container: visible pid == ProcessId. Translate the internal TaskId
    // table value to the visible pid (identity for tasks with no registered
    // pid, e.g. kernel-internal). Keeps the pgid/sid/tty boundary consistent
    // with getpid(), which also reports the visible ProcessId.
    if task_space_id == 0 {
        return 0;
    }
    task_to_pid_raw(task_space_id).unwrap_or(task_space_id)
}

#[cfg(feature = "container")]
pub(crate) fn pgid_from_user(user_pid: u64) -> u64 {
    if user_pid == 0 {
        return 0;
    }
    // `user_pid` is a pid/pgid in the CALLER's pid namespace (Linux resolves
    // both setpgid/getpgid/kill(-pgid)/TIOCSPGRP arguments via
    // find_task_by_vpid — a virtual lookup). The pgid/sid/tty tables key on
    // TaskId, reached through the OUTER ProcessId, so translate inner -> outer
    // FIRST. Skipping this (the old `pid_to_task_raw(inner)`) resolved an
    // in-namespace pgid to whatever ROOT-namespace process owned the same
    // number — which for job control means signalling a host process group.
    // An inner pid not bound in the caller's namespace has no valid target;
    // return 0 (matches no real task) so delivery fails safe rather than
    // aliasing a same-numbered host task.
    match accept_pid_from(current_task_id(), user_pid) {
        Some(outer) => pid_to_task_raw(outer).unwrap_or(outer),
        None => 0,
    }
}
#[cfg(not(feature = "container"))]
#[inline]
pub(crate) fn pgid_from_user(user_pid: u64) -> u64 {
    // Non-container: visible pid == ProcessId. Translate the user-supplied
    // visible pid to the internal TaskId the pgid/sid/tty tables key on
    // (identity when unregistered).
    if user_pid == 0 {
        return 0;
    }
    pid_to_task_raw(user_pid).unwrap_or(user_pid)
}

/// Process-group id of the currently-polling task. Returns the
/// task's own TaskId when no explicit `setpgid` mapping exists
/// (Linux semantics: a process's pgid defaults to its pid until
/// the process or its parent calls `setpgid`). Returns 0 only
/// when no task is currently scheduled (boot / kernel context).
pub fn current_task_pgid() -> u64 {
    if let Some(pgid) = crate::task::current_process_group_id() {
        return pgid;
    }
    let me = current_task_id();
    if me == 0 {
        return 0;
    }
    read_pgid(me)
}

// ── Per-task session-id table ──────────────────────────────────────
//
// POSIX setsid creates a new session with the caller as the
// leader. NARF doesn't model sessions for scheduling but the
// state round-trips so init/job-control consumers see the
// expected behaviour.

static SID_TABLE: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u64>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

pub fn sid_init() {
    *SID_TABLE.lock() = Some(BTreeMap::new());
}

#[doc(hidden)]
pub fn __test_sid_reset() {
    *SID_TABLE.lock() = Some(BTreeMap::new());
}

#[doc(hidden)]
pub fn __test_set_sid(task: u64, sid: u64) {
    let mut g = SID_TABLE.lock();
    g.get_or_insert_with(BTreeMap::new).insert(task, sid);
}

fn read_sid(target: u64) -> u64 {
    let g = SID_TABLE.lock();
    g.as_ref()
        .and_then(|m| m.get(&target).copied())
        .unwrap_or(target) // default: sid == pid
}

/// Linux `p->signal->leader` — set ONLY by `setsid()`, never by fork.
///
/// This must not go through [`read_sid`], whose `unwrap_or(target)` default
/// ("sid == pid") is a convenience for readers and cannot tell a real session
/// leader apart from a task that has simply never appeared in the table.
/// `sys_setsid` publishes an EXPLICIT `sid_rows.insert(task, task)` row, so a
/// leader is exactly "has a row, and that row names itself". Using the
/// defaulted reader here would have made `setpgid` report -EPERM for every
/// task that never called setsid — the opposite of the intended check.
fn is_session_leader(target: u64) -> bool {
    let g = SID_TABLE.lock();
    g.as_ref()
        .and_then(|m| m.get(&target).copied())
        .is_some_and(|sid| sid == target)
}

/// Linux `session_of_pgrp`: resolve an internal process-group id to the
/// session of one live member. The current task is checked explicitly because
/// syscall-unit fixtures need not populate the scheduler task registry.
fn session_of_pgrp(pgrp: u64) -> Option<u64> {
    let current = process_state_key(current_task_id());
    if current != 0 && read_pgid(current) == pgrp {
        return Some(read_sid(current));
    }

    let members: alloc::vec::Vec<u64> = PGID_TABLE
        .lock()
        .as_ref()
        .map(|m| {
            m.iter()
                .filter_map(|(&task, &group)| (group == pgrp).then_some(task))
                .collect()
        })
        .unwrap_or_default();
    members
        .into_iter()
        .find(|&task| crate::task::task_get(task).is_some())
        .map(read_sid)
        .or_else(|| {
            (crate::task::task_get(pgrp).is_some() && read_pgid(pgrp) == pgrp)
                .then(|| read_sid(pgrp))
        })
}

/// `is_current_pgrp_orphaned` → `will_become_orphaned_pgrp(task_pgrp(current),
/// NULL)`: no process of the running thread's process group has a parent in
/// another group of the same session, init's children aside. A stop signal
/// from the terminal does not stop such a group: nobody could continue it.
pub(crate) fn is_current_pgrp_orphaned() -> bool {
    let pgrp = read_pgid(process_state_key(current_task_id()));
    !pgrp_processes(pgrp).into_iter().any(|(process, _)| {
        let pid = task_to_pid_raw(process).unwrap_or(process);
        let Some(parent) = parent_of_get(pid) else {
            return false;
        };
        if task_to_pid_raw(parent).unwrap_or(parent) == INIT_PID {
            return false;
        }
        let parent = process_state_key(parent);
        read_pgid(parent) != pgrp && read_sid(parent) == read_sid(process)
    })
}

/// The session id of the current task, in the visible-pid space userspace
/// sees. Backs the `TIOCGSID` console ioctl (`tcgetsid(3)`), which getty
/// and login use to confirm they own the tty's session after `TIOCSCTTY`.
pub fn current_task_sid_user() -> u64 {
    pgid_to_user(read_sid(process_state_key(current_task_id())))
}

/// The current task's process-group id in the visible-pid space — exactly
/// what `getpgrp()` reports (see `sys_getpgrp`). Use this, never the raw
/// [`current_task_pgid`], for any value handed to userspace or compared
/// against a userspace-supplied pgrp; see the number-space note above
/// `pgid_to_user`.
pub fn current_task_pgid_user() -> u64 {
    if let Some(outer) = crate::task::current_process_group_pid() {
        #[cfg(feature = "container")]
        return report_pid_to(current_task_id(), outer);
        #[cfg(not(feature = "container"))]
        return outer;
    }
    // The syscall ABI harness has no scheduler-published Task. Retain its
    // table-backed fallback so synthetic contexts exercise the same contract.
    pgid_to_user(current_task_pgid())
}

/// Current task's parent pid in the caller's namespace view, from the
/// `Task`-local parent mirror — the `getppid` fast path (Linux
/// `task_tgid_vnr(rcu_dereference(current->real_parent))` is two
/// derefs; this is one atomic load plus the namespace translation).
/// `None` when the mirror is unfilled, so the caller falls back to the
/// `PARENT_OF` lookup and fills the mirror from it.
pub fn current_task_ppid_user() -> Option<u64> {
    let outer = crate::task::current_parent_pid()?;
    #[cfg(feature = "container")]
    return Some(report_pid_to(current_task_id(), outer));
    #[cfg(not(feature = "container"))]
    return Some(outer);
}

/// Child inherits the parent's process-group id (POSIX fork semantics).
/// Without this a forked child defaults to pgid == its own pid, which
/// would place a shell-launched foreground job in a *different* group than
/// the terminal's foreground pgrp and spuriously trip SIGTTIN on its first
/// console read. A job-control shell still moves the child into a new
/// group explicitly via setpgid.
pub fn pgid_fork(parent: u64, child: u64) {
    // Keep the authoritative index and the child's lock-free cache coherent
    // under the same writer lock. The child is registered but not runnable,
    // so it cannot observe the pre-inheritance default.
    let mut pgids = PGID_TABLE.lock();
    let pg = pgids
        .as_ref()
        .and_then(|m| m.get(&parent).copied())
        .unwrap_or(parent);
    crate::task::inherit_process_group_id(parent, child, pg);
    pgids.get_or_insert_with(BTreeMap::new).insert(child, pg);
}

/// Child inherits the parent's session id (POSIX fork semantics).
pub fn sid_fork(parent: u64, child: u64) {
    let sid = read_sid(parent);
    if let Some(m) = SID_TABLE.lock().as_mut() {
        m.insert(child, sid);
    }
}

// ── Per-task controlling-tty table (Wave-76) ───────────────────────
//
// `TIOCSCTTY` on a PTY slave records the slave's PTY index here.
// `setsid()` clears the slot (a new session has no controlling tty).
// Close-of-master would normally deliver SIGHUP to every task in
// the slave's session; that wiring is deferred — the slot is read
// only by the controlling-tty smoke test for now.

static CTTY_TABLE: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u32>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// CTTY_TABLE sentinel: the boot console (`/dev/console`). Equals
/// `narf_filesystem::TTY_ID_CONSOLE` so a task's ctty value can be
/// compared directly against a FileOps `tty_id()`. PTY entries store the
/// small `/dev/pts/<N>` index, which never collides with this.
pub const CTTY_CONSOLE: u32 = narf_filesystem::TTY_ID_CONSOLE;

/// CTTY_TABLE value for `/dev/ttyS0`, the UART's tty.
pub const CTTY_SERIAL0: u32 = narf_filesystem::TTY_ID_SERIAL0;

/// CTTY_TABLE sentinel: explicitly no controlling tty (a session leader
/// detached via setsid). Distinct from an absent entry, which means "the
/// boot-console default".
pub const CTTY_DETACHED: u32 = 0xFFFF_FFFF;

/// The controlling terminal of `task`, resolved against the boot default:
/// absent → the boot console (every task starts attached to it);
/// `CTTY_DETACHED` → none (setsid'd, not yet re-acquired); `CTTY_CONSOLE`
/// → the console; any other value → that PTY index. `None` means the task
/// has no controlling terminal.
pub fn task_ctty(task: u64) -> Option<u32> {
    let task = process_state_key(task);
    match CTTY_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).copied())
    {
        None => Some(narf_filesystem::console_tty::console().tty_id()),
        Some(CTTY_DETACHED) => None,
        Some(v) => Some(v),
    }
}

/// Record the boot console as `task`'s controlling terminal — the console
/// `TIOCSCTTY` path (mirrors `set_controlling_tty` for PTY slaves).
pub fn set_controlling_tty_console(task: u64) {
    set_controlling_console_tty(task, narf_filesystem::console_tty::console().tty_id());
}

/// Record the console tty `tty_id` (the VT tty or `ttyS0`) as `task`'s
/// controlling terminal — the `TIOCSCTTY` path of those ttys' nodes.
pub fn set_controlling_console_tty(task: u64, tty_id: u32) {
    let task = process_state_key(task);
    if let Some(m) = CTTY_TABLE.lock().as_mut() {
        m.insert(task, tty_id);
    }
}

/// Detach `task` from its controlling terminal — the `TIOCNOTTY` path.
/// Marks the slot `CTTY_DETACHED` (a distinct state from the boot-console
/// default) so `task_ctty` resolves to "no controlling terminal", matching
/// what `setsid()` does. A subsequent `open` without `O_NOCTTY` or an
/// explicit `TIOCSCTTY` re-acquires one.
pub fn detach_controlling_tty(task: u64) {
    let task = process_state_key(task);
    if let Some(m) = CTTY_TABLE.lock().as_mut() {
        m.insert(task, CTTY_DETACHED);
    }
}

/// Child inherits the parent's controlling terminal (POSIX fork). Only an
/// explicit entry needs copying — absence already resolves to the console
/// default for both parent and child.
pub fn ctty_fork(parent: u64, child: u64) {
    let parent = process_state_key(parent);
    let child = process_state_key(child);
    let raw = CTTY_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&parent).copied());
    if let Some(v) = raw {
        if let Some(m) = CTTY_TABLE.lock().as_mut() {
            m.insert(child, v);
        }
    }
}

/// Fused fork inheritance for the three job-control tables: process group
/// ([`pgid_fork`]), session ([`sid_fork`]), and controlling terminal
/// ([`ctty_fork`]).
///
/// Fork used to call the three separately, and the session and ctty arms
/// each took their table lock TWICE — once to read the parent row, once to
/// insert the child row. This does one pass over the three tables, with
/// the session and ctty rows read and written under a single acquisition
/// each. The individual functions stay for the abi_proc tests that
/// exercise each table on its own. Semantics are
/// identical: a missing parent row defaults exactly as the separate calls
/// default (pgid/sid fall back to the parent id; an absent ctty row stays
/// absent and resolves to the console default for both).
pub(crate) fn job_control_fork(parent: u64, child: u64) {
    {
        let mut pgids = PGID_TABLE.lock();
        let pg = pgids
            .as_ref()
            .and_then(|m| m.get(&parent).copied())
            .unwrap_or(parent);
        crate::task::inherit_process_group_id(parent, child, pg);
        pgids.get_or_insert_with(BTreeMap::new).insert(child, pg);
    }
    {
        let mut g = SID_TABLE.lock();
        let sid = g
            .as_ref()
            .and_then(|m| m.get(&parent).copied())
            .unwrap_or(parent);
        if let Some(m) = g.as_mut() {
            m.insert(child, sid);
        }
    }
    {
        let parent = process_state_key(parent);
        let child = process_state_key(child);
        let mut g = CTTY_TABLE.lock();
        if let Some(v) = g.as_ref().and_then(|m| m.get(&parent).copied()) {
            if let Some(m) = g.as_mut() {
                m.insert(child, v);
            }
        }
    }
}

pub fn ctty_init() {
    *CTTY_TABLE.lock() = Some(BTreeMap::new());
}

#[doc(hidden)]
pub fn __test_ctty_reset() {
    *CTTY_TABLE.lock() = Some(BTreeMap::new());
}

/// Look up the controlling tty for `task`. Returns the PTY index or
/// `None` if the task has no controlling tty.
pub fn ctty_for(task: u64) -> Option<u32> {
    let task = process_state_key(task);
    CTTY_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).copied())
}

/// Hook installed by `bare_main` so `PtySlave::ioctl(TIOCSCTTY)` can validate
/// and record the caller's controlling tty without depending on this crate.
///
/// `tty_sid` is the tty's current owning session in internal task-id space and
/// `arg` is the Linux TIOCSCTTY argument. Linux permits acquisition only by a
/// session leader without a controlling tty. Repeating the operation for the
/// leader of the tty's existing session succeeds. Stealing another session's
/// tty requires `arg == 1` and trusted `CAP_SYS_ADMIN`; NARF currently exposes
/// no ambient trusted POSIX capability, so that branch is denied with EPERM.
///
/// The returned session and process-group IDs remain in task-id space. The
/// querying syscall translates them into its caller's PID namespace, matching
/// Linux's `pid_vnr()` at query time rather than acquisition time.
pub fn set_controlling_tty(
    pty_index: u32,
    tty_sid: u64,
    arg: usize,
    readable: bool,
) -> Result<(u64, u64), narf_filesystem::FsError> {
    let task = process_state_key(current_task_id());
    let sid = read_sid(task);
    let pgid = read_pgid(task);
    let session_leader = sid == task;

    // Linux checks this idempotent case before rejecting a leader that
    // already has a controlling terminal.
    if session_leader && tty_sid == sid {
        if let Some(m) = CTTY_TABLE.lock().as_mut() {
            m.insert(task, pty_index);
        }
        return Ok((sid, pgid));
    }

    if !session_leader || task_ctty(task).is_some() {
        return Err(narf_filesystem::FsError::OperationNotPermitted);
    }

    if tty_sid != 0 {
        // `arg == 1` is necessary but not sufficient: Linux also requires
        // CAP_SYS_ADMIN. The emulated capget/capset masks are explicitly not
        // trusted authority, so no NARF caller can currently steal a tty.
        let _ = arg;
        return Err(narf_filesystem::FsError::OperationNotPermitted);
    }

    // Linux performs this after the session/ownership checks. There is no
    // authenticated CAP_SYS_ADMIN bridge to bypass FMODE_READ in NARF.
    if !readable {
        return Err(narf_filesystem::FsError::OperationNotPermitted);
    }

    if let Some(m) = CTTY_TABLE.lock().as_mut() {
        m.insert(task, pty_index);
    }
    Ok((sid, pgid))
}

/// `TIOCSCTTY`-on-console hook (installed in `boot_init`): record the boot
/// console as the calling task's controlling terminal.
fn console_tiocsctty(tty_id: u32) {
    let task = current_task_id();
    set_controlling_console_tty(task, tty_id);
    // `tiocsctty` -> `__proc_set_tty`: `tty->pgrp = task_pgrp(current)`.
    // The new controlling session's process group becomes the console's
    // foreground group. Without this the console kept whatever foreground
    // group an earlier session left behind, so the getty that systemd made
    // the console's controlling process (setsid + TIOCSCTTY, StandardInput=
    // tty) was a *background* reader: its first read raised SIGTTIN, it
    // stopped at "login:" and no keystroke ever reached it.
    let pgrp = read_pgid(task);
    if let (true, Some(port)) = (pgrp != 0, narf_filesystem::console_tty::port_by_id(tty_id)) {
        port.set_fg_pgrp(pgrp);
    }
}

/// A console tty's ISIG character: ^C → SIGINT, ^\ → SIGQUIT, ^Z → SIGTSTP
/// to that tty's foreground process group. False when `byte` raises nothing
/// or no member of `pgrp` was found (the caller then falls back).
fn console_isig_to_pgrp(pgrp: u64, byte: u8) -> bool {
    let signum = match byte {
        0x03 => 2,
        0x1C => 3,
        0x1A => 20,
        _ => return false,
    };
    deliver_signal_to_pgrp(pgrp, signum)
}

/// Linux kill_pid(..., priv=1) for the thread which installed VT_PROCESS.
/// Only enqueue/wake here: the VT state lock serializes its handshakes.
fn vt_signal_controller(task: u64, signum: u32) -> bool {
    if task == 0 || signum > 64 || !signal_target_exists(task) {
        return false;
    }
    if signum != 0 {
        let _ = raise_thread_signal(task, signum, GroupSigInfo::Kernel);
    }
    true
}

/// `TIOCNOTTY`-on-console hook: detach the calling task's controlling tty.
fn console_tiocnotty() {
    detach_controlling_tty(current_task_id());
}

/// `TIOCGSID`-on-console hook: the caller's session id (visible-pid space).
fn console_tiocgsid() -> u64 {
    current_task_sid_user()
}

// ── Per-task uid/gid table ─────────────────────────────────────────
//
// POSIX credential IDs participate in DAC, signal and ptrace checks. Store
// kernel-global IDs so entering a user namespace never changes identity.
// User-visible values are translated at the ABI boundary.
//
// Storage is `crate::cred`: an immutable object per task, like `struct cred`.
// Default identity is (uid=0, gid=0) — matches what the prior
// noop_ok stubs returned, so consumers that didn't touch
// setuid/setgid see no change.

// Credentials and supplementary groups use kernel-global IDs, like Linux's
// kuid_t/kgid_t. Only syscall inputs and user-visible outputs are translated.
// An unmapped input is invalid, not the overflow ID (which can be a real user).
fn inode_ids_mapped(task: u64, uid: u32, gid: u32) -> bool {
    #[cfg(feature = "container")]
    {
        let ns = crate::namespaces::current_user_ns(task);
        ns.translate_uid_from_host(uid).is_some() && ns.translate_gid_from_host(gid).is_some()
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = (task, uid, gid);
        true
    }
}

// chown's -1 sentinel is passed through; all other IDs must map.
fn chown_ids_from_user(task: u64, uid: u32, gid: u32) -> Option<(u32, u32)> {
    let uid = if uid == u32::MAX {
        uid
    } else {
        uid_from_user(task, uid)?
    };
    let gid = if gid == u32::MAX {
        gid
    } else {
        gid_from_user(task, gid)?
    };
    Some((uid, gid))
}

/// `from_kuid`: the host's `uid` as the namespace of `task` numbers it.
pub(crate) fn uid_from_host(task: u64, uid: u32) -> Option<u32> {
    #[cfg(feature = "container")]
    {
        crate::namespaces::current_user_ns(task).translate_uid_from_host(uid)
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = task;
        Some(uid)
    }
}

pub(crate) fn uid_from_user(task: u64, uid: u32) -> Option<u32> {
    #[cfg(feature = "container")]
    {
        crate::namespaces::current_user_ns(task).translate_uid_range_to_host(uid, 1)
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = task;
        (uid != u32::MAX).then_some(uid)
    }
}

pub(crate) fn gid_from_user(task: u64, gid: u32) -> Option<u32> {
    #[cfg(feature = "container")]
    {
        crate::namespaces::current_user_ns(task).translate_gid_range_to_host(gid, 1)
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = task;
        (gid != u32::MAX).then_some(gid)
    }
}

fn uid_to_user(task: u64, uid: u32) -> u32 {
    #[cfg(feature = "container")]
    {
        crate::namespaces::current_user_ns(task)
            .translate_uid_from_host(uid)
            .unwrap_or(crate::namespaces::OVERFLOW_ID)
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = task;
        uid
    }
}

fn gid_to_user(task: u64, gid: u32) -> u32 {
    #[cfg(feature = "container")]
    {
        crate::namespaces::current_user_ns(task)
            .translate_gid_from_host(gid)
            .unwrap_or(crate::namespaces::OVERFLOW_ID)
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = task;
        gid
    }
}

/// Reset every task's ids and groups — test hook.
#[doc(hidden)]
pub fn __test_uidgid_reset() {
    crate::cred::update_all(|cred| {
        cred.ids = UidGid::default();
        cred.groups = None;
    });
}

/// Set a task's (fsuid, fsgid) — test hook for the DAC security smoke.
#[doc(hidden)]
pub fn __test_set_fsids(task: u64, fsuid: u32, fsgid: u32) {
    crate::cred::update(task, |cred| {
        let e = &mut cred.ids;
        e.uid = fsuid;
        e.gid = fsgid;
        e.euid = fsuid;
        e.egid = fsgid;
        e.fsuid = fsuid;
        e.fsgid = fsgid;
    });
}

/// `CAP_SYS_PTRACE` — inspect and modify another process's memory and
/// registers regardless of whose it is.
pub(crate) const CAP_SYS_PTRACE: u32 = 19;

/// `__ptrace_may_access` (`kernel/ptrace.c`) — may `caller` trace `target`?
///
/// ```text
/// if (same_thread_group(task, current))       return 0;
/// caller_uid = cred->uid;  caller_gid = cred->gid;   /* REALCREDS */
/// if (uid_eq(caller_uid, tcred->euid) && uid_eq(caller_uid, tcred->suid) &&
///     uid_eq(caller_uid, tcred->uid)  && gid_eq(caller_gid, tcred->egid) &&
///     gid_eq(caller_gid, tcred->sgid) && gid_eq(caller_gid, tcred->gid))
///         goto ok;
/// if (ptrace_has_cap(tcred->user_ns, mode))   goto ok;
/// return -EPERM;
/// ok:
/// if (mm && get_dumpable(mm) != SUID_DUMP_USER && !ptrace_has_cap(..))
///         return -EPERM;
/// ```
///
/// NARF had NO equivalent: `PTRACE_ATTACH` checked that the pid existed,
/// that it was not the caller, and that nothing else was already tracing
/// it. Any task could therefore attach to any other regardless of uid and
/// `PTRACE_POKEDATA` into it, which is a write primitive into a more
/// privileged process.
///
/// Both halves matter and they are not the same question. The credential
/// comparison asks "is this the same user"; the dumpable gate asks "did
/// that user's process ask not to be inspected", which is what a
/// `PR_SET_DUMPABLE(0)` agent (ssh-agent, gpg-agent) relies on to keep a
/// same-uid process out of its key material. Checking only the first
/// leaves that request recorded and unhonoured.
///
/// ALL SIX id comparisons are required, not just the effective pair: a
/// process that has dropped euid but kept a privileged real or saved uid
/// can restore it, so treating it as the caller's peer would hand over a
/// process that is one `setuid` away from being root.
pub(crate) fn ptrace_may_access(caller: u64, target: u64) -> bool {
    ptrace_may_access_mode(caller, target, PtraceCreds::Real)
}

/// Which of the caller's credentials `__ptrace_may_access` compares against
/// the target's: `PTRACE_MODE_REALCREDS` (a syscall naming another process —
/// ptrace, process_vm_*, kcmp) or `PTRACE_MODE_FSCREDS` (a filesystem access
/// to procfs, e.g. `/proc/<pid>/mem`).
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum PtraceCreds {
    Real,
    Fs,
    /// The fs ids of `access_override_creds` (`access(2)`): the real ids, and
    /// the capabilities that go with the real uid.
    Access,
}

/// [`ptrace_may_access`] with an explicit credential mode.
pub(crate) fn ptrace_may_access_mode(caller: u64, target: u64, creds: PtraceCreds) -> bool {
    // `kernel/ptrace.c:298`: `if (same_thread_group(task, current)) return 0;`
    // — a thread may always inspect its own process, sibling threads included.
    if same_thread_group(caller, target) {
        return true;
    }
    // `ptrace_has_cap`, consulted twice below. Capability over the whole
    // system, not over a namespace: NARF's ptrace tables are keyed on the
    // outer pid, so an inner-namespace tracer has already been translated
    // by the time it reaches here.
    let c = read_uidgid(caller);
    let privileged = if creds == PtraceCreds::Access && !issecure(caller, SECURE_NO_SETUID_FIXUP) {
        c.uid == 0 && read_caps(caller).permitted & (1u64 << CAP_SYS_PTRACE) != 0
    } else {
        task_capable(caller, CAP_SYS_PTRACE)
    };
    let t = read_uidgid(target);
    // `if (mode & PTRACE_MODE_FSCREDS) { caller_uid = cred->fsuid; ... }
    //  else { caller_uid = cred->uid; ... }`
    let (caller_uid, caller_gid) = match creds {
        PtraceCreds::Real | PtraceCreds::Access => (c.uid, c.gid),
        PtraceCreds::Fs => (c.fsuid, c.fsgid),
    };
    let same_user = caller_uid == t.euid
        && caller_uid == t.suid
        && caller_uid == t.uid
        && caller_gid == t.egid
        && caller_gid == t.sgid
        && caller_gid == t.gid;
    if !same_user && !privileged {
        return false;
    }
    // The `ok:` label. Reached by EITHER route, so a same-user caller is
    // still refused a non-dumpable target — that is the whole point of the
    // flag, and it is why this is not folded into the branch above.
    if !crate::proc_task::dumpable(target) && !privileged {
        return false;
    }
    // `security_ptrace_access_check`.
    crate::landlock::may_trace(caller, target)
}

fn read_uidgid(task: u64) -> UidGid {
    crate::cred::read(task, |cred| cred.ids)
}

/// Whether the calling task may reach BPF at all.
///
/// Spec §4.10 is "one privilege regime": there is no unprivileged BPF mode and
/// no second set of limits, so *every* entry point that can load, attach, or
/// cause a program to run asks this one question.
///
/// It lives here rather than in `sys_bpf.rs` because `bpf(2)` is not the only
/// such entry point — `PERF_EVENT_IOC_SET_BPF` installs a program on a perf
/// event and the drain then runs it — and a gate that each entry point restates
/// for itself is a gate one of them will forget. `perf_event_open` needs no
/// credential of its own, so this is where the regime is enforced for that path.
pub(crate) fn task_may_use_bpf() -> bool {
    // `kernel/bpf/syscall.c::bpf_token_capable(NULL, CAP_BPF)`, which with no
    // BPF token in play is `bpf_capable()`:
    //
    // ```text
    // static inline bool bpf_capable(void)
    // {
    //         return capable(CAP_BPF) || capable(CAP_SYS_ADMIN);
    // }
    // ```
    //
    // This used to read `euid == 0`, which is the same conflation found in
    // `reboot`, SysV IPC and the mqueue limits: a uid-0 daemon that dropped
    // its capabilities to sandbox itself still loaded and attached programs,
    // while the shape BPF tooling is actually deployed as — `setcap
    // cap_bpf,cap_perfmon+ep /usr/bin/bpftrace`, run by an ordinary user —
    // was refused outright. CAP_BPF exists precisely so that loading a
    // program need not mean total authority over the machine.
    //
    // CAP_SYS_ADMIN is kept as the second arm because Linux keeps it: it is
    // what every pre-5.8 loader asks for, and dropping it here would break
    // callers that predate the split.
    //
    // LINUX-GAP: Linux splits further by program type —
    // `is_net_admin_prog_type` additionally demands CAP_NET_ADMIN (socket
    // filters, XDP, tc) and `is_perfmon_prog_type` CAP_PERFMON (kprobes,
    // tracepoints, perf events). NARF asks this one question for every
    // command and every program type, which spec §4.10 fixes as the design
    // ("no unprivileged mode and no second set of limits"); the per-type
    // split would need the program-type taxonomy carried through the loader
    // first.
    capable(CAP_BPF) || capable(CAP_SYS_ADMIN)
}

/// `CAP_BPF` — "employ privileged BPF operations", split out of
/// CAP_SYS_ADMIN in Linux 5.8 so that a BPF tool need not also be able to do
/// everything else CAP_SYS_ADMIN permits.
pub(crate) const CAP_BPF: u32 = 39;

/// Filesystem identity used when creating Linux-visible inodes outside the
/// generic open path (notably POSIX message queues).
pub(crate) fn current_fs_ids() -> (u32, u32) {
    let ids = read_uidgid(current_task_id());
    (ids.fsuid, ids.fsgid)
}

/// Filesystem identity for a new pseudoterminal slave node, installed as
/// `narf_filesystem::devfs_pty`'s credentials hook.
///
/// Linux stamps `current_fsuid()`/`current_fsgid()` on the `/dev/pts/<N>`
/// inode when `/dev/ptmx` is opened (`fs/devpts/inode.c::devpts_pty_new`),
/// and the node is mode 0620 — so these are what let a non-root session
/// open its own terminal.
/// The calling task's comm and initial-namespace PID (`task->comm`,
/// `task->pid`), for drivers that name the process behind their work
/// (`narf_filesystem::caller`). Non-blocking: the comm read never waits.
pub fn caller_identity(comm: &mut [u8; 16]) -> (u64, usize) {
    let task = current_task_id();
    let pid = task_to_pid_raw(task).unwrap_or(task);
    (pid, proc_comm_of_task_into(task, comm))
}

pub fn pty_open_fs_ids() -> (u32, u32) {
    let ids = read_uidgid(current_task_id());
    (ids.fsuid, ids.fsgid)
}

/// devpts `uid=`/`gid=`: `fs_param_is_uid` / `fs_param_is_gid` take the id in
/// the mounter's user namespace (`make_kuid(fc->user_ns, val)`) and reject
/// one with no mapping there — EINVAL. Returns the kernel (initial-namespace)
/// id, which is what the instance stores and `devpts_show_options` prints.
pub fn devpts_map_mount_id(is_gid: bool, id: u32) -> Option<u32> {
    if id == u32::MAX {
        return None; // INVALID_UID / INVALID_GID
    }
    #[cfg(feature = "container")]
    {
        let ns = crate::namespaces::current_user_ns(current_task_id());
        if is_gid {
            ns.translate_gid_range_to_host(id, 1)
        } else {
            ns.translate_uid_range_to_host(id, 1)
        }
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = is_gid;
        Some(id)
    }
}

/// Session lookups for the job-control tty ioctls: the caller's session,
/// and the session owning `pgrp` (0 when no such process group exists).
///
/// Whether the calling task holds `cap`, for the privileged tty ioctls
/// (TIOCSTI on another terminal, TIOCVHANGUP, TIOCSLCKTRMIOS, and an
/// exclusive-mode open). POSIX capabilities live in the process tables,
/// not the filesystem layer, so the answer is supplied from here.
pub fn pty_capable(cap: u32) -> bool {
    task_capable(current_task_id(), cap)
}

/// Session lookups for the job-control tty ioctls: the caller's session,
/// and the session owning `pgrp` (0 when no such process group exists).
pub fn pty_jobctl_sessions(pgrp: u64) -> (u64, u64) {
    let caller = read_sid(current_task_id());
    if pgrp == 0 {
        // A pure "who am I" query from TIOCGPGRP.
        return (caller, 0);
    }
    // Find any task in that process group, then read ITS session. The two
    // tables are locked one after the other, never nested, so this cannot
    // invert a lock order against the pgid/sid setters.
    let member = {
        let g = PGID_TABLE.lock();
        g.as_ref()
            .and_then(|m| m.iter().find(|(_, &gid)| gid == pgrp).map(|(&t, _)| t))
    };
    match member {
        Some(t) => (caller, read_sid(t)),
        // A process group whose only member is its leader may have no
        // explicit PGID row (pgid == pid by default), so fall back to
        // treating the pgrp id as a task id before declaring ESRCH.
        None => {
            let exists = PGID_TABLE
                .lock()
                .as_ref()
                .map(|m| m.contains_key(&pgrp))
                .unwrap_or(false);
            if exists || read_sid(pgrp) != pgrp {
                (caller, read_sid(pgrp))
            } else {
                (caller, 0)
            }
        }
    }
}

/// The calling task's socket credentials (`struct ucred` shape): its
/// visible pid plus effective uid/gid. Stamped onto every socket end at
/// creation so `SO_PEERCRED` reports the connect-time identity. Automatic
/// message credentials use [`current_scm_ucred`] instead.
/// The calling task's filesystem uid (`current_fsuid()`).
pub fn current_fsuid() -> u32 {
    read_uidgid(current_task_id()).fsuid
}

pub fn current_ucred() -> crate::socket::Ucred {
    let task = current_task_id();
    let cached = crate::task::current_cached_identity(task);
    let (pid, euid, egid) = cached.unwrap_or_else(|| {
        let ids = read_uidgid(task);
        (task_to_pid_raw(task).unwrap_or(task), ids.euid, ids.egid)
    });
    let (uid, gid) = (euid, egid);
    crate::socket::Ucred {
        pid: pid as u32,
        uid,
        gid,
    }
}

/// Credentials stamped on an automatically authenticated socket message.
/// Linux SCM credentials use the sender's real uid/gid, unlike SO_PEERCRED,
/// which snapshots effective ids at connect time.
pub fn current_scm_ucred() -> crate::socket::Ucred {
    let task = current_task_id();
    let ids = read_uidgid(task);
    crate::socket::Ucred {
        pid: task_to_pid_raw(task).unwrap_or(task) as u32,
        uid: ids.uid,
        gid: ids.gid,
    }
}

/// Validate an explicit `SCM_CREDENTIALS` record and translate it into the
/// kernel-global identity stored on the queued message.
///
/// This is Linux `scm_check_creds` + the following `find_get_pid`/`make_k*id`
/// conversion in one boundary helper.  The supplied pid/uid/gid are in the
/// caller's namespace views; socket queues retain outer pid and host-absolute
/// ids so a receiver can translate them into its own views at delivery time.
pub(crate) fn validate_scm_ucred(
    supplied: crate::socket::Ucred,
) -> Result<crate::socket::Ucred, i64> {
    let task = current_task_id();
    let ids = read_uidgid(task);

    #[cfg(feature = "container")]
    let (uid, gid) = {
        let user_ns = crate::namespaces::current_user_ns(task);
        let uid = if user_ns.is_initial() {
            Some(supplied.uid)
        } else {
            user_ns.translate_uid_range_to_host(supplied.uid, 1)
        };
        let gid = if user_ns.is_initial() {
            Some(supplied.gid)
        } else {
            user_ns.translate_gid_range_to_host(supplied.gid, 1)
        };
        (uid.ok_or(EINVAL)?, gid.ok_or(EINVAL)?)
    };
    #[cfg(not(feature = "container"))]
    let (uid, gid) = (supplied.uid, supplied.gid);

    let own_outer_pid = task_to_pid_raw(task).unwrap_or(task);
    let own_visible_pid = report_pid_to(task, own_outer_pid) as u32;
    #[cfg(feature = "container")]
    let may_forge_pid = task_ns_capable(
        task,
        &crate::pid_ns::current_pid_ns(task).owner_user_ns(),
        CAP_SYS_ADMIN,
    );
    #[cfg(not(feature = "container"))]
    let may_forge_pid = task_capable_in_own_ns(task, CAP_SYS_ADMIN);

    let pid_allowed = supplied.pid == own_visible_pid || may_forge_pid;
    let uid_allowed = uid == ids.uid
        || uid == ids.euid
        || uid == ids.suid
        || task_capable_in_own_ns(task, CAP_SETUID);
    let gid_allowed = gid == ids.gid
        || gid == ids.egid
        || gid == ids.sgid
        || task_capable_in_own_ns(task, CAP_SETGID);
    if !pid_allowed || !uid_allowed || !gid_allowed {
        return Err(EPERM);
    }

    let outer_pid = if supplied.pid == own_visible_pid {
        own_outer_pid
    } else {
        accept_pid_from(task, u64::from(supplied.pid)).ok_or(ESRCH)?
    };
    // Linux's `find_get_pid` rejects an authorised but nonexistent pid.  The
    // caller's own pre-registration boot task is the sole useful fallback.
    if outer_pid != own_outer_pid && pid_to_task_raw(outer_pid).is_none() {
        return Err(ESRCH);
    }

    Ok(crate::socket::Ucred {
        pid: outer_pid as u32,
        uid,
        gid,
    })
}

/// Calling task's supplementary groups in host-absolute form, suitable for
/// capture in a Unix socket peer-credential snapshot.
pub fn current_groups() -> alloc::vec::Vec<u32> {
    read_groups(current_task_id())
}

/// Translate host-absolute supplementary groups into the reader's user
/// namespace. Groups not mapped into that namespace are omitted, matching
/// Linux's peer-group visibility rules without aliasing them to overflow IDs.
pub fn report_groups_to(_reader: u64, groups: &[u32]) -> alloc::vec::Vec<u32> {
    #[cfg(feature = "container")]
    {
        let ns = crate::namespaces::current_user_ns(_reader);
        if !ns.is_initial() {
            return groups
                .iter()
                .filter_map(|gid| ns.translate_gid_from_host(*gid))
                .collect();
        }
    }
    groups.to_vec()
}

/// Translate host-absolute socket credentials into `reader`'s PID and user
/// namespace views. Unmapped uid/gid values surface as the Linux overflow id
/// instead of aliasing a privileged in-namespace identity.
pub fn report_ucred_to(reader: u64, mut cred: crate::socket::Ucred) -> crate::socket::Ucred {
    cred.pid = report_pid_to(reader, cred.pid as u64) as u32;
    #[cfg(feature = "container")]
    {
        let ns = crate::namespaces::current_user_ns(reader);
        if !ns.is_initial() {
            cred.uid = ns
                .translate_uid_from_host(cred.uid)
                .unwrap_or(crate::namespaces::OVERFLOW_ID);
            cred.gid = ns
                .translate_gid_from_host(cred.gid)
                .unwrap_or(crate::namespaces::OVERFLOW_ID);
        }
    }
    cred
}

/// SECURITY-CRITICAL single funnel for every filesystem `Accessor`.
///
/// Credentials and inode owners are kernel-global IDs, so no namespace
/// translation occurs during a DAC decision. Unmapped user-visible IDs never
/// replace the inherited identity, including supplementary groups.
///
/// EVERY production code path that builds a `narf_filesystem::Accessor`
/// for a real syscall MUST go through here — or through
/// [`accessor_for_inode`], which wraps it.
///
/// The grep that guarded this used to look for `Accessor {…}` literals and
/// so missed `Accessor::new`, whose convenience derivation of `dac_override`
/// from `uid == 0` is the very thing this funnel exists to stop.
/// `mqueuefs::open` was built that way and answered a real DAC question
/// with it. Both spellings are production holes; grep for both.
/// NOTE: the DAC capability flags this returns are NOT safe to pair with
/// an arbitrary inode — see [`accessor_for_inode`], which clears them for
/// a file whose owners are unmapped in the caller's user namespace. Use
/// this directly only when no inode is involved (e.g. building a FUSE
/// request context, which needs the ids alone).
pub(crate) fn current_accessor(task: u64) -> narf_filesystem::Accessor {
    // One snapshot answers everything below: the groups and both DAC
    // capabilities belong to the same credential as the ids.
    let cred = crate::cred::snapshot(task);
    let acc = cred.ids;
    // Supplementary groups are part of the identity, not an extra. Linux's
    // group triplet test is in_group_p(), which matches the fsgid OR any
    // group from setgroups(2). Dropping them here demotes the process to the
    // "other" triplet for every file owned by a group it holds only
    // supplementarily — which is precisely how kwin lost /dev/dri/card0
    // (crw-rw---- root:video) despite narf being in `video`, and with it the
    // whole Plasma session.
    let groups = cred
        .groups
        .as_deref()
        .map_or_else(alloc::vec::Vec::new, <[u32]>::to_vec);
    let effective_caps = cred.caps.effective;
    #[cfg(feature = "container")]
    {
        if cred.user_ns.as_ref().is_some_and(|ns| !ns.is_initial()) {
            return narf_filesystem::Accessor {
                uid: acc.fsuid,
                gid: acc.fsgid,
                groups,
                // A task in a non-initial user namespace has no authority
                // over host-owned inodes, irrespective of its in-namespace
                // effective capability set.
                dac_override: false,
                dac_read_search: false,
            };
        }
    }
    // Root (host) user-ns, or container feature off: identity.
    narf_filesystem::Accessor {
        uid: acc.fsuid,
        gid: acc.fsgid,
        groups,
        // The DAC overrides come from the EFFECTIVE capability set, not
        // from `uid == 0`. Those are different questions: a uid-0 service
        // that dropped CAP_DAC_OVERRIDE to sandbox itself was still
        // omnipotent under the old test, and a non-root task granted the
        // capability was still locked out.
        dac_override: effective_caps & (1u64 << CAP_DAC_OVERRIDE) != 0,
        dac_read_search: effective_caps & (1u64 << CAP_DAC_READ_SEARCH) != 0,
    }
}

/// Calling task's fsuid in the host inode-id space, without materialising the
/// supplementary groups or capability snapshot needed only by a full DAC
/// decision. This is the Linux owner-first `acl_permission_check` fast path.
fn current_host_fsuid(task: u64) -> u32 {
    read_uidgid(task).fsuid
}

fn fuse_request_context() -> narf_filesystem::fuse_conn::FuseRequestContext {
    let task = current_task_id();
    let accessor = current_accessor(task);
    narf_filesystem::fuse_conn::FuseRequestContext {
        uid: accessor.uid,
        gid: accessor.gid,
        pid: task_to_pid_raw(task).unwrap_or(task) as u32,
    }
}

/// Test-only window onto the DAC funnel so the security smoke can
/// assert the exact host-id translation `sys_open` would use.
#[cfg(feature = "container")]
#[doc(hidden)]
pub fn __test_current_accessor(task: u64) -> narf_filesystem::Accessor {
    current_accessor(task)
}

// ── DAC: path-walk search permission ───────────────────────────────
//
// `narf_filesystem::posix_access_ok` is the discretionary check on a
// single inode, and `sys_open` / `access(2)` already use it. What was
// missing is Linux's check on the PATH: `link_path_walk` requires
// MAY_EXEC (search) on every directory it traverses, which is what makes
// a 0700 directory actually hide its contents from other users. Without
// it, a caller who could not open the directory could still stat straight
// through it to a file inside.

/// Does `task` hold search (MAY_EXEC) permission on the directory at
/// `path`? Built on the same `posix_access_ok` the open path uses, so
/// there is one DAC algorithm in the tree rather than two.
/// `kernel/capability.c::capable_wrt_inode_uidgid` — a DAC override
/// applies only to an inode whose owners are MAPPED in the caller's user
/// namespace:
///
/// ```text
/// return ns_capable(ns, cap) && privileged_wrt_inode_uidgid(ns, idmap, inode);
/// /* ... which is kuid_has_mapping(ns, i_uid) && kgid_has_mapping(ns, i_gid) */
/// ```
///
/// This is not a refinement, it is the whole containment property. A task
/// that is root INSIDE a user namespace holds the full capability set
/// there; without the mapping test that capability would also override DAC
/// on HOST files the namespace has no view of, and unprivileged user
/// namespaces would be a way to read /etc/shadow. The previous `uid == 0`
/// check got this right by accident, because an unmapped in-ns root
/// translates to OVERFLOW_ID rather than 0.
pub(crate) fn accessor_for_inode(
    task: u64,
    file_uid: u32,
    file_gid: u32,
) -> narf_filesystem::Accessor {
    #[allow(unused_mut)]
    let mut acc = current_accessor(task);
    #[cfg(feature = "container")]
    {
        let uns = crate::namespaces::current_user_ns(task);
        if !uns.is_initial()
            && (uns.translate_uid_from_host(file_uid).is_none()
                || uns.translate_gid_from_host(file_gid).is_none())
        {
            acc.dac_override = false;
            acc.dac_read_search = false;
        }
    }
    if narf_filesystem::has_unmapped_id((file_uid, file_gid)) {
        acc.dac_override = false;
        acc.dac_read_search = false;
    }
    acc
}

/// Test hook for [`accessor_for_inode`] — the per-inode form is the only
/// safe one, so tests must exercise it rather than pairing a bare
/// `current_accessor` with an arbitrary file.
#[doc(hidden)]
pub fn __test_accessor_for_inode(
    task: u64,
    file_uid: u32,
    file_gid: u32,
) -> narf_filesystem::Accessor {
    accessor_for_inode(task, file_uid, file_gid)
}

// ── fs/namei.c: may_create / may_delete ──────────────────────────────
//
// Linux runs a permission check on the PARENT DIRECTORY before any
// namespace-changing operation, and nothing here did: `unlink`, `rmdir`,
// `rename`, `link`, `symlink` and `mknod` all went straight to the
// filesystem. On a world-writable directory that is the whole of `/tmp`'s
// security model — the sticky bit exists precisely so one user cannot
// delete another's file there, and without the check it had no effect at
// all.

/// Linux `CAP_FOWNER` — "bypass permission checks on operations that
/// normally require the filesystem UID of the process to match the UID of
/// the file".
pub(crate) const CAP_FOWNER: u32 = 3;

/// `inode_permission(idmap, dir, MAY_WRITE | MAY_EXEC)` on a parent
/// directory, ACL included.
fn dir_write_permitted(dir: &dyn narf_filesystem::DirOps, task: u64) -> bool {
    let (uid, gid) = dir.dir_owners();
    if narf_filesystem::has_unmapped_id((uid, gid)) {
        return false;
    }
    // Mode-only fast path, for the same reason `open` has
    // `current_host_fsuid`: this now runs on every create and every
    // delete, and the full decision materialises a supplementary-group
    // list and a capability snapshot that the common case never needs.
    //
    // It can only ever GRANT — anything it cannot settle falls through to
    // the full check — and it mirrors `acl_permission_check`'s structure
    // exactly, including the rule that makes each triplet EXCLUSIVE:
    //
    //   * the caller IS the owner: the user triplet alone decides, so
    //     user-wx is a grant (and user-deny still has to fall through,
    //     because CAP_DAC_OVERRIDE may yet allow it);
    //   * the caller is NOT the owner: whichever of group/other applies,
    //     both granting wx means the answer is yes either way — which is
    //     the 0777 and 01777 directories that most creates land in.
    //
    // Only taken when the directory can cheaply say it has no ACL; an ACL
    // replaces the group triplet, so the shortcut would not be sound.
    if dir.access_acl_present() == Some(false) {
        let mode = dir.dir_mode();
        if current_host_fsuid(task) == uid {
            if mode & 0o300 == 0o300 {
                return true;
            }
        } else if mode & 0o033 == 0o033 {
            return true;
        }
    }
    // A directory's ACL is the case that matters most here: `setfacl -m
    // g:staff:rwx /srv/shared` is how a shared directory is built, and
    // checking the mode alone would refuse every member of that group.
    let acl = match poll_blocking(narf_filesystem::acl_of_dir(
        dir,
        narf_filesystem::AclType::Access,
    )) {
        Some(Ok(acl)) => acl,
        // `check_acl` propagates a decode failure rather than falling back
        // to the mode bits; refusing is the safe reading of the same rule.
        Some(Err(_)) => return false,
        None => None,
    };
    narf_filesystem::posix_access_ok_with_acl(
        narf_filesystem::FileOwner {
            uid,
            gid,
            perms: dir.dir_mode(),
            is_dir: true,
        },
        &accessor_for_inode(task, uid, gid),
        narf_filesystem::AccessRequest {
            read: false,
            write: true,
            exec: true,
        },
        acl.as_ref(),
    )
}

/// `fs/namei.c::may_create` — the check every create-like operation makes
/// on the directory it is about to add a name to:
///
/// ```text
/// if (!fsuidgid_has_mapping(dir->i_sb, idmap)) return -EOVERFLOW;
/// return inode_permission(idmap, dir, MAY_WRITE | MAY_EXEC);
/// ```
pub(crate) fn may_create_in(dir: &dyn narf_filesystem::DirOps, task: u64) -> Result<(), i64> {
    let ids = read_uidgid(task);
    if !dir.can_own(ids.fsuid, ids.fsgid) {
        return Err(-EOVERFLOW);
    }
    dir_write_access(dir, task)
}

/// [`may_create_in`] for an open that creates the file (`may_o_create`).
fn may_open_create(
    dir: &dyn narf_filesystem::DirOps,
    task: u64,
) -> Result<(), narf_filesystem::FsError> {
    may_create_in(dir, task).map_err(|errno| match errno {
        errno if errno == -EOVERFLOW => narf_filesystem::FsError::Overflow,
        _ => narf_filesystem::FsError::PermissionDenied,
    })
}

/// [`dir_write_permitted`], -EACCES when it is not.
fn dir_write_access(dir: &dyn narf_filesystem::DirOps, task: u64) -> Result<(), i64> {
    if dir_write_permitted(dir, task) {
        Ok(())
    } else {
        Err(-13) // -EACCES
    }
}

/// `capable_wrt_inode_uidgid(idmap, inode, cap)` — the capability must be
/// held in a user namespace that maps the inode's owner, so a namespaced
/// root cannot use it to reach an inode owned outside its namespace.
fn capable_wrt_inode(task: u64, file_uid: u32, file_gid: u32, cap: u32) -> bool {
    // `privileged_wrt_inode_uidgid`: no namespace maps an id that the
    // inode's mount does not.
    if narf_filesystem::has_unmapped_id((file_uid, file_gid)) {
        return false;
    }
    if !task_capable(task, cap) {
        return false;
    }
    #[cfg(feature = "container")]
    {
        let uns = crate::namespaces::current_user_ns(task);
        if !uns.is_initial()
            && (uns.translate_uid_from_host(file_uid).is_none()
                || uns.translate_gid_from_host(file_gid).is_none())
        {
            return false;
        }
    }
    let _ = (file_uid, file_gid);
    true
}

/// [`capable_wrt_inode`] for CAP_FOWNER, exported for the callers that run
/// `__check_sticky` against something other than a VFS directory entry —
/// POSIX message queues, whose root is 01777 like `/tmp`'s.
pub(crate) fn capable_wrt_inode_fowner(task: u64, file_uid: u32, file_gid: u32) -> bool {
    capable_wrt_inode(task, file_uid, file_gid, CAP_FOWNER)
}

/// `fs/namei.c::__check_sticky`:
///
/// ```text
/// if (vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, inode), fsuid)) return 0;
/// if (vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, dir), fsuid)) return 0;
/// return !capable_wrt_inode_uidgid(idmap, inode, CAP_FOWNER);
/// ```
///
/// Only consulted when the directory carries `S_ISVTX`. `/tmp` is 01777,
/// so this is the rule that stops one user removing another's file there;
/// the owner of the directory and the owner of the victim may both do it,
/// and so may CAP_FOWNER.
fn sticky_permits_removal(dir_uid: u32, victim_uid: u32, victim_gid: u32, task: u64) -> bool {
    let fsuid = read_uidgid(task).fsuid;
    if victim_uid == fsuid || dir_uid == fsuid {
        return true;
    }
    capable_wrt_inode(task, victim_uid, victim_gid, CAP_FOWNER)
}

/// `fs/namei.c::may_delete` — what `unlink`, `rmdir` and the destination
/// side of `rename` require before a name can be removed from `dir`:
/// write+exec on the directory, plus the sticky rule when `S_ISVTX` is set.
///
/// The two failures are deliberately different errnos, as Linux's are: the
/// permission check is -EACCES, the sticky refusal is -EPERM.
pub(crate) fn may_delete_in(
    dir: &dyn narf_filesystem::DirOps,
    victim_uid: u32,
    victim_gid: u32,
    task: u64,
) -> Result<(), i64> {
    // "Inode writeback is not safe when the uid or gid are invalid."
    if narf_filesystem::has_unmapped_id((victim_uid, victim_gid)) {
        return Err(-EOVERFLOW);
    }
    dir_write_access(dir, task)?;
    let (dir_uid, _) = dir.dir_owners();
    if dir.dir_mode() & 0o1000 != 0
        && !sticky_permits_removal(dir_uid, victim_uid, victim_gid, task)
    {
        return Err(-EPERM); // -EPERM
    }
    Ok(())
}

/// The owner of the name `leaf` inside `dir`, for [`may_delete_in`],
/// plus the victim's `FS_*_FL` flag word.
///
/// A name that resolves to nothing yields `None`; the caller then reports
/// the ENOENT it would have reported anyway rather than inventing a
/// permission answer about a victim that does not exist.
///
/// The flags ride along so `unlink` can enforce the privileged-victim
/// refusal from this same leaf lookup (#2901 D4) instead of a second
/// full VFS walk (`path_inode_flags`). A directory-only victim has no
/// flag word to read (`DirOps` carries none) and reports 0 — the same
/// answer the walk probe gave there, since the full-path resolve fails
/// for dir-only entries. Note the flags are the LINK's own: the old
/// probe followed the final symlink and read the target's flags, so a
/// symlink naming an immutable file was refused; Linux's `may_delete`
/// checks the victim dentry's inode, so the link's flags are the
/// correct ones.
pub(crate) fn entry_owner(
    dir: &dyn narf_filesystem::DirOps,
    leaf: &str,
) -> Option<(u32, u32, u32)> {
    if let Some(file) = dir.lookup(leaf) {
        let (uid, gid) = file.owners();
        return Some((uid, gid, may_delete_flags(file.as_ref())));
    }
    if let Some(sub) = dir.lookup_dir(leaf) {
        let (uid, gid) = sub.dir_owners();
        return Some((uid, gid, 0));
    }
    poll_blocking(dir.lookup_async(leaf))
        .and_then(|r| r.ok())
        .map(|file| {
            let (uid, gid) = file.owners();
            (uid, gid, may_delete_flags(file.as_ref()))
        })
}

/// [`may_create_in`] for a path whose parent has not been resolved yet.
///
/// A parent that does not resolve is left to the caller: it reports the
/// ENOENT it would have reported anyway, rather than inventing a
/// permission answer about a directory that is not there.
pub(crate) fn check_may_create(path: &str) -> Result<(), i64> {
    let task = current_task_id();
    current_resolve_parent_absolute(path, |_fs, parent, _leaf| may_create_in(&*parent, task))
        .unwrap_or(Ok(()))
}

fn dir_search_permitted(path: &str, task: u64) -> bool {
    let Some(dir) = resolve_dir_absolute(path) else {
        // Nothing to search; the caller reports ENOENT/ENOTDIR itself.
        return true;
    };
    dir_search_permitted_resolved(&*dir, task)
}

/// [`dir_search_permitted`] for a directory the caller ALREADY resolved —
/// chdir/fchdir resolve the target to reject non-directories and then
/// check search permission; re-resolving the same path for the second
/// question doubled their path-walk cost.
fn dir_search_permitted_resolved(dir: &dyn narf_filesystem::DirOps, task: u64) -> bool {
    let search = narf_filesystem::AccessRequest {
        read: false,
        write: false,
        exec: true,
    };
    dir_permitted(dir, task, search)
}

/// `inode_permission(idmap, dir, MAY_READ)`: may `task` open the directory to
/// list it?
fn dir_read_permitted(dir: &dyn narf_filesystem::DirOps, task: u64) -> bool {
    let read = narf_filesystem::AccessRequest {
        read: true,
        write: false,
        exec: false,
    };
    dir_permitted(dir, task, read)
}

/// [`dir_search_permitted_resolved`] or [`dir_read_permitted`].
fn dir_permitted(
    dir: &dyn narf_filesystem::DirOps,
    task: u64,
    request: narf_filesystem::AccessRequest,
) -> bool {
    let (uid, gid) = dir.dir_owners();
    let mode = dir.dir_mode();
    // Every open asks this of every directory on its way, so where the mode
    // alone decides it does so here: see [`dir_write_permitted`]. The owner is
    // never subject to an ACL.
    let wanted = u16::from(request.read) * 0o4 + u16::from(request.exec);
    let others = wanted * 0o11;
    if current_host_fsuid(task) == uid {
        if mode & (wanted << 6) == wanted << 6 {
            return true;
        }
    } else if mode & others == others && dir.access_acl_present() == Some(false) {
        return true;
    }
    let acl = match poll_blocking(narf_filesystem::acl_of_dir(
        dir,
        narf_filesystem::AclType::Access,
    )) {
        Some(Ok(acl)) => acl,
        // `check_acl` propagates a decode failure; refusing is the safe
        // reading of the same rule.
        Some(Err(_)) => return false,
        None => None,
    };
    if narf_filesystem::posix_access_ok_with_acl(
        narf_filesystem::FileOwner {
            uid,
            gid,
            perms: mode,
            is_dir: true,
        },
        &accessor_for_inode(task, uid, gid),
        request,
        acl.as_ref(),
    ) {
        return true;
    }
    // `generic_permission`: either capability, held over the namespace of a
    // directory's owner, grants reading and searching it.
    if [CAP_DAC_READ_SEARCH, CAP_DAC_OVERRIDE]
        .into_iter()
        .any(|cap| capable_wrt_inode(task, uid, gid, cap))
    {
        return true;
    }
    // `proc_fd_permission`: a process may always search and list its own `fd`
    // directory, whoever that belongs to.
    dir.as_any()
        .and_then(|any| any.downcast_ref::<narf_filesystem::procfs::pid_ext::ProcFdDir>())
        .is_some_and(|fds| same_thread_group(task, proc_pid_to_tid(fds.thread())))
}

/// `link_path_walk`'s `may_lookup` (MAY_EXEC) on every directory a walk to
/// `path` traverses, for a path that DID resolve. [`path_lookup_errno`] only
/// classifies failed walks, so without this a file inside a 0700 directory
/// was reachable by anyone who could name it. The root itself is not
/// checked, matching the `path_lookup_errno` walk.
fn path_ancestors_searchable(path: &str, task: u64) -> bool {
    path_searchable_below(path, 0, task)
}

/// [`path_ancestors_searchable`] for a walk that starts `skip` components
/// into `path`: that directory is searched, and none above it.
fn path_searchable_below(path: &str, skip: usize, task: u64) -> bool {
    let trimmed = path.trim_end_matches('/');
    let Some((parent, _leaf)) = trimmed.rsplit_once('/') else {
        return true;
    };
    let mut prefix = alloc::string::String::new();
    for (above, comp) in parent.split('/').filter(|c| !c.is_empty()).enumerate() {
        prefix.push('/');
        prefix.push_str(comp);
        if above + 1 >= skip && !dir_search_permitted(&prefix, task) {
            return false;
        }
    }
    true
}

/// `inode_permission(idmap, inode, mask)` for a node already looked up by
/// path: mode bits plus, for a file-shaped node, its ACCESS ACL (the same
/// `check_acl` step `open` and `access` take). A directory has no xattr
/// surface here, so it is decided on its mode alone, as in `access_path`.
/// Errors are positive errnos: -EACCES on refusal, and an ACL that does not
/// decode is passed through as `check_acl` does rather than falling back to
/// the mode bits.
fn node_permission(
    task: u64,
    file: Option<&dyn narf_filesystem::FileOps>,
    perms: u16,
    uid: u32,
    gid: u32,
    is_dir: bool,
    request: narf_filesystem::AccessRequest,
) -> Result<(), i64> {
    let acl = match file {
        Some(file) if !is_dir => match poll_blocking(narf_filesystem::acl_of_file(
            file,
            narf_filesystem::AclType::Access,
        )) {
            Some(Ok(acl)) => acl,
            Some(Err(narf_filesystem::FsError::Unsupported)) => return Err(EOPNOTSUPP),
            Some(Err(_)) => return Err(EINVAL),
            None => None,
        },
        _ => None,
    };
    if narf_filesystem::posix_access_ok_with_acl(
        narf_filesystem::FileOwner {
            uid,
            gid,
            perms,
            is_dir,
        },
        &accessor_for_inode(task, uid, gid),
        request,
        acl.as_ref(),
    ) {
        Ok(())
    } else {
        Err(EACCES)
    }
}

pub(crate) fn read_groups(task: u64) -> alloc::vec::Vec<u32> {
    crate::cred::groups(task).map_or_else(alloc::vec::Vec::new, |groups| groups.to_vec())
}

/// `groups_search(cred->group_info, gid)`.
pub(crate) fn in_supplementary_groups(task: u64, gid: u32) -> bool {
    crate::cred::groups(task).is_some_and(|groups| groups.contains(&gid))
}

pub(crate) fn write_groups(task: u64, groups: alloc::vec::Vec<u32>) {
    let groups = (!groups.is_empty()).then(|| Arc::from(groups));
    crate::cred::update(task, |cred| cred.groups = groups);
}

/// Change ids that no capability follows; [`change_uids`] is for uids.
fn write_uidgid(task: u64, change: impl FnOnce(&mut UidGid)) {
    crate::cred::commit(task, |cred| change(&mut cred.ids));
}

/// Write `val` into each of the (up to three) user `u32` out-pointers
/// `p0/p1/p2`, skipping NULLs. Returns 0 on success, -1 (EFAULT shape)
/// if any copy_to_user fails. Shared by getresuid / getresgid.
fn write_res_ids(ctx: &mut dyn TrapContext, p0: u64, p1: u64, p2: u64, vals: [u32; 3]) {
    for (p, val) in [p0, p1, p2].into_iter().zip(vals) {
        let buf = val.to_ne_bytes();
        if p != 0 {
            // SAFETY: `p` is a user `uid_t*`/`gid_t*` out-pointer;
            // copy_to_user range-validates the 4-byte write.
            if unsafe { copy_to_user(p, &buf) }.is_err() {
                // `kernel/sys.c::SYSCALL_DEFINE3(getresuid)` is three chained
                // `put_user`s and returns their result, so an unwritable
                // out-pointer is -EFAULT. The sentinel said EPERM, which for
                // a credential query reads as "you may not ask" rather than
                // "your pointer is bad".
                ctx.set_return(errno_ret(EFAULT)); // -EFAULT
                return;
            }
        }
    }
    ctx.set_return(SyscallReturn::ok(0));
}

// ── Per-process rlimit table ───────────────────────────────────────
//
// POSIX getrlimit / setrlimit query and update per-resource soft
// (`rlim_cur`) and hard (`rlim_max`) limits, stored per task. Most limits
// are structural state that round-trips through get/setrlimit; RLIMIT_NOFILE
// is additionally enforced — the open path returns EMFILE once a task holds
// its soft limit of descriptors. (Other authority is capability-based, and
// task resource budgets live in the scheduler's BudgetAccount path.)
//
// Defaults match what real Linux distros surface to a normal user:
//   RLIMIT_CPU     = INFINITY
//   RLIMIT_FSIZE   = INFINITY
//   RLIMIT_DATA    = INFINITY
//   RLIMIT_STACK   = (8 MiB cur, INFINITY max)
//   RLIMIT_CORE    = (0 cur, INFINITY max)
//   RLIMIT_NOFILE  = (1024 cur, 524288 max)
//   RLIMIT_AS      = INFINITY

const RLIMIT_COUNT: usize = crate::rlimit::COUNT;

/// `RLIMIT_NOFILE` — the resource index the descriptor-allocation bound comes
/// from. Named because it is consulted from several syscalls that each used a
/// bare `7`.
const RLIMIT_NOFILE_RESOURCE: usize = 7;

/// Wire-shape pair: rlim_cur followed by rlim_max. Matches the
/// glibc layout the libc shim already exposes.
type RLimitPair = crate::rlimit::Limit;

const RLIM_INFINITY: u64 = !0;

fn default_rlimits() -> [RLimitPair; RLIMIT_COUNT] {
    let mut t = [RLimitPair {
        cur: RLIM_INFINITY,
        max: RLIM_INFINITY,
    }; RLIMIT_COUNT];
    // RLIMIT_STACK = 3.
    t[3] = RLimitPair {
        cur: 8 * 1024 * 1024,
        max: RLIM_INFINITY,
    };
    // RLIMIT_NICE = 13. Linux's default is 0, NOT infinity
    // (`include/asm-generic/resource.h`: `[RLIMIT_NICE] = { 0, 0 }`), and
    // the value is a CEILING ON PRIVILEGE, not on consumption: `can_nice`
    // permits a nice REDUCTION only while `20 - nice <= RLIMIT_NICE`, so a
    // limit of 0 means "may not lower nice at all without CAP_SYS_NICE".
    //
    // Defaulting it to infinity let any task renice itself to -20 and made
    // setpriority's -EACCES arm unreachable by construction — the same
    // everything-is-privileged shape as the capability gaps this branch
    // closes, wearing an rlimit's clothes.
    t[13] = RLimitPair { cur: 0, max: 0 };
    // RLIMIT_RTPRIO = 14. Also `{ 0, 0 }` in Linux's INIT_RLIMITS, and for
    // the same reason: `user_check_sched_setscheduler` lets an unprivileged
    // task enter SCHED_FIFO/SCHED_RR only up to this ceiling. Infinity made
    // every task a real-time-capable one.
    t[14] = RLimitPair { cur: 0, max: 0 };
    // RLIMIT_CORE = 4.
    t[4] = RLimitPair {
        cur: 0,
        max: RLIM_INFINITY,
    };
    // RLIMIT_NOFILE = 7. Soft 1024 / hard 524288, matching systemd's
    // DefaultLimitNOFILE=1024:524288 (systemd-system.conf(5)): the limit a
    // process actually starts with on a systemd Linux desktop (CachyOS
    // included). The kernel's INIT_RLIMITS is 1024/4096
    // (include/asm-generic/resource.h: INR_OPEN_CUR/INR_OPEN_MAX), but
    // systemd applies its default to every unit it starts, so 4096 is a
    // ceiling no desktop program ever sees — and any unprivileged program
    // that raises its hard NOFILE past 4096 got EPERM on NARF where Linux
    // succeeds (perf bench with larger -f/-t, nginx worker_rlimit_nofile).
    // The soft limit is enforced by the open path (EMFILE) and a process
    // raises it via setrlimit up to the hard cap without privilege.
    t[7] = RLimitPair {
        cur: 1024,
        max: 524288,
    };
    // Linux INIT_RLIMITS uses MLOCK_LIMIT (8 MiB) for both soft and hard
    // RLIMIT_MEMLOCK. Keeping infinity here made all new admission paths
    // vacuous until a process explicitly lowered its own limit.
    t[8] = RLimitPair {
        cur: 8 * 1024 * 1024,
        max: 8 * 1024 * 1024,
    };
    // RLIMIT_NPROC = 6. `kernel/fork.c::fork_init` gives init
    // `max_threads / 2`, soft and hard, from the RAM-derived `max_threads`:
    // one user may hold at most half the tasks the machine is sized for.
    // Infinity left every non-root fork bomb to the system-wide bound.
    let nproc = (narf_scheduler::boot_max_threads() / 2) as u64;
    t[RLIMIT_NPROC] = RLimitPair {
        cur: nproc,
        max: nproc,
    };
    // RLIMIT_SIGPENDING = 11: the same.
    t[RLIMIT_SIGPENDING] = t[RLIMIT_NPROC];
    t
}

struct RlimitState {
    /// Rows are keyed by the monotonic thread-group leader TaskId. ProcessIds
    /// are recycled and therefore cannot safely own lifetime-bearing state.
    rows: BTreeMap<u64, alloc::sync::Arc<crate::rlimit::ProcessLimits>>,
}

impl RlimitState {
    fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
        }
    }
}

static RLIMIT_TABLE: narf_lib::sync::IrqSafeSpinLock<Option<RlimitState>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

pub fn rlimit_init() {
    let _mutation = PID_TASK_MUTATION.lock();
    *RLIMIT_TABLE.lock() = Some(RlimitState::new());
    rlimit_refresh_bindings_locked();
}

#[doc(hidden)]
pub fn __test_rlimit_reset() {
    rlimit_init();
}

/// Test-only count of every lifetime-bearing record in the rlimit store.
#[doc(hidden)]
pub fn __test_rlimit_storage_len() -> usize {
    RLIMIT_TABLE
        .lock()
        .as_ref()
        .map_or(0, |state| state.rows.len())
}

/// Prove that enforcement does not consult either transaction lock. The
/// seeded non-default value also rules out accidentally returning defaults.
#[doc(hidden)]
pub fn __test_rlimit_read_once_under_locks(task: u64, resource: usize) -> Option<(u64, u64)> {
    let _identity = PID_TASK_MUTATION.lock();
    if !crate::task::with_task_local(task, |owner| owner.__test_rlimits_use_initial())? {
        return None;
    }
    let limits = rlimit_owner(task);
    limits.transaction(|_| {
        let _index = RLIMIT_TABLE.lock();
        read_rlimit(task, resource).map(|limit| (limit.cur, limit.max))
    })
}

#[doc(hidden)]
pub fn __test_rlimit_read_once(task: u64, resource: usize) -> Option<(u64, u64)> {
    read_rlimit(task, resource).map(|limit| (limit.cur, limit.max))
}

#[doc(hidden)]
pub fn __test_rlimit_retained_update_is_gone(owner: &alloc::sync::Arc<crate::task::Task>) -> bool {
    update_rlimit_atomic(
        owner.tid,
        Some(owner),
        RLIMIT_NOFILE_RESOURCE,
        Some(RLimitPair { cur: 64, max: 200 }),
        true,
    ) == Err(ESRCH)
}

/// Resolve any thread in a group to the leader's never-reused TaskId.
pub(crate) fn process_state_key(task: u64) -> u64 {
    task_to_pid_raw(task)
        .and_then(pid_to_task_raw)
        .unwrap_or(task)
}

/// Only creation, identity rebinding, and reap use this index. Neither hot
/// limit checks nor updates to a registered task take its global lock.
fn rlimit_registry_owner(
    key: u64,
    preferred: Option<alloc::sync::Arc<crate::rlimit::ProcessLimits>>,
) -> alloc::sync::Arc<crate::rlimit::ProcessLimits> {
    RLIMIT_TABLE
        .lock()
        .get_or_insert_with(RlimitState::new)
        .rows
        .entry(key)
        .or_insert_with(|| {
            preferred.unwrap_or_else(|| {
                alloc::sync::Arc::new(crate::rlimit::ProcessLimits::new(default_rlimits()))
            })
        })
        .clone()
}

pub(crate) fn rlimit_for_new_task(
    task: u64,
    pid: u64,
) -> alloc::sync::Arc<crate::rlimit::ProcessLimits> {
    let _mutation = PID_TASK_MUTATION.lock();
    let key = pid_to_task_raw(pid).unwrap_or(task);
    rlimit_registry_owner(key, None)
}

fn rlimit_owner(task: u64) -> alloc::sync::Arc<crate::rlimit::ProcessLimits> {
    crate::task::with_task_local(task, |owner| owner.rlimit_owner())
        .or_else(|| {
            let key = process_state_key(task);
            RLIMIT_TABLE
                .lock()
                .as_ref()
                .and_then(|state| state.rows.get(&key).cloned())
        })
        // A stale /proc snapshot or a synthetic unregistered task must not
        // create a permanent lifetime-index entry merely by reading defaults.
        .unwrap_or_else(|| {
            alloc::sync::Arc::new(crate::rlimit::ProcessLimits::new(default_rlimits()))
        })
}

/// Caller holds PID_TASK_MUTATION. No registry lock is held while taking the
/// task's binding gate and then its old process's transaction lock.
fn rlimit_bind_task_locked(task: u64, limits: alloc::sync::Arc<crate::rlimit::ProcessLimits>) {
    if let Some(owner) = crate::task::task_get(task) {
        owner.rebind_rlimits(limits);
    }
}

fn rlimit_refresh_task_binding_locked(task: u64) {
    let limits = rlimit_registry_owner(process_state_key(task), None);
    rlimit_bind_task_locked(task, limits);
}

fn rlimit_refresh_bindings_locked() {
    for task in crate::task::task_ids() {
        rlimit_refresh_task_binding_locked(task);
    }
}

/// Task::release_task freezes the current limits binding before unregistration
/// and calls here with its binding gate still held. Prepared-child
/// cancellation and non-leader thread retirement use that same release path.
pub(crate) fn rlimit_retire_key(task: u64) {
    if let Some(state) = RLIMIT_TABLE.lock().as_mut() {
        state.rows.remove(&task);
    }
}

/// Internal enforcement reads individual atomic words, like Linux task_rlimit.
/// Syscalls requiring a coherent soft/hard pair use the process transaction.
#[inline]
fn read_rlimit(task: u64, resource: usize) -> Option<RLimitPair> {
    if resource >= RLIMIT_COUNT {
        return None;
    }
    if let Some(limit) =
        crate::task::with_task_local(task, |owner| owner.read_rlimit_once(resource))
    {
        return limit;
    }
    // Early boot and synthetic tests can name a task without an Arc<Task>.
    // Keep that cold compatibility path separate from registered hot reads.
    let key = process_state_key(task);
    let limits = RLIMIT_TABLE
        .lock()
        .as_ref()
        .and_then(|state| state.rows.get(&key).cloned());
    limits.map_or(Some(default_rlimits()[resource]), |limits| {
        limits.read_once(resource)
    })
}

const RLIMIT_NICE: usize = 13;
const RLIMIT_DATA: usize = 2;
const RLIMIT_STACK: usize = 3;
const RLIMIT_MEMLOCK: usize = 8;
const RLIMIT_AS: usize = 9;
const RLIMIT_CPU: usize = 0;
const RLIMIT_NPROC: usize = 6;
const RLIMIT_FSIZE: usize = 1;
const RLIMIT_CORE: usize = 4;
const RLIMIT_SIGPENDING: usize = 11;

/// `SIGXFSZ` — raised when a write or resize is refused by RLIMIT_FSIZE.
/// Its default action is a core dump, so a shell reports the process as
/// killed rather than the write as failed; that is the whole point of the
/// signal accompanying the errno.
const SIGXFSZ: u32 = 25;

/// This task's `RLIMIT_FSIZE` soft limit.
fn fsize_limit(task: u64) -> u64 {
    read_rlimit(task, RLIMIT_FSIZE).map_or(RLIM_INFINITY, |p| p.cur)
}

/// `fs/read_write.c::generic_write_check_limits`, RLIMIT_FSIZE half:
///
/// ```text
/// if (limit != RLIM_INFINITY) {
///         if (pos >= limit) {
///                 send_sig(SIGXFSZ, current, 0);
///                 return -EFBIG;
///         }
///         *count = min(*count, limit - pos);
/// }
/// ```
///
/// Returns the count to write, which may be SHORTER than requested. A write
/// that merely crosses the limit is a SHORT WRITE and a success — only one
/// starting at or past the limit is refused, and only that one raises the
/// signal. Treating the whole thing as all-or-nothing would make `dd` and
/// every `write()` loop report failure where Linux reports progress, and
/// would fire SIGXFSZ on a write that Linux completes.
///
/// Applies to regular files only. Linux reaches this through
/// `generic_write_checks`, which pipes, sockets and most character devices
/// never call — a limit on "maximum file size" has nothing to say about
/// bytes that do not land in a file.
///
/// `is_regular_file` is a closure so the common case — no limit set, which
/// `read_rlimit` answers from one atomic load — costs nothing. Resolving it
/// eagerly would put a `stat()` on every `write(2)`.
fn fsize_check_write(
    task: u64,
    pos: u64,
    count: usize,
    is_regular_file: impl FnOnce() -> bool,
) -> Result<usize, i64> {
    let limit = fsize_limit(task);
    if limit == RLIM_INFINITY || !is_regular_file() {
        return Ok(count);
    }
    if pos >= limit {
        raise_signal_pending(task, SIGXFSZ);
        return Err(EFBIG);
    }
    Ok(count.min((limit - pos) as usize))
}

/// `fs/attr.c::inode_newsize_ok`, RLIMIT_FSIZE half:
///
/// ```text
/// if (inode->i_size < offset) {
///         limit = rlimit(RLIMIT_FSIZE);
///         if (limit != RLIM_INFINITY && offset > limit)
///                 goto out_sig;        /* send_sig(SIGXFSZ); return -EFBIG */
/// ```
///
/// Two details that differ from the write path and are easy to get wrong:
/// the test is `>` against the FINAL size rather than `>=` against a start
/// position, so a truncate to exactly the limit is allowed; and it applies
/// only when the file GROWS — shrinking a file that is already over the
/// limit is always permitted, which is how a process lowers itself back
/// under one.
fn fsize_check_resize(task: u64, current_size: u64, new_size: u64) -> Result<(), i64> {
    if new_size <= current_size {
        return Ok(());
    }
    let limit = fsize_limit(task);
    if limit != RLIM_INFINITY && new_size > limit {
        raise_signal_pending(task, SIGXFSZ);
        return Err(EFBIG);
    }
    Ok(())
}

/// `fs/coredump.c`: `cprm.limit = rlimit(RLIMIT_CORE)`, the ceiling on the
/// core file a fatal signal may write.
pub(crate) fn coredump_limit(task: u64) -> u64 {
    // RLIMIT_CORE is a per-process limit (Linux
    // `signal_struct->rlim`): a worker thread that crashes
    // dumps under the thread-group leader's limit, not a
    // per-thread default. Reading the crashing thread's
    // own row gave worker-thread crashes the stock 0 even
    // with `ulimit -c unlimited` set on the process
    // (issue #2402). Resolve the leader first; fall back
    // to the task itself when no leader is recorded.
    let leader = task_to_pid_raw(task)
        .and_then(pid_to_task_raw)
        .unwrap_or(task);
    read_rlimit(leader, RLIMIT_CORE)
        .or_else(|| read_rlimit(task, RLIMIT_CORE))
        .map_or(RLIM_INFINITY, |p| p.cur)
}

/// Linux `umh_coredump_setup`: a coredump helper runs with `RLIMIT_CORE`
/// `{1, 1}`, so if the helper itself crashes its dump is skipped by the
/// `cprm.limit == 1` recursion guard instead of spawning another helper.
/// Returns whether the set took: false when the task's hard limit is
/// already 0 (raising it needs `CAP_SYS_RESOURCE`), in which case the
/// helper runs with whatever limit it has.
pub(crate) fn set_core_limit_one(task: u64) -> bool {
    update_rlimit_atomic(
        task,
        None,
        RLIMIT_CORE,
        Some(RLimitPair { cur: 1, max: 1 }),
        false,
    )
    .is_ok()
}

/// What `fs/coredump.c` takes from the dying task's credentials and mm.
pub(crate) struct CoredumpIdentity {
    /// `cred->uid` / `cred->gid`, the `%u` / `%g` of a core file name.
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// `current_fsuid()` / `current_fsgid()`, the owner of the core file.
    pub(crate) fsuid: u32,
    pub(crate) fsgid: u32,
    /// `__get_dumpable(mm->flags) != SUID_DUMP_DISABLE`.
    pub(crate) dumpable: bool,
}

pub(crate) fn coredump_identity(task: u64) -> CoredumpIdentity {
    let ids = read_uidgid(task);
    CoredumpIdentity {
        uid: ids.uid,
        gid: ids.gid,
        fsuid: ids.fsuid,
        fsgid: ids.fsgid,
        dumpable: crate::proc_task::dumpable(task),
    }
}

/// `SIGXCPU` — the soft-limit warning. Its default action terminates, so a
/// process that wants the warning has to handle or block it.
const SIGXCPU: u32 = 24;

/// Linux RT watchdog: microseconds of CPU service since an actual block.
/// Preemption and sched_yield do not reset it. Limits belong to the process;
/// service belongs to the calling thread. Re-arm soft warnings every second.
pub fn realtime_watchdog_tick() {
    let runtime = narf_scheduler::stackful::current_realtime_runtime_ns() / 1_000;
    if runtime == 0 {
        return;
    }
    let task = current_task_id();
    let Some(limits) = read_rlimit(task, 15) else {
        return;
    };
    if limits.cur == RLIM_INFINITY {
        return;
    }
    let Some(pid) = task_to_pid_raw(task) else {
        return;
    };
    if limits.max != RLIM_INFINITY && runtime >= limits.max {
        kill_process(pid, 9, GroupSigInfo::Kernel);
    } else if runtime >= limits.cur {
        kill_process(pid, SIGXCPU, GroupSigInfo::Kernel);
        let _ = update_rlimit_atomic(
            task,
            None,
            15,
            Some(RLimitPair {
                cur: limits.cur.saturating_add(1_000_000).min(limits.max),
                max: limits.max,
            }),
            true,
        );
    }
}

/// `kernel/time/posix-cpu-timers.c::check_process_timers`, RLIMIT_CPU arm:
///
/// ```text
/// soft = task_rlimit(tsk, RLIMIT_CPU);
/// if (soft != RLIM_INFINITY) {
///         unsigned long hard = task_rlimit_max(tsk, RLIMIT_CPU);
///         u64 ptime = samples[CPUCLOCK_PROF];
///         u64 softns = (u64)soft * NSEC_PER_SEC;
///         u64 hardns = (u64)hard * NSEC_PER_SEC;
///
///         /* At the hard limit, send SIGKILL. No further action. */
///         if (hard != RLIM_INFINITY &&
///             check_rlimit(ptime, hardns, SIGKILL, false, true))
///                 return;
///
///         /* At the soft limit, send a SIGXCPU every second */
///         if (check_rlimit(ptime, softns, SIGXCPU, false, false)) {
///                 sig->rlim[RLIMIT_CPU].rlim_cur = soft + 1;
///                 softns += NSEC_PER_SEC;
///         }
/// }
/// ```
///
/// Three things that are not obvious from the name of the limit:
///
/// * The comparison is `>=` — `check_rlimit` returns false only for
///   `time < limit` — and RLIMIT_CPU counts SECONDS while the sample is
///   nanoseconds.
/// * The soft limit RAISES ITSELF by one second each time it fires. That is
///   the whole implementation of "a SIGXCPU every second", and it is
///   observable: after the first warning `getrlimit(RLIMIT_CPU)` reports a
///   larger soft limit than the process set.
/// * Both signals go to the THREAD GROUP, and the hard limit's SIGKILL
///   returns immediately — a process at its hard limit is killed, not
///   warned first.
///
/// Sampled from the timer tick's return-to-user hook, which is where Linux
/// samples process CPU timers too.
fn rlimit_cpu_tick(task: u64) {
    // Fast path first: registered tasks read their own process's atomic words
    // without the global index or process transaction lock.
    let Some(limits) = read_rlimit(task, RLIMIT_CPU) else {
        return;
    };
    if limits.cur == RLIM_INFINITY {
        return;
    }
    let Some(pid) = task_to_pid_raw(task) else {
        return;
    };
    // Registry contention just defers to the next tick (see
    // `thread_group_cpu_ns_try`). The sample includes the span this task is
    // in the middle of, so a task spinning in user mode without syscalls is
    // held to its limit on time.
    let Some(ptime) = crate::task::thread_group_cpu_ns_try(task) else {
        return;
    };
    const NSEC_PER_SEC: u64 = 1_000_000_000;

    // Hard limit: SIGKILL, and nothing further.
    if limits.max != RLIM_INFINITY && ptime >= limits.max.saturating_mul(NSEC_PER_SEC) {
        kill_process(pid, 9, GroupSigInfo::Kernel); // SIGKILL
        return;
    }

    if ptime < limits.cur.saturating_mul(NSEC_PER_SEC) {
        return;
    }
    kill_process(pid, SIGXCPU, GroupSigInfo::Kernel);
    // `sig->rlim[RLIMIT_CPU].rlim_cur = soft + 1` — re-arm for one second
    // later. This cannot violate the `cur <= max` invariant the setter
    // enforces: reaching here means `ptime < hardns` and `ptime >= softns`,
    // so `soft < hard`, so `soft + 1 <= hard`.
    let _ = update_rlimit_atomic(
        task,
        None,
        RLIMIT_CPU,
        Some(RLimitPair {
            cur: limits.cur.saturating_add(1),
            max: limits.max,
        }),
        // Kernel re-arm keeps `max` unchanged, so this never raises the hard
        // ceiling; the flag is irrelevant here.
        false,
    );
}

/// `CAP_SYS_RESOURCE` — "override resource limits". Either this or
/// CAP_SYS_ADMIN exempts a task from RLIMIT_NPROC.
pub(crate) const CAP_SYS_RESOURCE: u32 = 24;

/// What the user namespace that `task` makes may have in all:
/// `create_user_ns`'s `set_userns_rlimit_max`.
#[cfg(feature = "container")]
pub(crate) fn user_ns_limits(task: u64) -> crate::ucounts::Limits {
    let limit = |resource| {
        let limit = read_rlimit(task, resource).map_or(RLIM_INFINITY, |limit| limit.cur);
        i64::try_from(limit).unwrap_or(i64::MAX)
    };
    // `enforced_nproc_rlimit`.
    let is_root = crate::cred::read(task, |cred| {
        cred.ids.uid == 0 && cred.user_ns.as_ref().is_none_or(|ns| ns.is_initial())
    });
    [
        if is_root {
            i64::MAX
        } else {
            limit(RLIMIT_NPROC)
        },
        limit(RLIMIT_SIGPENDING),
    ]
}

/// Live tasks whose real uid is `uid`, in the initial user namespace. Zombies
/// count until `release_task`; tasks with the credential that init booted with
/// do not. `crate::cred` keeps the count where it replaces or lets go of a
/// credential.
#[doc(hidden)]
pub(crate) fn __test_nproc_count(uid: u32) -> u64 {
    crate::ucounts::Ucounts::of(0, uid, None).get(crate::ucounts::Counted::Tasks) as u64
}

/// Whether `task`'s user is over `task`'s RLIMIT_NPROC with `extra` more tasks, as
/// `is_rlimit_overlimit` measures it.
///
/// Linux increments the new task's ucount in `copy_creds` BEFORE testing
/// `val > max`, so the count under test includes the task being created:
/// a limit of N permits N tasks and the (N+1)-th attempt is the one that
/// fails.
fn nproc_over_limit(task: u64, extra: i64) -> bool {
    let limit = read_rlimit(task, RLIMIT_NPROC).map_or(RLIM_INFINITY, |limit| limit.cur);
    crate::cred::read(task, |cred| {
        (cred.ucounts).is_over(crate::ucounts::Counted::Tasks, limit, extra)
    })
}

/// `kernel/fork.c::copy_process`:
///
/// ```text
/// retval = -EAGAIN;
/// if (is_rlimit_overlimit(task_ucounts(p), UCOUNT_RLIMIT_NPROC, rlimit(RLIMIT_NPROC))) {
///         if (p->real_cred->user != INIT_USER &&
///             !capable(CAP_SYS_RESOURCE) && !capable(CAP_SYS_ADMIN))
///                 goto bad_fork_cleanup_count;
/// }
/// ```
///
/// The exemptions are the whole reason a fork bomb from root is a
/// different problem from one by a user: uid 0 (`INIT_USER`) is never
/// refused here, and neither is a task holding either capability.
/// kernel.threads-max, which this sits beside, is what covers root.
pub(crate) fn nproc_fork_would_exceed(task: u64) -> bool {
    let uid = read_uidgid(task).uid;
    if uid == 0 {
        return false;
    }
    if !nproc_over_limit(task, 1) {
        return false;
    }
    !capable(CAP_SYS_RESOURCE) && !capable(CAP_SYS_ADMIN)
}

/// Tasks carrying Linux's `PF_NPROC_EXCEEDED`: they changed to a uid that
/// was already at its RLIMIT_NPROC, and owe the -EAGAIN at their next
/// `execve`.
static NPROC_EXCEEDED: narf_lib::sync::IrqSafeSpinLock<Option<alloc::collections::BTreeSet<u64>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// `kernel/sys.c::flag_nproc_exceeded`, called after a real-uid change.
///
/// set*uid() does NOT fail for RLIMIT_NPROC, and the comment in Linux says
/// why in as many words: "too many poorly written programs don't check
/// set*uid() return code, assuming it never fails if called by root. We may
/// still enforce NPROC limit for programs doing set*uid()+execve() by
/// harmlessly deferring the failure to the execve() stage." Dropping
/// privilege then exec'ing is exactly the shape a daemon uses, so deferring
/// catches the case that matters without breaking the callers that ignore
/// the return value.
pub(crate) fn flag_nproc_exceeded(task: u64) {
    let uid = read_uidgid(task).uid;
    let exceeded = uid != 0 && nproc_over_limit(task, 0);
    let mut g = NPROC_EXCEEDED.lock();
    let set = g.get_or_insert_with(alloc::collections::BTreeSet::new);
    if exceeded {
        set.insert(task);
    } else {
        set.remove(&task);
    }
}

/// `fs/exec.c`: `if ((current->flags & PF_NPROC_EXCEEDED) &&
/// is_rlimit_overlimit(...)) return -EAGAIN;`, then clear the flag.
///
/// The RECHECK is load-bearing — the flag only says the limit was exceeded
/// when the uid changed, and other tasks may have exited since. Linux's own
/// comment: "We're below the limit (still or again), so we don't want to
/// make further execve() calls fail."
pub(crate) fn nproc_exceeded_blocks_exec(task: u64) -> bool {
    let flagged = NPROC_EXCEEDED
        .lock()
        .as_ref()
        .is_some_and(|set| set.contains(&task));
    if !flagged {
        return false;
    }
    let uid = read_uidgid(task).uid;
    if uid != 0 && nproc_over_limit(task, 0) {
        return true;
    }
    if let Some(set) = NPROC_EXCEEDED.lock().as_mut() {
        set.remove(&task);
    }
    false
}

/// Test hook: raise/lower a limit through the SAME transaction `setrlimit`
/// uses, so nothing is bypassed. It exists because the coredump fixtures run
/// against a stubbed task that never issues a syscall of its own, and
/// `RLIMIT_CORE` now decides whether they produce a file at all.
#[doc(hidden)]
pub fn __test_set_rlimit(task: u64, resource: usize, cur: u64, max: u64) -> bool {
    // Privileged test hook: may raise the hard limit for the fixtures.
    update_rlimit_atomic(task, None, resource, Some(RLimitPair { cur, max }), true).is_ok()
}

#[derive(Copy, Clone)]
struct MlockAuthority {
    limit_bytes: u64,
    bypass_limit: bool,
}

/// Resolve Linux prlimit's pid argument to a live task. A non-container build
/// must still reject unregistered numeric IDs rather than manufacturing a
/// default rlimit row for a phantom process.
struct PrlimitTarget {
    tid: u64,
    /// Mirrors Linux's get_task_struct reference for cross-task operations.
    /// The exact current task cannot disappear during its own syscall, and
    /// some kernel-test shims intentionally have no registered Task object.
    owner: Option<alloc::sync::Arc<crate::task::Task>>,
}

/// `rlimit(RLIMIT_MEMLOCK)` of the calling task, in bytes: the soft limit the
/// mlock paths and perf's ring-buffer accounting (`perf_mmap_calc_limits`)
/// compare with.
pub(crate) fn current_memlock_limit_bytes() -> u64 {
    read_rlimit(current_task_id(), RLIMIT_MEMLOCK)
        .map(|limit| limit.cur)
        .unwrap_or(0)
}

fn current_mlock_authority() -> MlockAuthority {
    let limit_bytes = current_memlock_limit_bytes();
    // `capable(CAP_IPC_LOCK)` is exactly Linux `mm/mlock.c::can_do_mlock`'s
    // authority test and the bypass that lets a privileged task lock past
    // `RLIMIT_MEMLOCK`. The cap table is now trustworthy for this: `cap_capset`
    // enforces the `security/commoncap.c::cap_capset` bounding rules, so a task
    // can no longer synthesize a bit it was not granted (the earlier worry that
    // kept this hardcoded `false`). Host-scoped `capable`, not `ns_capable`,
    // matches Linux — a user-namespace-only CAP_IPC_LOCK does not bypass the
    // host memlock limit. Without this, a root process whose current VMAs
    // exceed the 8 MiB default limit got EPERM/ENOMEM from `mlockall(MCL_CURRENT)`
    // where Linux root succeeds.
    MlockAuthority {
        limit_bytes,
        bypass_limit: capable(CAP_IPC_LOCK),
    }
}

/// Current task's process-shared Linux limits for automatic stack growth in
/// the architecture trap handlers.
pub fn current_stack_growth_limits() -> narf_memory::StackGrowthLimits {
    let task = current_task_id();
    let authority = current_mlock_authority();
    let defaults = default_rlimits();
    narf_memory::StackGrowthLimits {
        stack_bytes: read_rlimit(task, RLIMIT_STACK)
            .unwrap_or(defaults[RLIMIT_STACK])
            .cur,
        memlock_bytes: authority.limit_bytes,
        address_space_bytes: read_rlimit(task, RLIMIT_AS)
            .unwrap_or(defaults[RLIMIT_AS])
            .cur,
        bypass_memlock: authority.bypass_limit,
    }
}

fn can_do_mlock(authority: MlockAuthority) -> bool {
    authority.limit_bytes != 0 || authority.bypass_limit
}

/// Atomically snapshot and optionally replace one process-shared rlimit.
/// Validation against the previous hard limit occurs under the same process
/// lock as publication, matching Linux's group-leader task lock and preventing
/// two CLONE_THREAD callers from raising a hard limit through stale snapshots.
fn update_rlimit_atomic(
    task: u64,
    owner: Option<&alloc::sync::Arc<crate::task::Task>>,
    resource: usize,
    new_value: Option<RLimitPair>,
    may_raise_hard: bool,
) -> Result<RLimitPair, i64> {
    if resource >= RLIMIT_COUNT {
        return Err(EINVAL);
    }
    let task_owner = owner.cloned().or_else(|| crate::task::task_get_local(task));
    let transact = |locked: &crate::rlimit::LockedLimits<'_>| {
        if let Some(owner) = task_owner.as_ref() {
            // The task binding and process are locked in that order. Reap
            // takes both before unregistration, so this identity stays stable.
            let Some(registered) = crate::task::task_get(task) else {
                return Err(ESRCH);
            };
            if !alloc::sync::Arc::ptr_eq(owner, &registered) {
                return Err(ESRCH);
            }
        }
        let prior = locked.read(resource).expect("validated resource");
        if let Some(value) = new_value {
            if value.cur > value.max {
                return Err(EINVAL);
            }
            // Linux's fs.nr_open ceiling has no CAP_SYS_RESOURCE bypass.
            if resource == RLIMIT_NOFILE_RESOURCE
                && value.max > narf_filesystem::procfs::sys_fs::nr_open()
            {
                return Err(EPERM);
            }
            // Authority is resolved before taking the process lock, so
            // credentials and namespaces never nest inside its transaction.
            if value.max > prior.max && !may_raise_hard {
                return Err(EPERM);
            }
            locked.write(resource, value);
        }
        Ok(prior)
    };
    if let Some(owner) = task_owner.as_ref() {
        // Borrowing under the task's binding gate avoids refcount/destructor
        // work for RLIMIT_CPU updates from the timer-return IRQ path.
        owner.rlimit_transaction(transact)
    } else {
        // Cold synthetic/early-boot callers have no Task owner. Real retained
        // targets always take the branch above, including after reap.
        rlimit_registry_owner(process_state_key(task), None).transaction(transact)
    }
}

fn prlimit_target_task(caller: u64, pid: u64) -> Option<PrlimitTarget> {
    if pid == 0 {
        return Some(PrlimitTarget {
            tid: caller,
            owner: crate::task::task_get(caller),
        });
    }
    // `kernel/sys.c:1751`: `find_task_by_vpid(pid)` — any thread in the
    // caller's pid namespace, a non-leader's tid included (limits are shared
    // thread-group state). Never a raw scheduler TaskId.
    let task = find_task_by_vpid(caller, i32::try_from(pid).ok()?)?;
    Some(PrlimitTarget {
        tid: task,
        owner: Some(crate::task::task_get(task)?),
    })
}

/// Whether `caller` holds CAP_SYS_RESOURCE over `target`'s user namespace.
/// This is the authority Linux uses both for cross-task `prlimit64` and for
/// raising a hard limit. Resolve it before the per-process transaction so
/// that lock never nests credential or namespace locks.
fn prlimit_resource_capable(caller: u64, target: u64) -> bool {
    #[cfg(feature = "container")]
    {
        let target_ns = crate::namespaces::current_user_ns(target);
        task_ns_capable(caller, &target_ns, CAP_SYS_RESOURCE)
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = target;
        task_capable(caller, CAP_SYS_RESOURCE)
    }
}

/// Linux permits cross-task prlimit when the caller's real uid/gid matches all
/// of the target's real/effective/saved IDs, or when the caller has
/// CAP_SYS_RESOURCE in the target's user namespace. NARF reports saved as
/// effective, so these are the complete representable identity checks. Only the
/// exact current task bypasses the identity comparison; same-thread-group
/// membership alone does not.
fn prlimit_permission(caller: u64, target: u64) -> bool {
    if caller == target {
        return true;
    }
    let caller_ids = read_uidgid(caller);
    let target_ids = read_uidgid(target);
    caller_ids.uid == target_ids.uid
        && caller_ids.uid == target_ids.euid
        && caller_ids.gid == target_ids.gid
        && caller_ids.gid == target_ids.egid
        || prlimit_resource_capable(caller, target)
}

fn rlimit_fork(parent: u64, child: u64) {
    let parent = rlimit_owner(parent);
    let child = rlimit_owner(child);
    if alloc::sync::Arc::ptr_eq(&parent, &child) {
        return;
    }
    // The child has not been published by PID yet. Snapshot the complete
    // parent under its lock, then initialize the independent child object.
    let inherited = parent.snapshot();
    child.transaction(|locked| locked.replace(inherited));
}

// ── prctl — per-task settings switchboard ──────────────────────────
//
// Linux prctl(2) is a swiss-army-knife for per-task knobs. We
// honour the most-reached-for subops (PR_SET_NAME / PR_GET_NAME
// for the task-name slot; PR_*_DUMPABLE and PR_*_NO_NEW_PRIVS
// as round-trip booleans). The 16-byte name limit matches Linux's
// TASK_COMM_LEN.

const PR_SET_NAME: u64 = 15;
const PR_GET_NAME: u64 = 16;
const PR_SET_DUMPABLE: u64 = 4;
const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;
const PR_SET_PDEATHSIG: u64 = 1;
const PR_GET_PDEATHSIG: u64 = 2;
const PR_GET_KEEPCAPS: u64 = 7;
const PR_SET_KEEPCAPS: u64 = 8;
const PR_SET_CHILD_SUBREAPER: u64 = 36;
const PR_GET_CHILD_SUBREAPER: u64 = 37;
// PR_CAP_AMBIENT reads/mutates the per-task ambient capability set. The
// operation is selected by arg_a; arg_b names the capability (0..=63)
// for RAISE/LOWER/IS_SET. execve adds the set to the new permitted and
// effective sets (`cap_bprm_creds_from_file`).
const PR_CAP_AMBIENT: u64 = 47;
/// PR_CAPBSET_READ / PR_CAPBSET_DROP — the calling thread's capability
/// bounding set, [`Caps::bounding`]. systemd's
/// `capability_bounding_set_drop()` walks every capability with these for
/// `CapabilityBoundingSet=`.
const PR_CAPBSET_READ: u64 = 23;
const PR_CAPBSET_DROP: u64 = 24;
/// PR_GET/SET_SECUREBITS — see `PrctlState::securebits`.
const PR_SET_SECUREBITS: u64 = 28;
const PR_GET_SECUREBITS: u64 = 27;
const PR_CAP_AMBIENT_IS_SET: u64 = 1;
const PR_CAP_AMBIENT_RAISE: u64 = 2;
const PR_CAP_AMBIENT_LOWER: u64 = 3;
const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;
/// PR_FUTEX_HASH (78) — futex hash table control. The sub-operation is
/// selected by arg_a: SET_SLOTS = 1, GET_SLOTS = 2
/// (`include/uapi/linux/prctl.h`). NARF has a single global 64-bucket
/// table (`FUTEX_BUCKET_COUNT` in `compat.inc.rs`); there is no
/// per-process private hash to set or query.
const PR_FUTEX_HASH: u64 = 78;
const PR_FUTEX_HASH_GET_SLOTS: u64 = 2;
// Highest capability number Linux defines today (CAP_CHECKPOINT_RESTORE
// = 40). RAISE/LOWER/IS_SET of a larger value is EINVAL.
const CAP_LAST_CAP: u64 = 40;
const TASK_COMM_LEN: usize = 16;

#[derive(Copy, Clone)]
struct PrctlState {
    name: [u8; TASK_COMM_LEN],
    no_new_privs: bool,
    /// PR_SET_PDEATHSIG: signal delivered to THIS task when its parent
    /// dies (0 = none). Not inherited by fork children — PRCTL_TABLE
    /// entries aren't fork-copied, which matches Linux's clear-on-fork.
    pdeathsig: u32,
    /// PR_SET_CHILD_SUBREAPER: this task volunteers to absorb the
    /// orphans of its descendants (instead of them going unreaped).
    child_subreaper: bool,
    /// `cred->securebits`. The SINGLE store for all four settable bits and
    /// their locks, including `SECURE_KEEP_CAPS` — `PR_SET_KEEPCAPS` and
    /// `PR_SET_SECUREBITS` write the same bit here, as they do in Linux.
    /// Read by `cap_emulate_setxuid` (KEEP_CAPS, NO_SETUID_FIXUP), the exec
    /// credential path (NOROOT), and `PR_CAP_AMBIENT_RAISE`
    /// (NO_CAP_AMBIENT_RAISE).
    ///
    /// PR_GET_SECUREBITS must round-trip it so
    /// systemd's executor `if (prctl(PR_GET_SECUREBITS) != secure_bits)`
    /// check sees the default 0 and skips the (privileged) SET — an
    /// unimplemented GET returned -1, forcing a doomed SET on every
    /// service start (exit 213/EXIT_SECUREBITS).
    securebits: u64,
    /// `PR_SET_PTRACER` (Yama): the pid this task declared may ptrace
    /// it, 0 = none declared, -1 = `PR_SET_PTRACER_ANY`. Recorded so
    /// the declaration is not lost; NARF runs Yama scope 0 (no
    /// descendant restriction to exempt from), so this does not gate
    /// `ptrace_may_access` yet. Not inherited by fork children —
    /// Linux's `ptracer_cred` starts NULL in a new task.
    ptracer: i64,
}

impl Default for PrctlState {
    fn default() -> Self {
        Self {
            name: [0; TASK_COMM_LEN],
            no_new_privs: false,
            pdeathsig: 0,
            child_subreaper: false,
            securebits: 0, // SECBIT_* all clear, per Linux default
            ptracer: 0,
        }
    }
}

static PRCTL_TABLE: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, PrctlState>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

pub fn prctl_init() {
    *PRCTL_TABLE.lock() = Some(BTreeMap::new());
}

#[doc(hidden)]
pub(crate) fn __test_prctl_subreaper_and_pdeathsig(task: u64) -> Option<(bool, u32)> {
    let g = PRCTL_TABLE.lock();
    g.as_ref()?
        .get(&task)
        .map(|s| (s.child_subreaper, s.pdeathsig))
}

#[doc(hidden)]
pub(crate) fn __test_prctl_ptracer(task: u64) -> Option<i64> {
    let g = PRCTL_TABLE.lock();
    g.as_ref()?.get(&task).map(|s| s.ptracer)
}

#[doc(hidden)]
pub fn __test_prctl_reset() {
    *PRCTL_TABLE.lock() = Some(BTreeMap::new());
}

fn read_prctl(task: u64) -> PrctlState {
    let g = PRCTL_TABLE.lock();
    g.as_ref()
        .and_then(|m| m.get(&task).copied())
        .unwrap_or_default()
}

/// `task_no_new_privs(task)`.
pub(crate) fn task_no_new_privs(task: u64) -> bool {
    read_prctl(task).no_new_privs
}

/// `task_set_no_new_privs(task)` — one-way, as everywhere else it is set.
pub(crate) fn task_set_no_new_privs(task: u64) {
    modify_prctl(task, |s| s.no_new_privs = true);
}

/// The `PrctlState` a child of any `clone` starts with (`copy_process`):
///
/// - `no_new_privs` lives in `task_struct.atomic_flags`, which
///   `dup_task_struct` copies — a sandbox that set it before forking its
///   workers would otherwise hand them the right to gain privilege again.
/// - `securebits` is part of `struct cred`, which `copy_creds` copies (or
///   shares, for CLONE_THREAD).
///
/// Not inherited: `pdeath_signal` (`p->pdeath_signal = 0`) and the
/// `is_child_subreaper` bit of a new `signal_struct`; the name travels with
/// `proc_identity_fork`.
pub(crate) fn prctl_fork(parent: u64, child: u64) {
    // Fused (F2 follow-on): one PRCTL_TABLE acquisition for the read +
    // write. The table is a single global lock; the old `read_prctl` +
    // `modify_prctl` pair took it twice for one copy. The table-
    // uninitialised no-op (`modify_prctl`'s `None` guard) is preserved,
    // and exactly the same fields are copied — `name` travels with
    // `proc_identity_fork`, `pdeathsig` / `child_subreaper` are not
    // inherited, per the doc comment above.
    let mut g = PRCTL_TABLE.lock();
    let Some(m) = g.as_mut() else {
        return;
    };
    let p = m.get(&parent).copied().unwrap_or_default();
    let entry = m.entry(child).or_default();
    entry.no_new_privs = p.no_new_privs;
    entry.securebits = p.securebits;
}

/// `prctl_fork` copies exactly the two inherited fields — no_new_privs and
/// securebits — and NOT the name (which travels with `proc_identity_fork`),
/// the parent-death signal, or the subreaper bit.
#[cfg(feature = "kernel-test")]
fn smoke_prctl_fork_inherits_two_fields() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    const PARENT: u64 = 0x9a00;
    const CHILD: u64 = 0x9a01;

    __test_prctl_reset();
    modify_prctl(PARENT, |s| {
        s.no_new_privs = true;
        s.securebits = 0b101;
        s.pdeathsig = 17;
        s.child_subreaper = true;
        s.name = *b"parent-name\0\0\0\0\0";
    });
    prctl_fork(PARENT, CHILD);
    let child = read_prctl(CHILD);
    if !child.no_new_privs || child.securebits != 0b101 {
        __test_prctl_reset();
        return TestResult::Fail("fork did not inherit the two prctl fields");
    }
    if child.pdeathsig != 0 || child.child_subreaper || child.name != [0; TASK_COMM_LEN] {
        __test_prctl_reset();
        return TestResult::Fail("fork inherited a prctl field Linux clears");
    }
    __test_prctl_reset();
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("userspace", smoke_prctl_fork_inherits_two_fields);

fn modify_prctl<F: FnOnce(&mut PrctlState)>(task: u64, f: F) -> bool {
    let mut g = PRCTL_TABLE.lock();
    let Some(m) = g.as_mut() else {
        return false;
    };
    let entry = m.entry(task).or_default();
    f(entry);
    true
}

// ── Sched_get/setaffinity — CPU bitmap ─────────────────────────────
//
// The split handlers resolve namespace-visible ProcessIds to scheduler
// TaskIds, report the live allowed∩online bitmap, and publish hard-mask
// changes to the scheduler's cooperative migration path.

// ── Getcpu — current CPU + NUMA node query ─────────────────────────
//
// Linux getcpu(2): real logical CPU + SRAT NUMA node lookup. Library
// code (libnuma, RT performance probes) queries this at startup, so
// returning the BSP unconditionally breaks placement decisions after
// a task migrates.

// ── umask ───────────────────────────────────────────────────────────
//
// POSIX umask(2) sets the file-creation mask: bits set in the
// mask are *cleared* in the mode passed to open(O_CREAT) /
// mkdir / etc. NARF doesn't enforce mode bits today, so the
// mask is structural state only. The round-trip is what
// consumers care about — `umask(0o077)` followed by `umask(0o022)`
// expects the second call to return the prior 0o077.
//
// Part of the fs_struct, and keyed like the rest of it (`fs_key`): a child
// starts with its parent's, and the threads of a process have one.

static UMASK_TABLE: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u32>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

pub fn umask_init() {
    *UMASK_TABLE.lock() = Some(BTreeMap::new());
}

#[doc(hidden)]
pub fn __test_umask_reset() {
    *UMASK_TABLE.lock() = Some(BTreeMap::new());
}

/// Current task's file-creation mask, including Linux's default 0022.
pub(crate) fn current_umask() -> u32 {
    umask_of(current_task_id())
}

const UMASK_DEFAULT: u32 = 0o022;

// ── Per-task nice / priority table ─────────────────────────────────
//
// POSIX getpriority / setpriority manage a task's nice value
// (-20..=19, lower is more favoured). NARF's scheduler doesn't
// use this for routing today (capability-gated CpuBudget caps and
// the ResourceBudget surface own that), but real Linux programs
// often setpriority(PRIO_PROCESS, 0, 10) to be polite when
// running batch work. Honouring the round-trip lets that pattern
// stick.

/// Which set of tasks a `(which, who)` argument pair names.
///
/// `getpriority`, `setpriority`, `ioprio_get` and `ioprio_set` all take
/// this shape and all four had PGRP/USER unimplemented. They differ only
/// in the NUMBERS they use for the three cases — PRIO_* counts from 0 and
/// IOPRIO_WHO_* from 1 — so the selection logic is shared and each caller
/// maps its own constants onto this.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum WhoScope {
    Process,
    Pgrp,
    User,
}

/// Resolve `(which, who)` to the tasks it names, following Linux's
/// `find_task_by_vpid` / `do_each_pid_thread(PIDTYPE_PGID)` /
/// `for_each_process_thread` selection.
///
/// Returns an EMPTY vector rather than an error when nothing matches:
/// every one of these syscalls starts its result at `-ESRCH` and lets a
/// successful visit overwrite it, so "no such target" and "no tasks in
/// that set" are the same answer and the caller expresses it once.
///
/// `who == 0` means the caller's own process, process group, or REAL uid
/// depending on the scope — note it is `cred->uid`, not euid, for the user
/// case (kernel/sys.c: `if (!who) uid = cred->uid;`).
/// `thread_group_empty(current)` — is the caller the ONLY live thread in
/// its thread group?
///
/// NARF models a thread by mapping its TaskId onto its leader's process
/// key (see `process_state_key`), so the group is every live task sharing
/// the caller's key.
pub(crate) fn thread_group_empty(task: u64) -> bool {
    let me = process_state_key(task);
    !crate::task::task_ids()
        .into_iter()
        .any(|t| t != task && process_state_key(t) == me)
}

/// The tasks a `which`/`who` selector names, for getpriority/setpriority and
/// ioprio_get/ioprio_set. Linux visits THREADS, not processes: nice and
/// ioprio are per-task state (`task_struct->static_prio`, `->io_context`).
///
/// ```text
/// case PRIO_PROCESS: p = who ? find_task_by_vpid(who) : current;
/// case PRIO_PGRP:    do_each_pid_thread(pgrp, PIDTYPE_PGID, p) { ... }
/// case PRIO_USER:    for_each_process_thread(g, p) if (uid_eq(task_uid(p), uid) ...)
/// ```
///
/// So PRIO_PROCESS names exactly one thread (a tid, the leader's included),
/// and the group scopes expand to every thread of every matching process.
pub(crate) fn resolve_who_targets(scope: WhoScope, who: i32, caller: u64) -> alloc::vec::Vec<u64> {
    let mut out = alloc::vec::Vec::new();
    match scope {
        WhoScope::Process => {
            if who == 0 {
                out.push(caller);
                return out;
            }
            // `find_task_by_vpid(who)`: any task in the caller's pid
            // namespace. Mesa's util_queue renices each worker with
            // `setpriority(PRIO_PROCESS, gettid(), 19)`.
            // `find_task_by_vpid` returning NULL is the empty set.
            if let Some(task) = find_task_by_vpid(caller, who) {
                out.push(task);
            }
        }
        WhoScope::Pgrp => {
            let target = if who == 0 {
                read_pgid(process_state_key(caller))
            } else {
                let g = pgid_from_user(who as u64);
                if g == 0 {
                    return out;
                }
                process_state_key(g)
            };
            // The caller is checked explicitly because syscall-unit
            // fixtures need not populate the scheduler task registry.
            if read_pgid(process_state_key(caller)) == target {
                out.push(caller);
            }
            for t in crate::task::task_ids() {
                if t != caller && read_pgid(process_state_key(t)) == target {
                    out.push(t);
                }
            }
        }
        WhoScope::User => {
            let target_uid = if who == 0 {
                read_uidgid(process_state_key(caller)).uid
            } else {
                who as u32
            };
            if read_uidgid(process_state_key(caller)).uid == target_uid {
                out.push(caller);
            }
            for t in crate::task::task_ids() {
                if t != caller && read_uidgid(process_state_key(t)).uid == target_uid {
                    out.push(t);
                }
            }
        }
    }
    out
}

static NICE_TABLE: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, i32>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
// Linux keeps nice in each task's scheduler state, so the common
// `getpriority(PRIO_PROCESS, 0)` path never contends on one system-wide lock.
// NARF's compatibility state is sparse instead: an absent row means nice 0.
// Keep an exact count so the overwhelmingly common all-default case can avoid
// the IRQ-disabling BTreeMap lock (and its cache-line bounce) entirely.
static NICE_CUSTOM_ROWS: AtomicUsize = AtomicUsize::new(0);

pub fn nice_init() {
    *NICE_TABLE.lock() = Some(BTreeMap::new());
    NICE_CUSTOM_ROWS.store(0, Ordering::Release);
}

#[doc(hidden)]
pub fn __test_nice_reset() {
    *NICE_TABLE.lock() = Some(BTreeMap::new());
    NICE_CUSTOM_ROWS.store(0, Ordering::Release);
}

#[doc(hidden)]
pub fn __test_nice_storage_len() -> usize {
    NICE_TABLE.lock().as_ref().map_or(0, BTreeMap::len)
}

fn read_nice(task: u64) -> i32 {
    // A setter publishes the row before its release increment. A reader that
    // observes a non-zero count acquires that publication; a reader racing
    // before publication may linearize before the setter and return the old
    // default. Once the last row is removed, zero remains the exact default.
    if NICE_CUSTOM_ROWS.load(Ordering::Acquire) == 0 {
        return 0;
    }
    let g = NICE_TABLE.lock();
    g.as_ref().and_then(|m| m.get(&task).copied()).unwrap_or(0)
}

#[inline]
fn read_current_nice() -> i32 {
    // Match Linux's `p = current; task_nice(p)` fast branch. When the sparse
    // store is empty no task has a custom nice, so skip NICE_TABLE itself.
    if NICE_CUSTOM_ROWS.load(Ordering::Acquire) == 0 {
        return 0;
    }
    read_nice(current_task_id())
}
fn write_nice(task: u64, prio: i32) -> bool {
    let _update = SCHED_UPDATES.lock();
    let state = read_sched_state(task);
    if apply_user_scheduling(task, &state, prio).is_err() {
        return false;
    }
    write_nice_raw(task, prio)
}

fn write_nice_raw(task: u64, prio: i32) -> bool {
    let mut g = NICE_TABLE.lock();
    let Some(m) = g.as_mut() else {
        return false;
    };
    if prio == 0 {
        // Preserve the sparse representation: nice 0 is the implicit default.
        if m.remove(&task).is_some() {
            NICE_CUSTOM_ROWS.fetch_sub(1, Ordering::Release);
        }
    } else if m.insert(task, prio).is_none() {
        // Publish the map row before allowing lock-free readers to skip their
        // default return and consult it.
        NICE_CUSTOM_ROWS.fetch_add(1, Ordering::Release);
    }
    true
}
/// Test-only raw state mutation. This deliberately bypasses setpriority's
/// Linux permission checks so sparse default-row removal can be verified.
#[doc(hidden)]
pub fn __test_write_current_nice(prio: i32) -> bool {
    write_nice(current_task_id(), prio)
}

// ── Times — POSIX process CPU times ───────────────────────────────
//
// times(2) writes a `struct tms { utime, stime, cutime, cstime }`
// in clock ticks (CLK_TCK = 100Hz, so 10 ms per tick). NARF
// doesn't track per-task user/system splits yet — we synthesise
// `utime = wall ticks since boot` and zero the rest — but the
// returned wall-clock value is real and lets a consumer
// calibrate `clock(3)` against the elapsed wall.
//
// The function returns the wall-clock ticks via the syscall
// `value`; `tms_out` receives the same shape glibc / POSIX
// expects. Caller-side libc translates negative-on-overflow
// per the POSIX clock_t bound.

pub(crate) const CLK_TCK_HZ: u64 = 100;

// ── Getrusage — populate the glibc rusage struct ──────────────────
//
// Linux's `struct rusage` is 16 fields after the leading two
// timevals (each timeval is two i64s on x86_64), totaling 18 i64s
// = 144 bytes (`write_rusage`). The two-field timeval layout matches what
// glibc's <sys/time.h> exposes.

const RUSAGE_TIMEVAL_FIELDS: usize = 4; // ru_utime + ru_stime
const RUSAGE_TAIL_FIELDS: usize = 14; // ru_maxrss .. ru_nivcsw
const RUSAGE_TOTAL_I64S: usize = RUSAGE_TIMEVAL_FIELDS + RUSAGE_TAIL_FIELDS;

// ── Hostname (kernel-wide) ─────────────────────────────────────────
//
// One global string behind an IrqSafeSpinLock, initialised to
// "narf" so a get-before-set call has something sensible to read.
// Bound at 64 bytes to fit POSIX HOST_NAME_MAX (Linux's
// __NEW_UTS_LEN is 64). Stage-4 simplification: any task can set
// the hostname; the cap gate lands alongside a wider settable-
// state surface in a follow-up.

const HOSTNAME_MAX: usize = 64;

static HOSTNAME: narf_lib::sync::IrqSafeSpinLock<alloc::string::String> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::string::String::new());

/// Global NIS/UTS domain name (set_domainname / read by uname). Empty
/// by default (Linux reports "(none)"). Only the non-container path uses this
/// flat global — with the `container` feature both setdomainname and uname go
/// through the per-task `current_uts_ns`, so the static is dead there.
#[cfg(not(feature = "container"))]
static DOMAINNAME: narf_lib::sync::IrqSafeSpinLock<alloc::string::String> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::string::String::new());

/// Initialise the hostname slot to `"narf"` and the domainname slot to
/// `"(none)"`. Idempotent so the boot path can call this without
/// coordination.
///
/// `"(none)"` is Linux's `init_uts_ns.domainname`, and it is what both the
/// container build's fresh `UtsNs` and procfs's own pre-hook `ensure_defaults`
/// use — this slot was the one place left defaulting to the empty string.
/// Since `/proc/sys/kernel/domainname` and `uname(2)` both resolve here in a
/// non-container build, an empty default made them report "" where Linux
/// reports "(none)".
pub fn hostname_init() {
    {
        let mut g = HOSTNAME.lock();
        if g.is_empty() {
            g.push_str("narf");
        }
    }
    // `DOMAINNAME` only exists in the non-container build — same split as
    // `uts_domainname_for_current`. With the feature on there is nothing to
    // seed: a fresh `UtsNs` already carries "(none)", which is what the doc
    // above says and what `ensure_defaults` relies on. Without this gate the
    // whole crate fails to compile under `--features container`, so no kernel
    // test suite can build at all.
    #[cfg(not(feature = "container"))]
    {
        let mut g = DOMAINNAME.lock();
        if g.is_empty() {
            g.push_str("(none)");
        }
    }
}

/// Test hook: clear the hostname back to the boot default.
#[doc(hidden)]
pub fn __test_hostname_reset() {
    let mut g = HOSTNAME.lock();
    g.clear();
    g.push_str("narf");
}

/// Test hook: clear the domainname back to the boot default.
///
/// `setdomainname(2)` is a process-global write with no per-test scope, so a
/// case that sets one leaves it for every later test in the shared kernel-test
/// image. Since `/proc/sys/kernel/domainname` and `uname(2)` both resolve
/// here, that made `smoke_kernel_domainname_default` fail whenever it ran
/// after `smoke_abi_creds_setdomainname_pos`.
#[doc(hidden)]
pub fn __test_domainname_reset() {
    // Same split as `uts_domainname_for_current`: with `container` on, the
    // domainname lives in the task's UTS namespace and this static is not
    // compiled. Resetting the namespace's copy is what mirrors it.
    #[cfg(feature = "container")]
    {
        let _ = uts_set_domainname_for_current("(none)");
    }
    #[cfg(not(feature = "container"))]
    {
        let mut g = DOMAINNAME.lock();
        g.clear();
        g.push_str("(none)");
    }
}

// ── Wave-72 — uname(2), setdomainname(2), SysV IPC get-by-key ─────
//
// `struct utsname` is six 65-byte fixed-length fields (NUL-terminated)
// per Linux. Total 390 bytes. NARF cap matches Linux __NEW_UTS_LEN=64
// plus the trailing NUL byte → 65.

const UTSNAME_FIELD_LEN: usize = 65;
const UTSNAME_STRUCT_LEN: usize = UTSNAME_FIELD_LEN * 6;

fn pack_utsname_field(dst: &mut [u8], src: &str) {
    let n = core::cmp::min(src.len(), UTSNAME_FIELD_LEN - 1);
    dst[..n].copy_from_slice(&src.as_bytes()[..n]);
    // remaining bytes already zeroed by caller
}

// ── System V shared memory (linux-compat) ────────────────────────────
//
// Real shared segments backed by the narf-shmem frame registry (reached
// through the syscall vtable). `shmat` maps a segment's physical frames
// into the caller's address space; a second attach of the same id maps
// the same frames, so writes through one attachment are visible through
// the other — genuine sharing, exactly like Linux. Supersedes the
// container id-by-key `shmget` in a linux-compat build.

#[derive(Clone)]
struct ShmSegment {
    handle: u64,
    key: u32,
    len: u64,
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    mode: u32,
    /// Creator's OUTER ProcessId (shmid_ds.shm_cpid), set at shmget.
    cpid: u64,
    /// OUTER ProcessId of the last shmat (shmid_ds.shm_lpid); 0 until the
    /// first attach. Rendered — translated into the reader's ns — by shmctl
    /// IPC_STAT. shmdt unmaps by address (no shmid in hand) so it is not
    /// tracked as a last-op here.
    lpid: u64,
    atime: i64,
    dtime: i64,
    ctime: i64,
    nattch: u64,
    /// Linux SHM_LOCKED state. Backing is eagerly resident; the shmem vtable
    /// additionally blocks explicit frame migration while this is set.
    locked: bool,
    /// `IPC_RMID` removes the id/key immediately but retains the backing and
    /// metadata until the last live (or in-progress) attachment is gone.
    removed: bool,
}

#[derive(Clone)]
struct ShmAttachment {
    ipc_ns: u64,
    shmid: u64,
    /// Original address passed to `shmdt`. `SHM_REMAP` may punch this mapping
    /// into fragments, which remain one logical attachment.
    base: u64,
    fragments: alloc::vec::Vec<(u64, u64)>,
    /// A destination record prepared before a shared `MREMAP_DONTUNMAP`
    /// transaction mutates page tables. The per-address-space SysV mapping
    /// transaction keeps this record private until commit; fixed-target punch
    /// accounting must preserve it while retiring the previous destination.
    pending_mremap: Option<u64>,
}

type ShmAttachmentKey = (u64, u64); // (address-space incarnation, detach base)

/// Sorted attachment index with fallible preparation for insertion.
///
/// BTreeMap has no stable fallible entry API: inserting a post-mremap
/// destination could therefore invoke the kernel allocation-error handler
/// after page tables had already changed. This compact index retains O(log n)
/// exact lookup through binary search while allowing callers to reserve both
/// the outer key slot and inner attachment slot before mutation. Insertion and
/// removal shift O(n) records, which is acceptable for low-frequency SysV
/// topology changes and does not affect normal `shmdt` lookup complexity.
#[derive(Default)]
struct ShmAttachmentRegistry {
    entries: alloc::vec::Vec<(ShmAttachmentKey, alloc::vec::Vec<ShmAttachment>)>,
}

impl ShmAttachmentRegistry {
    fn new() -> Self {
        Self::default()
    }

    fn search(&self, key: ShmAttachmentKey) -> Result<usize, usize> {
        self.entries
            .binary_search_by_key(&key, |(entry_key, _)| *entry_key)
    }

    fn get(&self, key: &ShmAttachmentKey) -> Option<&alloc::vec::Vec<ShmAttachment>> {
        self.search(*key).ok().map(|index| &self.entries[index].1)
    }

    fn get_mut(&mut self, key: &ShmAttachmentKey) -> Option<&mut alloc::vec::Vec<ShmAttachment>> {
        self.search(*key)
            .ok()
            .map(|index| &mut self.entries[index].1)
    }

    fn contains_key(&self, key: &ShmAttachmentKey) -> bool {
        self.search(*key).is_ok()
    }

    fn as_bounds(&self, as_key: u64) -> core::ops::Range<usize> {
        let start = self
            .entries
            .partition_point(|((entry_as, _), _)| *entry_as < as_key);
        let end = self
            .entries
            .partition_point(|((entry_as, _), _)| *entry_as <= as_key);
        start..end
    }

    fn as_slice(&self, as_key: u64) -> &[(ShmAttachmentKey, alloc::vec::Vec<ShmAttachment>)] {
        let bounds = self.as_bounds(as_key);
        &self.entries[bounds]
    }

    fn as_slice_mut(
        &mut self,
        as_key: u64,
    ) -> &mut [(ShmAttachmentKey, alloc::vec::Vec<ShmAttachment>)] {
        let bounds = self.as_bounds(as_key);
        &mut self.entries[bounds]
    }

    /// Ensure a key exists and its value Vec can accept `additional` records.
    /// Both allocations complete before the empty key is published.
    fn try_reserve_key(&mut self, key: ShmAttachmentKey, additional: usize) -> Result<(), ()> {
        match self.search(key) {
            Ok(index) => self.entries[index]
                .1
                .try_reserve_exact(additional)
                .map_err(|_| ()),
            Err(index) => {
                let mut values = alloc::vec::Vec::new();
                values.try_reserve_exact(additional).map_err(|_| ())?;
                self.entries.try_reserve_exact(1).map_err(|_| ())?;
                self.entries.insert(index, (key, values));
                Ok(())
            }
        }
    }

    /// Push after [`Self::try_reserve_key`], without allocation.
    fn push_reserved(&mut self, key: ShmAttachmentKey, attachment: ShmAttachment) {
        let index = self
            .search(key)
            .expect("reserved SysV attachment key disappeared");
        debug_assert!(self.entries[index].1.len() < self.entries[index].1.capacity());
        self.entries[index].1.push(attachment);
    }

    fn try_push(
        &mut self,
        key: ShmAttachmentKey,
        attachment: ShmAttachment,
    ) -> Result<(), ShmAttachment> {
        if self.try_reserve_key(key, 1).is_err() {
            return Err(attachment);
        }
        self.push_reserved(key, attachment);
        Ok(())
    }

    fn remove(&mut self, key: &ShmAttachmentKey) -> Option<alloc::vec::Vec<ShmAttachment>> {
        self.search(*key)
            .ok()
            .map(|index| self.entries.remove(index).1)
    }

    fn retain(
        &mut self,
        mut keep: impl FnMut(&ShmAttachmentKey, &mut alloc::vec::Vec<ShmAttachment>) -> bool,
    ) {
        self.entries.retain_mut(|(key, entries)| keep(key, entries));
    }
}
type ShmAddressSpaceOwners = alloc::collections::BTreeMap<u64, alloc::collections::BTreeSet<u64>>;
type ShmObjectKey = (u64, u64); // (IPC namespace id, namespace-local shmid)

static SHM_SEGMENTS: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<ShmObjectKey, ShmSegment>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);
static SHM_ATTACHMENTS: narf_lib::sync::IrqSafeSpinLock<Option<ShmAttachmentRegistry>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
static SHM_AS_OWNERS: narf_lib::sync::IrqSafeSpinLock<Option<ShmAddressSpaceOwners>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
type ShmMappingTransactions =
    alloc::collections::BTreeMap<u64, alloc::sync::Arc<narf_lib::sync::IrqSafeSpinLock<()>>>;
static SHM_MAPPING_TRANSACTIONS: narf_lib::sync::IrqSafeSpinLock<Option<ShmMappingTransactions>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
static SHM_NEXT_MREMAP_PREPARATION: AtomicU64 = AtomicU64::new(1);
#[cfg(not(feature = "container"))]
static SHM_NEXT_ID: AtomicU64 = AtomicU64::new(1);

const IPC_CREAT: u64 = 0o1000;
const IPC_EXCL: u64 = 0o2000;
const IPC_RMID: u64 = 0;
const IPC_SET: u64 = 1;
const IPC_STAT: u64 = 2;
const IPC_INFO: u64 = 3;
const SHM_RDONLY: u64 = 0o10000;
const SHM_RND: u64 = 0o20000;
const SHM_REMAP: u64 = 0o40000;
const SHM_EXEC: u64 = 0o100000;
const SHMLBA: u64 = 4096;

fn shm_now_seconds() -> i64 {
    narf_scheduler::narf_time::now_wall().secs
}

fn shm_as_key(as_ref: &Arc<AddressSpace>) -> u64 {
    shm_as_key_ref(as_ref)
}

/// The registries' address-space key: the incarnation identity, as Linux
/// keys this state by `mm_struct`. Never the page-table root: a freed root
/// frame is reused by the next address space, which then inherited the dead
/// one's owner set and attachments, so its last process exit left
/// `shm_nattch` raised (the leftover owner pid never exits).
fn shm_as_key_ref(as_ref: &AddressSpace) -> u64 {
    as_ref.identity()
}

#[cfg(feature = "container")]
fn current_shm_ipc_ns() -> alloc::sync::Arc<crate::namespaces::IpcNamespace> {
    crate::namespaces::current_ipc_namespace(current_task_id())
}

#[cfg(not(feature = "container"))]
fn current_shm_ipc_ns_id() -> u64 {
    0
}

/// `sysvipc_shm_proc_show`:
/// `"%10d %10d  %4o %10lu %5u %5u  %5lu %5u %5u %5u %5u %10llu %10llu %10llu %10lu %10lu"`
/// — one row per segment in the reader's IPC namespace.
///
/// LINUX-GAP: the `rss` and `swap` columns are the segment's resident and
/// swapped page counts, which Linux takes from the shmem inode's
/// `shmem_inode_info`. NARF's shmem backing does not account either, so both
/// read as 0 — `ipcs -m` shows the size and attach count from this row and
/// reports no residency, rather than a number nothing measured.
pub fn proc_sysvipc_shm() -> alloc::string::String {
    use core::fmt::Write as _;
    #[cfg(feature = "container")]
    let ns = current_shm_ipc_ns().id();
    #[cfg(not(feature = "container"))]
    let ns = current_shm_ipc_ns_id();
    let reader = current_task_id();
    let mut out = alloc::string::String::new();
    let rows: alloc::vec::Vec<(u64, ShmSegment)> = {
        let segments = SHM_SEGMENTS.lock();
        segments
            .as_ref()
            .map(|map| {
                map.iter()
                    .filter(|((seg_ns, _), seg)| *seg_ns == ns && !seg.removed)
                    .map(|((_, id), seg)| (*id, seg.clone()))
                    .collect()
            })
            .unwrap_or_default()
    };
    for (id, seg) in rows {
        let _ = writeln!(
            out,
            "{:10} {:10}  {:4o} {:10} {:5} {:5}  {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10} {:10} {:10}",
            seg.key as i32,
            id as i32,
            seg.mode & 0o7777,
            seg.len,
            report_pid_to(reader, seg.cpid),
            report_pid_to(reader, seg.lpid),
            seg.nattch,
            seg.uid,
            seg.gid,
            seg.cuid,
            seg.cgid,
            seg.atime,
            seg.dtime,
            seg.ctime,
            0,
            0
        );
    }
    out
}

fn shm_register_as_owner(as_key: u64, pid: u64) {
    SHM_AS_OWNERS
        .lock()
        .get_or_insert_with(alloc::collections::BTreeMap::new)
        .entry(as_key)
        .or_default()
        .insert(pid);
}

fn shm_mapping_transaction(as_key: u64) -> alloc::sync::Arc<narf_lib::sync::IrqSafeSpinLock<()>> {
    SHM_MAPPING_TRANSACTIONS
        .lock()
        .get_or_insert_with(alloc::collections::BTreeMap::new)
        .entry(as_key)
        .or_insert_with(|| alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(())))
        .clone()
}

/// Mirror Linux `shm_open` across fork. A separate address space gets one
/// additional logical attachment for every inherited mapping; `CLONE_VM`
/// merely adds another process owner of the same mm and does not change
/// `ns->shm_rmid_forced` (`/proc/sys/kernel/shm_rmid_forced`): with it set,
/// `shm_close` destroys a segment whose last attachment goes away even
/// though nothing called IPC_RMID (`shm_mark_orphan` → `shm_destroy`), so a
/// crashed process cannot leak a segment that outlives every user of it.
fn shm_forced_rmid(ipc_ns: u64) -> bool {
    crate::sysvipc::limits_of(ipc_ns).shm_rmid_forced
}

/// `ipc/shm.c::shm_destroy_orphaned`, which
/// `proc_ipc_dointvec_minmax_orphans` runs the moment `shm_rmid_forced` is
/// written: every segment in the namespace that is ALREADY unattached goes
/// away immediately rather than waiting for a detach that will never come.
pub fn shm_destroy_orphaned(ipc_ns: u64) {
    let destroy: alloc::vec::Vec<u64> = {
        let mut segments = SHM_SEGMENTS.lock();
        let map = segments.get_or_insert_with(alloc::collections::BTreeMap::new);
        let orphans: alloc::vec::Vec<ShmObjectKey> = map
            .iter()
            .filter(|((ns, _), seg)| *ns == ipc_ns && seg.nattch == 0)
            .map(|(object, _)| *object)
            .collect();
        orphans
            .into_iter()
            .filter_map(|object| map.remove(&object).map(|seg| seg.handle))
            .collect()
    };
    if let Some(vtable) = shmem_vtable() {
        for handle in destroy {
            if handle != 0 {
                (vtable.destroy)(handle);
            }
        }
    }
}

/// `shm_nattch`.
fn shm_fork_process(
    parent_as: &Arc<AddressSpace>,
    child_as: &Arc<AddressSpace>,
    child_pid: u64,
    share_vm: bool,
) {
    let parent_key = shm_as_key(parent_as);
    let child_key = shm_as_key(child_as);
    let parent_tracked = SHM_AS_OWNERS
        .lock()
        .as_ref()
        .is_some_and(|owners| owners.contains_key(&parent_key));
    if !parent_tracked {
        return;
    }
    let mapping_transaction = shm_mapping_transaction(parent_key);
    let _mapping_guard = mapping_transaction.lock();
    shm_register_as_owner(child_key, child_pid);
    if share_vm {
        return;
    }

    let inherited = {
        let mut attachments = SHM_ATTACHMENTS.lock();
        let map = attachments.get_or_insert_with(ShmAttachmentRegistry::new);
        let inherited: alloc::vec::Vec<_> = map
            .as_slice(parent_key)
            .iter()
            .flat_map(|((_, base), entries)| {
                entries
                    .iter()
                    .cloned()
                    .map(|entry| (*base, entry))
                    .collect::<alloc::vec::Vec<_>>()
            })
            .collect();
        for (base, entry) in &inherited {
            if map.try_push((child_key, *base), entry.clone()).is_err() {
                panic!("could not reserve inherited SysV attachment registry entry");
            }
        }
        inherited
    };
    let mut segments = SHM_SEGMENTS.lock();
    let map = segments.get_or_insert_with(alloc::collections::BTreeMap::new);
    for (_, attachment) in inherited {
        if let Some(seg) = map.get_mut(&(attachment.ipc_ns, attachment.shmid)) {
            seg.nattch = seg.nattch.saturating_add(1);
        }
    }
}

/// Process-exit half of Linux `exit_shm`: only the final process sharing an
/// address space closes its inherited logical attachments.
pub(crate) fn shm_process_exit(pid: u64, _tid: u64) {
    let closing_keys = {
        let mut owners = SHM_AS_OWNERS.lock();
        let map = owners.get_or_insert_with(alloc::collections::BTreeMap::new);
        let mut closing = alloc::vec::Vec::new();
        let keys: alloc::vec::Vec<_> = map.keys().copied().collect();
        for key in keys {
            let remove = map.get_mut(&key).is_some_and(|pids| {
                pids.remove(&pid);
                pids.is_empty()
            });
            if remove {
                map.remove(&key);
                closing.push(key);
            }
        }
        closing
    };
    shm_close_address_spaces(&closing_keys, pid);
}

/// The address space `address_space_id` reached its last reference: Linux
/// `exit_mmap` closes every SysV mapping still in it (`shm_close`). Normally
/// the final owner's exit already did; this covers an address space that
/// dies without one (exec replacing it, a kernel-built address space).
pub fn drop_address_space_shm(address_space_id: u64) {
    let tracked = SHM_AS_OWNERS
        .lock()
        .as_mut()
        .is_some_and(|owners| owners.remove(&address_space_id).is_some());
    let attached = SHM_ATTACHMENTS.lock().as_ref().is_some_and(|map| {
        map.entries
            .iter()
            .any(|((key, _), _)| *key == address_space_id)
    });
    if tracked || attached {
        shm_close_address_spaces(&[address_space_id], 0);
    } else if let Some(map) = SHM_MAPPING_TRANSACTIONS.lock().as_mut() {
        map.remove(&address_space_id);
    }
}

/// Close every SysV attachment of the address spaces `closing_keys` (sorted)
/// as `shm_close` does, recording `pid` as the last operator.
fn shm_close_address_spaces(closing_keys: &[u64], pid: u64) {
    if closing_keys.is_empty() {
        return;
    }
    // `closing_keys` follows BTreeMap key order, giving multi-mm teardown a
    // stable lock order even for synthetic tests that associate one pid with
    // more than one address space.
    let mapping_transactions: alloc::vec::Vec<_> = closing_keys
        .iter()
        .map(|key| shm_mapping_transaction(*key))
        .collect();
    let mapping_guards: alloc::vec::Vec<_> = mapping_transactions
        .iter()
        .map(|transaction| transaction.lock())
        .collect();
    let detached = {
        let mut attachments = SHM_ATTACHMENTS.lock();
        let map = attachments.get_or_insert_with(ShmAttachmentRegistry::new);
        let keys: alloc::vec::Vec<_> = map
            .entries
            .iter()
            .map(|(key, _)| *key)
            .filter(|(as_key, _)| closing_keys.contains(as_key))
            .collect();
        keys.into_iter()
            .flat_map(|key| map.remove(&key).unwrap_or_default())
            .map(|attachment| (attachment.ipc_ns, attachment.shmid))
            .collect::<alloc::vec::Vec<_>>()
    };
    let now = shm_now_seconds();
    let mut destroy = alloc::vec::Vec::new();
    {
        let mut segments = SHM_SEGMENTS.lock();
        let map = segments.get_or_insert_with(alloc::collections::BTreeMap::new);
        for object in detached {
            let Some(seg) = map.get_mut(&object) else {
                continue;
            };
            seg.nattch = seg.nattch.saturating_sub(1);
            if pid != 0 {
                seg.lpid = pid;
            }
            seg.dtime = now;
            if seg.nattch == 0 && (seg.removed || shm_forced_rmid(object.0)) {
                if let Some(seg) = map.remove(&object) {
                    destroy.push(seg.handle);
                }
            }
        }
    }
    if let Some(vtable) = shmem_vtable() {
        for handle in destroy {
            if handle != 0 {
                (vtable.destroy)(handle);
            }
        }
    }
    drop(mapping_guards);
    let mut transactions = SHM_MAPPING_TRANSACTIONS.lock();
    if let Some(map) = transactions.as_mut() {
        for key in closing_keys {
            map.remove(key);
        }
    }
}

fn shm_ipc_allowed(seg: &ShmSegment, request: u32) -> bool {
    // Linux ipcperms collapses owner/group/other request bits into one rwx
    // mask before comparing it with the caller-selected permission class.
    let request = ((request >> 6) | (request >> 3) | request) & 0o7;
    let cred = current_ucred();
    let groups = current_groups();
    let granted = if cred.uid == seg.uid || cred.uid == seg.cuid {
        (seg.mode >> 6) & 0o7
    } else if cred.gid == seg.gid
        || cred.gid == seg.cgid
        || groups.contains(&seg.gid)
        || groups.contains(&seg.cgid)
    {
        (seg.mode >> 3) & 0o7
    } else {
        seg.mode & 0o7
    };
    // `ipcperms`: the capability is consulted only when the mode check
    // fails, and it is CAP_IPC_OWNER — not uid 0, which is what this used.
    // A root task that dropped the capability kept the bypass, and a task
    // granted it without being root never got one.
    granted & request == request || ipc_ns_capable(CAP_IPC_OWNER)
}

/// `ipc/util.c::ipcctl_obtain_check`'s ownership test:
///
/// ```text
/// if (uid_eq(euid, ipcp->cuid) || uid_eq(euid, ipcp->uid) ||
///     ns_capable(ns->user_ns, CAP_SYS_ADMIN))
///         return ipcp;
/// err = -EPERM;
/// ```
///
/// The bypass is CAP_SYS_ADMIN, which this read as uid 0.
fn shm_ipc_owner(seg: &ShmSegment) -> bool {
    let uid = current_ucred().uid;
    uid == seg.uid || uid == seg.cuid || ipc_ns_capable(CAP_SYS_ADMIN)
}

/// Drop an in-progress attach reservation. If `IPC_RMID` raced the mapping,
/// the final reservation owns destruction of the now-unreachable backing.
fn shm_cancel_attach(object: ShmObjectKey) {
    let destroy = {
        let mut segments = SHM_SEGMENTS.lock();
        let map = segments.get_or_insert_with(alloc::collections::BTreeMap::new);
        let Some(seg) = map.get_mut(&object) else {
            return;
        };
        seg.nattch = seg.nattch.saturating_sub(1);
        if seg.nattch == 0 && (seg.removed || shm_forced_rmid(object.0)) {
            map.remove(&object).map(|seg| seg.handle)
        } else {
            None
        }
    };
    if let (Some(handle), Some(vtable)) = (destroy, shmem_vtable()) {
        if handle != 0 {
            (vtable.destroy)(handle);
        }
    }
}

/// A registry-side failure while preparing a shared `mremap` alias.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ShmMremapPrepareError {
    InvalidRange,
    PartialSysvSource,
    AmbiguousSysvSource,
    SegmentMissing,
    PreparationConflict,
    AllocationFailed,
    TokenExhausted,
}

/// Registry transaction prepared before a shared `MREMAP_DONTUNMAP` page-table
/// operation. A SysV source installs one hidden destination attachment up
/// front, so commit performs no attachment allocation after memory has changed.
/// Non-SysV shared sources still carry fixed-target punch accounting.
///
/// The caller must keep `shm_mapping_transaction(as_key)` locked from prepare
/// through commit/abort. Dropping this value rolls back only the hidden SysV
/// destination; use [`Self::abort`] when memory already punched a fixed target.
#[must_use = "dropping the preparation rolls back its pending SysV alias"]
pub(crate) struct PreparedShmMremapAlias {
    as_key: u64,
    new_base: u64,
    len: u64,
    lpid: u64,
    pending: Option<(u64, ShmObjectKey)>,
    /// Capacity is reserved before memory mutation for every removed segment
    /// handle that a fixed target punch can make destroyable.
    destroy_after_punch: alloc::vec::Vec<u64>,
}

fn shm_attachment_covers(attachment: &ShmAttachment, lo: u64, hi: u64) -> bool {
    let mut cursor = lo;
    for &(base, len) in &attachment.fragments {
        let end = base.saturating_add(len);
        if end <= cursor {
            continue;
        }
        if base > cursor {
            return false;
        }
        cursor = core::cmp::min(end, hi);
        if cursor == hi {
            return true;
        }
    }
    false
}

fn shm_attachment_intersects(attachment: &ShmAttachment, lo: u64, hi: u64) -> bool {
    attachment.fragments.iter().any(|&(base, len)| {
        let end = base.saturating_add(len);
        base < hi && lo < end
    })
}

/// Reserve every Vec growth needed to clip the fixed target in place. The
/// address-space mapping transaction makes these capacities stable until the
/// prepared operation commits or aborts.
fn shm_prepare_punch_capacity(
    as_key: u64,
    ranges: &[(u64, u64)],
) -> Result<alloc::vec::Vec<u64>, ShmMremapPrepareError> {
    let mut attachments = SHM_ATTACHMENTS.lock();
    let map = attachments.get_or_insert_with(ShmAttachmentRegistry::new);
    let mut detach_bound = 0usize;
    for ((key, _), entries) in map.as_slice_mut(as_key) {
        if *key != as_key {
            continue;
        }
        for attachment in entries {
            if attachment.pending_mremap.is_some() {
                continue;
            }
            let intersects = ranges
                .iter()
                .any(|&(lo, hi)| shm_attachment_intersects(attachment, lo, hi));
            if !intersects {
                continue;
            }
            detach_bound = detach_bound.saturating_add(1);
            let splits = ranges
                .iter()
                .map(|&(lo, hi)| {
                    attachment
                        .fragments
                        .iter()
                        .filter(|&&(base, len)| {
                            let end = base.saturating_add(len);
                            base < lo && end > hi
                        })
                        .count()
                })
                .fold(0usize, usize::saturating_add);
            attachment
                .fragments
                .try_reserve_exact(splits)
                .map_err(|_| ShmMremapPrepareError::AllocationFailed)?;
        }
    }
    let mut destroy = alloc::vec::Vec::new();
    destroy
        .try_reserve_exact(detach_bound)
        .map_err(|_| ShmMremapPrepareError::AllocationFailed)?;
    Ok(destroy)
}

fn shm_prepare_fixed_punch_capacity(
    as_key: u64,
    lo: u64,
    hi: u64,
) -> Result<alloc::vec::Vec<u64>, ShmMremapPrepareError> {
    shm_prepare_punch_capacity(as_key, &[(lo, hi)])
}

fn shm_clip_attachment_prepared(attachment: &mut ShmAttachment, lo: u64, hi: u64) {
    let mut index = 0usize;
    while index < attachment.fragments.len() {
        let (base, len) = attachment.fragments[index];
        let end = base.saturating_add(len);
        if end <= lo || base >= hi {
            index += 1;
        } else if base < lo && end > hi {
            // Capacity for this one additional suffix was reserved by
            // shm_prepare_fixed_punch_capacity before memory mutation.
            attachment.fragments[index] = (base, lo - base);
            attachment.fragments.insert(index + 1, (hi, end - hi));
            index += 2;
        } else if base < lo {
            attachment.fragments[index] = (base, lo - base);
            index += 1;
        } else if end > hi {
            attachment.fragments[index] = (hi, end - hi);
            index += 1;
        } else {
            attachment.fragments.remove(index);
        }
    }
}

/// Prepare the SysV attachment half of a shared `MREMAP_DONTUNMAP` operation.
/// `Ok` with no pending object means the source is shared but not SysV-backed;
/// the returned plan must still finish fixed-target punch accounting.
///
/// # Safety
/// The caller must hold the per-address-space lock returned by
/// [`shm_mapping_transaction`] for `as_key` until the returned plan is consumed
/// or dropped. `old_base..old_base+len` and `new_base..new_base+len` must name
/// the already-validated source and prospective destination of the same memory
/// transaction.
pub(crate) unsafe fn shm_prepare_mremap_shared_alias_locked(
    as_key: u64,
    old_base: u64,
    len: u64,
    new_base: u64,
    lpid: u64,
) -> Result<PreparedShmMremapAlias, ShmMremapPrepareError> {
    // SAFETY: forwards the caller's transaction/range contract.
    unsafe {
        shm_prepare_mremap_shared_destination_locked(
            as_key, old_base, len, new_base, len, lpid, false,
        )
    }
}

/// Prepare the owner transfer for an ordinary nonzero shared move. The hidden
/// destination is published only on success; failure methods can commit the
/// fixed-target punch and Linux's separately observable source-tail shrink.
pub(crate) unsafe fn shm_prepare_mremap_shared_relocation_locked(
    as_key: u64,
    old_base: u64,
    old_len: u64,
    new_base: u64,
    new_len: u64,
    lpid: u64,
) -> Result<PreparedShmMremapAlias, ShmMremapPrepareError> {
    // SAFETY: forwards the caller's transaction/range contract.
    unsafe {
        shm_prepare_mremap_shared_destination_locked(
            as_key, old_base, old_len, new_base, new_len, lpid, true,
        )
    }
}

/// Prepare a source-tail ownership punch for an in-place shared shrink.
///
/// # Safety
/// The caller holds `shm_mapping_transaction(as_key)` through plan commit/drop.
pub(crate) unsafe fn shm_prepare_mremap_punch_locked(
    as_key: u64,
    base: u64,
    len: u64,
    lpid: u64,
) -> Result<PreparedShmMremapAlias, ShmMremapPrepareError> {
    let hi = base
        .checked_add(len)
        .ok_or(ShmMremapPrepareError::InvalidRange)?;
    if len == 0 || base & 0xfff != 0 {
        return Err(ShmMremapPrepareError::InvalidRange);
    }
    Ok(PreparedShmMremapAlias {
        as_key,
        new_base: base,
        len,
        lpid,
        pending: None,
        destroy_after_punch: shm_prepare_fixed_punch_capacity(as_key, base, hi)?,
    })
}

#[allow(clippy::too_many_arguments)]
unsafe fn shm_prepare_mremap_shared_destination_locked(
    as_key: u64,
    old_base: u64,
    old_len: u64,
    new_base: u64,
    new_len: u64,
    lpid: u64,
    relocation: bool,
) -> Result<PreparedShmMremapAlias, ShmMremapPrepareError> {
    if old_len == 0 || new_len == 0 || old_base & 0xFFF != 0 || new_base & 0xFFF != 0 {
        return Err(ShmMremapPrepareError::InvalidRange);
    }
    let old_hi = old_base
        .checked_add(old_len)
        .ok_or(ShmMremapPrepareError::InvalidRange)?;
    let new_hi = new_base
        .checked_add(new_len)
        .ok_or(ShmMremapPrepareError::InvalidRange)?;
    if old_base < new_hi && new_base < old_hi {
        return Err(ShmMremapPrepareError::InvalidRange);
    }
    let source_tail = old_base
        .checked_add(core::cmp::min(old_len, new_len))
        .ok_or(ShmMremapPrepareError::InvalidRange)?;
    let relocation_ranges = [
        (new_base, new_hi),
        (old_base, old_hi),
        (source_tail, old_hi),
    ];
    let destroy_after_punch = if relocation {
        shm_prepare_punch_capacity(as_key, &relocation_ranges)?
    } else {
        shm_prepare_fixed_punch_capacity(as_key, new_base, new_hi)?
    };

    let source = {
        let attachments = SHM_ATTACHMENTS.lock();
        let mut source = None;
        let mut saw_partial = false;
        if let Some(map) = attachments.as_ref() {
            for ((key, _), entries) in map.as_slice(as_key) {
                if *key != as_key {
                    continue;
                }
                for attachment in entries {
                    if attachment.pending_mremap.is_some()
                        || !shm_attachment_intersects(attachment, old_base, old_hi)
                    {
                        continue;
                    }
                    if !shm_attachment_covers(attachment, old_base, old_hi) {
                        saw_partial = true;
                        continue;
                    }
                    let object = (attachment.ipc_ns, attachment.shmid);
                    if source.replace(object).is_some() {
                        return Err(ShmMremapPrepareError::AmbiguousSysvSource);
                    }
                }
            }
        }
        if source.is_none() && saw_partial {
            return Err(ShmMremapPrepareError::PartialSysvSource);
        }
        source
    };

    let Some(object) = source else {
        return Ok(PreparedShmMremapAlias {
            as_key,
            new_base,
            len: new_len,
            lpid,
            pending: None,
            destroy_after_punch,
        });
    };
    if !SHM_SEGMENTS
        .lock()
        .as_ref()
        .is_some_and(|segments| segments.contains_key(&object))
    {
        return Err(ShmMremapPrepareError::SegmentMissing);
    }

    let token = SHM_NEXT_MREMAP_PREPARATION
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            next.checked_add(1)
        })
        .map_err(|_| ShmMremapPrepareError::TokenExhausted)?;
    let mut fragments = alloc::vec::Vec::new();
    fragments
        .try_reserve_exact(1)
        .map_err(|_| ShmMremapPrepareError::AllocationFailed)?;
    fragments.push((new_base, new_len));

    {
        let mut attachments = SHM_ATTACHMENTS.lock();
        let map = attachments.get_or_insert_with(ShmAttachmentRegistry::new);
        map.try_reserve_key((as_key, new_base), 1)
            .map_err(|_| ShmMremapPrepareError::AllocationFailed)?;
        let entries = map
            .get(&(as_key, new_base))
            .expect("reserved SysV mremap destination key disappeared");
        if entries
            .iter()
            .any(|attachment| attachment.pending_mremap.is_some())
        {
            return Err(ShmMremapPrepareError::PreparationConflict);
        }
        map.push_reserved(
            (as_key, new_base),
            ShmAttachment {
                ipc_ns: object.0,
                shmid: object.1,
                base: new_base,
                fragments,
                pending_mremap: Some(token),
            },
        );
    }
    Ok(PreparedShmMremapAlias {
        as_key,
        new_base,
        len: new_len,
        lpid,
        pending: Some((token, object)),
        destroy_after_punch,
    })
}

impl PreparedShmMremapAlias {
    fn remove_pending(&mut self) {
        let Some((token, _)) = self.pending.take() else {
            return;
        };
        let mut attachments = SHM_ATTACHMENTS.lock();
        let map = attachments.get_or_insert_with(ShmAttachmentRegistry::new);
        let key = (self.as_key, self.new_base);
        let remove_key = if let Some(entries) = map.get_mut(&key) {
            if let Some(index) = entries
                .iter()
                .position(|attachment| attachment.pending_mremap == Some(token))
            {
                entries.remove(index);
            }
            entries.is_empty()
        } else {
            false
        };
        if remove_key {
            map.remove(&key);
        }
    }

    /// Apply the target outcome using only capacities reserved at prepare time.
    /// Unlike the legacy generic punch helper, this performs no Vec growth or
    /// BTree insertion after memory has destructively replaced the target.
    fn apply_prepared_punch(&mut self, lo: u64, hi: u64) {
        let now = shm_now_seconds();
        let mut attachments = SHM_ATTACHMENTS.lock();
        let map = attachments.get_or_insert_with(ShmAttachmentRegistry::new);
        let mut segments = SHM_SEGMENTS.lock();
        let segment_map = segments.get_or_insert_with(alloc::collections::BTreeMap::new);
        map.retain(|(as_key, _), entries| {
            if *as_key != self.as_key {
                return true;
            }
            entries.retain_mut(|attachment| {
                if attachment.pending_mremap.is_some()
                    || !shm_attachment_intersects(attachment, lo, hi)
                {
                    return true;
                }
                shm_clip_attachment_prepared(attachment, lo, hi);
                if !attachment.fragments.is_empty() {
                    return true;
                }
                let object = (attachment.ipc_ns, attachment.shmid);
                let Some(segment) = segment_map.get_mut(&object) else {
                    return false;
                };
                segment.nattch = segment.nattch.saturating_sub(1);
                segment.lpid = self.lpid;
                segment.dtime = now;
                if segment.nattch == 0 && (segment.removed || shm_forced_rmid(object.0)) {
                    if let Some(segment) = segment_map.remove(&object) {
                        // Capacity was reserved for every possibly detached
                        // attachment, an upper bound on destroyed segments.
                        self.destroy_after_punch.push(segment.handle);
                    }
                }
                false
            });
            !entries.is_empty()
        });
        drop(segments);
        drop(attachments);
        if let Some(vtable) = shmem_vtable() {
            for handle in self.destroy_after_punch.drain(..) {
                if handle != 0 {
                    (vtable.destroy)(handle);
                }
            }
        }
    }

    /// Publish a successful alias and mirror any fixed destination retirement.
    /// The pending destination becomes one independent logical attachment, so
    /// Linux `shm_open` accounting increments `nattch` and updates atime/lpid.
    pub(crate) fn commit(mut self, target_punched: bool) {
        if target_punched {
            self.apply_prepared_punch(self.new_base, self.new_base + self.len);
        }
        self.commit_pending();
    }

    fn commit_pending(&mut self) {
        let Some((token, object)) = self.pending else {
            return;
        };
        let now = shm_now_seconds();
        {
            let mut attachments = SHM_ATTACHMENTS.lock();
            let map = attachments.get_or_insert_with(ShmAttachmentRegistry::new);
            let attachment = map
                .get_mut(&(self.as_key, self.new_base))
                .and_then(|entries| {
                    entries
                        .iter_mut()
                        .find(|attachment| attachment.pending_mremap == Some(token))
                })
                .expect("prepared SysV mremap alias disappeared under its transaction");
            let mut segments = SHM_SEGMENTS.lock();
            let segment = segments
                .as_mut()
                .and_then(|segments| segments.get_mut(&object))
                .expect("live SysV mremap source lost its backing segment");
            segment.nattch = segment.nattch.saturating_add(1);
            segment.lpid = self.lpid;
            segment.atime = now;
            attachment.pending_mremap = None;
        }
        self.pending = None;
    }

    /// Commit an ordinary move: fixed-target retirement, complete source
    /// transfer, then publication of the prepared destination attachment.
    pub(crate) fn commit_relocation(mut self, old_base: u64, old_len: u64, target_punched: bool) {
        if target_punched {
            self.apply_prepared_punch(self.new_base, self.new_base + self.len);
        }
        self.commit_pending();
        self.apply_prepared_punch(old_base, old_base + old_len);
    }

    /// Roll back the prepared alias and, when memory already performed a fixed
    /// target punch, retire exactly those displaced destination attachments.
    pub(crate) fn abort(mut self, target_punched: bool) {
        if target_punched {
            self.apply_prepared_punch(self.new_base, self.new_base + self.len);
        }
        self.remove_pending();
    }

    /// Apply the destructive prefix of a failed ordinary fixed move. Linux can
    /// expose target retirement alone or target retirement plus source-tail
    /// truncation before a later move error.
    pub(crate) fn abort_relocation(
        mut self,
        old_base: u64,
        old_len: u64,
        new_len: u64,
        target_punched: bool,
        source_shrunk: bool,
    ) {
        if target_punched {
            self.apply_prepared_punch(self.new_base, self.new_base + self.len);
        }
        if source_shrunk && old_len > new_len {
            self.apply_prepared_punch(old_base + new_len, old_base + old_len);
        }
        self.remove_pending();
    }

    pub(crate) fn commit_punch(mut self) {
        self.apply_prepared_punch(self.new_base, self.new_base + self.len);
    }
}

impl Drop for PreparedShmMremapAlias {
    fn drop(&mut self) {
        self.remove_pending();
    }
}

/// Account for mappings displaced by `SHM_REMAP`. Fully covered logical
/// attachments detach; partially covered ones retain the surviving fragments
/// so a later `shmdt(original_base)` still finds and removes them.
fn shm_record_fixed_punch(as_key: u64, lo: u64, hi: u64, lpid: u64) {
    let mut detached_ids = alloc::vec::Vec::new();
    {
        let mut attachments = SHM_ATTACHMENTS.lock();
        let map = attachments.get_or_insert_with(ShmAttachmentRegistry::new);
        for (_, entries) in map.as_slice_mut(as_key) {
            let mut surviving = alloc::vec::Vec::new();
            for mut attachment in core::mem::take(entries) {
                // A prepared mremap alias occupies its destination slot before
                // memory changes so commit cannot allocate. It is not part of
                // the old fixed target and must survive that target's punch.
                if attachment.pending_mremap.is_some() {
                    surviving.push(attachment);
                    continue;
                }
                let mut kept = alloc::vec::Vec::new();
                for &(base, len) in &attachment.fragments {
                    let end = base.saturating_add(len);
                    if end <= lo || base >= hi {
                        kept.push((base, len));
                        continue;
                    }
                    if base < lo {
                        kept.push((base, lo - base));
                    }
                    if end > hi {
                        kept.push((hi, end - hi));
                    }
                }
                attachment.fragments = kept;
                if attachment.fragments.is_empty() {
                    detached_ids.push((attachment.ipc_ns, attachment.shmid));
                } else {
                    surviving.push(attachment);
                }
            }
            *entries = surviving;
        }
        map.retain(|_, entries| !entries.is_empty());
    }
    if detached_ids.is_empty() {
        return;
    }
    let now = shm_now_seconds();
    let mut destroy = alloc::vec::Vec::new();
    {
        let mut segments = SHM_SEGMENTS.lock();
        let map = segments.get_or_insert_with(alloc::collections::BTreeMap::new);
        for object in detached_ids {
            let Some(seg) = map.get_mut(&object) else {
                continue;
            };
            seg.nattch = seg.nattch.saturating_sub(1);
            seg.lpid = lpid;
            seg.dtime = now;
            if seg.nattch == 0 && (seg.removed || shm_forced_rmid(object.0)) {
                if let Some(seg) = map.remove(&object) {
                    destroy.push(seg.handle);
                }
            }
        }
    }
    if let Some(vtable) = shmem_vtable() {
        for handle in destroy {
            if handle != 0 {
                (vtable.destroy)(handle);
            }
        }
    }
}

mod shm_mremap_registry_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const AS_KEY: u64 = u64::MAX - 0x1000;
    const SOURCE: u64 = 0x6200_0000;
    const TARGET: u64 = 0x6300_0000;
    const SOURCE_OBJECT: ShmObjectKey = (u64::MAX - 0x2000, u64::MAX - 0x3000);
    const TARGET_OBJECT: ShmObjectKey = (u64::MAX - 0x2000, u64::MAX - 0x3001);

    fn insert_segment(object: ShmObjectKey, nattch: u64) {
        SHM_SEGMENTS
            .lock()
            .get_or_insert_with(alloc::collections::BTreeMap::new)
            .insert(
                object,
                ShmSegment {
                    handle: 0,
                    key: 0,
                    len: 0x2000,
                    uid: 0,
                    gid: 0,
                    cuid: 0,
                    cgid: 0,
                    mode: 0o600,
                    cpid: 1,
                    lpid: 0,
                    atime: 0,
                    dtime: 0,
                    ctime: 0,
                    nattch,
                    locked: false,
                    removed: false,
                },
            );
    }

    fn insert_attachment(object: ShmObjectKey, base: u64, fragments: alloc::vec::Vec<(u64, u64)>) {
        let attachment = ShmAttachment {
            ipc_ns: object.0,
            shmid: object.1,
            base,
            fragments,
            pending_mremap: None,
        };
        if SHM_ATTACHMENTS
            .lock()
            .get_or_insert_with(ShmAttachmentRegistry::new)
            .try_push((AS_KEY, base), attachment)
            .is_err()
        {
            panic!("test could not reserve synthetic SysV attachment");
        }
    }

    fn cleanup() {
        if let Some(map) = SHM_ATTACHMENTS.lock().as_mut() {
            map.retain(|(as_key, _), _| *as_key != AS_KEY);
        }
        if let Some(map) = SHM_SEGMENTS.lock().as_mut() {
            map.remove(&SOURCE_OBJECT);
            map.remove(&TARGET_OBJECT);
        }
        if let Some(map) = SHM_MAPPING_TRANSACTIONS.lock().as_mut() {
            map.remove(&AS_KEY);
        }
    }

    fn smoke_shm_mremap_alias_commit_accounts_one_attachment() -> TestResult {
        cleanup();
        insert_segment(SOURCE_OBJECT, 1);
        insert_attachment(
            SOURCE_OBJECT,
            SOURCE,
            alloc::vec![(SOURCE, 0x1000), (SOURCE + 0x1000, 0x1000)],
        );
        let transaction = shm_mapping_transaction(AS_KEY);
        let guard = transaction.lock();
        let result = (|| {
            // SAFETY: this test holds the synthetic AS mapping transaction
            // across preparation and commit.
            let prepared = unsafe {
                shm_prepare_mremap_shared_alias_locked(AS_KEY, SOURCE, 0x2000, TARGET, 77)
            }
            .map_err(|_| "prepare rejected a contiguous fragmented source")?;
            let pending = SHM_ATTACHMENTS
                .lock()
                .as_ref()
                .and_then(|map| map.get(&(AS_KEY, TARGET)))
                .is_some_and(|entries| entries.len() == 1 && entries[0].pending_mremap.is_some());
            let before = SHM_SEGMENTS
                .lock()
                .as_ref()
                .and_then(|map| map.get(&SOURCE_OBJECT))
                .map(|segment| segment.nattch);
            if !pending || before != Some(1) {
                return Err("prepare published or counted its hidden alias early");
            }
            prepared.commit(false);
            let committed = SHM_ATTACHMENTS
                .lock()
                .as_ref()
                .and_then(|map| map.get(&(AS_KEY, TARGET)))
                .is_some_and(|entries| {
                    entries.len() == 1
                        && entries[0].base == TARGET
                        && entries[0].fragments == alloc::vec![(TARGET, 0x2000)]
                        && entries[0].pending_mremap.is_none()
                });
            let accounted = SHM_SEGMENTS
                .lock()
                .as_ref()
                .and_then(|map| map.get(&SOURCE_OBJECT))
                .is_some_and(|segment| segment.nattch == 2 && segment.lpid == 77);
            if !committed || !accounted {
                return Err("commit did not publish and account one destination attachment");
            }
            Ok(())
        })();
        drop(guard);
        cleanup();
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!(
        "userspace/sysv_registry",
        smoke_shm_mremap_alias_commit_accounts_one_attachment
    );

    fn smoke_shm_mremap_alias_abort_preserves_pending_during_fixed_punch() -> TestResult {
        cleanup();
        insert_segment(SOURCE_OBJECT, 1);
        insert_segment(TARGET_OBJECT, 1);
        insert_attachment(SOURCE_OBJECT, SOURCE, alloc::vec![(SOURCE, 0x1000)]);
        insert_attachment(TARGET_OBJECT, TARGET, alloc::vec![(TARGET, 0x1000)]);
        let transaction = shm_mapping_transaction(AS_KEY);
        let guard = transaction.lock();
        let result = (|| {
            // SAFETY: the synthetic AS mapping transaction remains held.
            let prepared = unsafe {
                shm_prepare_mremap_shared_alias_locked(AS_KEY, SOURCE, 0x1000, TARGET, 88)
            }
            .map_err(|_| "prepare failed")?;
            prepared.abort(true);
            if SHM_ATTACHMENTS
                .lock()
                .as_ref()
                .is_some_and(|map| map.contains_key(&(AS_KEY, TARGET)))
            {
                return Err("fixed failure left a target or pending attachment");
            }
            let segments = SHM_SEGMENTS.lock();
            let map = segments.as_ref().ok_or("segment table disappeared")?;
            if map.get(&SOURCE_OBJECT).map(|segment| segment.nattch) != Some(1) {
                return Err("rollback changed the source attachment count");
            }
            if !map
                .get(&TARGET_OBJECT)
                .is_some_and(|segment| segment.nattch == 0 && segment.lpid == 88)
            {
                return Err("fixed failure did not account the displaced target");
            }
            Ok(())
        })();
        drop(guard);
        cleanup();
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!(
        "userspace/sysv_registry",
        smoke_shm_mremap_alias_abort_preserves_pending_during_fixed_punch
    );

    fn smoke_shm_mremap_relocation_mirrors_fixed_progress() -> TestResult {
        cleanup();
        insert_segment(SOURCE_OBJECT, 1);
        insert_segment(TARGET_OBJECT, 1);
        insert_attachment(SOURCE_OBJECT, SOURCE, alloc::vec![(SOURCE, 0x2000)]);
        insert_attachment(TARGET_OBJECT, TARGET, alloc::vec![(TARGET, 0x1000)]);
        let transaction = shm_mapping_transaction(AS_KEY);
        let guard = transaction.lock();
        let result = (|| {
            // SAFETY: the synthetic AS mapping transaction remains held.
            let prepared = unsafe {
                shm_prepare_mremap_shared_relocation_locked(
                    AS_KEY, SOURCE, 0x2000, TARGET, 0x1000, 101,
                )
            }
            .map_err(|_| "relocation prepare failed")?;
            prepared.abort_relocation(SOURCE, 0x2000, 0x1000, true, true);
            let attachments = SHM_ATTACHMENTS.lock();
            let map = attachments.as_ref().ok_or("attachment table disappeared")?;
            if map.contains_key(&(AS_KEY, TARGET))
                || map.get(&(AS_KEY, SOURCE)).is_none_or(|entries| {
                    entries.len() != 1 || entries[0].fragments != alloc::vec![(SOURCE, 0x1000)]
                })
            {
                return Err("failed fixed move did not mirror target+source shrink");
            }
            drop(attachments);
            let segments = SHM_SEGMENTS.lock();
            let map = segments.as_ref().ok_or("segment table disappeared")?;
            if map.get(&SOURCE_OBJECT).map(|segment| segment.nattch) != Some(1)
                || !map
                    .get(&TARGET_OBJECT)
                    .is_some_and(|segment| segment.nattch == 0 && segment.lpid == 101)
            {
                return Err("failed fixed move changed SysV attachment counts incorrectly");
            }
            Ok(())
        })();
        drop(guard);
        cleanup();
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!(
        "userspace/sysv_registry",
        smoke_shm_mremap_relocation_mirrors_fixed_progress
    );

    fn smoke_shm_mremap_alias_fixed_commit_replaces_target_then_opens_source() -> TestResult {
        cleanup();
        insert_segment(SOURCE_OBJECT, 1);
        insert_segment(TARGET_OBJECT, 1);
        insert_attachment(SOURCE_OBJECT, SOURCE, alloc::vec![(SOURCE, 0x1000)]);
        insert_attachment(TARGET_OBJECT, TARGET, alloc::vec![(TARGET, 0x1000)]);
        let transaction = shm_mapping_transaction(AS_KEY);
        let guard = transaction.lock();
        let result = (|| {
            // SAFETY: the synthetic AS mapping transaction remains held.
            let prepared = unsafe {
                shm_prepare_mremap_shared_alias_locked(AS_KEY, SOURCE, 0x1000, TARGET, 99)
            }
            .map_err(|_| "prepare failed")?;
            prepared.commit(true);
            let entries = SHM_ATTACHMENTS.lock();
            let target = entries
                .as_ref()
                .and_then(|map| map.get(&(AS_KEY, TARGET)))
                .ok_or("committed destination disappeared")?;
            if target.len() != 1
                || (target[0].ipc_ns, target[0].shmid) != SOURCE_OBJECT
                || target[0].pending_mremap.is_some()
            {
                return Err("fixed commit punched the prepared alias or retained its target");
            }
            drop(entries);
            let segments = SHM_SEGMENTS.lock();
            let map = segments.as_ref().ok_or("segment table disappeared")?;
            if !map
                .get(&SOURCE_OBJECT)
                .is_some_and(|segment| segment.nattch == 2 && segment.lpid == 99)
                || !map
                    .get(&TARGET_OBJECT)
                    .is_some_and(|segment| segment.nattch == 0 && segment.lpid == 99)
            {
                return Err("fixed commit produced incorrect source/target nattch accounting");
            }
            Ok(())
        })();
        drop(guard);
        cleanup();
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!(
        "userspace/sysv_registry",
        smoke_shm_mremap_alias_fixed_commit_replaces_target_then_opens_source
    );

    fn smoke_shm_mremap_alias_rejects_partial_sysv_source() -> TestResult {
        cleanup();
        insert_segment(SOURCE_OBJECT, 1);
        insert_attachment(SOURCE_OBJECT, SOURCE, alloc::vec![(SOURCE, 0x1000)]);
        let transaction = shm_mapping_transaction(AS_KEY);
        let guard = transaction.lock();
        // SAFETY: the synthetic AS mapping transaction remains held.
        let result =
            unsafe { shm_prepare_mremap_shared_alias_locked(AS_KEY, SOURCE, 0x2000, TARGET, 111) };
        let passed = matches!(result, Err(ShmMremapPrepareError::PartialSysvSource))
            && !SHM_ATTACHMENTS
                .lock()
                .as_ref()
                .is_some_and(|map| map.contains_key(&(AS_KEY, TARGET)));
        drop(guard);
        cleanup();
        if passed {
            TestResult::Pass
        } else {
            TestResult::Fail("partial SysV source prepared a destination alias")
        }
    }
    kernel_test_in!(
        "userspace/sysv_registry",
        smoke_shm_mremap_alias_rejects_partial_sysv_source
    );
}

/// Regression: a child exiting must fire its parent's SIGCHLD signalfd EDGE, not
/// merely set the pending bit. A signalfd is a cell-backed epoll source, so
/// epoll's `collect_ready` fast pass only visits it once its per-fd persistent
/// waker has pushed it onto the ready-list — which `on_child_exit` must trigger
/// via the canonical `signal_raise_notify` → `wake_signalfds`. The former
/// hand-rolled `wake_signal` set the pending bit and woke the signal-interrupt
/// waker but never fired the signalfd cell, so systemd's epoll_wait (whose 250 ms
/// timerfd, a non-cell-backed source, keeps it out of a full level rescan)
/// skipped the readable signalfd forever → the child stayed an unreaped zombie →
/// a Type=oneshot start job (systemd-tmpfiles-setup) hung the whole boot.
#[cfg(feature = "kernel-test")]
mod child_reap_signalfd_tests {
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};
    use narf_filesystem::{FileOps, POLL_IN};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A waker that counts `wake`/`wake_by_ref` calls via an `Arc<AtomicU32>`
    /// smuggled through the `RawWaker` data pointer — stands in for epoll's
    /// per-fd ready-list waker (mirrors `lib/src/readiness.rs`'s test waker).
    fn counting_waker(counter: &alloc::sync::Arc<AtomicU32>) -> Waker {
        fn clone(p: *const ()) -> RawWaker {
            // SAFETY: `p` is an Arc<AtomicU32> raw pointer created below.
            let arc = unsafe { alloc::sync::Arc::from_raw(p as *const AtomicU32) };
            let cloned = arc.clone();
            let _ = alloc::sync::Arc::into_raw(arc);
            RawWaker::new(alloc::sync::Arc::into_raw(cloned) as *const (), &VTABLE)
        }
        fn wake(p: *const ()) {
            // SAFETY: consumes the Waker's ref, incrementing the counter.
            let arc = unsafe { alloc::sync::Arc::from_raw(p as *const AtomicU32) };
            arc.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(p: *const ()) {
            // SAFETY: borrows without consuming.
            let arc = unsafe { alloc::sync::Arc::from_raw(p as *const AtomicU32) };
            arc.fetch_add(1, Ordering::SeqCst);
            let _ = alloc::sync::Arc::into_raw(arc);
        }
        fn drop_fn(p: *const ()) {
            // SAFETY: drops the Waker's ref.
            unsafe { drop(alloc::sync::Arc::from_raw(p as *const AtomicU32)) };
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop_fn);
        let raw = alloc::sync::Arc::into_raw(counter.clone()) as *const ();
        // SAFETY: `raw` + `VTABLE` form a valid RawWaker per the fns above.
        unsafe { Waker::from_raw(RawWaker::new(raw, &VTABLE)) }
    }

    /// Drive `on_child_exit` for a synthetic parent that has a signalfd watching
    /// `watch_mask` (sig_bit convention), armed epoll-style. Returns
    /// `(waker_fire_count, reports_poll_in)`.
    fn run_exit(parent: u64, child: u64, watch_mask: u64) -> (u32, bool) {
        // A real parent's signal state is created at task creation
        // (init_per_task_state → signal_init), which allocates its SIGNAL_PENDING
        // bucket. This synthetic parent never went through that: on a boot where
        // no earlier test happened to run signal_init, the bucket is None, so
        // on_child_exit's `pending_signal_bits_update(parent)` returns None and
        // takes the legacy `wake_signal`-only fallback that never fires the
        // signalfd cell — the waker count stays 0. x86_64 masks it (a prior test
        // seeded the bucket); aarch64's smaller, reordered set runs this case
        // first and exposes it. Establish the initialised signal state a real
        // parent has (and clear any prior case's leaked bits) up front.
        super::signal_init();
        // Same story for the wait/parent-link tables, and for the same reason:
        // `PARENT_OF`, `PENDING_TERMINATION` and friends start as `None` and are
        // only populated by `wait_init()` (which a real boot runs once at
        // userspace init). Both writers below are
        // `if let Some(map) = table.lock().as_mut()`, so against a `None` table
        // they SILENTLY DO NOTHING: the parent link is never recorded,
        // `get_wait_recipient` then returns None, and `on_child_exit` takes its
        // orphan path — no SIGCHLD staged, no signalfd wake, waker count 0.
        //
        // This test used to pass only because some earlier test in the boot
        // happened to have called `wait_init()` first. Adding 42 UDP ABI cases
        // in #423 reordered the set and that stopped being true, which is the
        // same failure mode (and the same fix) as the `signal_init()` call
        // above — one table over.
        super::wait_init();
        // What fork/exit set up before on_child_exit: the natural-parent link
        // with a SIGCHLD exit-signal, and the staged wstatus.
        super::parent_of_set_with_signal(child, parent, 17); // SIGCHLD
        super::stage_pending_termination(child, 0);
        // A signalfd reader blocks what it reads (systemd blocks SIGCHLD); an
        // unblocked SIG_DFL SIGCHLD is discarded at generation (sig_ignored).
        super::set_signal_mask_for_task(parent, super::sig_bit(17));

        let sfd = crate::io_mux::SignalFd::new(watch_mask, parent);
        let count = alloc::sync::Arc::new(AtomicU32::new(0));
        let waker = counting_waker(&count);
        // eppoll_entry-style persistent arm; nothing pending yet.
        let _ = sfd.arm_readiness_persistent(parent, POLL_IN, &waker);

        super::on_child_exit(child, child);

        let fired = count.load(Ordering::SeqCst);
        let ready = sfd.poll_readiness() & POLL_IN != 0;
        // Best-effort residue drain (synthetic ids never collide with real ones).
        let _ = super::take_pending_termination(child);
        super::set_signal_mask_for_task(parent, 0);
        (fired, ready)
    }

    /// POSITIVE: a parent whose signalfd watches SIGCHLD must have that fd's
    /// epoll waker fired AND report POLL_IN after the child exits.
    fn smoke_on_child_exit_fires_parent_signalfd() -> TestResult {
        let (fired, ready) = run_exit(0xC0DE_0001, 0xC0DE_0002, super::sig_bit(17));
        if fired == 0 {
            return TestResult::Fail(
                "on_child_exit did not fire the parent's SIGCHLD signalfd waker (lost reap wake)",
            );
        }
        if !ready {
            return TestResult::Fail("signalfd not POLL_IN after a watched-signal child exit");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace", smoke_on_child_exit_fires_parent_signalfd);

    /// NEGATIVE: a signalfd watching only SIGUSR1 (not SIGCHLD) must NOT report
    /// POLL_IN when the child's SIGCHLD is delivered — `poll_readiness` respects
    /// the fd's mask, so epoll delivers nothing even though `wake_signalfds`
    /// wakes every one of the task's signalfd waiters (a benign spurious wake).
    fn smoke_on_child_exit_unwatched_signalfd_not_ready() -> TestResult {
        let (_fired, ready) = run_exit(0xC0DE_0011, 0xC0DE_0012, super::sig_bit(10));
        if ready {
            return TestResult::Fail("SIGCHLD made a signalfd not watching it report POLL_IN");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace",
        smoke_on_child_exit_unwatched_signalfd_not_ready
    );
}

/// Final `ipc_namespace` teardown removes every public id immediately. SHM
/// mappings survive exactly as Linux VMAs do; their namespace-qualified
/// attachment records retain the backing until final detach/process exit.
#[cfg(feature = "container")]
pub(crate) fn shm_ipc_namespace_drop(ipc_ns: u64) {
    let mut destroy = alloc::vec::Vec::new();
    {
        let mut segments = SHM_SEGMENTS.lock();
        let map = segments.get_or_insert_with(alloc::collections::BTreeMap::new);
        let objects: alloc::vec::Vec<_> = map
            .keys()
            .filter(|(namespace, _)| *namespace == ipc_ns)
            .copied()
            .collect();
        for object in objects {
            let Some(seg) = map.get_mut(&object) else {
                continue;
            };
            seg.removed = true;
            seg.key = 0;
            if seg.nattch == 0 {
                if let Some(seg) = map.remove(&object) {
                    destroy.push(seg.handle);
                }
            }
        }
    }
    if let Some(vtable) = shmem_vtable() {
        for handle in destroy {
            if handle != 0 {
                (vtable.destroy)(handle);
            }
        }
    }
}

// ── Yield / Sleep — Ok ─────────────────────────────────────────────

// ── Sleep ─────────────────────────────────────────────────────────
//
// `Syscall::Sleep` carries the requested sleep in nanoseconds in
// `arg0`. Two paths:
//
//   1. Polling-future path (the normal case for `UserTaskFuture`-
//      driven user tasks): stash an absolute deadline on the
//      current `UserTaskCtx`, mark the saved RAX = 0, save the
//      user state, and longjmp back into the polling routine
//      with `EXIT_REASON_YIELDED`. The next poll observes the
//      deadline, returns `Pending` until it expires, and only
//      then re-enters user mode at the post-syscall instruction.
//      This frees the executor to round-robin other ready tasks
//      while the sleeper is parked.
//   2. Fallback busy-wait (test trampolines / pre-polling-future
//      contexts): spin until monotonic_ns advances past the
//      deadline, ticking registered sleep_pumps so background
//      kernel work makes forward progress.
// ── GetRandom — arg0=buf, arg1=len, arg2=flags(ignored) ─────────────
//
// Fill the caller's user-mode buffer with random bytes. Stage-4
// backing is a Park-Miller LCG seeded from monotonic_ns() — NOT
// cryptographically secure (matching the removed `crypto::per_task_rng`'s
// seed quality — predictable cycle-counter output, removed by issue
// #1296 — which carries the same caveat). When `arch/` exposes a
// HW entropy probe (RDSEED on x86_64, RNDR on aarch64), the seed
// path here gets replaced.
//
// The Park-Miller LCG and the raw RDRAND/RDSEED helpers that used to back
// `getrandom(2)` lived here. They are gone: `sys_getrandom` now draws from
// `narf_filesystem::csprng`, the ChaCha20 pool that also backs /dev/random
// and /dev/urandom and that already prefers RDSEED/RDRAND on x86_64 and
// RNDRRS/RNDR on aarch64. Keeping a second, weaker generator around is how
// the LCG ended up serving getrandom on aarch64 in the first place.

/// Registry of "background-work" callbacks that run inside the
/// `sys_sleep` busy-wait. Subsystems whose forward progress is
/// gated on the scheduler's polling tick — chiefly the FB drain
/// task — register a pump here at boot so their work continues
/// even while a user task is sleeping.
///
/// Re-export of the canonical sleep-pump registry, which lives in
/// narf-scheduler so driver crates can call `run()` from sync spin
/// loops without depending on narf-userspace. Existing call sites
/// (`sys_sleep`'s busy-wait + the FB drain pump registration)
/// continue to use `narf_userspace::handlers::sleep_pumps`.
pub use narf_scheduler::sleep_pumps;
