// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-process FB connection registry.
//!
//! Each `(pid, scanout)` connection gets a unique `FbHandleId`. The
//! registry owns the consumer half of the SharedRing<DrawCmd>; the
//! producer half lives in userspace once the process maps the ring
//! page via `SYS_FB_RING_MAP`. The kernel-side drain task walks
//! every active handle on its tick.
//!
//! Locking: the top-level `REGISTRY` is an `IrqSafeSpinLock<Vec<Arc<Entry>>>`
//! that only guards the list of connections (push/remove/snapshot).
//! Each `Entry`'s mutable state (consumer + drained counter) lives
//! behind its own `IrqSafeSpinLock`. The drain task snapshots the
//! `Vec<Arc<Entry>>` under the top lock, releases it, then pops one
//! command at a time per entry — the per-entry lock is held only
//! across a few atomic ops, never across the slow MMIO blit. This
//! matters on real PCIe-UC framebuffers where a 1080p blit is ms-
//! scale and an IRQ-masking spinlock over it stalls the timer wheel.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_ipc::shared_ring::SharedConsumer;
use narf_lib::sync::IrqSafeSpinLock;
use narf_shmem::SharedPage;

use crate::cmd_ring::{self, DrawCmd, DrawRing, RING_DEPTH};
use crate::{select_active, FbWriter};

/// Mutable per-Entry state. Lives behind an `IrqSafeSpinLock` so the
/// drain loop can take it for one `try_recv` at a time without
/// holding the top-level REGISTRY lock.
struct EntryState {
    consumer: SharedConsumer<DrawCmd, RING_DEPTH>,
}

/// One live FB connection. The handle id is the public name; pid
/// + scanout are kept for reverse-lookup on process exit.
pub struct Entry {
    pub handle: u64,
    /// The process that connected, by the id its exit observers get. No other
    /// may use the handle.
    pub pid: u64,
    pub scanout_id: u32,
    state: IrqSafeSpinLock<EntryState>,
    /// Excludes concurrent and sleep-pump-recursive execution for this entry
    /// without making either caller spin. The consumer lock is held only long
    /// enough to pop a command; device I/O runs after IRQs are restored.
    draining: AtomicBool,
    drained: AtomicU64,
    /// The ring's page. It outlives this entry in the mappings of it. Declared
    /// last, so that it is dropped after the consumer that points into it.
    ring: SharedPage,
}

impl Entry {
    /// Cumulative drain count for this handle — observed by
    /// `flush_wait`.
    pub fn drained(&self) -> u64 {
        self.drained.load(Ordering::Acquire)
    }
}

impl core::fmt::Debug for Entry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Entry")
            .field("handle", &self.handle)
            .field("pid", &self.pid)
            .field("scanout_id", &self.scanout_id)
            .field("phys", &format_args!("{:#x}", self.ring.phys()))
            .field("drained", &self.drained())
            .finish_non_exhaustive()
    }
}

static REGISTRY: IrqSafeSpinLock<Vec<Arc<Entry>>> = IrqSafeSpinLock::new(Vec::new());
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
/// The drain task, parked while no client is connected; `connect` wakes it.
static DRAIN_WAKER: IrqSafeSpinLock<Option<core::task::Waker>> = IrqSafeSpinLock::new(None);

/// Resolves once at least one client is connected: the drain loop parks on
/// it instead of polling an empty registry (no client, no timer).
pub fn connected() -> impl core::future::Future<Output = ()> {
    core::future::poll_fn(|cx| {
        if count() != 0 {
            return core::task::Poll::Ready(());
        }
        *DRAIN_WAKER.lock() = Some(cx.waker().clone());
        // Registered before the re-check: `connect` publishes, then wakes.
        if count() != 0 {
            DRAIN_WAKER.lock().take();
            return core::task::Poll::Ready(());
        }
        core::task::Poll::Pending
    })
}

/// Errors from `connect`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConnectError {
    OutOfMemory,
    NoBackend,
}

/// Open an FB connection for `pid` against `scanout_id`. Today
/// `scanout_id` must be `0` (the active picker-selected scanout);
/// multi-scanout selection lands when virtio-gpu exposes more than
/// one head.
///
/// Returns a non-zero `FbHandleId` on success. The same `pid` may
/// open multiple connections — handles are independent. Each
/// connection owns one 4 KiB ring page.
pub fn connect(pid: u64, scanout_id: u32) -> Result<u64, ConnectError> {
    if select_active().is_none() {
        return Err(ConnectError::NoBackend);
    }
    if scanout_id != 0 {
        return Err(ConnectError::NoBackend);
    }

    let ring = SharedPage::new().map_err(|_| ConnectError::OutOfMemory)?;

    // Buddy RAM, not MMIO -- reached through the kernel direct map.
    let ring_ptr = narf_memory::PhysAddr::new(ring.phys()).kernel_mut_ptr::<DrawRing>();
    // SAFETY: direct-mapped 4 KiB region, zeroed and not shared yet.
    unsafe {
        cmd_ring::init_in(ring_ptr);
    }
    // SAFETY: SPSC contract — the producer half goes to userspace
    // once it `SYS_FB_RING_MAP`s; the consumer stays here.
    // SAFETY: Valid memory or trusted environment
    let (_prod, consumer) = unsafe { cmd_ring::split(ring_ptr) };

    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    REGISTRY.lock().push(Arc::new(Entry {
        handle,
        pid,
        scanout_id,
        state: IrqSafeSpinLock::new(EntryState { consumer }),
        draining: AtomicBool::new(false),
        drained: AtomicU64::new(0),
        ring,
    }));
    let waker = DRAIN_WAKER.lock().take();
    if let Some(w) = waker {
        w.wake();
    }
    Ok(handle)
}

/// Geometry + format of the scanout this handle is connected to.
/// Returned through the syscall vtable as a `[u32; 6]`.
pub fn info(handle: u64) -> Option<[u32; 6]> {
    {
        let g = REGISTRY.lock();
        if !g.iter().any(|e| e.handle == handle) {
            return None;
        }
    }
    let s = select_active()?;
    let format_tag = match s.format() {
        crate::PixelFormat::XRGB8888 => 1u32,
    };
    let stride_bytes = s.stride().checked_mul(4)?;
    Some([s.width(), s.height(), stride_bytes, format_tag, 0, 0])
}

/// Phys backing this handle's ring. The userspace syscall handler
/// is responsible for installing it in the caller's VA.
pub fn ring_phys(handle: u64) -> Option<u64> {
    REGISTRY
        .lock()
        .iter()
        .find(|e| e.handle == handle)
        .map(|e| e.ring.phys())
}

/// Snapshot of the cumulative drain count for `handle`. Returns
/// `None` on bad handle.
pub fn drain_count(handle: u64) -> Option<u64> {
    REGISTRY
        .lock()
        .iter()
        .find(|e| e.handle == handle)
        .map(|e| e.drained())
}

/// Tear down a connection. Removes the entry, drops the consumer.
/// The ring's page goes with its last mapping. Returns `true` if a
/// matching handle was found.
pub fn disconnect(handle: u64) -> bool {
    let entry = {
        let mut g = REGISTRY.lock();
        let found = g.iter().position(|e| e.handle == handle);
        found.map(|idx| g.remove(idx))
    };
    // Dropped here, with the registry unlocked.
    entry.is_some()
}

/// Disconnect every handle owned by `pid`. Called from process-
/// exit cleanup so a crashed userspace doesn't leak handles.
pub fn disconnect_all_for_pid(pid: u64) -> u32 {
    let closed: Vec<Arc<Entry>> = {
        let mut g = REGISTRY.lock();
        let (closed, kept): (Vec<_>, Vec<_>) = core::mem::take(&mut *g)
            .into_iter()
            .partition(|e| e.pid == pid);
        *g = kept;
        closed
    };
    closed.len() as u32
}

/// The connection `handle` of process `pid`, and of no other.
fn owned(pid: u64, handle: u64) -> Option<Arc<Entry>> {
    REGISTRY
        .lock()
        .iter()
        .find(|e| e.handle == handle && e.pid == pid)
        .cloned()
}

/// Walk every registered ring; drain each through the supplied
/// FbWriter. Returns `(executed, errors)` summed across rings.
///
/// Locking strategy: snapshot `Arc<Entry>` values under `REGISTRY`, then drop
/// that IRQ-masking lock before executing anything. A non-blocking per-entry
/// claim preserves command order and makes recursive/concurrent drain passes
/// skip an entry already in flight. The consumer lock is held for one
/// `try_recv` only; in particular it is never held across virtio-gpu's device
/// round trip, whose responsive wait invokes the sleep pumps recursively.
pub fn drain_all(writer: &FbWriter) -> (u32, u32) {
    let mut total_ok = 0u32;
    let mut total_err = 0u32;
    let entries = REGISTRY.lock().clone();
    for e in &entries {
        let Some(_claim) = DrainClaim::try_acquire(&e.draining) else {
            continue;
        };
        // Both ends of the ring are in the page that the program writes, and it
        // may go on adding commands: one pass takes no more than the ring
        // holds, and the next one goes on from there.
        for _ in 0..RING_DEPTH {
            let cmd = {
                let mut st = e.state.lock();
                st.consumer.try_recv().ok()
            };
            let Some(cmd) = cmd else {
                break;
            };
            if cmd_ring::execute(cmd, writer, e.pid).is_ok() {
                let _ = e
                    .drained
                    .fetch_update(Ordering::Release, Ordering::Relaxed, |n| {
                        Some(n.saturating_add(1))
                    });
                total_ok += 1;
            } else {
                total_err += 1;
            }
        }
    }
    (total_ok, total_err)
}

struct DrainClaim<'a>(&'a AtomicBool);

impl<'a> DrainClaim<'a> {
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self(flag))
    }
}

impl Drop for DrainClaim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Number of registered connections — for diagnostics + tests.
pub fn count() -> usize {
    REGISTRY.lock().len()
}

/// Test-only reset.
#[doc(hidden)]
pub fn __reset_for_test() {
    let entries = core::mem::take(&mut *REGISTRY.lock());
    drop(entries);
    NEXT_HANDLE.store(1, Ordering::Relaxed);
}

/// Test-only constructor of the syscall vtable. Returns a
/// `&'static FbSyscallVtable` so callers can install it directly.
#[doc(hidden)]
pub fn syscall_vtable() -> &'static narf_userspace::handlers::FbSyscallVtable {
    use narf_userspace::handlers::FbSyscallVtable;
    static V: FbSyscallVtable = FbSyscallVtable {
        connect: fb_vt_connect,
        info: fb_vt_info,
        ring_map: fb_vt_ring_map,
        flush_wait: fb_vt_flush_wait,
        disconnect: fb_vt_disconnect,
    };
    &V
}

fn fb_vt_connect(pid: u64, scanout_id: u64) -> u64 {
    if scanout_id > u32::MAX as u64 {
        return 0;
    }
    connect(pid, scanout_id as u32).unwrap_or_default()
}

fn fb_vt_info(pid: u64, handle: u64, out: &mut [u32; 6]) -> bool {
    match owned(pid, handle).and_then(|_| info(handle)) {
        Some(arr) => {
            *out = arr;
            true
        }
        None => false,
    }
}

fn fb_vt_ring_map(pid: u64, handle: u64, map: &mut dyn FnMut(u64)) -> bool {
    // Held while `map` runs: the page is there until the mapping has it.
    let Some(entry) = owned(pid, handle) else {
        return false;
    };
    map(entry.ring.phys());
    true
}

fn fb_vt_flush_wait(pid: u64, handle: u64) -> u64 {
    owned(pid, handle).map_or(0, |entry| entry.drained())
}

fn fb_vt_disconnect(pid: u64, handle: u64) -> bool {
    owned(pid, handle).is_some() && disconnect(handle)
}
