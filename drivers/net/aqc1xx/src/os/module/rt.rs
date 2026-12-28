// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The module backend's own state: the executor every upcall runs, the
//! DMA attribution token, and the interrupt-vector slots.
//!
//! ## Execution
//!
//! The kernel never polls a module's futures. Everything the built-in
//! driver hands `narf_scheduler::spawn` (the service and polling timers,
//! the per-vector interrupt threads, the admin worker, the TX pump) is
//! spawned on [`EXEC`], and [`run`] polls it from every upcall: the probe,
//! the per-device 1 ms poller (`narf_spawn_poller`, the heartbeat that
//! drives the `sleep_ms` timers) and each interrupt vector's callback
//! (`narf_irq_set_handler`), which first counts the interrupt for its
//! [`wait_for_irq_until`](super::narf_interrupts::wait_for_irq_until)
//! waiters.
//!
//! ## DMA attribution
//!
//! `narf_dma_alloc_mapped` charges a buffer to one device context, but the
//! driver allocates without naming a device (`alloc_coherent(len, domain)`,
//! as built in). The datapath names its device (`AqNicCfg::dma` carries
//! the function's token, so rings, refill and TX pools are charged to
//! their own requester); only the unscoped fallback needs attribution.
//! That fallback is served only when it is unambiguous: the probing
//! device while no function is bound yet, or the sole bound function.
//! With two or more bound functions (or a second probe in flight) an
//! unscoped allocation is refused instead of silently charged to the
//! first probed function, whose IOMMU domain the other function's DMA
//! cannot use. When the anchored device is removed, the anchor moves to
//! a still-bound successor (or clears, so the next probe re-anchors):
//! charging new buffers to a removed device's retired context would
//! strand them (tracker #3720 ANCHOR remainder). A failed probe's
//! context is retired by the bus with its buffers, which only that
//! probe used.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_module_rt::exec::Executor;

use super::ffi;

/// The module's executor (see the module docs).
pub static EXEC: Executor = Executor::new();

/// Poll every task once (or flag another pass when a concurrent upcall
/// is already polling).
pub fn run() {
    let _ = EXEC.run();
}

static ANCHOR: AtomicU64 = AtomicU64::new(0);
static PROBING: AtomicU64 = AtomicU64::new(0);
/// Bound functions' tokens (0 = empty slot), for the ambiguity check in
/// [`dma_token`]. More bound functions than slots sets [`BOUND_OVERFLOW`],
/// which refuses unscoped attribution until module exit.
static BOUND: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static BOUND_OVERFLOW: AtomicBool = AtomicBool::new(false);

fn bound_tokens() -> (usize, u64) {
    let mut count = 0;
    let mut sole = 0;
    for slot in &BOUND {
        let token = slot.load(Ordering::Acquire);
        if token != 0 {
            count += 1;
            sole = token;
        }
    }
    (count, sole)
}

/// A probe of `token` succeeded and the function is bound.
pub fn note_bound(token: u64) {
    if token == 0 || BOUND.iter().any(|s| s.load(Ordering::Acquire) == token) {
        return;
    }
    for slot in &BOUND {
        if slot
            .compare_exchange(0, token, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
    }
    BOUND_OVERFLOW.store(true, Ordering::Release);
}

/// The bound function `token` was removed.
pub fn note_removed(token: u64) {
    for slot in &BOUND {
        let _ = slot.compare_exchange(token, 0, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// Module exit: no function remains bound.
pub fn clear_bound() {
    for slot in &BOUND {
        slot.store(0, Ordering::Release);
    }
    BOUND_OVERFLOW.store(false, Ordering::Release);
    ANCHOR.store(0, Ordering::Release);
}

/// The device token unscoped DMA buffers are charged to, or 0 when the
/// requester is ambiguous (callers refuse): the probing device while
/// nothing is bound, else the sole bound function. With a second
/// function bound or probing, charging the first function's context
/// would hand the other function IOVAs from the wrong IOMMU domain.
pub fn dma_token() -> u64 {
    if BOUND_OVERFLOW.load(Ordering::Acquire) {
        return 0;
    }
    let (bound, sole) = bound_tokens();
    let probing = PROBING.load(Ordering::Acquire);
    if probing != 0 {
        return if bound == 0 || (bound == 1 && sole == probing) {
            probing
        } else {
            0
        };
    }
    if bound == 1 {
        sole
    } else {
        0
    }
}

/// The device whose probe is running (`register_netdev` publishes its
/// interface from inside `aq_pci_probe`).
pub fn probing_token() -> u64 {
    PROBING.load(Ordering::Acquire)
}

/// A probe of `token` starts.
pub fn begin_probe(token: u64) {
    PROBING.store(token, Ordering::Release);
}

/// The probe of `token` ended; a success anchors DMA when nothing does.
pub fn end_probe(token: u64, ok: bool) {
    if ok {
        note_bound(token);
        let _ = ANCHOR.compare_exchange(0, token, Ordering::AcqRel, Ordering::Acquire);
    }
    let _ = PROBING.compare_exchange(token, 0, Ordering::AcqRel, Ordering::Acquire);
}

/// The anchored device `token` was removed: move the anchor to
/// `successor` (another still-bound function) or clear it so the
/// next successful probe re-anchors. No-op when `token` is not
/// the anchor. Returns whether the anchor moved.
pub fn release_anchor(token: u64, successor: Option<u64>) -> bool {
    ANCHOR
        .compare_exchange(
            token,
            successor.unwrap_or(0),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
}

// ── interrupt vectors ───────────────────────────────────────────────

/// Driver-visible vector numbers start here (they are module-local ids:
/// the kernel vector behind each is [`VecSlot::kvec`]).
pub const VEC_BASE: u8 = 32;
/// Vector slots: `aq_pci_probe` asks for at most `AQ_CFG_VECS_MAX` ring
/// vectors plus the PTP and link vectors per function.
pub const VEC_SLOTS: usize = 128;

struct VecSlot {
    used: AtomicBool,
    dev: AtomicU64,
    /// The kernel vector (`u32::MAX` until bound).
    kvec: AtomicU32,
    /// Interrupts delivered to the slot's callback.
    fired: AtomicU64,
}

static VECS: [VecSlot; VEC_SLOTS] = [const {
    VecSlot {
        used: AtomicBool::new(false),
        dev: AtomicU64::new(0),
        kvec: AtomicU32::new(u32::MAX),
        fired: AtomicU64::new(0),
    }
}; VEC_SLOTS];

fn slot(v: u8) -> Option<&'static VecSlot> {
    VECS.get(usize::from(v.checked_sub(VEC_BASE)?))
}

/// Reserve `n` consecutive vector ids whose first is a multiple of `align`.
pub fn vec_alloc(n: u8, align: u8) -> Option<u8> {
    let (n, align) = (usize::from(n.max(1)), usize::from(align.max(1)));
    let mut first = 0usize;
    while first + n <= VEC_SLOTS {
        let base = usize::from(VEC_BASE) + first;
        if base % align != 0 {
            first += 1;
            continue;
        }
        let mut taken = 0;
        while taken < n
            && VECS[first + taken]
                .used
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            taken += 1;
        }
        if taken == n {
            for s in &VECS[first..first + n] {
                s.dev.store(0, Ordering::Release);
                s.kvec.store(u32::MAX, Ordering::Release);
            }
            return u8::try_from(base).ok();
        }
        for s in &VECS[first..first + taken] {
            s.used.store(false, Ordering::Release);
        }
        first += taken + 1;
    }
    None
}

/// Return a vector id. Its kernel binding stays until device teardown;
/// interrupts on it are no longer counted.
pub fn vec_free(v: u8) -> bool {
    match slot(v) {
        Some(s) if s.used.swap(false, Ordering::AcqRel) => {
            s.dev.store(0, Ordering::Release);
            s.kvec.store(u32::MAX, Ordering::Release);
            true
        }
        _ => false,
    }
}

/// Bind vector id `v` to kernel vector `kvec` of `dev` and attach the
/// module's interrupt callback to it.
pub fn vec_bind(v: u8, dev: u64, kvec: u16) -> Result<(), i32> {
    let s = slot(v)
        .filter(|s| s.used.load(Ordering::Acquire))
        .ok_or(-22)?;
    s.dev.store(dev, Ordering::Release);
    s.kvec.store(u32::from(kvec), Ordering::Release);
    // SAFETY: `irq_upcall` is an `extern "C" fn(u64) -> i32` in module text,
    // which outlives every device context (teardown removes the binding).
    ffi::rc(unsafe { ffi::narf_irq_set_handler(dev, kvec, irq_upcall as usize, u64::from(v)) })
}

/// Record that vector id `v` is kernel vector `kvec` of `dev` whose
/// callback the kernel attached itself (a bound INTx line,
/// `narf_pci_intx_bind` with [`irq_upcall_addr`]).
pub fn vec_note_kernel(v: u8, dev: u64, kvec: u16) -> Result<(), i32> {
    let s = slot(v)
        .filter(|s| s.used.load(Ordering::Acquire))
        .ok_or(-22)?;
    s.dev.store(dev, Ordering::Release);
    s.kvec.store(u32::from(kvec), Ordering::Release);
    Ok(())
}

/// The per-vector interrupt callback's address (its cookie is the vector
/// id), for kernel exports that attach it themselves.
pub fn irq_upcall_addr() -> usize {
    irq_upcall as usize
}

/// Interrupts delivered on vector id `v` so far.
pub fn vec_fired(v: u8) -> u64 {
    slot(v).map_or(0, |s| s.fired.load(Ordering::Acquire))
}

/// The kernel vector bound to vector id `v` (an `Interface::queue_affinity`
/// IRQ for the registry adapter).
pub fn vec_kernel(v: u8) -> Option<u32> {
    slot(v)
        .filter(|s| s.used.load(Ordering::Acquire))
        .map(|s| s.kvec.load(Ordering::Acquire))
        .filter(|&k| k != u32::MAX)
}

/// Whether vector id `v` is reserved.
pub fn vec_live(v: u8) -> bool {
    slot(v).is_some_and(|s| s.used.load(Ordering::Acquire))
}

/// The per-vector interrupt callback (task context, the module's domain):
/// count the interrupt for its waiters, then run the executor.
extern "C" fn irq_upcall(cookie: u64) -> i32 {
    if let Some(s) = u8::try_from(cookie).ok().and_then(slot) {
        if s.used.load(Ordering::Acquire) {
            s.fired.fetch_add(1, Ordering::AcqRel);
        }
    }
    run();
    0
}

/// The per-device 1 ms poller: the executor's heartbeat, the netif
/// admin-state sample ([`super::narf_net::iface::poll_admin`]) and the
/// registry adapter's queue info and ring attachment
/// ([`super::data_rx::poll`]).
pub extern "C" fn poll_upcall(cookie: u64) -> i32 {
    super::narf_net::iface::poll_admin(cookie);
    super::data_rx::poll(cookie);
    run();
    if EXEC.is_stopped() {
        1
    } else {
        0
    }
}

/// Start the heartbeat for `dev`.
pub fn spawn_poller(dev: u64) -> Result<(), i32> {
    // SAFETY: `poll_upcall` is an `extern "C" fn(u64) -> i32` in module text;
    // the poller is retired with the device context at unload.
    ffi::rc(unsafe { ffi::narf_spawn_poller(dev, poll_upcall as usize, dev) })
}

/// Console output, one line per call.
pub fn printk(msg: &str) {
    // SAFETY: `msg` is a live `&str` for the call.
    let _ = unsafe { ffi::narf_printk(msg.as_ptr(), msg.len()) };
}
