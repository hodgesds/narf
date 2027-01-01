// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `kstack` — virtually mapped kernel stacks with unmapped guards
//! (Linux `CONFIG_VMAP_STACK`).
//!
//! Spec: `memory/specification/spec.md` §3 (kernel stacks) and §4 (guard
//! invariant).
//!
//! A kernel task stack used to be a heap `Box<[u8]>`: an order-3 direct-map
//! block with live memory on both sides. A stack that grew past its base wrote
//! into whatever frame sat below it — a free frame, a slab page, another
//! stack — and the damage surfaced later, somewhere else. Linux closed the same
//! hole with `CONFIG_VMAP_STACK` (2016): stacks live in vmalloc space, the page
//! below each one is never mapped, and an overflow is a page fault on that
//! page, reported by the double-fault handler on its own IST stack.
//!
//! NARF does the same in a dedicated top-level slot ([`KSTACK_L0_SLOT`]):
//!
//! ```text
//!   window base                                          (randomized, 2 MiB)
//!   │ slot 0: never allocated — the guard below slot 1          │
//!   │ slot k: [ stack (≤ 128 KiB, mapped) | unmapped to slot end ] │
//!   │ slot k+1: …                                                │
//! ```
//!
//! Every slot is [`KSTACK_SLOT_BYTES`] (256 KiB) and 256 KiB aligned; a stack
//! occupies the *bottom* of its slot. So below every stack lie at least
//! [`KSTACK_MAX_BYTES`] of unmapped VA (the upper half of the slot under it),
//! and above it the rest of its own slot. Two consequences are load-bearing:
//!
//! * x86_64: any write below a stack's base faults, whatever the frame size —
//!   Rust's inline stack probes touch every page of a large frame, and the
//!   first page below the base is always unmapped. The fault arrives as #PF or,
//!   when the push of the exception frame itself faults, as #DF on its IST
//!   stack; both consult [`guard_hit`].
//! * aarch64: the exception entry has no hardware stack switch, so it must
//!   check the stack pointer before it stores anything. A stack pointer inside
//!   a stack has bit [`KSTACK_SHIFT`] clear (the stack is in the lower half of a
//!   256 KiB-aligned slot); one that has run off the bottom is in the upper half
//!   of the slot below, where the bit is set. `vec.S` tests exactly that, for
//!   stack pointers in this slot only (Linux's `THREAD_ALIGN` test, scoped to
//!   the stacks that have the alignment).
//!
//! The page-table entries for the slot are installed at boot before the first
//! user address space copies the kernel half (`bpf_text::reserve_kernel_slots`),
//! so the leaves are shared by every address space, exactly like vmalloc's.
//! Leaves are non-global and non-executable with the same flags as `valloc`
//! (protection key 0 on x86_64, identical to the direct-map heap pages the
//! stacks used to be): mapping a stack here changes no domain's rights.
//!
//! Domain stacks (#4165): [`KernelStack::alloc_in_domain`] keys the leaf
//! pages to a non-FRAME domain instead, so a task running inside that
//! domain's scope keeps a usable stack once the FRAME key is closed
//! there — the stack is one of the named prerequisites for closing it.
//! FRAME is not closed anywhere yet: a domain stack may only be
//! dereferenced inside its domain's scope (or a FRAME-open scope),
//! and a trap taken on it still needs the entry rights switch
//! (hardware pushes the trap frame before software can widen PKRS).
//!
//! TCB stacks (#4011 S5): [`KernelStack::alloc_tcb`] keys the leaf
//! pages to `FRAME_TCB` (15) instead. The guarded IST, rsp0 and
//! hardirq stacks are TCB stacks when frame confinement is on, so
//! the CPU's trap-frame push and the handler's first pushes land
//! on pages every admitted scope leaves reachable (domain scopes
//! allow the TCB key; trap/IRQ scopes are built around it), and a
//! future FRAME-closed scope can leave the key read-only for the
//! tables while its own trap stacks are domain-keyed.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use narf_lib::id::DomainId;

use crate::leaf_lock::LeafLock;
use crate::vmstat::{mod_node, mod_node_of, NodeItem};
use crate::{PhysAddr, PhysFrame, VirtAddr};

/// Top-level (PML4 / L0) slot holding every kernel stack. Free in both
/// arches' layouts: see the slot map in `bpf_text.rs` (273..=278 taken,
/// 279..=383 free).
pub const KSTACK_L0_SLOT: usize = 279;

/// Base of the slot (`KSTACK_L0_SLOT << 39`, sign-extended).
const KSTACK_SLOT_VA: u64 = 0xFFFF_8B80_0000_0000;
const _: () = assert!(((KSTACK_SLOT_VA >> 39) & 0x1FF) as usize == KSTACK_L0_SLOT);

/// log2 of [`KSTACK_MAX_BYTES`]: the bit the aarch64 entry tests.
pub const KSTACK_SHIFT: u32 = 17;
/// Largest stack this area hands out.
pub const KSTACK_MAX_BYTES: usize = 1 << KSTACK_SHIFT;
/// VA per stack: the stack plus at least `KSTACK_MAX_BYTES` of guard.
pub const KSTACK_SLOT_BYTES: u64 = 2 << KSTACK_SHIFT;

/// VA the area spans: 65536 slots, i.e. that many simultaneous stacks.
const AREA_BYTES: u64 = 16 << 30;
const SLOTS: usize = (AREA_BYTES / KSTACK_SLOT_BYTES) as usize;
const WORDS: usize = SLOTS / 64;

/// Live base of the area, 0 before it is chosen.
static AREA_BASE: AtomicU64 = AtomicU64::new(0);
/// Set by the first allocation; the base cannot move after it.
static AREA_FROZEN: AtomicBool = AtomicBool::new(false);

/// Mapped pages of each slot's stack, 0 = free. Written under `MAP` (alloc)
/// or by the owner (free); read lock-free by the fault path.
static PAGES: [AtomicU8; SLOTS] = [const { AtomicU8::new(0) }; SLOTS];

/// Owning domain of each slot's stack, raw `DomainId`; `0xFF` = free
/// slot or an ordinary FRAME stack. Written under `MAP` (alloc) or by
/// the owner (free); read lock-free by the fault path so a protection
/// fault on a stack can be attributed to its domain.
static DOMAIN: [AtomicU8; SLOTS] = [const { AtomicU8::new(0xFF) }; SLOTS];

/// Allocation bitmap (bit set = slot in use) plus a rotating search hint.
struct SlotMap {
    words: [u64; WORDS],
    hint: usize,
}

static MAP: LeafLock<SlotMap> = LeafLock::new(SlotMap {
    // Slot 0 is permanently reserved: it is the guard under slot 1.
    words: {
        let mut w = [0u64; WORDS];
        w[0] = 1;
        w
    },
    hint: 1,
});

impl SlotMap {
    fn take(&mut self) -> Option<usize> {
        let start = self.hint / 64;
        for step in 0..WORDS {
            let wi = (start + step) % WORDS;
            let w = self.words[wi];
            if w != u64::MAX {
                let bit = (!w).trailing_zeros() as usize;
                self.words[wi] |= 1 << bit;
                let slot = wi * 64 + bit;
                self.hint = slot + 1;
                return Some(slot);
            }
        }
        None
    }
    fn put(&mut self, slot: usize) {
        self.words[slot / 64] &= !(1u64 << (slot % 64));
    }
}

/// A free slot of `map`, after a drain if there is none before.
fn take_slot(map: &LeafLock<SlotMap>) -> Option<usize> {
    // A statement of its own: the drain takes this lock too, and a guard in
    // the head of a `match` would live through the arms.
    let slot = map.lock().take();
    slot.or_else(|| {
        crate::deferred_free::drain();
        map.lock().take()
    })
}

/// Base of the area in force (the fixed default until one is chosen).
#[inline]
pub fn area_base() -> u64 {
    match AREA_BASE.load(Ordering::Acquire) {
        0 => KSTACK_SLOT_VA,
        b => b,
    }
}

/// Choose this boot's area base inside the slot, before the first stack.
///
/// 2 MiB granularity like the vmalloc and module windows. A no-op once any
/// stack exists or when entropy is unavailable.
pub fn randomize_window() {
    const GRAN: u64 = 2 << 20;
    const SLOT_SPAN: u64 = 1 << 39;
    if AREA_FROZEN.load(Ordering::Acquire) {
        return;
    }
    let choices = (SLOT_SPAN - AREA_BYTES) / GRAN + 1;
    let (r, src) = crate::kaslr::random_u64();
    if src == crate::kaslr::EntropySource::TscMix && r == 0 {
        return;
    }
    AREA_BASE.store(KSTACK_SLOT_VA + (r % choices) * GRAN, Ordering::Release);
}

/// Whether `addr` lies anywhere in the kernel-stack area.
#[inline]
pub fn area_contains(addr: u64) -> bool {
    let base = area_base();
    addr >= base && addr - base < AREA_BYTES
}

/// The stack whose guard `addr` lies in, as the fault path reports it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GuardHit {
    /// Lowest byte of the overflowed stack.
    pub stack_base: u64,
    /// One past its highest byte.
    pub stack_top: u64,
}

/// Classify a faulting address. `Some` when `addr` is unmapped guard VA lying
/// directly below a live stack — i.e. that stack overflowed into it. Lock-free
/// and allocation-free: called from #PF / #DF / the aarch64 bad-stack path.
pub fn guard_hit(addr: u64) -> Option<GuardHit> {
    if !area_contains(addr) {
        return None;
    }
    let base = area_base();
    let off = addr - base;
    let slot = (off / KSTACK_SLOT_BYTES) as usize;
    let within = off % KSTACK_SLOT_BYTES;
    let mapped = PAGES[slot].load(Ordering::Acquire) as u64 * 4096;
    if within < mapped {
        return None; // inside a live stack: not a guard
    }
    // Unmapped part of `slot`: the guard under the stack of the next slot.
    let owner = slot + 1;
    if owner >= SLOTS {
        return None;
    }
    let pages = PAGES[owner].load(Ordering::Acquire) as u64;
    if pages == 0 {
        return None;
    }
    let stack_base = base + owner as u64 * KSTACK_SLOT_BYTES;
    Some(GuardHit {
        stack_base,
        stack_top: stack_base + pages * 4096,
    })
}

/// Bounds of the live stack containing `addr`, if any.
pub fn stack_containing(addr: u64) -> Option<(u64, u64)> {
    if !area_contains(addr) {
        return None;
    }
    let base = area_base();
    let slot = ((addr - base) / KSTACK_SLOT_BYTES) as usize;
    let pages = PAGES[slot].load(Ordering::Acquire) as u64;
    let lo = base + slot as u64 * KSTACK_SLOT_BYTES;
    (pages != 0 && addr < lo + pages * 4096).then_some((lo, lo + pages * 4096))
}

/// The stacks a CPU runs kernel code on besides the one of its current task.
/// A walk of the running context's frames may read these and that task's
/// stack, and nothing else (Linux `get_stack_info`): another task's stack can
/// be unmapped at any time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum CpuStack {
    /// The executor's, which also runs the tasks without a stack of their own.
    Executor = 0,
    /// The hard-interrupt handlers'.
    Irq = 1,
    /// Entries from user mode while no task has set its own stack.
    Entry = 2,
    /// What received frames are handled on ([`crate::softirq_stack`]).
    Softirq = 3,
    /// The first of the exception stacks (x86_64 IST, aarch64 overflow).
    Exception = 4,
}

/// Exception stacks a CPU can have.
const CPU_EXCEPTION_STACKS: usize = 5;
/// Stacks recorded per CPU.
pub const CPU_STACKS: usize = CpuStack::Exception as usize + CPU_EXCEPTION_STACKS;

/// `(base, top)` of each CPU's own stacks, `top` 0 for one not recorded.
/// Written by the CPU itself and read only by it, from NMIs too.
static CPU_STACK_BOUNDS: [[(AtomicU64, AtomicU64); CPU_STACKS]; narf_lib::percpu::MAX_CPUS] =
    [const { [const { (AtomicU64::new(0), AtomicU64::new(0)) }; CPU_STACKS] };
        narf_lib::percpu::MAX_CPUS];

/// Record that the running CPU uses `[base, top)`, which is never freed, as
/// its stack `which`. `index` counts the exception stacks and is 0 otherwise.
pub fn set_cpu_stack(which: CpuStack, index: usize, base: u64, top: u64) {
    let slot = which as usize + index;
    if index != 0 && (which != CpuStack::Exception || index >= CPU_EXCEPTION_STACKS) {
        return;
    }
    if let Some((lo, hi)) = CPU_STACK_BOUNDS
        .get(narf_lib::percpu::current_cpu())
        .and_then(|cpu| cpu.get(slot))
    {
        // An NMI between these stores finds no stack here, never one with the
        // bounds of two.
        hi.store(0, Ordering::SeqCst);
        lo.store(base, Ordering::SeqCst);
        hi.store(top, Ordering::SeqCst);
    }
}

/// The running CPU's own stack `which`, if [`set_cpu_stack`] recorded one: a CPU
/// that was off and starts again uses it anew.
pub fn cpu_stack(which: CpuStack, index: usize) -> Option<(u64, u64)> {
    let stacks = cpu_stacks();
    let stack = stacks.get(which as usize + index)?;
    (stack.1 != 0).then_some(*stack)
}

/// `(base, top)` of the stacks recorded for the running CPU, `(0, 0)` for one
/// that is not. Lock-free; for a context that cannot leave the CPU.
pub fn cpu_stacks() -> [(u64, u64); CPU_STACKS] {
    let mut out = [(0, 0); CPU_STACKS];
    if let Some(cpu) = CPU_STACK_BOUNDS.get(narf_lib::percpu::current_cpu()) {
        for (out, (lo, hi)) in out.iter_mut().zip(cpu) {
            let top = hi.load(Ordering::SeqCst);
            if top != 0 {
                *out = (lo.load(Ordering::SeqCst), top);
            }
        }
    }
    out
}

/// Owning domain of the live stack containing `addr`, if it is a
/// domain stack. Lock-free and allocation-free, like [`guard_hit`]:
/// the fault path uses it to attribute a protection fault on a stack
/// to the domain whose key closed over it.
pub fn stack_domain(addr: u64) -> Option<DomainId> {
    if !area_contains(addr) {
        return None;
    }
    let base = area_base();
    let slot = ((addr - base) / KSTACK_SLOT_BYTES) as usize;
    let pages = PAGES[slot].load(Ordering::Acquire) as u64;
    let lo = base + slot as u64 * KSTACK_SLOT_BYTES;
    if pages == 0 || addr >= lo + pages * 4096 {
        return None;
    }
    match DOMAIN[slot].load(Ordering::Acquire) {
        0xFF => None,
        raw => Some(DomainId::new(raw)),
    }
}

/// Slots of dropped stacks that found the deferred-free ring full where it
/// may not be drained. Not in the stack itself: its domain can write there
/// until it is unmapped.
static RETIRED: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];
/// Bits set in [`RETIRED`], so that a drain with none does not scan.
static RETIRED_SLOTS: AtomicU64 = AtomicU64::new(0);

/// Mark the dropped stack at `base` for [`take_retired_slots`]. Takes no lock.
pub(crate) fn retire_slot(base: u64) {
    let slot = ((base - area_base()) / KSTACK_SLOT_BYTES) as usize;
    RETIRED[slot / 64].fetch_or(1 << (slot % 64), Ordering::Release);
    RETIRED_SLOTS.fetch_add(1, Ordering::Release);
}

/// Hand every marked stack to `free` as base and mapped length, once each.
pub(crate) fn take_retired_slots(mut free: impl FnMut(u64, usize)) {
    if RETIRED_SLOTS.load(Ordering::Acquire) == 0 {
        return;
    }
    for (index, word) in RETIRED.iter().enumerate() {
        let mut bits = word.swap(0, Ordering::Acquire);
        while bits != 0 {
            let slot = index * 64 + bits.trailing_zeros() as usize;
            bits &= bits - 1;
            RETIRED_SLOTS.fetch_sub(1, Ordering::Relaxed);
            let pages = PAGES[slot].load(Ordering::Acquire) as usize;
            free(area_base() + slot as u64 * KSTACK_SLOT_BYTES, pages * 4096);
        }
    }
}

/// Bytes of frames mapped as kernel stacks, live and cached.
static MAPPED_BYTES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Bytes of frames currently mapped as kernel stacks.
pub fn mapped_bytes() -> usize {
    MAPPED_BYTES.load(Ordering::Relaxed)
}

/// Live stacks, diagnostic only.
pub fn live_stacks() -> usize {
    let m = MAP.lock();
    m.words
        .iter()
        .map(|w| w.count_ones() as usize)
        .sum::<usize>()
        - 1
}

/// Leaf flags: identical to `vmalloc::valloc`'s (writable, never executable,
/// non-global because the leaf is unmapped at runtime), keyed to `domain`
/// when one is given (protection key 0 — FRAME — otherwise).
#[inline]
fn leaf_flags_for(domain: Option<DomainId>) -> crate::paging::PtFlags {
    use crate::paging::PtFlags;
    #[cfg(target_arch = "x86_64")]
    {
        let key = domain.map_or(0, |d| d.raw());
        PtFlags::PRESENT | PtFlags::WRITABLE | PtFlags::NO_EXEC | PtFlags::pk(key)
    }
    #[cfg(target_arch = "aarch64")]
    {
        // Domain stacks refuse on aarch64 before reaching here: an
        // MTE-tagged stack needs the tag carried in SP across the
        // context switch, which does not exist yet.
        let _ = domain;
        PtFlags::AP_RW_EL1 | PtFlags::ATTR_NORMAL | PtFlags::UXN | PtFlags::PXN
    }
}

/// One kernel stack: `len` bytes of zeroed, virtually contiguous memory with
/// unmapped guard VA below (≥ 128 KiB) and above (the rest of its slot).
///
/// Moving a `KernelStack` moves only its handle — the mapping "travels" with
/// it, which is what lets the scheduler's stack cache recycle it. Dropping it
/// unmaps the pages (global invalidation), frees the frames and the slot.
pub struct KernelStack {
    base: NonNull<u8>,
    len: usize,
    /// Owning domain for a domain stack; `None` = ordinary FRAME stack.
    domain: Option<DomainId>,
    /// The node of each page, [`NODE_BITS`] for one, from the lowest page up.
    nodes: u128,
}

/// Bits for a node in [`KernelStack::nodes`].
const NODE_BITS: u32 = 4;
const _: () = assert!(crate::frame::MAX_NUMA_NODES <= 1 << NODE_BITS);
const _: () = assert!(KSTACK_MAX_BYTES / 4096 * NODE_BITS as usize <= u128::BITS as usize);

// SAFETY: a `KernelStack` uniquely owns its mapping; the handle is a pointer
// and a length, with no thread affinity.
unsafe impl Send for KernelStack {}
// SAFETY: shared access is read-only through `Deref`.
unsafe impl Sync for KernelStack {}

impl core::fmt::Debug for KernelStack {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "KernelStack[{:#x}+{:#x} domain={:?}]",
            self.base(),
            self.len,
            self.domain
        )
    }
}

impl Default for KernelStack {
    fn default() -> Self {
        Self::empty()
    }
}

/// Why a stack could not be allocated.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KstackError {
    /// Zero, or more than [`KSTACK_MAX_BYTES`].
    BadLen,
    /// The area is not reserved yet (`bpf_text::reserve_kernel_slots`).
    NoRoot,
    /// Every slot is in use.
    NoSlot,
    /// The frame allocator or a page-table allocation failed.
    NoMemory,
    /// Domain outside the 16-key hardware budget, or key 15 named
    /// as a driver domain: `FRAME_TCB` stacks go through
    /// [`KernelStack::alloc_tcb`], which the caller gates on frame
    /// confinement reclaiming the key from `SCRATCH`.
    BadDomain,
    /// This architecture cannot key a stack to a domain yet
    /// (aarch64: MTE-tagged SP across the context switch).
    DomainUnsupported,
}

impl KernelStack {
    /// The non-allocating placeholder (`len() == 0`); dropping it is a no-op.
    pub const fn empty() -> Self {
        Self {
            base: NonNull::dangling(),
            len: 0,
            domain: None,
            nodes: 0,
        }
    }

    /// Allocate a zeroed `len`-byte stack (`0 < len ≤ KSTACK_MAX_BYTES`).
    pub fn alloc(len: usize) -> Result<Self, KstackError> {
        Self::alloc_inner(len, None)
    }

    /// Allocate a zeroed `len`-byte stack keyed to `domain` (#4165):
    /// the leaf pages carry the domain's protection key, so the stack
    /// stays reachable inside the domain's scope once the FRAME key
    /// is closed there, and unreachable from other domains' scopes.
    ///
    /// `DomainId::FRAME` is an ordinary stack. The caller may only
    /// dereference the stack inside `domain`'s scope (or a FRAME-open
    /// scope) — outside it, the key is denied and the access faults.
    /// Not yet wired into the scheduler; see the module header for
    /// the trap-entry remainder.
    pub fn alloc_in_domain(len: usize, domain: DomainId) -> Result<Self, KstackError> {
        if domain == DomainId::FRAME {
            return Self::alloc_inner(len, None);
        }
        if domain.raw() >= 15 {
            return Err(KstackError::BadDomain);
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = len;
            Err(KstackError::DomainUnsupported)
        }
        #[cfg(target_arch = "x86_64")]
        Self::alloc_inner(len, Some(domain))
    }

    /// Allocate a zeroed `len`-byte trap stack keyed to
    /// `FRAME_TCB` (key 15, #4011 S5): the IST, rsp0-baseline and
    /// hardirq stacks. Separate from [`alloc_in_domain`] because
    /// key 15 is not a driver domain — the caller must have frame
    /// confinement on (key 15 reclaimed from `SCRATCH`, so no
    /// module can be placed in it) before keying anything TCB.
    /// On aarch64 there is no key to tag with (FRAME is the
    /// untagged domain), so this is an ordinary stack.
    ///
    /// [`alloc_in_domain`]: KernelStack::alloc_in_domain
    pub fn alloc_tcb(len: usize) -> Result<Self, KstackError> {
        #[cfg(target_arch = "x86_64")]
        {
            Self::alloc_inner(len, Some(DomainId::FRAME_TCB))
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Self::alloc_inner(len, None)
        }
    }

    fn alloc_inner(len: usize, domain: Option<DomainId>) -> Result<Self, KstackError> {
        if len == 0 || len > KSTACK_MAX_BYTES {
            return Err(KstackError::BadLen);
        }
        let root = crate::bpf_text::kernel_root_for_mapping().ok_or(KstackError::NoRoot)?;
        AREA_FROZEN.store(true, Ordering::Release);
        let pages = len.div_ceil(4096);
        // Dropped stacks sequester their slot until the deferred
        // drain unmaps them; under churn, drain before slots run
        // out, and once more on exhaustion before refusing.
        crate::deferred_free::drain_if_pending_at_least(crate::deferred_free::DRAIN_THRESHOLD);
        let slot = take_slot(&MAP).ok_or(KstackError::NoSlot)?;
        let base = area_base() + slot as u64 * KSTACK_SLOT_BYTES;
        let mut nodes = 0;
        for i in 0..pages {
            let frame = match crate::frame::alloc_frame() {
                Ok(f) => f,
                Err(_) => {
                    // SAFETY: the first `i` pages were mapped below.
                    unsafe { unmap_pages(root, base, i) };
                    MAP.lock().put(slot);
                    return Err(KstackError::NoMemory);
                }
            };
            let phys = frame.start_address();
            // SAFETY: fresh, exclusively owned frame; zero it through the
            // direct map before it becomes reachable through the stack VA.
            unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0, 4096) };
            let va = VirtAddr::new(base + i as u64 * 4096);
            // SAFETY: `va` is in the reserved kernel-stack slot, in a slot this
            // call owns and whose pages are unmapped; `phys` is ours.
            if unsafe { crate::paging::map_4kb(root, va, phys, leaf_flags_for(domain)) }.is_err() {
                crate::frame::free_frame(frame);
                // SAFETY: the first `i` pages were mapped above.
                unsafe { unmap_pages(root, base, i) };
                MAP.lock().put(slot);
                return Err(KstackError::NoMemory);
            }
            let node = crate::frame::node_for_phys(phys.raw());
            mod_node(node, NodeItem::KernelStack, 1);
            nodes |= (node as u128) << (i as u32 * NODE_BITS);
        }
        // Publish the extent only once every page is mapped: the fault path
        // never reports a half-built stack.
        DOMAIN[slot].store(domain.map_or(0xFF, |d| d.raw()), Ordering::Release);
        PAGES[slot].store(pages as u8, Ordering::Release);
        MAPPED_BYTES.fetch_add(pages * 4096, Ordering::Relaxed);
        Ok(Self {
            // SAFETY: area addresses are non-null kernel VA.
            base: unsafe { NonNull::new_unchecked(base as *mut u8) },
            len,
            domain,
            nodes,
        })
    }

    /// Lowest byte.
    #[inline]
    pub fn base(&self) -> u64 {
        self.base.as_ptr() as u64
    }
    /// One past the highest byte.
    #[inline]
    pub fn top(&self) -> u64 {
        self.base() + self.len as u64
    }
    /// Usable bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }
    /// Whether this is the empty placeholder.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// Owning domain of a domain stack; `None` for a FRAME stack.
    #[inline]
    pub fn domain(&self) -> Option<DomainId> {
        self.domain
    }
    /// The node that its lowest page lies on, and mostly the others with it.
    #[inline]
    pub fn node(&self) -> usize {
        (self.nodes & ((1 << NODE_BITS) - 1)) as usize
    }
    /// The stack is no task's any more but kept for the next one, or with `false` it
    /// is a task's again: `NR_KERNEL_STACK_KB` counts those of tasks.
    pub fn set_spare(&self, spare: bool) {
        let mut nodes = self.nodes;
        for _ in 0..self.len.div_ceil(4096) {
            let node = (nodes & ((1 << NODE_BITS) - 1)) as usize;
            mod_node(node, NodeItem::KernelStack, if spare { -1 } else { 1 });
            nodes >>= NODE_BITS;
        }
    }
}

impl core::ops::Deref for KernelStack {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: `len` bytes from `base` are mapped and owned by `self`
        // (dangling + 0 for the placeholder, which is a valid empty slice).
        // For a domain stack the caller must be inside the domain's
        // scope (see `alloc_in_domain`); the mapping itself is sound
        // either way, an out-of-scope access faults on the key.
        unsafe { core::slice::from_raw_parts(self.base.as_ptr(), self.len) }
    }
}

impl core::ops::DerefMut for KernelStack {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as for `Deref`; `&mut self` is the unique owner.
        unsafe { core::slice::from_raw_parts_mut(self.base.as_ptr(), self.len) }
    }
}

impl Drop for KernelStack {
    fn drop(&mut self) {
        if self.len == 0 {
            return;
        }
        // Defer the unmap (`crate::deferred_free`): drops run from
        // RCU reclaim, the stack-depot shrinker and task teardown,
        // under scheduler/reclaim locks a shootdown peer may be
        // spinning on. The slot, extent and mapped-byte accounting
        // stay published until the drain, so the slot is never
        // reused while its pages are still mapped.
        let base = self.base();
        let len = core::mem::replace(&mut self.len, 0);
        crate::deferred_free::defer_or_free(crate::deferred_free::DeferredFree::Kstack {
            base,
            len,
        });
    }
}

/// The deferred half of a `KernelStack` drop: unmap the pages
/// (broadcast invalidation), free the frames, retire the extent
/// and return the slot.
///
/// # Safety
/// `base`/`len` must be a live stack allocation whose handle was
/// retired, with nothing running on or referencing it, and the
/// caller must be in a context that may wait for the invalidation
/// (the deferred-free drain).
pub(crate) unsafe fn free_now(base: u64, len: usize) {
    let slot = ((base - area_base()) / KSTACK_SLOT_BYTES) as usize;
    PAGES[slot].store(0, Ordering::Release);
    DOMAIN[slot].store(0xFF, Ordering::Release);
    MAPPED_BYTES.fetch_sub(len.div_ceil(4096) * 4096, Ordering::Relaxed);
    if let Some(root) = crate::bpf_text::kernel_root_for_mapping() {
        // SAFETY: forwarded from the caller's contract; `alloc`
        // mapped exactly these pages and the handle is retired.
        unsafe { unmap_pages(root, base, len.div_ceil(4096)) };
    }
    MAP.lock().put(slot);
}

/// Unmap and free `count` pages from `base`, then any page table the range
/// left empty.
///
/// # Safety
/// The pages must have been mapped by [`KernelStack::alloc`] and be unused.
unsafe fn unmap_pages(root: PhysAddr, base: u64, count: usize) {
    // One cross-CPU invalidation for the whole stack (Linux: one
    // `flush_tlb_kernel_range` per `vunmap`), frames freed after it.
    // SAFETY: forwarded; the stack is unused and holds no global leaf.
    unsafe {
        crate::paging::unmap_kernel_pages(root, VirtAddr::new(base), count as u64, &mut |phys| {
            mod_node_of(phys, NodeItem::KernelStack, -1);
            crate::frame::free_frame(PhysFrame::new(phys))
        })
    };
    if count != 0 {
        // SAFETY: every leaf above was unmapped and flushed; a table still
        // holding another stack's leaves is kept by `free_empty_pt`.
        let _ = unsafe { crate::paging::free_empty_pt(root, VirtAddr::new(base & !0x1F_FFFF)) };
    }
}

// ── tests ─────────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

fn mapped(va: u64) -> bool {
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return false;
    };
    // SAFETY: read-only walk of the live kernel root.
    unsafe { crate::paging::translate(root, VirtAddr::new(va)) }.is_some()
}

/// A stack is mapped, zeroed, slot-aligned, and has unmapped guards on both
/// sides; `guard_hit` attributes the page below it to it and nothing else.
fn smoke_kstack_guards_and_lookup() -> TestResult {
    let mut s = match KernelStack::alloc(32 * 1024) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("alloc"),
    };
    let base = s.base();
    if (base - area_base()) % KSTACK_SLOT_BYTES != 0 || base & (1 << KSTACK_SHIFT) != 0 {
        return TestResult::Fail("stack not at the bottom of an aligned slot");
    }
    if s.iter().any(|&b| b != 0) {
        return TestResult::Fail("fresh stack not zeroed");
    }
    let last = s.len() - 1;
    s[0] = 1;
    s[last] = 2;
    if !mapped(base) || !mapped(s.top() - 1) {
        return TestResult::Fail("stack page unmapped");
    }
    if mapped(base - 8) || mapped(base - KSTACK_MAX_BYTES as u64) || mapped(s.top()) {
        return TestResult::Fail("guard page mapped");
    }
    let hit = guard_hit(base - 8);
    if hit
        != Some(GuardHit {
            stack_base: base,
            stack_top: s.top(),
        })
    {
        return TestResult::Fail("guard below not attributed");
    }
    if guard_hit(base + 64).is_some() || guard_hit(0xFFFF_8000_0000_0000).is_some() {
        return TestResult::Fail("non-guard address classified as guard");
    }
    if stack_containing(base + 100) != Some((base, s.top())) {
        return TestResult::Fail("stack_containing");
    }
    // The bit the aarch64 entry tests: clear inside, set just below.
    if (s.top() - 16) & (1 << KSTACK_SHIFT) != 0 || (base - 16) & (1 << KSTACK_SHIFT) == 0 {
        return TestResult::Fail("overflow bit does not separate stack from guard");
    }
    drop(s);
    // The unmap is deferred; drain is the synchronous point.
    crate::deferred_free::drain();
    if mapped(base) || guard_hit(base - 8).is_some() {
        return TestResult::Fail("freed stack still mapped / attributed");
    }
    TestResult::Pass
}
kernel_test_in!("memory/kstack", smoke_kstack_guards_and_lookup);

/// Alloc/free churn returns every slot and frame (no VA or frame leak), and
/// sizes outside (0, 128 KiB] are refused.
fn smoke_kstack_churn_reclaims() -> TestResult {
    if KernelStack::alloc(0).is_ok() || KernelStack::alloc(KSTACK_MAX_BYTES + 1).is_ok() {
        return TestResult::Fail("bad length accepted");
    }
    let live = live_stacks();
    for _ in 0..4 {
        let mut v = alloc::vec::Vec::new();
        for i in 0..64 {
            let len = [4096, 16 * 1024, 32 * 1024, KSTACK_MAX_BYTES][i % 4];
            match KernelStack::alloc(len) {
                Ok(s) => v.push(s),
                Err(_) => return TestResult::Fail("alloc under churn"),
            }
        }
        drop(v);
    }
    crate::deferred_free::drain();
    if live_stacks() != live {
        return TestResult::Fail("slots leaked");
    }
    TestResult::Pass
}
kernel_test_in!("memory/kstack", smoke_kstack_churn_reclaims);

/// A domain stack is keyed to its domain, registered for fault
/// attribution, writable inside the domain's scope, and freed
/// cleanly; key 15 and out-of-budget domains refuse. On aarch64 the
/// allocation refuses by name until MTE-tagged SP switching exists.
fn smoke_kstack_domain_keyed() -> TestResult {
    if KernelStack::alloc_in_domain(4096, DomainId::SCRATCH).is_ok()
        || KernelStack::alloc_in_domain(4096, DomainId::new(16)).is_ok()
    {
        return TestResult::Fail("key-15 / out-of-budget domain accepted");
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        if !matches!(
            KernelStack::alloc_in_domain(4096, DomainId::DRIVER_1),
            Err(KstackError::DomainUnsupported)
        ) {
            return TestResult::Fail("aarch64 domain stack not refused by name");
        }
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::DomainPrimitive;
        let mut s = match KernelStack::alloc_in_domain(32 * 1024, DomainId::DRIVER_1) {
            Ok(s) => s,
            Err(_) => return TestResult::Fail("domain stack alloc"),
        };
        if s.domain() != Some(DomainId::DRIVER_1)
            || stack_domain(s.base() + 64) != Some(DomainId::DRIVER_1)
            || stack_domain(s.top() - 8) != Some(DomainId::DRIVER_1)
        {
            return TestResult::Fail("domain stack not registered to its domain");
        }
        // The leaf itself carries the domain's protection key.
        let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
            return TestResult::Fail("no kernel root");
        };
        // SAFETY: read-only walk of the live kernel root.
        let leaf = unsafe { crate::paging::leaf_flags_at(root, VirtAddr::new(s.base())) };
        match leaf {
            Some((flags, _)) if flags.pk_of() == DomainId::DRIVER_1.raw() => {}
            _ => return TestResult::Fail("domain stack leaf not keyed to its domain"),
        }
        // Writable inside the domain's own scope. (With PKS inactive
        // PKRS is all-allow and this is a plain write; the key check
        // above is what pins the mechanism either way.)
        // SAFETY: matched enter/exit; no frame-stack access is denied
        // by entering DRIVER_1 (FRAME stays open in a domain scope).
        let saved = unsafe {
            narf_arch::x86_64::Pks::enter_domain(DomainId::FRAME.raw(), DomainId::DRIVER_1.raw())
        };
        s[0] = 0x5A;
        let last = s.len() - 1;
        s[last] = 0xA5;
        let ok = s[0] == 0x5A && s[last] == 0xA5;
        // SAFETY: matched with the enter above.
        unsafe { narf_arch::x86_64::Pks::exit_domain(saved) };
        if !ok {
            return TestResult::Fail("domain stack not writable in its scope");
        }
        let base = s.base();
        drop(s);
        crate::deferred_free::drain();
        if stack_domain(base + 64).is_some() || mapped(base) {
            return TestResult::Fail("freed domain stack still registered / mapped");
        }
        // FRAME is an ordinary stack, not a domain stack.
        match KernelStack::alloc_in_domain(4096, DomainId::FRAME) {
            Ok(s) if s.domain().is_none() && stack_domain(s.base()).is_none() => {}
            _ => return TestResult::Fail("FRAME domain stack is not ordinary"),
        }
        // A TCB stack is keyed 15 and registered as such, so the
        // guarded trap stacks' keying is pinned by the same leaf
        // check as a domain stack's.
        let mut tcb = match KernelStack::alloc_tcb(16 * 1024) {
            Ok(s) => s,
            Err(_) => return TestResult::Fail("tcb stack alloc"),
        };
        if tcb.domain() != Some(DomainId::FRAME_TCB)
            || stack_domain(tcb.base() + 64) != Some(DomainId::FRAME_TCB)
        {
            return TestResult::Fail("tcb stack not registered to FRAME_TCB");
        }
        // SAFETY: read-only walk of the live kernel root.
        let leaf = unsafe { crate::paging::leaf_flags_at(root, VirtAddr::new(tcb.base())) };
        match leaf {
            Some((flags, _)) if flags.pk_of() == DomainId::FRAME_TCB.raw() => {}
            _ => return TestResult::Fail("tcb stack leaf not keyed FRAME_TCB"),
        }
        tcb[0] = 0xA5;
        if tcb[0] != 0xA5 {
            return TestResult::Fail("tcb stack not writable in FRAME context");
        }
        TestResult::Pass
    }
}
kernel_test_in!("memory/kstack", smoke_kstack_domain_keyed);

/// With every slot taken the answer is that there is none. Regression: the
/// second look, after a drain, waited for the map lock that the first still
/// held. On a map of its own: the stacks of other CPUs need the real one.
fn smoke_kstack_no_free_slot_is_an_answer() -> TestResult {
    static FULL: LeafLock<SlotMap> = LeafLock::new(SlotMap {
        words: [u64::MAX; WORDS],
        hint: 1,
    });
    if take_slot(&FULL).is_some() {
        return TestResult::Fail("a slot from a full map");
    }
    FULL.lock().put(70);
    let freed = take_slot(&FULL);
    if freed != Some(70) || take_slot(&FULL).is_some() {
        return TestResult::Fail("the one free slot was not the one taken");
    }
    TestResult::Pass
}
kernel_test_in!("memory/kstack", smoke_kstack_no_free_slot_is_an_answer);

/// More stacks dropped under a spinlock than the deferred-free ring holds are
/// unmapped by the next drain that may run, and not under the lock.
fn smoke_kstack_drops_under_a_spinlock_overflow() -> TestResult {
    const STACKS: usize = crate::deferred_free::CAPACITY + 8;
    let mut stacks = [const { None }; STACKS];
    for stack in &mut stacks {
        *stack = KernelStack::alloc(4096).ok();
    }
    let bases = stacks.each_ref().map(|s| s.as_ref().map(KernelStack::base));
    let inline = crate::deferred_free::stats().inline_fallbacks;
    let lock = narf_lib::sync::IrqSafeSpinLock::new(());
    {
        let _held = lock.lock();
        stacks.iter_mut().for_each(|stack| *stack = None);
    }
    let unmapped_inline = crate::deferred_free::stats().inline_fallbacks != inline;
    let mut left = STACKS;
    for _ in 0..100_000_000u32 {
        crate::deferred_free::drain();
        // Another CPU may hold the drain claim and wait for this one's answer.
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
        if crate::deferred_free::pending() == 0 {
            left = bases.iter().flatten().filter(|&&at| mapped(at)).count();
            if left == 0 {
                break;
            }
        }
    }
    if bases.iter().any(Option::is_none) {
        return TestResult::Skip("no memory for the stacks");
    }
    if unmapped_inline {
        return TestResult::Fail("a stack was unmapped with a spinlock held");
    }
    if left != 0 {
        return TestResult::Fail("a dropped stack was never unmapped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/kstack",
    smoke_kstack_drops_under_a_spinlock_overflow
);
