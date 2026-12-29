// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86_64 page-table types and helpers (Stage 1 subset).
//!
//! Spec: `memory/specification/spec.md` §3 + §5. Stage-1 lands the
//! 4-level PML4 structure, 1-GiB huge-page mapping (enough to build our
//! own identity map), and a CR3-swap primitive. 4 KiB and 2 MiB page
//! mapping, unmap, page-fault recovery, and the Folio wrapper land in
//! Wave 2b / 2c as consumers arrive.
//!
//! The page-table types here are x86_64-specific. aarch64 has a
//! structurally similar but bit-field-different layout; we'll gate by
//! `#[cfg(target_arch)]` when aarch64 MMU bring-up lands.

#![cfg(target_arch = "x86_64")]

use alloc::vec::Vec;
use core::fmt;
use core::ptr;

use crate::PhysAddr;

/// A single 64-bit page-table entry (all levels share the same width).
#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct PageTableEntry(u64);

/// Bits in a page-table entry, per Intel SDM Vol 3 §4.5. We name only
/// the subset we use today; the rest stay as literal bit masks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PtFlags(u64);

impl PtFlags {
    pub const PRESENT: Self = Self(1 << 0);
    pub const WRITABLE: Self = Self(1 << 1);
    pub const USER: Self = Self(1 << 2);
    pub const WRITE_THROUGH: Self = Self(1 << 3);
    pub const NO_CACHE: Self = Self(1 << 4);
    pub const ACCESSED: Self = Self(1 << 5);
    pub const DIRTY: Self = Self(1 << 6);
    /// On a PDPT / PD entry: "this is a huge page, not a pointer to the
    /// next-level table." On x86_64 a PS=1 PDPT entry maps 1 GiB; a
    /// PS=1 PD entry maps 2 MiB. Never set in a PML4 entry.
    pub const HUGE_PAGE: Self = Self(1 << 7);
    pub const GLOBAL: Self = Self(1 << 8);
    /// Software MADV_FREE marker in AVL bit 9 (hardware-ignored, SDM Vol. 3
    /// §4.5). Set with DIRTY + ACCESSED cleared while the leaf stays present
    /// and writable: a later store re-dirties the page entirely via the
    /// hardware D-bit assist (no fault), and a leaf still clean at reclaim
    /// time is discardable without IO. See `lazyfree_mark_4kb_local_range`
    /// and `lazyfree_take_clean_4kb_range`.
    pub const LAZYFREE: Self = Self(1 << 9);
    /// Software mark in AVL bit 10: not written since the last soft-dirty
    /// clear (`crate::address_space`'s page monitor), the opposite of Linux
    /// `_PAGE_SOFT_DIRTY`. Set together with clearing WRITABLE, so the next
    /// store faults and gets a leaf without it. Never set on a leaf that is
    /// WRITABLE, nor by any code that installs a leaf for a page that had none.
    pub const SOFT_CLEAN: Self = Self(1 << 10);
    /// Execute-disable bit (IA32_EFER.NXE must be set for this to be
    /// interpreted; without NXE the bit is reserved-zero).
    pub const NO_EXEC: Self = Self(1 << 63);

    /// Protection-key mask. Bits 59..=62 in a PTE hold the PK field
    /// (4 bits, 16 possible domains). See SDM Vol 3 §4.6.2.
    pub const PK_MASK: Self = Self(0xF << 59);

    pub const EMPTY: Self = Self(0);

    /// PAT bit of a **4 KiB** PTE (bit 7, Linux `_PAGE_PAT`). The same bit
    /// position is [`HUGE_PAGE`](Self::HUGE_PAGE) in a PDE / PDPTE, which
    /// is why large leaves carry their PAT bit at 12 instead.
    pub const PAT_4K: Self = Self(1 << 7);
    /// PAT bit of a 2 MiB / 1 GiB leaf (bit 12, Linux `_PAGE_PAT_LARGE`).
    pub const PAT_LARGE: Self = Self(1 << 12);
    /// The memory-type selector of a 4 KiB PTE: PWT | PCD | PAT(7).
    pub const CACHE_MASK_4K: Self = Self((1 << 3) | (1 << 4) | (1 << 7));
    /// The memory-type selector of a large leaf: PWT | PCD | PAT(12).
    pub const CACHE_MASK_LARGE: Self = Self((1 << 3) | (1 << 4) | (1 << 12));

    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Rebuild a flag set from raw bits.
    #[inline]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// This flag set with every bit of `other` cleared.
    #[inline]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Linux `protval_4k_2_large`: convert flags composed for a 4 KiB PTE
    /// into the encoding a 2 MiB / 1 GiB leaf needs, moving the PAT bit from
    /// 7 to 12 so that `map_2mb`/`map_1gb`'s own `HUGE_PAGE` (also bit 7)
    /// cannot be mistaken for, or swallow, a memory-type selection. Every
    /// other bit is unchanged, so flags without PAT(7) convert to themselves.
    #[inline]
    pub const fn protval_4k_2_large(self) -> Self {
        Self(narf_arch::x86_64::pat::protval_4k_2_large(self.0))
    }

    /// Flag mask that tags a PTE with protection-key `domain`. Only the
    /// low 4 bits of `domain` are used; higher bits are silently masked.
    #[inline]
    pub const fn pk(domain: u8) -> Self {
        Self(((domain as u64) & 0xF) << 59)
    }

    /// Extract the protection-key domain from a flag value. Returns a
    /// value in 0..=15.
    #[inline]
    pub const fn pk_of(self) -> u8 {
        ((self.0 >> 59) & 0xF) as u8
    }
}

impl core::ops::BitOr for PtFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for PtFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0
    }
}

impl PageTableEntry {
    pub const EMPTY: Self = Self(0);

    #[inline]
    pub const fn new(addr: PhysAddr, flags: PtFlags) -> Self {
        // Physical address must be 4 KiB-aligned: low 12 bits are flag
        // bits, not address bits.
        Self((addr.raw() & 0x000f_ffff_ffff_f000) | flags.bits())
    }

    #[inline]
    pub const fn is_present(self) -> bool {
        self.0 & 1 == 1
    }
    #[inline]
    pub const fn flags(self) -> PtFlags {
        PtFlags(self.0 & 0xfff0_0000_0000_0fff)
    }

    /// Physical address of the mapped page / next-level table.
    ///
    /// Not for a 2 MiB / 1 GiB *leaf*: bit 12 there is the PAT bit, not an
    /// address bit — use [`large_addr`](Self::large_addr).
    #[inline]
    pub const fn addr(self) -> PhysAddr {
        PhysAddr::new(self.0 & 0x000f_ffff_ffff_f000)
    }

    /// Physical base of a 2 MiB / 1 GiB leaf (PS=1). Bit 12 is the large
    /// leaf's PAT bit (Linux `PHYSICAL_PMD_PAGE_MASK` excludes it), and a
    /// large leaf's base is at least 2 MiB aligned, so the address bits
    /// below 21 are masked as well.
    #[inline]
    pub const fn large_addr(self) -> PhysAddr {
        PhysAddr::new(self.0 & 0x000f_ffff_ffe0_0000)
    }

    /// Flags of a 2 MiB / 1 GiB leaf, including its PAT bit (12), which
    /// [`flags`](Self::flags) masks out as an address bit.
    #[inline]
    pub const fn large_flags(self) -> PtFlags {
        PtFlags(self.0 & (0xfff0_0000_0000_0fff | (1 << 12)))
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Rebuild an entry from a raw 64-bit value.
    ///
    /// The counterpart of [`PageTableEntry::raw`], for callers that
    /// read-modify-write a live leaf in place — permission flips (`bpf_text`'s
    /// RW→RX seal) rather than fresh mappings, where the address bits and the
    /// PS bit must be preserved exactly as the hardware left them.
    #[inline]
    pub const fn from_raw(v: u64) -> Self {
        Self(v)
    }
}

impl fmt::Debug for PageTableEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PTE({:#018x})", self.0)
    }
}

/// 4 KiB / 512 entries. Alignment matters — MMU expects this at a
/// 4 KiB boundary.
#[repr(C, align(4096))]
pub struct PageTable {
    pub entries: [PageTableEntry; 512],
}

impl PageTable {
    /// A freshly-zeroed page table. Not `const` because it's large;
    /// call this on freshly-allocated page-table storage.
    pub fn zero_at(ptr: *mut PageTable) {
        // SAFETY: caller guarantees `ptr` references at least
        // `size_of::<PageTable>()` writable, properly-aligned bytes.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            ptr::write_bytes(ptr.cast::<u8>(), 0, core::mem::size_of::<PageTable>());
        }
    }
}

impl fmt::Debug for PageTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let present = self.entries.iter().filter(|e| e.is_present()).count();
        f.debug_struct("PageTable")
            .field("present_entries", &present)
            .finish_non_exhaustive()
    }
}

/// Errors from `new_user_pml4` / address-space construction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PageTableAllocError {
    NoFrame,
}

/// Allocate a fresh PML4 for an address-space handle. Full-copy of
/// the currently-active PML4 so activation is safe under the current
/// kernel layout (which keeps the low 4 GiB identity-mapped for
/// frame-allocator access and the high half for kernel code/stack).
///
/// This is a Stage-4 **structural** constructor — the AS returned
/// can be installed via `AddressSpace::activate()` without
/// triple-faulting, but every user-space access goes through the
/// same mappings as the kernel. A genuinely isolating user AS
/// needs either a higher-half direct map in `memory/` or a
/// migration of the frame allocator off the identity map so the
/// low half can be cleared. That work is tracked separately.
///
/// # Safety
/// - Caller must run with paging enabled and the low 4 GiB still
///   identity-mapped (standard NARF boot state).
/// - The returned PhysAddr must be dropped through the frame
///   allocator when the address space retires — leaks are live
///   pages until reboot.
pub unsafe fn new_user_pml4() -> Result<PhysAddr, PageTableAllocError> {
    // SAFETY: delegated; node 0 is always present.
    unsafe { new_user_pml4_on(0) }
}

/// Same as `new_user_pml4` but allocates the fresh frame on a
/// specific NUMA node. Used by the per-domain PML4 boot loop on
/// AMD silicon to spread PML4 storage across the topology.
///
/// # Safety
/// Same as `new_user_pml4`.
pub unsafe fn new_user_pml4_on(node: usize) -> Result<PhysAddr, PageTableAllocError> {
    // The PML4[256..511] copy below is BY VALUE and happens exactly once, so
    // every kernel-shared top-level entry must already exist at this point.
    // The BPF text and arena windows are the only entries created after
    // `init_mmu` rather than by it, so they are the only ones that can be
    // missing — and a missing one is not a soft failure: the first BPF text
    // fetch or arena access taken while a task using this address space is
    // current would page-fault on a not-present PML4 entry inside the fault
    // handler's own working set, i.e. triple-fault with nothing left to print.
    //
    // Fail loudly here instead, so a future reordering of `bare_main` shows up
    // as an assertion naming the cause rather than as a dead machine.
    // See `bpf/specification/spec.md` §4.1.
    //
    // `assert!`, not `debug_assert!`: `[profile.release]` does not enable
    // debug assertions and this tree builds `--release`, so a debug assertion
    // here would be absent from every kernel anyone actually boots — guarding
    // exactly nothing in the configuration that matters. The cost is one
    // relaxed load per address-space creation, against a failure mode that is
    // a triple fault with no output.
    assert!(
        crate::bpf_text::slots_reserved(),
        "new_user_pml4_on ran before bpf_text::reserve_kernel_slots(); \
         PML4[256..511] is snapshot-copied by value, so the BPF windows would \
         be absent from this address space (bpf spec §4.1)"
    );
    let frame = crate::frame::alloc_frame_on(node).map_err(|_| PageTableAllocError::NoFrame)?;
    let phys = frame.start_address();

    // Read the currently-active PML4.
    // SAFETY: `read_cr3` is a single privileged read — legal at CPL=0.
    let cur_pml4 = unsafe { read_cr3() };

    // Defensive: a zero CR3 means the previous task or test path
    // somehow left CR3 unrestored / cleared. The unconditional
    // copy below would panic on the `null source` precondition;
    // surface a clean error here so callers see a typed failure
    // instead of a kernel-test #GP / nounwind_fmt panic with no
    // backtrace.
    if cur_pml4.raw() == 0 {
        crate::frame::free_frame(frame);
        return Err(PageTableAllocError::NoFrame);
    }
    crate::frame::__pagetable_register(phys.raw());
    // Never refused, and the caller makes up for it.
    let _ = crate::kmem::charge_table(phys, false);

    // Build the new PML4 from scratch rather than copying the full
    // parent PML4 and only patching PML4[1]. The full-copy approach
    // left PML4[2..255] pointing at the parent's own intermediate
    // tables (PDPT/PD/PT pages), which the child's `materialize`
    // would walk and share — creating aliased PTEs between parent
    // and child address spaces (COW bypass).
    //
    // Strategy:
    //   PML4[0]:       zeroed — AS-private, like PML4[2..255]. Kernel
    //                  access to physical RAM while this CR3 is active
    //                  goes through the high-half direct map instead.
    //   PML4[1]:       fixed below with a fresh private PDPT so the
    //                  user binary subtree (PDPT[0]) is isolated.
    //   PML4[2..255]:  zeroed — populated on demand by `materialize`
    //                  through private PD/PT chains for this AS.
    //   PML4[256..511]: copy from cur_pml4 — kernel high-half
    //                  (≥ 0xFFFF_8000_0000_0000); identical across
    //                  all ASes so kernel code reaches during traps.
    // SAFETY: `phys` points at a freshly-allocated identity-mapped frame.
    unsafe {
        // Only the private user half remains empty. The kernel half is
        // overwritten entry-by-entry immediately below, so zeroing it first
        // just writes another 2 KiB into a fresh fork root and evicts useful
        // cache lines without changing the published table.
        ptr::write_bytes(
            phys.kernel_mut_ptr::<u8>(),
            0,
            core::mem::size_of::<PageTable>() / 2,
        );
        // PML4[0] is deliberately NOT copied. It used to carry the kernel's
        // low identity map so kernel code could reach physical RAM while a
        // user CR3 was active; the high-half direct map does that job now,
        // and it rides along in the PML4[256..512] copy below. Leaving slot
        // 0 empty is what makes the bottom 512 GiB of every user address
        // space actually usable -- an ordinary `gcc -static` binary puts
        // PT_LOAD at 0x400000, which lands here.
        for i in 256u64..512 {
            let src = PhysAddr::new(cur_pml4.raw() + i * 8).kernel_ptr::<u64>();
            let dst = PhysAddr::new(phys.raw() + i * 8).kernel_mut_ptr::<u64>();
            ptr::write_volatile(dst, ptr::read_volatile(src));
        }
    }

    // PML4[1] is shared between two consumers:
    //   - Kernel high-MMIO identity (virt 512 GiB ≤ V < 1 TiB,
    //     mapped via 1 GiB huge pages in PDPT[1..512] of the
    //     kernel's PML4[1]). The NVMe / virtio / xHCI BARs that
    //     UEFI assigns above 4 GiB live here (e.g. QEMU q35 places
    //     NVMe BAR0 at phys 0xC0_0000_0000 = 768 GiB).
    //   - User binaries link at virt 0x0000_0080_0000_1000 which
    //     decodes to PML4[1] PDPT[0] PD[0] PT[1]. The user
    //     `materialize` populates the PT/PD/PDPT[0] subtree.
    //
    // The bulk-copy above made PML4[1] point at the kernel's own
    // PDPT, which means a user materialize would walk and *write*
    // through to the kernel-shared PDPT — cross-AS mapping pollution
    // and a security boundary leak.
    //
    // Fix: allocate a fresh PDPT for this user AS, copy the
    // kernel's PDPT[1..512] entries (the high-MMIO 1-GiB pages)
    // into it, leave PDPT[0] zero so the user's materialize can
    // safely descend into a private PD/PT subtree.
    // SAFETY: `cur_pml4` is the current (kernel) PML4's physical base,
    // which lives in the boot identity-mapped window, so its phys value
    // is also a valid VA. PML4[1] is at byte offset 1 * 8 = 8 (8 bytes
    // per entry, 512 entries fit the 4 KiB table), well inside the page,
    // and naturally aligned for a `u64` read. Volatile because the entry
    // can be mutated by other paging code.
    // SAFETY: Valid memory or trusted environment
    let kernel_pml4_e1: u64 =
        unsafe { ptr::read_volatile(PhysAddr::new(cur_pml4.raw() + 8).kernel_ptr::<u64>()) };
    if kernel_pml4_e1 & 1 != 0 {
        let kernel_pdpt_phys = PhysAddr::new(kernel_pml4_e1 & 0x000f_ffff_ffff_f000);
        let user_pdpt_frame =
            crate::frame::alloc_frame_on(node).map_err(|_| PageTableAllocError::NoFrame)?;
        let user_pdpt_phys = user_pdpt_frame.start_address();
        // Sanity: user_pdpt phys must differ from the PML4 phys
        // we just allocated. If alloc handed back the same frame
        // twice the buddy is corrupt — fail loudly here so the
        // overlap is named instead of cascading into a later
        // double-free.
        if user_pdpt_phys.raw() == phys.raw() {
            panic!(
                "new_user_pml4_on: alloc returned PML4 phys 0x{:x} twice (as user_pdpt)",
                phys.raw()
            );
        }
        crate::frame::__pagetable_register(user_pdpt_phys.raw());
        let _ = crate::kmem::charge_table(user_pdpt_phys, false);
        // Only PDPT[0] remains private/empty. Entries 1..512 are all
        // overwritten from the fixed-width kernel snapshot below, so a
        // whole-page zero first is redundant on every fork.
        // SAFETY: identity-mapped freshly-allocated frame; entry 0 is aligned.
        unsafe {
            ptr::write_volatile(user_pdpt_phys.kernel_mut_ptr::<u64>(), 0);
        }
        // Copy kernel PDPT[1..512] (skip PDPT[0] — that's where the
        // user binary lives, must stay private to this AS).
        // SAFETY: source + destination are both identity-mapped
        // 4 KiB-aligned page frames.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            for i in 1usize..512 {
                let src = PhysAddr::new(kernel_pdpt_phys.raw() + i as u64 * 8).kernel_ptr::<u64>();
                let dst =
                    PhysAddr::new(user_pdpt_phys.raw() + i as u64 * 8).kernel_mut_ptr::<u64>();
                ptr::write_volatile(dst, ptr::read_volatile(src));
            }
        }
        // Replace PML4[1] in the user copy with a pointer at the
        // fresh PDPT. Preserve PRESENT / WRITABLE from the kernel
        // entry but force USER=1 — the kernel PML4[1] is U=0
        // (kernel-only high-MMIO), but in the user AS this slot
        // also serves the user binary at virt 0x0000_0080_0000_1000,
        // and a CPL=3 walk requires U=1 at every level. The
        // kernel-MMIO PDPT entries themselves carry U=0, so a
        // user-mode access at high-MMIO virts still faults at the
        // PDPT level — only the user's own PDPT[0] subtree is
        // reachable from CPL=3.
        let preserved_flags = (kernel_pml4_e1 & 0xfff) | (1 << 2); // USER bit
        let new_e1 = user_pdpt_phys.raw() | preserved_flags;
        // SAFETY: `phys` is the user PML4's physical base in the
        // identity-mapped window, so it is a valid VA; PML4[1] is at byte
        // offset 8 (entry 1, 8 bytes each), inside the page and u64-aligned.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            ptr::write_volatile(
                PhysAddr::new(phys.raw() + 8).kernel_mut_ptr::<u64>(),
                new_e1,
            );
        }
    } else {
        // Kernel didn't map PML4[1] at all (legacy boot path). Fall
        // back to a clean clear so the user materialize allocates a
        // fresh PDPT through `map_4kb`'s walker.
        // SAFETY: same as above — `phys` is the identity-mapped user PML4
        // base, PML4[1] is at u64-aligned byte offset 8 inside the page.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            ptr::write_volatile(PhysAddr::new(phys.raw() + 8).kernel_mut_ptr::<u64>(), 0);
        }
    }

    USER_PML4_LIVE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Ok(phys)
}

/// Live user PML4 trees: created by `new_user_pml4_on`, retired by
/// `free_user_pml4_tree`. One per live user address space, so this is
/// the ground-truth "how many user ASes exist" gauge — a count that
/// climbs while the process population is flat means address spaces
/// are leaking (the execve own-stack divergence leaked exactly one per
/// exec until the fork+exec churn of a desktop boot OOM'd the kernel).
/// Cheap (one relaxed atomic per AS create/destroy); kept as a
/// permanent diagnostic and leak-test oracle.
static USER_PML4_LIVE: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);

#[cfg(feature = "kernel-test")]
static TEARDOWN_DETACHED_PDPTS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
static TEARDOWN_FREE_BATCHES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Number of live user PML4 trees (created minus freed).
pub fn user_pml4_live() -> i64 {
    USER_PML4_LIVE.load(core::sync::atomic::Ordering::Relaxed)
}

/// Page-table frames reachable from `root` through PML4 slots `slots`,
/// counting only tables carrying the page-table mark (AS-private user tables
/// and the kernel's registered vmalloc/module/stack tables; the boot tables
/// are never marked), plus `root` itself when it is marked. The per-tree
/// half of Linux's `mm->pgtables_bytes`, computed by walking.
///
/// Diagnostic: reads the tree without its lock, so a concurrent map or
/// unmap can make the count transiently off by the tables it touches. Only
/// marked tables are descended, so every frame read is a live page table or
/// one being retired (still a direct-mapped frame).
pub fn count_marked_tables(root: PhysAddr, slots: core::ops::Range<usize>) -> usize {
    let marked =
        |pa: PhysAddr| pa.raw() >= 0x100000 && crate::frame::__pagetable_is_registered(pa.raw());
    let mut count = usize::from(marked(root));
    // SAFETY: `root` is a page-table frame, readable through the direct map.
    let pml4 = unsafe { &*root.kernel_ptr::<PageTable>() };
    for slot in slots {
        let e = pml4.entries[slot];
        if !e.is_present() || !marked(e.addr()) {
            continue;
        }
        count += 1;
        // SAFETY: a marked table, direct-mapped.
        let pdpt = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
        for pdpte in pdpt.entries.iter() {
            if !pdpte.is_present()
                || pdpte.flags().contains(PtFlags::HUGE_PAGE)
                || !marked(pdpte.addr())
            {
                continue;
            }
            count += 1;
            // SAFETY: a marked table, direct-mapped.
            let pd = unsafe { &*pdpte.addr().kernel_ptr::<PageTable>() };
            for pde in pd.entries.iter() {
                if pde.is_present()
                    && !pde.flags().contains(PtFlags::HUGE_PAGE)
                    && marked(pde.addr())
                {
                    count += 1;
                }
            }
        }
    }
    count
}

/// Test-only cumulative counts for final-root subtree detachment and allocator
/// batches. Production builds contain neither counter nor update.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __teardown_batch_counts_for_test() -> (u64, u64) {
    use core::sync::atomic::Ordering;
    (
        TEARDOWN_DETACHED_PDPTS.load(Ordering::Relaxed),
        TEARDOWN_FREE_BATCHES.load(Ordering::Relaxed),
    )
}

/// Write a value to physical memory while we're still in an
/// identity-mapped phase of boot. Used to prime a fresh PML4 before
/// `write_cr3` swaps to it.
///
/// # Safety
/// - `phys` must be identity-mapped in the *current* page tables.
/// - The write must respect the target's alignment.
pub unsafe fn write_identity<T>(phys: PhysAddr, value: T) {
    // SAFETY: per caller contract.
    unsafe {
        ptr::write_volatile(phys.raw() as *mut T, value);
    }
}

/// How much memory the direct map has in pages of 4 KiB, of 2 MiB and of 1 GiB, each in
/// KiB (`direct_pages_count` of `arch/x86/mm/pat/set_memory.c`). It reaches far beyond the
/// memory there is; that part does not count. A page that was split counts with all that
/// it was split into.
pub fn direct_map_kib() -> [u64; 3] {
    const GIB_KIB: u64 = 1 << 20;
    const MIB2_KIB: u64 = 2 << 10;

    /// Entry `index` of the table at `table`, which may be split meanwhile.
    ///
    /// # Safety
    /// `table` is a page table of the kernel, which is never freed.
    unsafe fn entry(table: PhysAddr, index: usize) -> PageTableEntry {
        let table = table.kernel_ptr::<PageTable>();
        // SAFETY: by the caller, and `index` is one of the 512.
        unsafe { core::ptr::read_volatile(&raw const (*table).entries[index]) }
    }

    let mut sizes = [0; 3];
    let base = crate::direct_map_base();
    if base == 0 {
        return sizes;
    }
    let end = crate::direct_map_phys_end().min(crate::frame::phys_alloc_ceiling());
    // SAFETY: only read, at CPL 0. Every root has the tables of the kernel half.
    let root = unsafe { read_cr3() };
    for gib in 0..end.div_ceil(1 << 30) {
        let at = WalkIndices::from_virt(VirtAddr::new(base + (gib << 30)));
        // SAFETY: the active root, and below it the tables of the direct map, which stay.
        let pdpt = unsafe { entry(root, at.pml4) };
        if !pdpt.is_present() {
            continue;
        }
        // SAFETY: as above.
        let pd = unsafe { entry(pdpt.addr(), at.pdpt) };
        if !pd.is_present() {
            continue;
        }
        if pd.flags().contains(PtFlags::HUGE_PAGE) {
            sizes[2] += GIB_KIB;
            continue;
        }
        for index in 0..512 {
            // SAFETY: as above.
            let pt = unsafe { entry(pd.addr(), index) };
            if pt.is_present() {
                let large = pt.flags().contains(PtFlags::HUGE_PAGE);
                sizes[usize::from(large)] += MIB2_KIB;
            }
        }
    }
    sizes
}

/// Read the currently-active PML4 physical address from CR3.
///
/// # Safety
/// `MOV from CR3` is always legal at CPL=0; the `unsafe` marker is for
/// the inline-asm boundary only.
pub unsafe fn read_cr3() -> PhysAddr {
    use core::arch::asm;
    use core::sync::atomic::{compiler_fence, Ordering};

    let v: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: CR3 read at CPL=0 is always defined.
    unsafe {
        asm!(
            "mov {v}, cr3",
            v = out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    // Low 12 bits are PCID (when CR4.PCIDE=1); mask them off.
    PhysAddr::new(v & 0x000f_ffff_ffff_f000)
}

/// Load a fresh PML4 physical address into CR3. The full pre/post
/// `compiler_fence(SeqCst)` pair follows `arch/` §4 discipline.
///
/// # Safety
/// - `pml4_phys` must point at a valid PML4 that maps enough memory
///   for the code path continuing after this call. Getting this wrong
///   triple-faults the kernel immediately.
/// - Interrupts should be disabled across the swap; the caller's
///   boot sequence already holds this invariant.
pub unsafe fn write_cr3(pml4_phys: PhysAddr) {
    use core::arch::asm;
    use core::sync::atomic::{compiler_fence, Ordering};

    compiler_fence(Ordering::SeqCst);
    // SAFETY: `mov cr3, rax` is legal at CPL=0 and is the defined way
    // to switch the address-space root on x86_64.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        asm!(
            "mov cr3, {addr}",
            addr = in(reg) pml4_phys.raw(),
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// Optional cross-CPU TLB-shootdown hook, installed at boot by
/// `frame/` once the IPI handler is live. When `None`, mapping
/// mutations only INVLPG locally — fine for single-CPU bring-up
/// and for fresh mappings (no stale TLB entries on other CPUs).
/// When `Some`, every `invlpg_global` call broadcasts to peers.
///
/// Stored as `AtomicUsize` rather than `Option<fn>` so it can be
/// initialised in a `static` and updated atomically without a lock.
static SHOOTDOWN_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Hook signature: takes the VA whose mapping just changed and
/// arranges for every other CPU's TLB to invalidate it.
pub type TlbShootdownHook = fn(u64);

/// Install the shootdown hook. Frame's boot path calls this after
/// IPI handlers are installed and APs are online.
pub fn set_shootdown_hook(hook: TlbShootdownHook) {
    SHOOTDOWN_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// The currently installed single-page shootdown hook, if any. Lets a test
/// wrap the production hook and restore it afterwards.
pub fn shootdown_hook() -> Option<TlbShootdownHook> {
    let h = SHOOTDOWN_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if h == 0 {
        None
    } else {
        // SAFETY: stored as `TlbShootdownHook as usize` by `set_shootdown_hook`.
        Some(unsafe { core::mem::transmute::<usize, TlbShootdownHook>(h) })
    }
}

/// Remove the single-page shootdown hook (test teardown for a hook that was
/// installed over `None`).
pub fn clear_shootdown_hook() {
    SHOOTDOWN_HOOK.store(0, core::sync::atomic::Ordering::Release);
}

/// Local INVLPG followed by a cross-CPU broadcast when the hook is
/// installed, in one section in which the caller cannot move to another CPU
/// (see [`invlpg_global_range`]). Use this from any path that *mutates* an existing
/// mapping (remap or unmap) where stale TLB entries on peer CPUs
/// would matter. Fresh mappings can use `invlpg` directly — no peer
/// has the entry cached.
///
/// # Safety
/// Same as `invlpg`.
pub unsafe fn invlpg_global(virt: VirtAddr) {
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: caller upholds invlpg's contract.
        unsafe {
            invlpg(virt);
            flush_nonglobal_all_pcids_local();
        }
        let h = SHOOTDOWN_HOOK.load(core::sync::atomic::Ordering::Acquire);
        if h != 0 {
            // SAFETY: stored as `TlbShootdownHook as usize`.
            let f: TlbShootdownHook = unsafe { core::mem::transmute(h) };
            f(virt.raw());
        }
    });
}

/// Optional cross-CPU TLB-shootdown range hook, paired with
/// `set_range_shootdown_hook`. Same shape as the single-page hook
/// but broadcasts an inclusive run of pages — one IPI for N pages.
static RANGE_SHOOTDOWN_HOOK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Hook signature for range broadcasts: `(va_base, page_count)`.
pub type TlbShootdownRangeHook = fn(u64, u64);

pub fn set_range_shootdown_hook(hook: TlbShootdownRangeHook) {
    RANGE_SHOOTDOWN_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// [`flush_kernel_range_local`] followed by a single-IPI cross-CPU
/// broadcast when the range hook is installed. Falls back
/// to the single-page hook per page if the range hook is absent.
///
/// The broadcast names every CPU but the one that sends it, so that CPU must
/// be the one that ran the local half. Interrupts stay masked across both, and
/// the caller cannot move in between (Linux `flush_tlb_kernel_range` holds
/// `preempt_disable`). The broadcast's wait masks them in any case and serves
/// other CPUs' requests meanwhile. A receiver runs the same local half masked.
///
/// # Safety
/// Each page in `[va_base, va_base + pages*4096)` must have
/// satisfied `invlpg`'s safety contract.
pub unsafe fn invlpg_global_range(va_base: VirtAddr, pages: u64) {
    if pages == 0 {
        return;
    }
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: per the function contract.
        unsafe { flush_kernel_range_local(va_base, pages) };
        // SAFETY: the local half was completed above for this exact range, on
        // this CPU, with interrupts masked since.
        unsafe { invlpg_remote_range(va_base, pages) };
    });
}

/// The local half of a kernel-range invalidation, on the CPU that asks for it
/// and on each that receives the request: one `INVLPG` per page and every other
/// PCID's copies, or everything this CPU caches when the range is longer than
/// [`TLB_SINGLE_PAGE_FLUSH_CEILING`] (Linux `flush_tlb_kernel_range`:
/// `do_kernel_range_flush` or `do_flush_tlb_all`). Both drop GLOBAL entries,
/// which sealed BPF text has.
///
/// # Safety
/// As [`invlpg_global_range`]. The other CPUs are not reached.
pub unsafe fn flush_kernel_range_local(va_base: VirtAddr, pages: u64) {
    if pages > TLB_SINGLE_PAGE_FLUSH_CEILING {
        // SAFETY: forwarded CPL=0 contract.
        unsafe { flush_all_local() };
        return;
    }
    for k in 0..pages {
        // SAFETY: forwarded contract of each page.
        unsafe { invlpg(VirtAddr::new(va_base.raw() + k * 4096)) };
    }
    // SAFETY: forwarded CPL=0 contract.
    unsafe { flush_nonglobal_all_pcids_local() };
}

/// Drop everything this CPU caches: every PCID's translations, the GLOBAL ones
/// and the paging-structure caches (Linux `native_flush_tlb_global`).
///
/// # Safety
/// CPL=0.
unsafe fn flush_all_local() {
    use core::sync::atomic::{compiler_fence, Ordering};
    compiler_fence(Ordering::SeqCst);
    if invpcid_usable_here() {
        // SAFETY: INVPCID is present. Type 2 is valid with CR4.PCIDE 0 or 1.
        unsafe { narf_arch::x86_64::pcid::invpcid_all_with_globals() };
    } else {
        // SAFETY: forwarded CPL=0 contract.
        unsafe { toggle_pge_local() };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Change CR4.PGE and change it back. Each change invalidates all TLB entries
/// of all PCIDs (Linux `__native_tlb_flush_global`).
///
/// # Safety
/// CPL=0.
unsafe fn toggle_pge_local() {
    use narf_arch::x86_64::cr::{read_cr4, write_cr4, CR4_PGE};
    // Masked so that the value written back is this CPU's own and current, as
    // in Linux.
    // SAFETY: each write differs from the previous value only in PGE.
    narf_lib::sync::without_interrupts(|| unsafe {
        let cr4 = read_cr4();
        write_cr4(cr4 ^ CR4_PGE);
        write_cr4(cr4);
    });
}

/// Per-CPU memo of CPUID(7,0).EBX[10] (INVPCID): 0 unknown, 1 absent,
/// 2 present. CPUID exits to the hypervisor on every execution, and the
/// all-PCID flush below runs once per kernel-range invalidation.
static INVPCID_MEMO: [core::sync::atomic::AtomicU8; narf_lib::percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU8::new(0) }; narf_lib::percpu::MAX_CPUS];

#[inline]
fn invpcid_usable_here() -> bool {
    use core::sync::atomic::Ordering;
    let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    match INVPCID_MEMO[cpu].load(Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => {
            let present = narf_arch::x86_64::pcid::invpcid_supported();
            INVPCID_MEMO[cpu].store(if present { 2 } else { 1 }, Ordering::Relaxed);
            present
        }
    }
}

/// Drop every non-global translation this CPU caches under ANY PCID, together
/// with every PCID's paging-structure caches. The local half of a kernel-range
/// invalidation when CR4.PCIDE is set; a no-op otherwise (a single context,
/// which INVLPG already covers).
///
/// Runtime kernel mappings (vmalloc, kernel stacks, BPF and module text, the
/// driver-domain heaps) are deliberately non-global (`vmalloc::kernel_leaf_flags`),
/// and the kernel runs on the trapping task's process PCID (`trap_entry.S`
/// keeps a process CR3 loaded), so a CPU caches such a mapping under every PCID
/// it has run since. INVLPG removes only the current PCID's entry and the
/// current PCID's paging-structure caches (Intel SDM Vol. 3A §4.10.4.1; the
/// AMD APM Vol. 2 §5.5 PCID rules match), so a copy tagged with another PCID
/// would survive the unmap and become live again on that PCID's next
/// no-flush CR3 load, pointing at a freed frame or a page table that was
/// freed and reused. Linux never meets this because its kernel mappings are
/// global whenever PCID is on (`flush_tlb_one_kernel` relies on it).
///
/// INVPCID type 3 (all contexts, globals retained) is exact; without INVPCID,
/// toggling CR4.PGE invalidates every entry of every PCID (Linux
/// `native_flush_tlb_global`).
///
/// # Safety
/// CPL=0.
pub unsafe fn flush_nonglobal_all_pcids_local() {
    use core::sync::atomic::{compiler_fence, Ordering};
    if !narf_arch::x86_64::pcid::pcide_enabled() {
        return;
    }
    compiler_fence(Ordering::SeqCst);
    if invpcid_usable_here() {
        // SAFETY: INVPCID present and CR4.PCIDE set on this CPU.
        unsafe { narf_arch::x86_64::pcid::invpcid_all_without_globals() };
    } else {
        // SAFETY: forwarded CPL=0 contract.
        unsafe { toggle_pge_local() };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Unmap `pages` kernel leaves from `base` in `root` and hand each removed
/// backing frame to `release` only after every CPU has dropped the old
/// translation: Linux `vunmap_range` followed by one `flush_tlb_kernel_range`
/// (the kernel side of `mmu_gather`), instead of one broadcast IPI and
/// ack-wait per page.
///
/// The first pass makes every leaf not present and leaves its frame parked in
/// the entry ([`parked_leaf`]). One invalidation then covers the whole range on
/// this CPU and on every other online one, idle ones included, as
/// `flush_tlb_kernel_range` does: a kernel mapping has no address-space owner
/// to narrow by. The second pass empties the entries and releases the frames.
/// A page table with a parked entry is not empty, so [`free_empty_pt`] on a
/// neighbour's pages keeps it. The caller still owns the addresses, so nothing
/// maps there in between.
///
/// Each pass holds `pt_lock` for [`KERNEL_UNMAP_BATCH`] pages at a time, and
/// not across the invalidation or a release. Absent leaves are skipped.
/// Returns the number of leaves removed.
///
/// # Safety
/// `root` is the live kernel root; the range was mapped by the caller, holds
/// no global leaf, and nothing references it any more.
pub unsafe fn unmap_kernel_pages(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
    release: &mut dyn FnMut(PhysAddr),
) -> u64 {
    let page = |k: u64| VirtAddr::new(base.raw() + k * 4096);
    let mut done = 0u64;
    while done < pages {
        let end = pages.min(done + KERNEL_UNMAP_BATCH as u64);
        let _pt_guard = pt_lock_for(root).lock();
        for k in done..end {
            // SAFETY: lock held; the slot is not used past this iteration.
            if let Ok(leaf) = unsafe { leaf_slot_locked(root, page(k)) } {
                if leaf.is_present() {
                    assert_runtime_leaf(*leaf, page(k));
                    *leaf = parked_leaf(leaf.addr());
                }
            }
        }
        done = end;
    }
    // Every CPU, this one included: the caller may be on another CPU by now
    // than the one that changed the leaves.
    // SAFETY: no leaf of the range is present any more.
    unsafe { invlpg_global_range(base, pages) };
    let mut removed = 0;
    let mut done = 0u64;
    while done < pages {
        let end = pages.min(done + KERNEL_UNMAP_BATCH as u64);
        let mut frames = [None; KERNEL_UNMAP_BATCH];
        {
            let _pt_guard = pt_lock_for(root).lock();
            for (k, frame) in (done..end).zip(frames.iter_mut()) {
                // SAFETY: as above.
                if let Ok(leaf) = unsafe { leaf_slot_locked(root, page(k)) } {
                    *frame = parked_frame(*leaf);
                    if frame.is_some() {
                        *leaf = PageTableEntry::EMPTY;
                    }
                }
            }
        }
        for frame in frames.into_iter().flatten() {
            removed += 1;
            release(frame);
        }
        done = end;
    }
    removed
}

/// Leaves cleared per `pt_lock` hold in [`unmap_kernel_range`]: one page
/// table's worth.
const KERNEL_RANGE_CHUNK: u64 = 512;

/// Unmap `pages` kernel leaves from `base` in `root` with one invalidation of
/// the whole range on every online CPU: Linux `vunmap_range`, or
/// `apply_to_page_range` and one `flush_tlb_kernel_range`, for an owner that
/// has its own list of the frames and frees them once this returns. Absent
/// leaves are skipped. Returns the number of leaves removed.
///
/// # Safety
/// `root` is the live kernel root; the range was mapped by the caller, holds
/// no global leaf, and nothing references it any more.
pub unsafe fn unmap_kernel_range(root: PhysAddr, base: VirtAddr, pages: u64) -> u64 {
    let mut removed = 0;
    let mut done = 0u64;
    while done < pages {
        let n = (pages - done).min(KERNEL_RANGE_CHUNK);
        let chunk = VirtAddr::new(base.raw() + done * 4096);
        // SAFETY: forwarded caller contract; the invalidation of the range
        // follows the last chunk, before the caller can reuse a frame.
        removed += unsafe { unmap_4kb_range_unflushed(root, chunk, n) }.unwrap_or(0);
        done += n;
    }
    if removed != 0 {
        // SAFETY: CPL=0; every leaf of the range was cleared above.
        unsafe { invlpg_global_range(base, pages) };
    }
    removed
}

/// Leaves per page-table lock hold in [`unmap_kernel_pages`]. Bounded so that
/// the lock is not held for long and the frame buffer stays small.
pub const KERNEL_UNMAP_BATCH: usize = 32;

/// The address bits of an entry.
const PTE_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

/// A leaf that is not present and holds the frame it mapped until
/// [`unmap_kernel_pages`] may release it. The address bits are inverted, as
/// Linux does for every not-present entry that names a frame
/// (`arch/x86/include/asm/pgtable-invert.h`): some CPUs speculate with the
/// address of such an entry, and the inverted one names no cached memory.
const fn parked_leaf(frame: PhysAddr) -> PageTableEntry {
    PageTableEntry::from_raw(!frame.raw() & PTE_ADDR_MASK)
}

/// The frame a [`parked_leaf`] holds. `None` for a present or empty entry.
const fn parked_frame(leaf: PageTableEntry) -> Option<PhysAddr> {
    if leaf.is_present() || leaf.raw() == 0 {
        None
    } else {
        Some(PhysAddr::new(!leaf.raw() & PTE_ADDR_MASK))
    }
}

/// The second half of [`invlpg_global_range`]: broadcast a range invalidation
/// to every CPU but this one.
///
/// # Safety
/// The caller must have completed a local invalidation covering the complete
/// range after its final page-table write, on this CPU, and must have kept
/// interrupts masked from there to here.
unsafe fn invlpg_remote_range(va_base: VirtAddr, pages: u64) {
    if pages == 0 {
        return;
    }
    // Prefer the range hook for one-IPI broadcast; fall back to per-page.
    let rh = RANGE_SHOOTDOWN_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if rh != 0 {
        // SAFETY: stored as `TlbShootdownRangeHook as usize`.
        let f: TlbShootdownRangeHook = unsafe { core::mem::transmute(rh) };
        f(va_base.raw(), pages);
        return;
    }
    let h = SHOOTDOWN_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if h != 0 {
        // SAFETY: stored as `TlbShootdownHook as usize`.
        let f: TlbShootdownHook = unsafe { core::mem::transmute(h) };
        for k in 0..pages {
            f(va_base.raw() + k * 4096);
        }
    }
}

/// Optional cross-CPU FULL non-global TLB-flush hook, the batch
/// counterpart of the per-VA / range hooks above. Installed at boot
/// alongside them; when present, [`flush_user_tlb_all_cpus`]
/// broadcasts one "reload your TLB" IPI instead of N per-page ones.
static FULL_SHOOTDOWN_HOOK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Hook signature for the full-flush broadcast: flush every
/// non-global TLB entry on every peer CPU (all PCIDs).
pub type TlbFullShootdownHook = fn();

pub fn set_full_shootdown_hook(hook: TlbFullShootdownHook) {
    FULL_SHOOTDOWN_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// Flush every non-global TLB entry on the current CPU.
///
/// # Safety
/// CPL=0 only.
pub(crate) unsafe fn flush_user_tlb_local() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    if narf_arch::x86_64::pcid::invpcid_supported() && narf_arch::x86_64::pcid::pcide_enabled() {
        // SAFETY: INVPCID gated on support + PCIDE.
        unsafe { narf_arch::x86_64::pcid::invpcid_all_without_globals() };
    } else {
        // Masked, or the caller could move in between and load the CR3 of the
        // CPU it left, as in Linux `native_flush_tlb_local`.
        // SAFETY: rewriting the current CR3 at CPL=0 is always legal and
        // flushes all non-global entries (PCIDE=0 ⇒ single context).
        narf_lib::sync::without_interrupts(|| unsafe {
            let c: u64;
            core::arch::asm!("mov {0}, cr3", out(reg) c, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov cr3, {0}", in(reg) c, options(nomem, nostack, preserves_flags));
        });
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Flush EVERY non-global TLB entry — locally and (when the hook is
/// installed) on every peer CPU with a single broadcast IPI, in one section
/// as [`invlpg_global_range`]. User
/// PTEs are never GLOBAL, so this covers any stale user-half entry
/// regardless of which address space / PCID it belongs to. This is
/// the Linux `flush_tlb_mm` analogue used by whole-AS batch
/// operations (fork's COW WRITE-strip `rematerialize`, exit-path
/// region teardown) after a `*_local` PTE walk.
///
/// # Safety
/// CPL=0 only. Callers relying on this for frame-reuse safety must
/// call it BEFORE freeing the frames the walk unmapped.
pub unsafe fn flush_user_tlb_all_cpus() {
    crate::leaf_lock::assert_none_held("every CPU's TLB flushed");
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: forwarded CPL=0 contract.
        unsafe { flush_user_tlb_local() };
        let h = FULL_SHOOTDOWN_HOOK.load(core::sync::atomic::Ordering::Acquire);
        if h != 0 {
            // SAFETY: stored as `TlbFullShootdownHook as usize`.
            let f: TlbFullShootdownHook = unsafe { core::mem::transmute(h) };
            f();
        }
    });
}

/// Invalidate the TLB for a single virtual address via `INVLPG`.
///
/// # Safety
/// Single-page TLB invalidation is always safe at CPL=0; the
/// `compiler_fence` pair keeps the post-invalidation load ordering
/// correct under fat LTO.
pub unsafe fn invlpg(virt: VirtAddr) {
    use core::arch::asm;
    use core::sync::atomic::{compiler_fence, Ordering};

    compiler_fence(Ordering::SeqCst);
    // SAFETY: INVLPG [mem] at CPL=0 is always legal.
    unsafe {
        asm!(
            "invlpg [{addr}]",
            addr = in(reg) virt.raw(),
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// Errors from `map_4kb` / `unmap_4kb`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MapError {
    /// The target virtual address isn't 4 KiB-aligned.
    UnalignedVirt,
    /// The target physical address isn't 4 KiB-aligned.
    UnalignedPhys,
    /// Frame allocator couldn't provide a new intermediate page table.
    FrameExhausted,
    /// The memory cgroup of the task has no room for one: its `memory.max`. Only
    /// [`map_4kb_demand`] says so. The ticket is that of the reclaim to wait for.
    TableRefused(crate::reclaim::ReclaimTicket),
    /// A higher-level entry on the walk is marked HUGE_PAGE — the caller
    /// asked to overlay a 4 KiB mapping on top of a 1 GiB or 2 MiB
    /// page. Callers must explicitly demote before remapping; Stage-2
    /// work.
    EncounteredHugePage,
    /// The target virtual address already has a 4 KiB mapping. Caller
    /// should `unmap_4kb` first if replacement is intended.
    AlreadyMapped,
    /// The address isn't in canonical 48-bit form (bits 47–63 must be
    /// uniformly 0 or all-1).
    NonCanonical,
    /// No present leaf covers the target virtual address. Raised by
    /// [`protect_4kb`], which rewrites an existing leaf rather than
    /// installing one.
    NotMapped,
}

/// Indices into each level of the 4-level page-table walk.
///
/// Bits [47:39]=PML4, [38:30]=PDPT, [29:21]=PD, [20:12]=PT.
#[derive(Copy, Clone, Debug)]
pub struct WalkIndices {
    pub pml4: usize,
    pub pdpt: usize,
    pub pd: usize,
    pub pt: usize,
}

impl WalkIndices {
    pub const fn from_virt(v: VirtAddr) -> Self {
        let raw = v.raw();
        Self {
            pml4: ((raw >> 39) & 0x1FF) as usize,
            pdpt: ((raw >> 30) & 0x1FF) as usize,
            pd: ((raw >> 21) & 0x1FF) as usize,
            pt: ((raw >> 12) & 0x1FF) as usize,
        }
    }
}

/// Check canonical-form constraint: bits 47–63 must all equal bit 47.
#[inline]
const fn is_canonical(v: VirtAddr) -> bool {
    let hi = v.raw() >> 47;
    hi == 0 || hi == 0x1FFFF
}

use crate::VirtAddr;

/// Map a 4 KiB virtual page to a 4 KiB physical frame.
///
/// Walks the PML4 starting at `pml4_phys`, allocating fresh PDPT / PD /
/// PT frames along the way if they don't exist. Sets the final PT entry
// ── Per-page-table-root mutation lock ──────────────────────────────
//
// `map_4kb` / `unmap_4kb` / `free_user_pml4_tree` read-modify-write the shared
// PML4/PDPT/PD/PT pages of an address space. Two CPUs running threads of the SAME
// process (one AddressSpace, live on multiple CPUs) would otherwise race:
//   - `ensure_next_table` on the same empty slot → both alloc an intermediate
//     table and one overwrites the other, leaking a table and orphaning every
//     PTE the loser installed under it (corrupt page-table structure), or
//   - tear a leaf PTE under a concurrent unmap.
// The `AddressSpace.regions` lock does NOT cover this — several call sites drop
// it before walking PTEs (paging is the documented "concurrent modify = UB"
// hazard above). Serialise the walk here, sharded by root phys so distinct
// address spaces run in parallel. The lock is held across the local INVLPG /
// cross-CPU shootdown too: a peer waiting on the same shard is spinning on an
// IrqSafeSpinLock and so drains the shootdown via the lock-spin hook, leaving the
// broadcast free to collect its ACKs. `ensure_next_table` is the only nested
// callee and never re-enters these functions, so the non-reentrant lock is safe.
const PT_LOCK_SHARDS: usize = 64;

/// One page-table lock shard on a cache line of its own. Unpadded, the 64
/// locks sat in a line or two, so every page fault and unmap wrote a line
/// that the faults of every other address space on every other CPU were
/// writing too: unrelated processes bounced it between cores without ever
/// contending for a lock. Linux gives each mm its own `page_table_lock` and
/// each page-table page its own split lock (`ptlock_ptr`,
/// include/linux/mm.h), so two processes never share a lock's line.
#[repr(align(64))]
struct PtLockShard(narf_lib::sync::IrqSafeSpinLock<()>);

const _: () = assert!(core::mem::size_of::<PtLockShard>() == 64);

static PT_LOCKS: [PtLockShard; PT_LOCK_SHARDS] =
    [const { PtLockShard(narf_lib::sync::IrqSafeSpinLock::new(())) }; PT_LOCK_SHARDS];
#[cfg(feature = "kernel-test")]
static RANGE_PT_WALKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Upper-level walks performed by contiguous scatter helpers. One
/// walk covers every page sharing a leaf table (up to 512 entries).
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __range_pt_walks_for_test() -> u64 {
    RANGE_PT_WALKS.load(core::sync::atomic::Ordering::Relaxed)
}

#[inline]
pub(crate) fn pt_lock_for(pml4_phys: PhysAddr) -> &'static narf_lib::sync::IrqSafeSpinLock<()> {
    crate::leaf_lock::assert_none_held("page tables changed");
    // Roots are page-aligned; index by the page number's low bits.
    &PT_LOCKS[((pml4_phys.raw() >> 12) as usize) & (PT_LOCK_SHARDS - 1)].0
}

/// Map one naturally aligned 2 MiB user page.
///
/// The leaf is installed directly in the page-directory (PS=1), so this is
/// a hardware huge-page mapping rather than 512 adjacent 4 KiB PTEs.
///
/// # Safety
/// Same root/identity-map contract as [`map_4kb`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub unsafe fn map_2mb(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    let _pt_guard = pt_lock_for(pml4_phys).lock();
    // SAFETY: this function holds the root's mutation lock and forwards the
    // public mapping contract unchanged.
    unsafe { map_2mb_locked(pml4_phys, virt, phys, flags) }
}

/// [`map_2mb`] with the per-root mutation lock already held by the caller.
///
/// This is crate-visible so a multi-leaf address-space operation can amortize
/// one lock acquisition across the whole region.
///
/// # Safety
/// The caller must uphold [`map_2mb`]'s contract and hold
/// [`pt_lock_for(pml4_phys)`] for the entire call.
#[allow(clippy::undocumented_unsafe_blocks)]
pub(crate) unsafe fn map_2mb_locked(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    const SIZE: u64 = 2 * 1024 * 1024;
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.raw() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedVirt);
    }
    if phys.raw() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedPhys);
    }
    let idx = WalkIndices::from_virt(virt);
    let mut table_flags = PtFlags::PRESENT | PtFlags::WRITABLE;
    if flags.contains(PtFlags::USER) {
        table_flags |= PtFlags::USER;
    }
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    let pdpt_phys = unsafe { ensure_next_table(&mut pml4.entries[idx.pml4], table_flags)? };
    let pdpt = unsafe { &mut *pdpt_phys.kernel_mut_ptr::<PageTable>() };
    if pdpt.entries[idx.pdpt].flags().contains(PtFlags::HUGE_PAGE) {
        return Err(MapError::EncounteredHugePage);
    }
    let pd_phys = unsafe { ensure_next_table(&mut pdpt.entries[idx.pdpt], table_flags)? };
    let pd = unsafe { &mut *pd_phys.kernel_mut_ptr::<PageTable>() };
    if pd.entries[idx.pd].is_present() {
        return Err(MapError::AlreadyMapped);
    }
    promote_intermediate_flags(&mut pml4.entries[idx.pml4], table_flags);
    promote_intermediate_flags(&mut pdpt.entries[idx.pdpt], table_flags);
    pd.entries[idx.pd] = PageTableEntry::new(phys, flags | PtFlags::PRESENT | PtFlags::HUGE_PAGE);
    unsafe { invlpg(virt) };
    Ok(())
}

/// Map one naturally aligned 1 GiB user page as a PDPT PS=1 leaf.
///
/// # Safety
/// Same root/identity-map contract as [`map_4kb`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub unsafe fn map_1gb(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    let _pt_guard = pt_lock_for(pml4_phys).lock();
    // SAFETY: this function holds the root's mutation lock and forwards the
    // public mapping contract unchanged.
    unsafe { map_1gb_locked(pml4_phys, virt, phys, flags) }
}

/// [`map_1gb`] with the per-root mutation lock already held by the caller.
///
/// # Safety
/// The caller must uphold [`map_1gb`]'s contract and hold
/// [`pt_lock_for(pml4_phys)`] for the entire call.
#[allow(clippy::undocumented_unsafe_blocks)]
pub(crate) unsafe fn map_1gb_locked(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    const SIZE: u64 = 1024 * 1024 * 1024;
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.raw() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedVirt);
    }
    if phys.raw() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedPhys);
    }
    let idx = WalkIndices::from_virt(virt);
    let mut table_flags = PtFlags::PRESENT | PtFlags::WRITABLE;
    if flags.contains(PtFlags::USER) {
        table_flags |= PtFlags::USER;
    }
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    let pdpt_phys = unsafe { ensure_next_table(&mut pml4.entries[idx.pml4], table_flags)? };
    let pdpt = unsafe { &mut *pdpt_phys.kernel_mut_ptr::<PageTable>() };
    if pdpt.entries[idx.pdpt].is_present() {
        return Err(MapError::AlreadyMapped);
    }
    promote_intermediate_flags(&mut pml4.entries[idx.pml4], table_flags);
    pdpt.entries[idx.pdpt] =
        PageTableEntry::new(phys, flags | PtFlags::PRESENT | PtFlags::HUGE_PAGE);
    unsafe { invlpg(virt) };
    Ok(())
}

/// Remove a 2 MiB PD leaf and return its physical base.
///
/// # Safety
/// Same root/identity-map contract as [`unmap_4kb`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub unsafe fn unmap_2mb(pml4_phys: PhysAddr, virt: VirtAddr) -> Result<PhysAddr, MapError> {
    const SIZE: u64 = 2 * 1024 * 1024;
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.raw() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let _pt_guard = pt_lock_for(pml4_phys).lock();
    let idx = WalkIndices::from_virt(virt);
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    let pml4e = pml4.entries[idx.pml4];
    if !pml4e.is_present() {
        return Err(MapError::AlreadyMapped);
    }
    let pdpt = unsafe { &mut *pml4e.addr().kernel_mut_ptr::<PageTable>() };
    let pdpte = pdpt.entries[idx.pdpt];
    if !pdpte.is_present() || pdpte.flags().contains(PtFlags::HUGE_PAGE) {
        return Err(MapError::AlreadyMapped);
    }
    let pd = unsafe { &mut *pdpte.addr().kernel_mut_ptr::<PageTable>() };
    let leaf = pd.entries[idx.pd];
    if !leaf.is_present() || !leaf.flags().contains(PtFlags::HUGE_PAGE) {
        return Err(MapError::AlreadyMapped);
    }
    pd.entries[idx.pd] = PageTableEntry::EMPTY;
    unsafe { invlpg_global(virt) };
    Ok(leaf.large_addr())
}

/// Remove a 1 GiB PDPT leaf and return its physical base.
///
/// # Safety
/// Same root/identity-map contract as [`unmap_4kb`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub unsafe fn unmap_1gb(pml4_phys: PhysAddr, virt: VirtAddr) -> Result<PhysAddr, MapError> {
    const SIZE: u64 = 1024 * 1024 * 1024;
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.raw() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let _pt_guard = pt_lock_for(pml4_phys).lock();
    let idx = WalkIndices::from_virt(virt);
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    let pml4e = pml4.entries[idx.pml4];
    if !pml4e.is_present() {
        return Err(MapError::AlreadyMapped);
    }
    let pdpt = unsafe { &mut *pml4e.addr().kernel_mut_ptr::<PageTable>() };
    let leaf = pdpt.entries[idx.pdpt];
    if !leaf.is_present() || !leaf.flags().contains(PtFlags::HUGE_PAGE) {
        return Err(MapError::AlreadyMapped);
    }
    pdpt.entries[idx.pdpt] = PageTableEntry::EMPTY;
    unsafe { invlpg_global(virt) };
    Ok(leaf.large_addr())
}

/// to point at `phys` with `flags | PRESENT`. `INVLPG`s the target
/// address so subsequent accesses see the new mapping immediately.
///
/// # Safety
/// - The current address space must identity-map the physical addresses
///   of every page-table level touched. Stage 1's low-4-GiB identity
///   mapping covers this because page tables are in low RAM.
/// - `pml4_phys` must point at a valid PML4 owned by the caller. Concurrent
///   mutation of the SAME root from another CPU is serialised internally via
///   `pt_lock_for` (see above).
pub unsafe fn map_4kb(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    if phys.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedPhys);
    }

    // Serialise the page-table walk against concurrent map/unmap on the same
    // root (held across the whole RMW + INVLPG). See `pt_lock_for`.
    let _pt_guard = pt_lock_for(pml4_phys).lock();

    // SAFETY: validation and lock acquisition are immediately above.
    unsafe { map_4kb_locked(pml4_phys, virt, phys, flags, Leaf::Remapped) }
}

/// Install a leaf while resolving a user-mode not-present page fault.
///
/// Unlike the general mapper, this does not execute `INVLPG` after the
/// not-present-to-present write. There can be no stale present translation:
/// every path that removed an older leaf invalidated it before frame reuse.
/// If hardware retained a negative page-walk result, the retried user access
/// faults once more and `AddressSpace::demand_alloc_page`'s backed-page repair
/// branch observes the present leaf, invalidates this address, and retries.
/// This matches Linux's x86 anonymous-fault rule that a previously non-present
/// leaf needs no invalidation.
///
/// # Safety
/// In addition to [`map_4kb`]'s contract, the caller must be resolving a
/// user-mode not-present fault through that repair-capable demand path.
pub(crate) unsafe fn map_4kb_demand(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    if phys.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedPhys);
    }
    let _pt_guard = pt_lock_for(pml4_phys).lock();
    // SAFETY: validation and the root mutation guard are immediately above;
    // the caller supplies the additional demand-fault/repair contract.
    unsafe { map_4kb_locked(pml4_phys, virt, phys, flags, Leaf::Faulted) }
}

/// What a leaf is installed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leaf {
    /// Any mapping: this CPU may have a translation of the address.
    Remapped,
    /// As above, but the caller invalidates the whole range.
    InRange,
    /// A page fault, which is tried again if there is no room for a page table.
    Faulted,
}

/// Install one validated leaf with the per-root page-table lock held.
unsafe fn map_4kb_locked(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
    leaf: Leaf,
) -> Result<(), MapError> {
    let refusable = leaf == Leaf::Faulted;
    let idx = WalkIndices::from_virt(virt);
    // Intermediate tables need `USER` whenever the leaf does — the
    // CPU AND's the USER bits across every level of the walk, so a
    // `USER` leaf under a supervisor-only PML4 entry is unreachable
    // from CPL=3. Kernel pages are still protected by their own
    // leaf-PTE USER=0.
    let mut base_flags = PtFlags::PRESENT | PtFlags::WRITABLE;
    if flags.contains(PtFlags::USER) {
        base_flags |= PtFlags::USER;
    }

    // SAFETY: caller guarantees pml4_phys is identity-reachable.
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    // SAFETY: the operation upholds its documented invariant (see surrounding context).
    let pdpt_phys = unsafe { next_table(&mut pml4.entries[idx.pml4], base_flags, refusable)? };

    // SAFETY: pdpt_phys came either from an existing mapping we
    // validated, or from a freshly-allocated frame (identity-mapped).
    // SAFETY: Valid memory or trusted environment
    let pdpt = unsafe { &mut *pdpt_phys.kernel_mut_ptr::<PageTable>() };
    if pdpt.entries[idx.pdpt].flags().contains(PtFlags::HUGE_PAGE) {
        return Err(MapError::EncounteredHugePage);
    }
    // SAFETY: the operation upholds its documented invariant (see surrounding context).
    let pd_phys = unsafe { next_table(&mut pdpt.entries[idx.pdpt], base_flags, refusable)? };

    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pd = unsafe { &mut *pd_phys.kernel_mut_ptr::<PageTable>() };
    if pd.entries[idx.pd].flags().contains(PtFlags::HUGE_PAGE) {
        return Err(MapError::EncounteredHugePage);
    }
    // SAFETY: the operation upholds its documented invariant (see surrounding context).
    let pt_phys = unsafe { next_table(&mut pd.entries[idx.pd], base_flags, refusable)? };

    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pt = unsafe { &mut *pt_phys.kernel_mut_ptr::<PageTable>() };
    if pt.entries[idx.pt].is_present() {
        return Err(MapError::AlreadyMapped);
    }
    promote_intermediate_flags(&mut pml4.entries[idx.pml4], base_flags);
    promote_intermediate_flags(&mut pdpt.entries[idx.pdpt], base_flags);
    promote_intermediate_flags(&mut pd.entries[idx.pd], base_flags);
    pt.entries[idx.pt] = PageTableEntry::new(phys, flags | PtFlags::PRESENT);

    // Diagnostic readback: if the leaf entry we just wrote doesn't
    // decode back to `phys`, the buddy allocator is handing out
    // the SAME frame for both `phys` and an intermediate page-table
    // page in the walk above (so the write to pt.entries[idx.pt]
    // is actually writing into `phys` from the allocator's POV).
    // Trip a debug_assert so the failure is loud rather than
    // surfacing later as "translate returned wrong phys".
    debug_assert_eq!(
        pt.entries[idx.pt].addr().raw(),
        phys.raw(),
        "map_4kb leaf-write self-check failed — buddy duplicate alloc?",
    );

    // Local INVLPG is sufficient for a fresh mapping — peer CPUs have
    // no entry to invalidate. Remap/unmap call sites broadcast via
    // `invlpg_global`.
    if leaf == Leaf::Remapped {
        // SAFETY: INVLPG is always safe.
        unsafe {
            invlpg(virt);
        }
    }

    Ok(())
}

/// Map a contiguous virtual run from scatter-list backing while acquiring the
/// per-root mutation lock once. Adjacent leaves share one upper-level walk and
/// one bounded local invalidation phase. Zero physical entries are lazy holes
/// and are skipped. `flags_for` derives each leaf's permissions from backing.
///
/// On failure, leaves installed earlier in the run remain present; callers
/// that need transactionality must tear the destination range down before
/// returning the error.
///
/// # Safety
/// Same identity-map and live-root contract as [`map_4kb`] for the complete
/// virtual run and every non-zero physical entry.
pub unsafe fn map_4kb_scatter_range(
    pml4_phys: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    mut flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
) -> Result<(), MapError> {
    if !is_canonical(base) || base.raw() & 0xFFF != 0 {
        return Err(if is_canonical(base) {
            MapError::UnalignedVirt
        } else {
            MapError::NonCanonical
        });
    }
    let span = (backing.len() as u64)
        .checked_mul(4096)
        .ok_or(MapError::NonCanonical)?;
    let end = base.raw().checked_add(span).ok_or(MapError::NonCanonical)?;
    if !backing.is_empty() {
        let last = VirtAddr::new(end - 1);
        if !is_canonical(last) || ((base.raw() ^ last.raw()) & (1 << 47)) != 0 {
            return Err(MapError::NonCanonical);
        }
    }
    if backing
        .iter()
        .any(|phys| phys.raw() != 0 && phys.raw() & 0xFFF != 0)
    {
        return Err(MapError::UnalignedPhys);
    }

    let _pt_guard = pt_lock_for(pml4_phys).lock();
    // SAFETY: root is identity-reachable and protected by the mutation guard.
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    let mut cached_key = usize::MAX;
    let mut cached_pt: *mut PageTable = core::ptr::null_mut();
    let mut cached_pml4e: *mut PageTableEntry = core::ptr::null_mut();
    let mut cached_pdpte: *mut PageTableEntry = core::ptr::null_mut();
    let mut cached_pde: *mut PageTableEntry = core::ptr::null_mut();
    let mut changed = false;
    let mut has_global = false;
    let mut result = Ok(());
    for (index, phys) in backing.iter().copied().enumerate() {
        if phys.raw() == 0 {
            continue;
        }
        changed = true;
        let flags = flags_for(index, phys);
        has_global |= flags.contains(PtFlags::GLOBAL);
        let mut table_flags = PtFlags::PRESENT | PtFlags::WRITABLE;
        if flags.contains(PtFlags::USER) {
            table_flags |= PtFlags::USER;
        }
        let virt = VirtAddr::new(base.raw() + index as u64 * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.pml4 << 18) | (idx.pdpt << 9) | idx.pd;
        if key != cached_key {
            cached_key = key;
            #[cfg(feature = "kernel-test")]
            RANGE_PT_WALKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);

            // SAFETY: every level is identity-reachable and the root lock is held.
            let pml4e = &mut pml4.entries[idx.pml4];
            // SAFETY: pml4e is a live root slot protected by the root lock.
            let pdpt_phys = match unsafe { ensure_next_table(pml4e, table_flags) } {
                Ok(phys) => phys,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            };
            // SAFETY: ensure_next_table returned a verified table descriptor.
            let pdpt = unsafe { &mut *pdpt_phys.kernel_mut_ptr::<PageTable>() };
            // SAFETY: the PDPT slot is live and root-locked for this mutation.
            let pdpte = &mut pdpt.entries[idx.pdpt];
            // SAFETY: pdpte is a live slot protected by the root lock.
            let pd_phys = match unsafe { ensure_next_table(pdpte, table_flags) } {
                Ok(phys) => phys,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            };
            // SAFETY: ensure_next_table returned a verified table descriptor.
            let pd = unsafe { &mut *pd_phys.kernel_mut_ptr::<PageTable>() };
            // SAFETY: the PD slot is live and root-locked for this mutation.
            let pde = &mut pd.entries[idx.pd];
            // SAFETY: pde is a live slot protected by the root lock.
            let pt_phys = match unsafe { ensure_next_table(pde, table_flags) } {
                Ok(phys) => phys,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            };
            cached_pml4e = pml4e;
            cached_pdpte = pdpte;
            cached_pde = pde;
            cached_pt = pt_phys.kernel_mut_ptr::<PageTable>();
        }

        // SAFETY: cached_pt belongs to this complete upper-index tuple and is
        // stable while the root mutation guard is held.
        let pt = unsafe { &mut *cached_pt };
        if pt.entries[idx.pt].is_present() {
            result = Err(MapError::AlreadyMapped);
            break;
        }
        // Re-evaluate every leaf's permissions independently. Only the table
        // identity is cached; no permission decision is memoized.
        // SAFETY: all three pointers were captured from the verified walk for
        // cached_key and remain stable under the root mutation guard.
        unsafe {
            promote_intermediate_flags(&mut *cached_pml4e, table_flags);
            promote_intermediate_flags(&mut *cached_pdpte, table_flags);
            promote_intermediate_flags(&mut *cached_pde, table_flags);
        }
        pt.entries[idx.pt] = PageTableEntry::new(phys, flags | PtFlags::PRESENT);
        debug_assert_eq!(pt.entries[idx.pt].addr(), phys);
    }
    if changed {
        let pages = backing.len() as u64;
        if pages <= TLB_SINGLE_PAGE_FLUSH_CEILING {
            for page in 0..pages {
                // SAFETY: the complete span was validated above.
                unsafe { invlpg(VirtAddr::new(base.raw() + page * 4096)) };
            }
        } else if has_global {
            // SAFETY: CPL=0 per the function contract.
            unsafe { flush_all_local() };
        } else {
            // SAFETY: no installed leaf in this transaction is global.
            unsafe { flush_user_tlb_local() };
        }
    }
    result
}

/// What a leaf that is rewritten for the frame it already maps carries over.
/// An access bit the hardware sets between this look and the store is lost,
/// which makes a page look idle or clean in `/proc/<pid>/smaps` once.
#[inline]
fn kept_by_rewrite(old: PageTableEntry, phys: PhysAddr) -> PtFlags {
    if !old.is_present() || old.addr() != phys {
        return PtFlags::EMPTY;
    }
    let keep = PtFlags::ACCESSED | PtFlags::DIRTY | PtFlags::SOFT_CLEAN;
    PtFlags::from_bits(old.flags().bits() & keep.bits())
}

/// Rewrite a scatter-backed run under one root-lock transaction and one local
/// invalidation phase. Zero physical entries stay lazy and unmapped.
///
/// Existing leaves are replaced in place while the root mutation lock is held.
/// A leaf that keeps its frame keeps what `pte_modify` keeps on Linux: the
/// accessed and dirty bits and the soft-dirty state, and with
/// [`PtFlags::SOFT_CLEAN`] it stays read-only (`can_change_pte_writable`).
/// The helper performs per-page INVLPG for runs up to 512 pages and one local
/// non-global flush for larger runs. A caller whose address space can be active
/// on peer CPUs must follow with a `tlb_shootdown` request, which covers this
/// CPU again, since the caller may have moved.
///
/// `installed` gets the index of every page that had no leaf and has one now,
/// under the root lock: the caller records the reverse-map owner once this
/// returned. It is not called for a leaf that was replaced.
///
/// Without memory for a page table its pages stay unmapped and the error is
/// returned at the end. Every leaf that was present is rewritten all the same,
/// so none keeps an access that the caller takes away, and every changed page
/// in the span is locally invalidated before return.
///
/// # Safety
/// Same live-root, identity-map, and backing-lifetime contract as
/// [`map_4kb_scatter_range`].
pub unsafe fn rewrite_4kb_scatter_range(
    pml4_phys: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    mut flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
    mut installed: impl FnMut(usize),
) -> Result<(), MapError> {
    if !is_canonical(base) || base.raw() & 0xFFF != 0 {
        return Err(if is_canonical(base) {
            MapError::UnalignedVirt
        } else {
            MapError::NonCanonical
        });
    }
    let pages = backing.len() as u64;
    let span = pages.checked_mul(4096).ok_or(MapError::NonCanonical)?;
    let end = base.raw().checked_add(span).ok_or(MapError::NonCanonical)?;
    if pages != 0 {
        let last = VirtAddr::new(end - 1);
        if !is_canonical(last) || ((base.raw() ^ last.raw()) & (1 << 47)) != 0 {
            return Err(MapError::NonCanonical);
        }
    }
    if backing
        .iter()
        .any(|phys| phys.raw() != 0 && phys.raw() & 0xFFF != 0)
    {
        return Err(MapError::UnalignedPhys);
    }

    let _pt_guard = pt_lock_for(pml4_phys).lock();
    let mut changed = false;
    let mut result = Ok(());
    // Cache the leaf table for each contiguous 2 MiB run. Permission rewrites
    // normally touch already-materialized leaves, so this makes the common
    // path one upper walk plus one descriptor store per 512 pages.
    // SAFETY: root is identity-reachable and protected by the mutation guard.
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    let mut cached_key = usize::MAX;
    let mut cached_pt: *mut PageTable = core::ptr::null_mut();
    let mut cached_pml4e: *mut PageTableEntry = core::ptr::null_mut();
    let mut cached_pdpte: *mut PageTableEntry = core::ptr::null_mut();
    let mut cached_pde: *mut PageTableEntry = core::ptr::null_mut();
    for (index, phys) in backing.iter().copied().enumerate() {
        if phys.raw() == 0 {
            continue;
        }
        changed = true;
        let virt = VirtAddr::new(base.raw() + index as u64 * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.pml4 << 18) | (idx.pdpt << 9) | idx.pd;
        if key != cached_key {
            cached_key = key;
            cached_pt = core::ptr::null_mut();
            #[cfg(feature = "kernel-test")]
            RANGE_PT_WALKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);

            let pml4e = &mut pml4.entries[idx.pml4];
            if pml4e.is_present() {
                // SAFETY: verified present table descriptor under root lock.
                let pdpt = unsafe { &mut *pml4e.addr().kernel_mut_ptr::<PageTable>() };
                let pdpte = &mut pdpt.entries[idx.pdpt];
                if pdpte.flags().contains(PtFlags::HUGE_PAGE) {
                    result = Err(MapError::EncounteredHugePage);
                    break;
                }
                if pdpte.is_present() {
                    // SAFETY: verified PDPT table descriptor under root lock.
                    let pd = unsafe { &mut *pdpte.addr().kernel_mut_ptr::<PageTable>() };
                    let pde = &mut pd.entries[idx.pd];
                    if pde.flags().contains(PtFlags::HUGE_PAGE) {
                        result = Err(MapError::EncounteredHugePage);
                        break;
                    }
                    if pde.is_present() {
                        cached_pml4e = pml4e;
                        cached_pdpte = pdpte;
                        cached_pde = pde;
                        cached_pt = pde.addr().kernel_mut_ptr::<PageTable>();
                    }
                }
            }
        }
        if cached_pt.is_null() && result.is_err() {
            // No memory for a table a moment ago: the page has no leaf to
            // rewrite, and a fault maps it.
            continue;
        }
        let flags = flags_for(index, phys);
        if cached_pt.is_null() {
            // SAFETY: missing upper levels are created under the same guard.
            match unsafe { map_4kb_locked(pml4_phys, virt, phys, flags, Leaf::InRange) } {
                Ok(()) => {
                    installed(index);
                    // The next page must rediscover the table just created.
                    cached_key = usize::MAX;
                }
                Err(error) => result = Err(error),
            }
        } else {
            let mut table_flags = PtFlags::PRESENT | PtFlags::WRITABLE;
            if flags.contains(PtFlags::USER) {
                table_flags |= PtFlags::USER;
            }
            // Permission requirements are derived per leaf; only verified
            // descriptor addresses are cached under the root lock.
            // SAFETY: pointers came from this cached key's verified walk and
            // remain live while the root mutation guard is held.
            unsafe {
                promote_intermediate_flags(&mut *cached_pml4e, table_flags);
                promote_intermediate_flags(&mut *cached_pdpte, table_flags);
                promote_intermediate_flags(&mut *cached_pde, table_flags);
            }
            // SAFETY: cached_pt came from the verified PDE for this key and
            // remains stable under the root mutation guard.
            let pt = unsafe { &mut *cached_pt };
            let leaf = &mut pt.entries[idx.pt];
            if !leaf.is_present() {
                installed(index);
            }
            let kept = kept_by_rewrite(*leaf, phys);
            let mut flags = flags | PtFlags::PRESENT | kept;
            if kept.contains(PtFlags::SOFT_CLEAN) {
                flags = flags.without(PtFlags::WRITABLE);
            }
            *leaf = PageTableEntry::new(phys, flags);
            debug_assert_eq!(leaf.addr(), phys);
        }
    }
    if changed {
        if pages <= TLB_SINGLE_PAGE_FLUSH_CEILING {
            for page in 0..pages {
                let virt = VirtAddr::new(base.raw() + page * 4096);
                // SAFETY: the range is canonical and page-aligned.
                unsafe { invlpg(virt) };
            }
        } else {
            // SAFETY: user leaves are non-global; this retires every changed
            // local translation in one operation.
            unsafe { flush_user_tlb_local() };
        }
    }
    result
}

/// Clear WRITE on the present 4 KiB leaves in a contiguous user range.
///
/// Missing upper levels and leaves remain absent: unlike
/// [`rewrite_4kb_scatter_range`], this helper never allocates a page table or
/// materializes lazy backing. The walk caches each 2 MiB leaf table and
/// invalidates locally once after all descriptor stores. Address-space code
/// broadcasts separately when the root can be active on peer CPUs.
///
/// Returns the number of leaves whose writable bit changed. A huge mapping in
/// the requested span is a structural error; ordinary fork backing must be
/// represented by 4 KiB leaves.
///
/// # Safety
/// `pml4_phys` must be a live, identity-reachable root for the whole call.
pub unsafe fn write_protect_4kb_range_existing(
    pml4_phys: PhysAddr,
    base: VirtAddr,
    pages: u64,
) -> Result<u64, MapError> {
    if !is_canonical(base) || base.raw() & 0xFFF != 0 {
        return Err(if is_canonical(base) {
            MapError::UnalignedVirt
        } else {
            MapError::NonCanonical
        });
    }
    let span = pages.checked_mul(4096).ok_or(MapError::NonCanonical)?;
    let end = base.raw().checked_add(span).ok_or(MapError::NonCanonical)?;
    if pages != 0 {
        let last = VirtAddr::new(end - 1);
        if !is_canonical(last) || ((base.raw() ^ last.raw()) & (1 << 47)) != 0 {
            return Err(MapError::NonCanonical);
        }
    }

    let _pt_guard = pt_lock_for(pml4_phys).lock();
    // SAFETY: the root is identity-reachable and mutation-locked.
    let pml4 = unsafe { &*pml4_phys.kernel_mut_ptr::<PageTable>() };
    let mut cached_key = usize::MAX;
    let mut cached_pt: *mut PageTable = core::ptr::null_mut();
    let mut changed = 0u64;
    let mut result = Ok(());

    for page in 0..pages {
        let virt = VirtAddr::new(base.raw() + page * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.pml4 << 18) | (idx.pdpt << 9) | idx.pd;
        if key != cached_key {
            cached_key = key;
            cached_pt = core::ptr::null_mut();
            let pml4e = pml4.entries[idx.pml4];
            if !pml4e.is_present() {
                continue;
            }
            // SAFETY: verified present table descriptor under the root lock.
            let pdpt = unsafe { &*pml4e.addr().kernel_ptr::<PageTable>() };
            let pdpte = pdpt.entries[idx.pdpt];
            if !pdpte.is_present() {
                continue;
            }
            if pdpte.flags().contains(PtFlags::HUGE_PAGE) {
                result = Err(MapError::EncounteredHugePage);
                break;
            }
            // SAFETY: verified present, non-huge descriptor.
            let pd = unsafe { &*pdpte.addr().kernel_ptr::<PageTable>() };
            let pde = pd.entries[idx.pd];
            if !pde.is_present() {
                continue;
            }
            if pde.flags().contains(PtFlags::HUGE_PAGE) {
                result = Err(MapError::EncounteredHugePage);
                break;
            }
            cached_pt = pde.addr().kernel_mut_ptr::<PageTable>();
        }
        if cached_pt.is_null() {
            continue;
        }
        // SAFETY: cached_pt came from this key's verified PDE and the root
        // mutation lock prevents its replacement.
        let pt = unsafe { &mut *cached_pt };
        let leaf = pt.entries[idx.pt];
        if leaf.is_present() && leaf.flags().contains(PtFlags::WRITABLE) {
            pt.entries[idx.pt] = PageTableEntry::from_raw(leaf.raw() & !PtFlags::WRITABLE.bits());
            changed += 1;
        }
    }

    if changed != 0 {
        if pages <= TLB_SINGLE_PAGE_FLUSH_CEILING {
            for page in 0..pages {
                // SAFETY: the validated range is canonical and page-aligned.
                unsafe { invlpg(VirtAddr::new(base.raw() + page * 4096)) };
            }
        } else {
            // SAFETY: user leaves are non-global.
            unsafe { flush_user_tlb_local() };
        }
    }
    result.map(|()| changed)
}

/// Tear down a 4 KiB mapping. Intermediate tables are left intact —
/// Wave 2+'s refcounted-table work adds the "delete if empty" sweep.
///
/// # Safety
/// Same identity-mapping precondition as `map_4kb`.
pub unsafe fn unmap_4kb(pml4_phys: PhysAddr, virt: VirtAddr) -> Result<PhysAddr, MapError> {
    // SAFETY: forwarded caller contract.
    unsafe { unmap_4kb_impl(pml4_phys, virt, true) }
}

/// Rewrite the permission flags of an existing 4 KiB leaf, preserving its
/// physical backing.
///
/// `map_4kb` refuses to overwrite a present leaf and `unmap_4kb` + `map_4kb`
/// would open a window in which the page is absent — wrong for kernel text
/// that a peer CPU may be fetching from. This is the missing third operation:
/// permissions change, translation does not.
///
/// The invalidation is **global** (broadcast), not the local `invlpg` a fresh
/// mapping gets away with: peer CPUs may hold a cached translation carrying
/// the OLD permissions, and every caller here is *restricting* them (RW+NX →
/// RX for module text, → RO for rodata). A local-only flush would leave peers
/// able to write memory this call just made read-only.
///
/// Linux ref: `arch/x86/mm/pat/set_memory.c::change_page_attr_set_clr`, which
/// likewise rewrites leaves in place and follows with a cross-CPU flush.
///
/// # Safety
/// Same identity-mapping and live-root contract as [`map_4kb`]. The caller is
/// responsible for ensuring no CPU depends on the old permissions after this
/// returns.
pub unsafe fn protect_4kb(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }

    // Same per-root lock `map_4kb`/`unmap_4kb` take: the walk plus the leaf
    // rewrite must not interleave with a concurrent map/unmap of the same
    // root.
    let _pt_guard = pt_lock_for(pml4_phys).lock();

    let idx = WalkIndices::from_virt(virt);
    // SAFETY: caller guarantees `pml4_phys` is a live, identity-reachable root.
    let pml4 = unsafe { &*pml4_phys.kernel_mut_ptr::<PageTable>() };
    let pml4e = pml4.entries[idx.pml4];
    if !pml4e.is_present() {
        return Err(MapError::NotMapped);
    }

    // SAFETY: `pml4e` is present, so its address names a live PDPT that lives
    // in identity-mapped low RAM like every other page table.
    let pdpt = unsafe { &*pml4e.addr().kernel_mut_ptr::<PageTable>() };
    let pdpte = pdpt.entries[idx.pdpt];
    if !pdpte.is_present() {
        return Err(MapError::NotMapped);
    }
    if pdpte.flags().contains(PtFlags::HUGE_PAGE) {
        return Err(MapError::EncounteredHugePage);
    }

    // SAFETY: as above — present, non-huge entry naming a live PD.
    let pd = unsafe { &*pdpte.addr().kernel_mut_ptr::<PageTable>() };
    let pde = pd.entries[idx.pd];
    if !pde.is_present() {
        return Err(MapError::NotMapped);
    }
    if pde.flags().contains(PtFlags::HUGE_PAGE) {
        return Err(MapError::EncounteredHugePage);
    }

    // SAFETY: as above — present, non-huge entry naming a live PT.
    let pt = unsafe { &mut *pde.addr().kernel_mut_ptr::<PageTable>() };
    let leaf = pt.entries[idx.pt];
    if !leaf.is_present() {
        return Err(MapError::NotMapped);
    }
    pt.entries[idx.pt] = PageTableEntry::new(leaf.addr(), flags | PtFlags::PRESENT);

    // SAFETY: INVLPG and its broadcast wrapper are always legal at CPL=0.
    unsafe { invlpg_global(virt) };
    Ok(())
}

/// If the level-1 page table (PT) covering `virt` in `root` holds no leaves,
/// present or parked, free it and clear its PD entry. The frame-backed vmalloc free path
/// calls this to FULLY reclaim page tables rather than retaining them; PD/PDPT
/// levels are intentionally kept (the PDPT is the shared, boot-reserved kernel
/// vmalloc slot every address space copies by value). Returns true if a PT was
/// freed. A no-op (returns false) on huge leaves or an already-empty subtree.
///
/// # Safety
/// `root` must be the live kernel root. The caller MUST have already unmapped
/// every present leaf in this PT through a kernel-range invalidation
/// (`unmap_4kb`, `invlpg_global*`, `unmap_kernel_pages`): each runs INVLPG
/// plus, with CR4.PCIDE set, an all-PCID flush on every online CPU. INVLPG
/// alone drops only the current PCID's paging-structure caches (Intel SDM
/// Vol. 3A §4.10.4.1); the all-PCID flush drops the rest, so no CPU can walk
/// the freed PT frame after it is reused.
pub unsafe fn free_empty_pt(root: PhysAddr, virt: VirtAddr) -> bool {
    // Detach under the lock, invalidate, then free: a CPU may have re-cached
    // the PD/PDPT entry naming the table between the caller's leaf flush and
    // the detach (a speculative walk of the now-empty range), and that cached
    // entry must be gone before the frame can be reused (Linux frees page
    // tables only after the `mmu_gather` flush).
    let mut detached = [0u64; 2];
    // SAFETY: forwarded caller contract.
    let freed = unsafe { detach_empty_kernel_pt(root, virt, &mut detached) };
    if !freed {
        return false;
    }
    // SAFETY: CPL=0; one page of the granule is enough on every CPU, this one
    // included: INVLPG plus the all-PCID flush drops all paging-structure
    // caches.
    unsafe { invlpg_global_range(VirtAddr::new(virt.raw() & !0x1F_FFFF), 1) };
    for frame in detached {
        if frame != 0 {
            crate::frame::free_frame(crate::frame::PhysFrame::new(PhysAddr::new(frame)));
        }
    }
    true
}

/// [`free_empty_pt`]'s locked half: clear the PD entry of an empty PT (and the
/// PDPT entry of a PD that emptied with it), unregister both, and return their
/// frames in `out` for the caller to free after its invalidation.
///
/// # Safety
/// As [`free_empty_pt`].
unsafe fn detach_empty_kernel_pt(root: PhysAddr, virt: VirtAddr, out: &mut [u64; 2]) -> bool {
    let _guard = pt_lock_for(root).lock();
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: root is identity-reachable and the mutation lock is held.
    let pml4 = unsafe { &mut *root.kernel_mut_ptr::<PageTable>() };
    let pml4e = pml4.entries[idx.pml4];
    if !pml4e.is_present() {
        return false;
    }
    // SAFETY: a present PML4 entry names an identity-reachable PDPT. The PDPT
    // itself is the shared, boot-reserved kernel vmalloc slot and is never
    // freed here, so this borrow is const.
    let pdpt = unsafe { &mut *pml4e.addr().kernel_mut_ptr::<PageTable>() };
    let pdpte = pdpt.entries[idx.pdpt];
    if !pdpte.is_present() || pdpte.flags().contains(PtFlags::HUGE_PAGE) {
        return false;
    }
    // SAFETY: a present, non-huge PDPT entry names an identity-reachable PD.
    let pd = unsafe { &mut *pdpte.addr().kernel_mut_ptr::<PageTable>() };
    let pde = pd.entries[idx.pd];
    if !pde.is_present() || pde.flags().contains(PtFlags::HUGE_PAGE) {
        return false;
    }
    let pt_phys = pde.addr();
    // SAFETY: a present, non-huge PD entry names an identity-reachable PT.
    let pt = unsafe { &*pt_phys.kernel_ptr::<PageTable>() };
    // An entry that is not present and not zero holds a frame that
    // `unmap_kernel_pages` has yet to release (Linux `pte_none`).
    if pt.entries.iter().any(|e| e.raw() != 0) {
        return false;
    }
    // Detach the now-empty PT; the caller frees it after its invalidation.
    pd.entries[idx.pd] = PageTableEntry::EMPTY;
    crate::frame::__pagetable_unregister(pt_phys.raw());
    out[0] = pt_phys.raw();
    // Cascade: if that emptied the PD too, detach it and clear its PDPT entry.
    // Stop at the PDPT — it is the reserved slot's shared child every address
    // space copies, so it must persist.
    if !pd.entries.iter().any(|e| e.is_present()) {
        let pd_phys = pdpte.addr();
        pdpt.entries[idx.pdpt] = PageTableEntry::EMPTY;
        crate::frame::__pagetable_unregister(pd_phys.raw());
        out[1] = pd_phys.raw();
    }
    true
}

/// Detach (but do NOT free) the level-1 PT covering `virt` when it holds
/// neither a present leaf nor a swap entry: clear its PD entry, unregister
/// it, and push its frame —
/// plus the PD's, when the detach empties the PD too — onto `out`. Returns
/// true when a PT was detached.
///
/// The USER munmap paths need this mmu_gather split of [`free_empty_pt`]: a
/// peer CPU running the same address space may have re-cached the PD entry in
/// its paging-structure caches between the caller's leaf flush and this
/// detach (user code can touch the unmapped range at any time and fault). A
/// detached frame may therefore only return to the allocator after one more
/// cross-CPU invalidation of the covered range; freeing immediately would let
/// that CPU's next hardware walk descend into a reused frame and write A/D
/// bits into it. `free_empty_pt` keeps the immediate-free contract for kernel
/// vmalloc, whose VAs are never touched after unmap.
///
/// Until then the detached table is inert. It was empty under the mutation
/// lock and is no longer reachable from the root, so no walk from the root
/// and no kernel writer can put an entry in it; a stale cached walk that
/// still reaches it finds only not-present entries and faults. That is what
/// lets a munmap park the frame in the deferred-flush quarantine instead of
/// invalidating at once.
///
/// Only AS-private, registry-known tables are detached; a kernel-shared table
/// is never registered and is skipped (same guard as AS teardown).
///
/// # Safety
/// Same walk contract as [`free_empty_pt`]: `root` must be identity-reachable
/// and the caller must already have cleared the leaves it means to retire.
/// The caller owes a cross-CPU invalidation covering the 2 MiB granule before
/// any frame pushed onto `out` is freed.
pub(crate) unsafe fn detach_empty_pt(
    root: PhysAddr,
    virt: VirtAddr,
    out: &mut alloc::vec::Vec<crate::frame::PhysFrame>,
) -> bool {
    let _guard = pt_lock_for(root).lock();
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: root is identity-reachable and the mutation lock is held.
    let pml4 = unsafe { &mut *root.kernel_mut_ptr::<PageTable>() };
    let pml4e = pml4.entries[idx.pml4];
    if !pml4e.is_present() {
        return false;
    }
    // SAFETY: a present PML4 entry names an identity-reachable PDPT.
    let pdpt = unsafe { &mut *pml4e.addr().kernel_mut_ptr::<PageTable>() };
    let pdpte = pdpt.entries[idx.pdpt];
    if !pdpte.is_present() || pdpte.flags().contains(PtFlags::HUGE_PAGE) {
        return false;
    }
    // SAFETY: a present, non-huge PDPT entry names an identity-reachable PD.
    let pd = unsafe { &mut *pdpte.addr().kernel_mut_ptr::<PageTable>() };
    let pde = pd.entries[idx.pd];
    if !pde.is_present() || pde.flags().contains(PtFlags::HUGE_PAGE) {
        return false;
    }
    let pt_phys = pde.addr();
    if !crate::frame::__pagetable_is_registered(pt_phys.raw()) {
        return false;
    }
    // SAFETY: a present, non-huge PD entry names an identity-reachable PT.
    let pt = unsafe { &*pt_phys.kernel_ptr::<PageTable>() };
    // A non-present leaf that is not zero is a swap entry, and holds the only
    // reference to its page's contents: this table is in use (Linux
    // `pte_none`, not `!pte_present`, is what lets a table go).
    if pt.entries.iter().any(|e| e.raw() != 0) {
        return false;
    }
    pd.entries[idx.pd] = PageTableEntry::EMPTY;
    crate::frame::__pagetable_unregister(pt_phys.raw());
    out.push(crate::frame::PhysFrame::new(pt_phys));
    // Cascade: if that emptied the PD too, detach it from the PDPT as well.
    // Stop at the PDPT (one per 512 GiB of VA — retaining it is negligible
    // and AS teardown reclaims it).
    if !pd.entries.iter().any(|e| e.is_present()) {
        let pd_phys = pdpte.addr();
        if crate::frame::__pagetable_is_registered(pd_phys.raw()) {
            pdpt.entries[idx.pdpt] = PageTableEntry::EMPTY;
            crate::frame::__pagetable_unregister(pd_phys.raw());
            out.push(crate::frame::PhysFrame::new(pd_phys));
        }
    }
    true
}

/// [`unmap_4kb`] WITHOUT the cross-CPU shootdown broadcast — the leaf PTE is
/// cleared and INVLPG'd **locally only**. For batched whole-AS operations
/// (fork's parent `rematerialize`, exit-path region teardown) that issue ONE
/// cross-CPU flush after the whole walk — the Linux `flush_tlb_mm` /
/// `mmu_gather` shape — instead of a per-page IPI-broadcast + ack-wait round
/// trip. A ~thousand-page address space paid ~1000 broadcast round-trips per
/// fork through the plain `unmap_4kb`, which is what made `stress-ng --sigrt`
/// forks take ~0.5 s each (and unboundedly worse when one AP acked slowly).
///
/// # Safety
/// Same contract as [`unmap_4kb`], PLUS: the caller MUST broadcast a
/// cross-CPU invalidation covering `virt` (range shootdown or a full
/// non-global flush) before any freed frame can be reused — peer CPUs may
/// hold a stale TLB entry until then.
pub unsafe fn unmap_4kb_local(pml4_phys: PhysAddr, virt: VirtAddr) -> Result<PhysAddr, MapError> {
    // SAFETY: forwarded caller contract.
    unsafe { unmap_4kb_impl(pml4_phys, virt, false) }
}

/// Largest run of 4 KiB pages a CPU invalidates one `INVLPG` or `INVPCID` at a
/// time. A longer run is retired by one wider flush instead: of every
/// non-global entry by the user-range helpers here, of the whole tag by
/// `tlb_shootdown`, of everything by [`flush_kernel_range_local`].
///
/// Linux's `tlb_single_page_flush_ceiling` (arch/x86/mm/tlb.c, v7.1-rc5):
/// `flush_tlb_mm_range` turns a range of more than 33 pages into a full
/// flush of the mm, because past a few dozen pages the serialising
/// `INVLPG`s cost more than refilling the TLB. The ceiling here used to be
/// 512, so a 256-page munmap executed 256 `INVLPG`s.
pub const TLB_SINGLE_PAGE_FLUSH_CEILING: u64 = 33;

/// Retire this CPU's translations for `[base, base + pages * 4096)`: one
/// `INVLPG` per page up to [`TLB_SINGLE_PAGE_FLUSH_CEILING`], one flush of
/// every non-global entry past it. It is the local half of an unmap that
/// cleared its leaves with [`unmap_4kb_range_unflushed`] and may have
/// detached their page tables since: `INVLPG` also drops the loaded
/// context's paging-structure-cache entries (Intel SDM Vol. 3A §4.10.4.1),
/// which Linux relies on when a ranged `flush_tlb_mm_range` frees page
/// tables.
///
/// # Safety
/// CPL=0 only. Peer CPUs are not reached: the caller still owes the
/// cross-CPU invalidation before any removed backing can be reused.
pub(crate) unsafe fn invalidate_local_range(base: VirtAddr, pages: u64) {
    if pages == 0 {
        return;
    }
    if pages > TLB_SINGLE_PAGE_FLUSH_CEILING {
        #[cfg(feature = "kernel-test")]
        local_flush_stats::note_full();
        // SAFETY: forwarded CPL=0 contract.
        unsafe { flush_user_tlb_local() };
        return;
    }
    for page in 0..pages {
        #[cfg(feature = "kernel-test")]
        local_flush_stats::note_invlpg();
        // SAFETY: single-page invalidation is always legal at CPL=0.
        unsafe { invlpg(VirtAddr::new(base.raw().wrapping_add(page * 4096))) };
    }
}

/// Per-CPU counts of the invalidations the range-unmap helpers issue on
/// their own CPU, so the unmap tests can state how many `INVLPG`s and full
/// flushes an unmap of a given size costs. Counted here rather than in
/// `invlpg` / `flush_user_tlb_local` themselves, whose other callers would
/// otherwise leak into the figures.
#[cfg(feature = "kernel-test")]
pub(crate) mod local_flush_stats {
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_lib::percpu::MAX_CPUS;

    #[repr(align(64))]
    struct PerCpu {
        invlpg: AtomicU64,
        full: AtomicU64,
    }

    static STATS: [PerCpu; MAX_CPUS] = [const {
        PerCpu {
            invlpg: AtomicU64::new(0),
            full: AtomicU64::new(0),
        }
    }; MAX_CPUS];

    fn local() -> &'static PerCpu {
        &STATS[narf_lib::percpu::current_cpu().min(MAX_CPUS - 1)]
    }

    #[inline]
    pub(super) fn note_invlpg() {
        local().invlpg.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(super) fn note_full() {
        local().full.fetch_add(1, Ordering::Relaxed);
    }

    /// `(INVLPGs, full non-global flushes)` the range-unmap helpers have
    /// issued on the calling CPU.
    pub(crate) fn snapshot() -> (u64, u64) {
        let stats = local();
        (
            stats.invlpg.load(Ordering::Relaxed),
            stats.full.load(Ordering::Relaxed),
        )
    }
}

/// Tear down a contiguous run of 4 KiB leaves while acquiring the per-root
/// page-table mutation lock once. A run of at most
/// [`TLB_SINGLE_PAGE_FLUSH_CEILING`] pages receives one INVLPG per removed
/// leaf; a longer run clears all leaves and performs one local non-global
/// flush. The caller owns one later cross-CPU range/full invalidation before
/// any removed backing can be reused.
///
/// Returns the number of present leaves removed. Missing leaves are benign,
/// matching repeated [`unmap_4kb_local`] calls.
///
/// # Safety
/// Same contract as [`unmap_4kb_local`] for every page in the range.
pub unsafe fn unmap_4kb_local_range(
    pml4_phys: PhysAddr,
    base: VirtAddr,
    pages: u64,
) -> Result<u64, MapError> {
    // SAFETY: forwarded caller contract.
    unsafe { unmap_4kb_range_impl(pml4_phys, base, pages, true) }
}

/// [`unmap_4kb_local_range`] with NO invalidation at all, not even this
/// CPU's: the leaves are cleared and nothing else happens. For a caller that
/// clears several runs of one mapping and then retires this CPU's
/// translations once for all of them — with [`invalidate_local_range`], or
/// with a flush it is about to issue anyway — instead of paying an INVLPG per
/// leaf or a flush per run.
///
/// # Safety
/// Same contract as [`unmap_4kb_local_range`], PLUS: before this CPU can run
/// user code of this address space again (the caller keeps interrupts masked
/// until then), the caller MUST invalidate its translations for the range.
pub(crate) unsafe fn unmap_4kb_range_unflushed(
    pml4_phys: PhysAddr,
    base: VirtAddr,
    pages: u64,
) -> Result<u64, MapError> {
    // SAFETY: forwarded caller contract.
    unsafe { unmap_4kb_range_impl(pml4_phys, base, pages, false) }
}

/// # Safety
/// See [`unmap_4kb_local_range`] / [`unmap_4kb_range_unflushed`].
unsafe fn unmap_4kb_range_impl(
    pml4_phys: PhysAddr,
    base: VirtAddr,
    pages: u64,
    invalidate: bool,
) -> Result<u64, MapError> {
    if !is_canonical(base) {
        return Err(MapError::NonCanonical);
    }
    if base.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let span = pages.checked_mul(4096).ok_or(MapError::NonCanonical)?;
    let end = base.raw().checked_add(span).ok_or(MapError::NonCanonical)?;
    if pages > 0 {
        let last = VirtAddr::new(end - 1);
        if !is_canonical(last) || ((base.raw() ^ last.raw()) & (1 << 47)) != 0 {
            return Err(MapError::NonCanonical);
        }
    }

    let _pt_guard = pt_lock_for(pml4_phys).lock();
    let mut removed = 0;
    // A huge leaf in the run ends the walk, but only after the invalidation
    // owed for the leaves already cleared.
    let mut failure = None;
    let per_page_invalidate = invalidate && pages <= TLB_SINGLE_PAGE_FLUSH_CEILING;
    // A contiguous range spends up to 512 pages in the same leaf table.
    // Cache that table instead of repeating the PML4->PDPT->PD traversal for
    // every 4 KiB entry; absent upper-level entries are cached too.
    // SAFETY: root is identity-reachable per the caller's contract and the
    // per-root mutation lock remains held for the complete walk.
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    let mut cached_key = usize::MAX;
    let mut cached_pt: *mut PageTable = core::ptr::null_mut();
    'walk: for page in 0..pages {
        let virt = VirtAddr::new(base.raw() + page * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.pml4 << 18) | (idx.pdpt << 9) | idx.pd;
        if key != cached_key {
            cached_key = key;
            cached_pt = core::ptr::null_mut();
            let pml4e = pml4.entries[idx.pml4];
            if pml4e.is_present() {
                // SAFETY: present non-leaf entry points at an identity-mapped
                // page table under this root.
                let pdpt = unsafe { &mut *pml4e.addr().kernel_mut_ptr::<PageTable>() };
                let pdpte = pdpt.entries[idx.pdpt];
                if pdpte.is_present() {
                    if pdpte.flags().contains(PtFlags::HUGE_PAGE) {
                        failure = Some(MapError::EncounteredHugePage);
                        break 'walk;
                    }
                    // SAFETY: same, one level lower.
                    let pd = unsafe { &mut *pdpte.addr().kernel_mut_ptr::<PageTable>() };
                    let pde = pd.entries[idx.pd];
                    if pde.is_present() {
                        if pde.flags().contains(PtFlags::HUGE_PAGE) {
                            failure = Some(MapError::EncounteredHugePage);
                            break 'walk;
                        }
                        cached_pt = pde.addr().kernel_mut_ptr::<PageTable>();
                    }
                }
            }
        }
        if cached_pt.is_null() {
            continue;
        }
        // SAFETY: cached_pt was obtained from the present PDE for this key;
        // the root lock prevents replacement during the batch.
        let pt = unsafe { &mut *cached_pt };
        if !pt.entries[idx.pt].is_present() {
            continue;
        }
        pt.entries[idx.pt] = PageTableEntry::EMPTY;
        removed += 1;
        if per_page_invalidate {
            #[cfg(feature = "kernel-test")]
            local_flush_stats::note_invlpg();
            // SAFETY: the just-cleared leaf owns this page-aligned VA.
            unsafe { invlpg(virt) };
        }
    }
    if invalidate && removed != 0 && !per_page_invalidate {
        #[cfg(feature = "kernel-test")]
        local_flush_stats::note_full();
        // SAFETY: all affected leaves are already clear under the root lock;
        // one non-global flush retires their local translations before return.
        unsafe { flush_user_tlb_local() };
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(removed),
    }
}

/// `count_memcg_events` in `lru_lazyfree`, for so many pages of a memory cgroup, 0 being
/// none.
fn count_lazyfree((id, pages): (u32, u64)) {
    crate::memcg::count_event(id, 0, crate::vmstat::VmEvent::Pglazyfree, pages);
}

/// Mark every present 4 KiB leaf in the run as MADV_FREE'd: set the software
/// [`PtFlags::LAZYFREE`] bit and clear DIRTY + ACCESSED while keeping the
/// leaf present and writable. A later store re-dirties the page entirely in
/// hardware (the locked D-bit assist walk), so a freed-then-reused page
/// costs no fault; a page still clean when reclaim looks is discardable
/// without IO (`lazyfree_take_clean_4kb_range`). LOCAL invalidation only —
/// the caller MUST broadcast an invalidation covering the run before relying
/// on the cleared D bits: a remote CPU whose TLB cached the leaf with D
/// already set skips the assist and its stores would go unrecorded.
///
/// A leaf at a page index (from `base`) that `markable` rejects is left
/// exactly as it is: the address-space caller rejects frames pinned for
/// device access, whose device writes never set this leaf's DIRTY bit (see
/// [`lazyfree_cancel_4kb`]). `markable` runs under the root lock, so it must
/// take no lock; callers decide from state they gathered beforehand.
///
/// Returns the number of leaves marked.
///
/// # Safety
/// Same contract as [`unmap_4kb_local_range`]: identity-reachable root, the
/// run lies inside a bookkept region of this address space.
pub unsafe fn lazyfree_mark_4kb_local_range(
    pml4_phys: PhysAddr,
    base: VirtAddr,
    pages: u64,
    mut markable: impl FnMut(u64) -> bool,
) -> Result<u64, MapError> {
    if !is_canonical(base) {
        return Err(MapError::NonCanonical);
    }
    if base.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let span = pages.checked_mul(4096).ok_or(MapError::NonCanonical)?;
    let end = base.raw().checked_add(span).ok_or(MapError::NonCanonical)?;
    if pages > 0 {
        let last = VirtAddr::new(end - 1);
        if !is_canonical(last) || ((base.raw() ^ last.raw()) & (1 << 47)) != 0 {
            return Err(MapError::NonCanonical);
        }
    }

    let _pt_guard = pt_lock_for(pml4_phys).lock();
    let mut marked = 0;
    let mut given_up = 0;
    let mut of_cgroup = (0, 0);
    let per_page_invalidate = pages <= TLB_SINGLE_PAGE_FLUSH_CEILING;
    // SAFETY: root is identity-reachable per the caller's contract and the
    // per-root mutation lock remains held for the complete walk.
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    let mut cached_key = usize::MAX;
    let mut cached_pt: *mut PageTable = core::ptr::null_mut();
    for page in 0..pages {
        let virt = VirtAddr::new(base.raw() + page * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.pml4 << 18) | (idx.pdpt << 9) | idx.pd;
        if key != cached_key {
            cached_key = key;
            cached_pt = core::ptr::null_mut();
            let pml4e = pml4.entries[idx.pml4];
            if pml4e.is_present() {
                // SAFETY: present non-leaf entry points at an identity-mapped
                // page table under this root.
                let pdpt = unsafe { &mut *pml4e.addr().kernel_mut_ptr::<PageTable>() };
                let pdpte = pdpt.entries[idx.pdpt];
                if pdpte.is_present() && !pdpte.flags().contains(PtFlags::HUGE_PAGE) {
                    // SAFETY: same, one level lower.
                    let pd = unsafe { &mut *pdpte.addr().kernel_mut_ptr::<PageTable>() };
                    let pde = pd.entries[idx.pd];
                    if pde.is_present() && !pde.flags().contains(PtFlags::HUGE_PAGE) {
                        cached_pt = pde.addr().kernel_mut_ptr::<PageTable>();
                    }
                }
            }
        }
        if cached_pt.is_null() {
            continue;
        }
        // SAFETY: cached_pt came from the present PDE for this key; the root
        // lock prevents replacement during the batch.
        let pt = unsafe { &mut *cached_pt };
        let leaf = pt.entries[idx.pt];
        if !leaf.is_present() || !markable(page) {
            continue;
        }
        let flags = PtFlags(
            (leaf.flags().bits() | PtFlags::LAZYFREE.bits())
                & !(PtFlags::DIRTY.bits() | PtFlags::ACCESSED.bits()),
        );
        pt.entries[idx.pt] = PageTableEntry::new(leaf.addr(), flags);
        marked += 1;
        if !leaf.flags().contains(PtFlags::LAZYFREE) {
            given_up += 1;
            // Pages beside each other are mostly of one cgroup.
            let id = crate::memcg::of_frame(leaf.addr());
            if id != of_cgroup.0 {
                count_lazyfree(of_cgroup);
                of_cgroup = (id, 0);
            }
            of_cgroup.1 += 1;
        }
        if per_page_invalidate {
            // SAFETY: the just-rewritten leaf owns this page-aligned VA.
            unsafe { invlpg(virt) };
        }
    }
    if marked != 0 && !per_page_invalidate {
        // SAFETY: all rewrites are published under the root lock; one
        // non-global flush retires stale-D local translations.
        unsafe { flush_user_tlb_local() };
    }
    // `folio_mark_lazyfree`: one that was given up before counts no more.
    crate::vmstat::count_event(crate::vmstat::VmEvent::Pglazyfree, given_up);
    count_lazyfree(of_cgroup);
    Ok(marked)
}

/// Drop the [`PtFlags::LAZYFREE`] and [`PtFlags::SOFT_CLEAN`] marks of the
/// present 4 KiB leaf mapping `virt`, returning whether it had the first.
/// Called when a page is pinned or written through the kernel alias: that
/// write never sets this leaf's DIRTY bit, which is what Linux covers by
/// taking a writable, dirty PTE for a `FOLL_WRITE` pin (`follow_page_pte`,
/// `FOLL_TOUCH`). Only the software bits change, atomically, so a concurrent
/// hardware A/D update is kept and no TLB invalidation is needed (bits 9 and
/// 10 are ignored by the MMU).
///
/// # Safety
/// `pml4_phys` must be identity-reachable (same as `map_4kb`).
pub unsafe fn lazyfree_cancel_4kb(pml4_phys: PhysAddr, virt: VirtAddr) -> bool {
    use core::sync::atomic::{AtomicU64, Ordering};
    // SAFETY: forwarded to the caller's identity-reachability guarantee.
    unsafe {
        with_leaf_mut(pml4_phys, virt, |leaf| {
            // `PageTableEntry` is a `repr(transparent)` u64 in a 4 KiB-aligned
            // table kept live by the walk lock (as in test_and_clear_accessed).
            let atomic = &*(leaf as *mut PageTableEntry as *const AtomicU64);
            let marks = PtFlags::LAZYFREE.bits() | PtFlags::SOFT_CLEAN.bits();
            atomic.fetch_and(!marks, Ordering::AcqRel) & PtFlags::LAZYFREE.bits() != 0
        })
    }
    .unwrap_or(false)
}

/// Linux `clear_soft_dirty`: write-protect the present 4 KiB leaf mapping
/// `virt` and mark it [`PtFlags::SOFT_CLEAN`]. Returns whether it was writable.
/// The caller then invalidates the translation on every CPU before it releases
/// the region lock: whoever finds a leaf read-only, as fork, takes it that no CPU
/// writes through it. A store through a stale writable translation until then is
/// as if it came before the clear.
///
/// # Safety
/// `pml4_phys` must be identity-reachable (same as `map_4kb`), and a write
/// fault on the page must be able to make it writable again.
pub unsafe fn mark_soft_clean_4kb(pml4_phys: PhysAddr, virt: VirtAddr) -> bool {
    use core::sync::atomic::{AtomicU64, Ordering};
    // SAFETY: forwarded to the caller's identity-reachability guarantee.
    unsafe {
        with_leaf_mut(pml4_phys, virt, |leaf| {
            // As in lazyfree_cancel_4kb. The two updates need not be one: no
            // software looks at the leaf under this root lock in between, and
            // the hardware ignores the mark.
            let atomic = &*(leaf as *mut PageTableEntry as *const AtomicU64);
            let before = atomic.fetch_and(!PtFlags::WRITABLE.bits(), Ordering::AcqRel);
            atomic.fetch_or(PtFlags::SOFT_CLEAN.bits(), Ordering::AcqRel);
            before & PtFlags::WRITABLE.bits() != 0
        })
    }
    .unwrap_or(false)
}

/// What [`lazyfree_take_clean_4kb_range`] does with a page that MADV_FREE gave up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LazyFree {
    /// Retire it.
    Take,
    /// It is in use after all: it stays, and is not given up any more.
    Keep,
    /// Leave it for another pass.
    Leave,
}

/// Retire the still-clean [`PtFlags::LAZYFREE`] leaves in the run: each such
/// leaf is atomically swapped to EMPTY and reported through `take(phys, va)`;
/// a leaf whose DIRTY bit came back (the page was stored to after MADV_FREE)
/// instead has its LAZYFREE bit cleared and stays mapped. The atomic swap
/// orders against the page walker's locked D-bit assist: an assist that
/// lands first is visible in the swapped-out entry (the page is kept), one
/// that starts after the swap finds the leaf empty and takes the ordinary
/// demand-fault path instead of writing. Non-LAZYFREE leaves are untouched.
///
/// What becomes of the clean leaf at a page index (from `base`) is for `verdict` to
/// say. With [`LazyFree::Keep`] it is never retired: its LAZYFREE bit is cleared and
/// it stays mapped, as for a dirty leaf. The address-space caller has frames kept that
/// are pinned for device access; like `markable` above, the callback runs under the
/// root lock and must take no lock. Linux backs off such a page in `try_to_unmap_one`
/// (`ref_count != 1 + map_count`) and relies on the pinner marking the folio
/// dirty; a device write never sets this leaf's DIRTY bit and NARF pins
/// carry no dirty mark, so the mark is dropped instead.
///
/// LOCAL invalidation only. The caller MUST broadcast an invalidation
/// covering the run before freeing any reported frame — a remote CPU may
/// still hold a read translation for it.
///
/// Returns the number of leaves retired.
///
/// # Safety
/// Same contract as [`unmap_4kb_local_range`].
pub unsafe fn lazyfree_take_clean_4kb_range(
    pml4_phys: PhysAddr,
    base: VirtAddr,
    pages: u64,
    mut verdict: impl FnMut(u64) -> LazyFree,
    mut take: impl FnMut(PhysAddr, VirtAddr),
) -> Result<u64, MapError> {
    use core::sync::atomic::{AtomicU64, Ordering};
    if !is_canonical(base) {
        return Err(MapError::NonCanonical);
    }
    if base.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let span = pages.checked_mul(4096).ok_or(MapError::NonCanonical)?;
    let end = base.raw().checked_add(span).ok_or(MapError::NonCanonical)?;
    if pages > 0 {
        let last = VirtAddr::new(end - 1);
        if !is_canonical(last) || ((base.raw() ^ last.raw()) & (1 << 47)) != 0 {
            return Err(MapError::NonCanonical);
        }
    }

    let _pt_guard = pt_lock_for(pml4_phys).lock();
    let mut taken = 0;
    let per_page_invalidate = pages <= TLB_SINGLE_PAGE_FLUSH_CEILING;
    // SAFETY: root is identity-reachable per the caller's contract and the
    // per-root mutation lock remains held for the complete walk.
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    let mut cached_key = usize::MAX;
    let mut cached_pt: *mut PageTable = core::ptr::null_mut();
    for page in 0..pages {
        let virt = VirtAddr::new(base.raw() + page * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.pml4 << 18) | (idx.pdpt << 9) | idx.pd;
        if key != cached_key {
            cached_key = key;
            cached_pt = core::ptr::null_mut();
            let pml4e = pml4.entries[idx.pml4];
            if pml4e.is_present() {
                // SAFETY: present non-leaf entry points at an identity-mapped
                // page table under this root.
                let pdpt = unsafe { &mut *pml4e.addr().kernel_mut_ptr::<PageTable>() };
                let pdpte = pdpt.entries[idx.pdpt];
                if pdpte.is_present() && !pdpte.flags().contains(PtFlags::HUGE_PAGE) {
                    // SAFETY: same, one level lower.
                    let pd = unsafe { &mut *pdpte.addr().kernel_mut_ptr::<PageTable>() };
                    let pde = pd.entries[idx.pd];
                    if pde.is_present() && !pde.flags().contains(PtFlags::HUGE_PAGE) {
                        cached_pt = pde.addr().kernel_mut_ptr::<PageTable>();
                    }
                }
            }
        }
        if cached_pt.is_null() {
            continue;
        }
        // SAFETY: cached_pt came from the present PDE for this key; the root
        // lock prevents replacement during the batch.
        let pt = unsafe { &mut *cached_pt };
        let leaf = pt.entries[idx.pt];
        if !leaf.is_present() || !leaf.flags().contains(PtFlags::LAZYFREE) {
            continue;
        }
        if leaf.flags().contains(PtFlags::DIRTY) {
            // Rewritten since MADV_FREE — the page is live again. Clearing
            // LAZYFREE with a plain store is fine: a concurrent D-assist
            // can only re-set a bit we are keeping set.
            pt.entries[idx.pt] = PageTableEntry::new(
                leaf.addr(),
                PtFlags(leaf.flags().bits() & !PtFlags::LAZYFREE.bits()),
            );
            continue;
        }
        // SAFETY: a PageTableEntry is a repr-compatible u64 slot; the atomic
        // swap serializes against the hardware walker's locked D-bit assist
        // on other CPUs (software mutation is excluded by the root lock).
        let slot = unsafe {
            &*(core::ptr::addr_of_mut!(pt.entries[idx.pt]) as *mut u64 as *const AtomicU64)
        };
        match verdict(page) {
            LazyFree::Take => {}
            LazyFree::Keep => {
                // Possibly written by a device since MADV_FREE: keep it. Clear
                // only the software bit atomically, so a concurrent D-assist on
                // this clean leaf is not lost. Bit 9 is ignored by the MMU, so
                // no cached translation needs invalidating.
                slot.fetch_and(!PtFlags::LAZYFREE.bits(), Ordering::AcqRel);
                continue;
            }
            LazyFree::Leave => continue,
        }
        let old = PageTableEntry::from_raw(slot.swap(0, Ordering::AcqRel));
        if old.flags().contains(PtFlags::DIRTY) {
            // A store's D-assist landed between the read above and the swap:
            // the page is live. Reinstall it (root lock still held, so no
            // software mutator raced) with LAZYFREE dropped.
            pt.entries[idx.pt] = PageTableEntry::new(
                old.addr(),
                PtFlags(old.flags().bits() & !PtFlags::LAZYFREE.bits()),
            );
            continue;
        }
        take(old.addr(), virt);
        taken += 1;
        if per_page_invalidate {
            // SAFETY: the just-cleared leaf owned this page-aligned VA.
            unsafe { invlpg(virt) };
        }
    }
    if taken != 0 && !per_page_invalidate {
        // SAFETY: all affected leaves are already clear under the root lock;
        // one non-global flush retires their local translations.
        unsafe { flush_user_tlb_local() };
    }
    Ok(taken)
}

unsafe fn unmap_4kb_impl(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    broadcast: bool,
) -> Result<PhysAddr, MapError> {
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }

    // Serialise against concurrent map/unmap on the same root. See `pt_lock_for`.
    let _pt_guard = pt_lock_for(pml4_phys).lock();

    // SAFETY: validation and lock acquisition are immediately above.
    unsafe { unmap_4kb_locked(pml4_phys, virt, broadcast) }
}

/// Remove one already-validated leaf with `pt_lock_for(pml4_phys)` held.
unsafe fn unmap_4kb_locked(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    broadcast: bool,
) -> Result<PhysAddr, MapError> {
    // SAFETY: forwarded; the slot is not used past this call.
    let leaf = unsafe { leaf_slot_locked(pml4_phys, virt) }?;
    let removed = *leaf;
    if !removed.is_present() {
        return Err(MapError::AlreadyMapped);
    }
    assert_runtime_leaf(removed, virt);
    *leaf = PageTableEntry::EMPTY;

    // Unmap is the canonical "stale-TLB" case: peer CPUs may have
    // cached the prior PA. Use the cross-CPU invalidator so any
    // installed shootdown hook fires — unless the caller asked for
    // the local-only variant and owns the deferred batch broadcast.
    // SAFETY: INVLPG is valid for any canonical address, and the global
    // helper gates its optional shootdown hook through an atomic load.
    unsafe {
        if broadcast {
            invlpg_global(virt);
        } else {
            invlpg(virt);
        }
    }

    Ok(removed.addr())
}

/// Invariant guard (see `vmalloc::kernel_leaf_flags`): a GLOBAL leaf must
/// never be unmapped at runtime. Several TLB-flush paths deliberately retain
/// global entries (the idle-CPU deferred `flush_user_tlb_local`,
/// `invpcid_all_without_globals`, the no-PCID MOV-CR3 self-flush), so a
/// GLOBAL mapping torn down here would strand a stale translation on a peer
/// CPU and let it access the reused frame — an intermittent SMP #PF. GLOBAL
/// is reserved for PERMANENT kernel mappings that are never shot down. If
/// this fires, the offending mapper must drop `PtFlags::GLOBAL`.
#[inline]
fn assert_runtime_leaf(leaf: PageTableEntry, virt: VirtAddr) {
    debug_assert!(
        !leaf.flags().contains(PtFlags::GLOBAL),
        "unmap_4kb of a GLOBAL leaf at {:#x} — runtime-unmapped kernel mappings must be non-global",
        virt.raw(),
    );
}

/// The 4 KiB leaf entry of `virt`, whatever it holds. An error when a table on
/// the way to it is absent or a huge leaf covers it.
///
/// # Safety
/// `pml4_phys` is identity-reachable and `pt_lock_for(pml4_phys)` is held for
/// as long as the entry is used.
unsafe fn leaf_slot_locked<'a>(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
) -> Result<&'a mut PageTableEntry, MapError> {
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: caller promises identity reachability.
    let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
    let e = pml4.entries[idx.pml4];
    if !e.is_present() {
        return Err(MapError::AlreadyMapped);
    }
    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pdpt = unsafe { &mut *e.addr().kernel_mut_ptr::<PageTable>() };

    let e = pdpt.entries[idx.pdpt];
    if !e.is_present() {
        return Err(MapError::AlreadyMapped);
    }
    if e.flags().contains(PtFlags::HUGE_PAGE) {
        return Err(MapError::EncounteredHugePage);
    }
    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pd = unsafe { &mut *e.addr().kernel_mut_ptr::<PageTable>() };

    let e = pd.entries[idx.pd];
    if !e.is_present() {
        return Err(MapError::AlreadyMapped);
    }
    if e.flags().contains(PtFlags::HUGE_PAGE) {
        return Err(MapError::EncounteredHugePage);
    }
    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pt = unsafe { &mut *e.addr().kernel_mut_ptr::<PageTable>() };

    Ok(&mut pt.entries[idx.pt])
}

/// Tear down every user-half subtree of `pml4_phys` and return the PML4 frame
/// itself to the allocator after data-page backing has already been released.
///
/// This compatibility entry point ignores residual leaf descriptors. Final
/// address-space teardown uses [`free_user_pml4_tree_with_4kb_leaves`] so it can
/// retire reverse-map ownership before releasing backing.
///
/// # Safety
/// Same root-ownership contract as
/// [`free_user_pml4_tree_with_4kb_leaves`]. Every data-page owner must already
/// be retired and no CPU may be using `pml4_phys` as its active CR3.
pub unsafe fn free_user_pml4_tree(pml4_phys: PhysAddr) {
    // SAFETY: forwarded from the caller; no leaf state is consumed.
    unsafe { free_user_pml4_tree_with_4kb_leaves(pml4_phys, |_, _| {}) };
}

/// Tear down every user-half subtree of `pml4_phys` and return the
/// PML4 frame itself to the allocator, visiting each present 4 KiB leaf before
/// its containing page table is reclaimed.
///
/// Walks PML4 entries 0..=255 (the user half — entries 256..=511
/// belong to the shared kernel half installed by `new_user_pml4`'s
/// full-copy of the kernel PML4 and MUST stay live for other
/// processes). For each present user-half entry: descend into the
/// PDPT, then PD, then PT, freeing each intermediate page-table
/// frame on the way back up. Leaf PT entries are reported to `visit_leaf` but
/// their mapped data frames are never dereferenced or freed here.
///
/// Intel SDM Vol. 3 §4.5 paging-structure layout: each table is
/// 4 KiB / 512 entries. Bit 0 = present, bit 7 = HUGE_PAGE on
/// PDPT/PD entries (must skip — those don't point at a child
/// table). After the walk, the PML4 frame itself goes back to the
/// allocator.
///
/// # Safety
/// - `pml4_phys` must be identity-reachable (same precondition
///   as the rest of this module).
/// - The PML4 must have been allocated via `new_user_pml4` (so
///   PML4[1] was cleared) — calling this on the kernel PML4
///   would free the kernel's own page-table pages.
/// - Every 4 KiB data-page backing frame must remain live through its callback.
///   The callback must retire any external ownership before the caller releases
///   that backing. Huge-page leaves are skipped and must already be retired.
/// - Private top-level entries are detached under the root shard; the inactive
///   subtrees are walked, visited, and batch-returned after that shard is
///   released. `visit_leaf` therefore runs without a page-table lock held.
/// - No CPU may be using `pml4_phys` as its active CR3 at the
///   time of the call.
pub(crate) unsafe fn free_user_pml4_tree_with_4kb_leaves(
    pml4_phys: PhysAddr,
    visit_leaf: impl FnMut(PhysAddr, VirtAddr),
) {
    if pml4_phys.raw() == 0 {
        return;
    }
    USER_PML4_LIVE.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
    crate::as_origin::forget(pml4_phys.raw());
    // SAFETY: forwarded from the caller. The caller contract excludes live
    // users, so detached children need no TLB retirement before traversal.
    let detached = unsafe { detach_user_subtrees(pml4_phys) };
    let mut reclaimed = Vec::with_capacity(TEARDOWN_FREE_BATCH_FRAMES);
    // SAFETY: the subtrees were detached from the inactive root just above.
    unsafe { free_detached_user_subtrees(detached, visit_leaf, &mut reclaimed) };
    // Finally release the PML4 itself.
    crate::frame::__pagetable_unregister(pml4_phys.raw());
    queue_teardown_reclaimed(&mut reclaimed, pml4_phys);
    flush_teardown_reclaimed(&mut reclaimed);
}

/// Linux `free_pgtables` at `exit_mmap`: detach every AS-private user-half
/// subtree of `pml4_phys`, run `invalidate` — which must retire every
/// translation and paging-structure cache entry of the address space on
/// every CPU — and only then free the detached tables, visiting each present
/// 4 KiB leaf first. The root itself stays allocated and installed: a CPU
/// may still hold it as its lazy active root until it switches away, and
/// with an empty user half it can neither reach nor cache any table freed
/// here. Returns the number of table frames freed.
///
/// # Safety
/// - `pml4_phys` must be a user root built by `new_user_pml4`.
/// - No task may execute through, fault on, or map into this root any more
///   (the address space's last scheduler user has detached), and every
///   region's backing must already be released except through leaves the
///   callback retires.
pub(crate) unsafe fn free_user_subtrees_keep_root(
    pml4_phys: PhysAddr,
    invalidate: impl FnOnce(),
    visit_leaf: impl FnMut(PhysAddr, VirtAddr),
) -> usize {
    if pml4_phys.raw() == 0 {
        return 0;
    }
    // SAFETY: forwarded from the caller.
    let detached = unsafe { detach_user_subtrees(pml4_phys) };
    if detached.is_empty() {
        return 0;
    }
    // A CPU that still runs on this root (the lazy active root) may have
    // cached the detached entries; no frame may be reused before they are
    // gone everywhere.
    invalidate();
    let mut reclaimed = Vec::with_capacity(TEARDOWN_FREE_BATCH_FRAMES);
    // SAFETY: detached above and invalidated by the caller's callback.
    let freed = unsafe { free_detached_user_subtrees(detached, visit_leaf, &mut reclaimed) };
    flush_teardown_reclaimed(&mut reclaimed);
    freed
}

const TEARDOWN_FREE_BATCH_FRAMES: usize = 64;

#[inline]
fn flush_teardown_reclaimed(frames: &mut Vec<crate::frame::PhysFrame>) {
    if frames.is_empty() {
        return;
    }
    // SAFETY: every queued table was detached from its root, invalidated (or
    // the root is inactive) and unregistered before it entered this batch.
    // Page tables are never COW-shared.
    unsafe { crate::frame::free_unique_frame_batch(frames) };
    frames.clear();
    #[cfg(feature = "kernel-test")]
    TEARDOWN_FREE_BATCHES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

#[inline]
fn queue_teardown_reclaimed(frames: &mut Vec<crate::frame::PhysFrame>, phys: PhysAddr) {
    frames.push(crate::frame::PhysFrame::new(phys));
    if frames.len() == TEARDOWN_FREE_BATCH_FRAMES {
        flush_teardown_reclaimed(frames);
    }
}

/// Clear every AS-private user-half PML4 entry of `pml4_phys` under its
/// page-table shard and return the detached `(slot, PDPT)` pairs.
///
/// # Safety
/// `pml4_phys` must be an identity-reachable user root built by
/// `new_user_pml4`.
unsafe fn detach_user_subtrees(pml4_phys: PhysAddr) -> Vec<(usize, PhysAddr)> {
    // Reserve before taking the IRQ-safe page-table lock. There are exactly
    // 256 candidate private slots, so pushes in the critical section cannot
    // grow the allocation.
    let mut detached_pdpts = Vec::with_capacity(256);
    {
        // Serialise the short root-detach transaction against any stale
        // concurrent map/unmap.
        let _pt_guard = pt_lock_for(pml4_phys).lock();
        // SAFETY: identity-reachable per caller contract.
        let pml4 = unsafe { &mut *pml4_phys.kernel_mut_ptr::<PageTable>() };
        // Walk EVERY user-half PML4 slot, not a hardcoded list. A real
        // process lights up far more than one slot:
        //   slot 1   — user binary  (0x0000_0080_0000_0000)
        //   slot 128 — ELF interpreter / ld-musl bias (0x0000_4000_0000_0000)
        //   slot 129 — mmap arena    (0x0000_4080_0000_0000)
        //   slot 160 — vDSO + brk heap (0x0000_5000_0000_0000)
        //   slot 255 — user stack    (0x0000_7FFF_FFFC_0000)
        // The old `[1, 129]` list LEAKED the slot-128/160/255 page tables —
        // and, worse, never `__pagetable_unregister`'d them, so their stale
        // registrations accumulated in PT_REGISTRY and accelerated the
        // ring-wrap clobber behind the "marginal-buddy" double-free.
        //
        // Slots 256..512 (kernel high-half) are SHARED — `new_user_pml4_on`
        // bulk-copies the kernel PDPT pointers into them, so freeing them
        // would return kernel page tables to the buddy (the exact #PF that
        // surfaced the audio probe regression). The loop bound excludes them.
        // As an extra guard against a future kernel mapping inside the user
        // half, only AS-private PDPTs are walked: those are the ones recorded
        // in PT_REGISTRY (`new_user_pml4_on` / `ensure_next_table` register
        // every table they allocate); a kernel-shared PDPT is never
        // registered, so the `__pagetable_is_registered` check skips it.
        for slot in 0usize..256 {
            let pml4e = pml4.entries[slot];
            if !pml4e.is_present() {
                continue;
            }
            let pdpt_pa = pml4e.addr();
            if pdpt_pa.raw() < 0x100000 {
                continue;
            }
            // Only detach AS-private page tables; never a kernel-shared one.
            if !crate::frame::__pagetable_is_registered(pdpt_pa.raw()) {
                continue;
            }
            detached_pdpts.push((slot, pdpt_pa));
            pml4.entries[slot] = PageTableEntry::EMPTY;
        }
    }
    #[cfg(feature = "kernel-test")]
    TEARDOWN_DETACHED_PDPTS.fetch_add(
        detached_pdpts.len() as u64,
        core::sync::atomic::Ordering::Relaxed,
    );
    detached_pdpts
}

/// Walk subtrees [`detach_user_subtrees`] took off a root, visit their
/// present 4 KiB leaves and queue every table frame on `reclaimed`. Returns
/// the number of table frames queued.
///
/// # Safety
/// The subtrees must be detached and unreachable by any CPU's walk.
unsafe fn free_detached_user_subtrees(
    detached_pdpts: Vec<(usize, PhysAddr)>,
    mut visit_leaf: impl FnMut(PhysAddr, VirtAddr),
    reclaimed: &mut Vec<crate::frame::PhysFrame>,
) -> usize {
    // All allocator work is deliberately outside the page-table shard. Walk
    // only detached, registry-owned subtrees and return table frames in
    // bounded batches so a large sparse process neither monopolises the shard
    // nor builds an unbounded temporary vector during exit.
    let mut freed = 0usize;
    for (pml4_idx, pdpt_pa) in detached_pdpts {
        // SAFETY: identity-reachable; PDPT is a page-table frame.
        let pdpt = unsafe { &mut *pdpt_pa.kernel_mut_ptr::<PageTable>() };
        for pdpt_idx in 0..512usize {
            let pdpte = pdpt.entries[pdpt_idx];
            if !pdpte.is_present() || pdpte.flags().contains(PtFlags::HUGE_PAGE) {
                continue;
            }
            let pd_pa = pdpte.addr();
            // Same AS-private guard as the PDPT level: a kernel PD is never
            // registered, so skip it rather than return a live kernel page
            // table to the buddy.
            if !crate::frame::__pagetable_is_registered(pd_pa.raw()) {
                continue;
            }
            // SAFETY: same.
            let pd = unsafe { &mut *pd_pa.kernel_mut_ptr::<PageTable>() };
            for pd_idx in 0..512usize {
                let pde = pd.entries[pd_idx];
                if !pde.is_present() || pde.flags().contains(PtFlags::HUGE_PAGE) {
                    continue;
                }
                let pt_pa = pde.addr();
                // PT — visit present 4 KiB leaves while their backing remains
                // live, then reclaim the table itself. It is always AS-private
                // under a registered PD, but retain the registry guard for
                // symmetry / defence in depth.
                if !crate::frame::__pagetable_is_registered(pt_pa.raw()) {
                    continue;
                }
                // SAFETY: verified registered PT in a detached, inactive tree.
                let pt = unsafe { &*pt_pa.kernel_ptr::<PageTable>() };
                for pt_idx in 0..512usize {
                    let pte = pt.entries[pt_idx];
                    if !pte.is_present() {
                        continue;
                    }
                    let va = VirtAddr::new(
                        ((pml4_idx as u64) << 39)
                            | ((pdpt_idx as u64) << 30)
                            | ((pd_idx as u64) << 21)
                            | ((pt_idx as u64) << 12),
                    );
                    visit_leaf(pte.addr(), va);
                }
                crate::frame::__pagetable_unregister(pt_pa.raw());
                queue_teardown_reclaimed(reclaimed, pt_pa);
                freed += 1;
            }
            crate::frame::__pagetable_unregister(pd_pa.raw());
            queue_teardown_reclaimed(reclaimed, pd_pa);
            freed += 1;
        }
        crate::frame::__pagetable_unregister(pdpt_pa.raw());
        queue_teardown_reclaimed(reclaimed, pdpt_pa);
        freed += 1;
    }
    freed
}

/// Return the PT-level flags currently set for `virt`, or `None` if
/// unmapped / resolved at a huge-page level. Useful for verifying that
/// a `map_4kb` call preserved the flags the caller requested (especially
/// the PK field, which won't show in a plain `translate` call).
///
/// # Safety
/// `pml4_phys` must be identity-reachable (same as `map_4kb`).
pub unsafe fn flags_at(pml4_phys: PhysAddr, virt: VirtAddr) -> Option<PtFlags> {
    if !is_canonical(virt) {
        return None;
    }
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pml4 = unsafe { &*pml4_phys.kernel_ptr::<PageTable>() };
    let e = pml4.entries[idx.pml4];
    if !e.is_present() {
        return None;
    }
    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pdpt = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pdpt.entries[idx.pdpt];
    if !e.is_present() {
        return None;
    }
    if e.flags().contains(PtFlags::HUGE_PAGE) {
        return None;
    }
    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pd = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pd.entries[idx.pd];
    if !e.is_present() {
        return None;
    }
    if e.flags().contains(PtFlags::HUGE_PAGE) {
        return None;
    }
    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pt = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pt.entries[idx.pt];
    if !e.is_present() {
        return None;
    }
    Some(e.flags())
}

/// Return the flags of whichever leaf actually maps `virt` — 1 GiB, 2 MiB or
/// 4 KiB — together with that leaf's size in bytes.
///
/// [`flags_at`] deliberately returns `None` at a huge leaf, which makes it
/// useless for asking the one question the W^X work needs answered: *is this
/// address executable?* Most of the kernel's own mappings are huge, so a check
/// built on `flags_at` silently passes on every address it cannot see.
///
/// # Safety
/// `pml4_phys` must be identity-reachable (same as `map_4kb`).
pub unsafe fn leaf_flags_at(pml4_phys: PhysAddr, virt: VirtAddr) -> Option<(PtFlags, u64)> {
    if !is_canonical(virt) {
        return None;
    }
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: caller guarantees `pml4_phys` is identity-reachable.
    let pml4 = unsafe { &*pml4_phys.kernel_ptr::<PageTable>() };
    let e = pml4.entries[idx.pml4];
    if !e.is_present() {
        return None;
    }
    // SAFETY: a present non-leaf PML4 entry names a live PDPT frame.
    let pdpt = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pdpt.entries[idx.pdpt];
    if !e.is_present() {
        return None;
    }
    if e.flags().contains(PtFlags::HUGE_PAGE) {
        return Some((e.large_flags(), 1 << 30));
    }
    // SAFETY: a present non-huge PDPT entry names a live PD frame.
    let pd = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pd.entries[idx.pd];
    if !e.is_present() {
        return None;
    }
    if e.flags().contains(PtFlags::HUGE_PAGE) {
        return Some((e.large_flags(), 1 << 21));
    }
    // SAFETY: a present non-huge PD entry names a live PT frame.
    let pt = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pt.entries[idx.pt];
    if !e.is_present() {
        return None;
    }
    Some((e.flags(), 1 << 12))
}

/// Run `f` on the present 4 KiB leaf PTE that maps `virt`, under the per-root
/// page-table walk lock, returning `Some(f(..))`. `None` if `virt` is not
/// mapped by a present 4 KiB leaf (unmapped, or a huge leaf). The lock is held
/// for the whole call so the leaf cannot be freed by a concurrent unmap.
///
/// # Safety
/// `pml4_phys` must be identity-reachable (same as `map_4kb`).
unsafe fn with_leaf_mut<R>(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    f: impl FnOnce(&mut PageTableEntry) -> R,
) -> Option<R> {
    if !is_canonical(virt) {
        return None;
    }
    // Serialise against concurrent map/unmap on the same root.
    let _pt_guard = pt_lock_for(pml4_phys).lock();
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: caller guarantees `pml4_phys` is identity-reachable.
    let pml4 = unsafe { &*pml4_phys.kernel_ptr::<PageTable>() };
    let e = pml4.entries[idx.pml4];
    if !e.is_present() {
        return None;
    }
    // SAFETY: a present non-leaf PML4 entry names a live PDPT frame.
    let pdpt = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pdpt.entries[idx.pdpt];
    if !e.is_present() || e.flags().contains(PtFlags::HUGE_PAGE) {
        return None;
    }
    // SAFETY: a present non-huge PDPT entry names a live PD frame.
    let pd = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pd.entries[idx.pd];
    if !e.is_present() || e.flags().contains(PtFlags::HUGE_PAGE) {
        return None;
    }
    // SAFETY: a present non-huge PD entry names a live PT frame; the walk lock
    // keeps it live for the mutation below.
    let pt = unsafe { &mut *e.addr().kernel_mut_ptr::<PageTable>() };
    let leaf = &mut pt.entries[idx.pt];
    if !leaf.is_present() {
        return None;
    }
    Some(f(leaf))
}

/// Test-and-clear the ACCESSED (A) bit of the 4 KiB leaf mapping `virt`,
/// returning whether it was set — the CLOCK "reference" step used by anon
/// reclaim aging. `None` if `virt` is not mapped by a present 4 KiB leaf
/// (unmapped, or a huge leaf; huge pages are not aged here).
///
/// The A-bit is an APPROXIMATE LRU hint. This clears it in the PTE but issues
/// **no TLB shootdown**, so a CPU holding a cached translation may not re-set A
/// until that entry is naturally evicted. A momentarily-stale reading only
/// makes a hot page look cold for one reclaim pass — recovered by the swap-in
/// fault, which re-sets A — and is never a correctness hazard. Skipping the
/// shootdown deliberately keeps aging off the remote-shootdown path so it can
/// run under a caller's region lock without deadlock. The per-root page-table
/// lock still serialises the read-modify-write against concurrent map/unmap.
///
/// # Safety
/// `pml4_phys` must be identity-reachable (same as `map_4kb`).
pub unsafe fn test_and_clear_accessed(pml4_phys: PhysAddr, virt: VirtAddr) -> Option<bool> {
    use core::sync::atomic::{AtomicU64, Ordering};
    // SAFETY: forwarded to the caller's identity-reachability guarantee.
    unsafe {
        with_leaf_mut(pml4_phys, virt, |leaf| {
            // Clear ONLY the A bit with an atomic AND. The CPU updates the A/D
            // bits asynchronously and does not honor the SW walk lock, so a
            // read-construct-write could clobber a concurrently-set D bit; an
            // atomic mask touches nothing else. `PageTableEntry` is a
            // `repr(transparent)` u64, so the leaf reinterprets as `AtomicU64`;
            // it is 8-byte aligned within a 4 KiB-aligned table and the walk
            // lock keeps it live. Relaxed suffices — A is a hint.
            let atomic = &*(leaf as *mut PageTableEntry as *const AtomicU64);
            let prev = atomic.fetch_and(!PtFlags::ACCESSED.bits(), Ordering::Relaxed);
            prev & PtFlags::ACCESSED.bits() != 0
        })
    }
}

/// Test-only: set the ACCESSED bit on the 4 KiB leaf mapping `virt` so a test
/// can exercise the CLOCK second-chance path deterministically — hardware sets
/// this bit on a real access, which a kernel-test address space (never loaded
/// into `CR3`) does not perform. Returns `true` if a present 4 KiB leaf was
/// updated.
///
/// # Safety
/// `pml4_phys` must be identity-reachable (same as `map_4kb`).
#[doc(hidden)]
pub unsafe fn __set_accessed_for_test(pml4_phys: PhysAddr, virt: VirtAddr) -> bool {
    // SAFETY: forwarded to the caller's identity-reachability guarantee.
    unsafe {
        with_leaf_mut(pml4_phys, virt, |leaf| {
            let set = PtFlags(leaf.flags().bits() | PtFlags::ACCESSED.bits());
            *leaf = PageTableEntry::new(leaf.addr(), set);
        })
    }
    .is_some()
}

/// Resolve the physical address currently mapped at `virt`, if any.
/// Returns `None` when the walk hits a not-present entry. Treats huge
/// pages (1 GiB at PDPT level, 2 MiB at PD level) as first-class —
/// the returned address is the *base* of the huge page, with no
/// offset rollup; callers that need the byte-level phys can add
/// `virt.raw() & (page_size - 1)`.
///
/// # Safety
/// `pml4_phys` must be identity-reachable (same as `map_4kb`).
pub unsafe fn translate(pml4_phys: PhysAddr, virt: VirtAddr) -> Option<PhysAddr> {
    if !is_canonical(virt) {
        return None;
    }
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pml4 = unsafe { &*pml4_phys.kernel_ptr::<PageTable>() };
    let e = pml4.entries[idx.pml4];
    if !e.is_present() {
        return None;
    }
    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pdpt = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pdpt.entries[idx.pdpt];
    if !e.is_present() {
        return None;
    }
    if e.flags().contains(PtFlags::HUGE_PAGE) {
        return Some(PhysAddr::new(
            e.large_addr().raw() + (virt.raw() & ((1 << 30) - 1)),
        ));
    } // 1 GiB
      // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pd = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pd.entries[idx.pd];
    if !e.is_present() {
        return None;
    }
    if e.flags().contains(PtFlags::HUGE_PAGE) {
        return Some(PhysAddr::new(
            e.large_addr().raw() + (virt.raw() & ((1 << 21) - 1)),
        ));
    } // 2 MiB
      // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let pt = unsafe { &*e.addr().kernel_ptr::<PageTable>() };
    let e = pt.entries[idx.pt];
    if !e.is_present() {
        return None;
    }
    Some(e.addr()) // 4 KiB
}

/// Whether no page of `[lo, hi)`, both page aligned, is mapped. An entry without a
/// table is passed over as a whole, so a large empty range is cheap.
///
/// # Safety
/// As [`translate`].
pub unsafe fn range_is_unmapped(pml4_phys: PhysAddr, lo: u64, hi: u64) -> bool {
    let mut at = lo;
    while at < hi {
        let idx = WalkIndices::from_virt(VirtAddr::new(at));
        let mut table = pml4_phys;
        let absent = 'walk: {
            for (index, bytes) in [
                (idx.pml4, 1u64 << 39),
                (idx.pdpt, 1 << 30),
                (idx.pd, 1 << 21),
                (idx.pt, 1 << 12),
            ] {
                // SAFETY: the root by the caller's contract, and below it a table that
                // a present entry of the one above names.
                let entry = unsafe { &*table.kernel_ptr::<PageTable>() }.entries[index];
                if !entry.is_present() {
                    break 'walk bytes;
                }
                if entry.flags().contains(PtFlags::HUGE_PAGE) {
                    return false;
                }
                table = entry.addr();
            }
            return false;
        };
        at = (at & !(absent - 1)).saturating_add(absent);
    }
    true
}

/// Ensure the entry at `slot` references a present, non-huge
/// intermediate table. Allocates a zeroed frame if the slot is empty.
/// Returns the physical address of the next-level table.
///
/// # Safety
/// - `slot` must be a mutable reference to a real PTE slot reachable
///   under the current identity map.
/// - The caller owns the logical mutation window (no other CPU /
///   interrupt path can be walking this subtree).
unsafe fn ensure_next_table(
    slot: &mut PageTableEntry,
    flags: PtFlags,
) -> Result<PhysAddr, MapError> {
    // SAFETY: forwarded caller contract.
    unsafe { next_table(slot, flags, false) }
}

/// [`ensure_next_table`]. With `refusable` a new table of a program that takes a memory
/// cgroup past its `memory.max` is [`MapError::TableRefused`].
///
/// # Safety
/// As [`ensure_next_table`].
unsafe fn next_table(
    slot: &mut PageTableEntry,
    flags: PtFlags,
    refusable: bool,
) -> Result<PhysAddr, MapError> {
    // SAFETY: forwarded caller contract.
    unsafe {
        next_table_charged(slot, flags, |phys| {
            crate::kmem::charge_table(phys, refusable)
        })
    }
}

/// [`ensure_next_table`], where `charge` has somebody charged for a new table of a program.
///
/// # Safety
/// As [`ensure_next_table`].
unsafe fn next_table_charged(
    slot: &mut PageTableEntry,
    flags: PtFlags,
    charge: impl FnOnce(PhysAddr) -> Result<(), crate::reclaim::ReclaimTicket>,
) -> Result<PhysAddr, MapError> {
    if slot.is_present() {
        if slot.flags().contains(PtFlags::HUGE_PAGE) {
            return Err(MapError::EncounteredHugePage);
        }
        return Ok(slot.addr());
    }
    let frame = crate::alloc_frame().map_err(|_| MapError::FrameExhausted)?;
    let phys = frame.start_address();
    // `GFP_PGTABLE_USER`, but not `GFP_PGTABLE_KERNEL`.
    if flags.contains(PtFlags::USER) {
        if let Err(ticket) = charge(phys) {
            crate::frame::free_frame(frame);
            return Err(MapError::TableRefused(ticket));
        }
    }
    crate::frame::__pagetable_register(phys.raw());
    // Caller promises identity-mapped reachability; the unsafe lives
    // inside PageTable::zero_at.
    PageTable::zero_at(phys.kernel_mut_ptr::<PageTable>());
    *slot = PageTableEntry::new(phys, flags);
    Ok(phys)
}

/// Store software-defined non-present leaves (swap entries) for user pages
/// that have no leaf yet, building the page tables above them: `fork` copying
/// a swap entry to the child, and mremap moving one. All of them are stored,
/// or none: a failure clears the ones already written. Tables that a failed
/// call built stay, empty, until the address space or a later unmap frees
/// them.
///
/// A page whose leaf is not empty fails the call with
/// [`MapError::AlreadyMapped`]. No invalidation is needed: a not-present
/// translation is never cached.
///
/// # Safety
/// `pml4_phys` must be a live, identity-reachable user root, and the caller
/// must keep every named page's mapping stable (the owning region lock).
pub(crate) unsafe fn install_nonpresent_leaves(
    pml4_phys: PhysAddr,
    leaves: &[(VirtAddr, u64)],
) -> Result<(), MapError> {
    let _pt_guard = pt_lock_for(pml4_phys).lock();
    let mut failure = None;
    let mut stored = 0usize;
    for &(virt, raw) in leaves {
        debug_assert!(raw != 0 && raw & PtFlags::PRESENT.bits() == 0);
        // SAFETY: forwarded live-root contract, with the root lock held.
        match unsafe { user_leaf_slot(pml4_phys, virt, None) } {
            Ok(slot) if slot.raw() == 0 => *slot = PageTableEntry::from_raw(raw),
            Ok(_) => {
                failure = Some(MapError::AlreadyMapped);
                break;
            }
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
        stored += 1;
    }
    let Some(error) = failure else {
        return Ok(());
    };
    for &(virt, _) in &leaves[..stored] {
        // SAFETY: as above; this call stored the leaf, so its tables exist.
        if let Ok(slot) = unsafe { user_leaf_slot(pml4_phys, virt, None) } {
            *slot = PageTableEntry::EMPTY;
        }
    }
    Err(error)
}

/// [`install_nonpresent_leaves`] for one page that `fork` left without a leaf, in the
/// address space of anybody. The current task swaps the page out and has nothing to do
/// with the page tables that it may need, so whoever is charged for `space` is charged
/// for those. They stay, empty, if the leaf is taken back.
///
/// # Safety
/// `pml4_phys` must be a live, identity-reachable user root, and the record of the page
/// on its way to swap must keep everybody else from its leaf.
pub(crate) unsafe fn install_swap_leaf(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    raw: u64,
    space: &crate::KernelCharge,
) -> Result<(), MapError> {
    debug_assert!(raw != 0 && raw & PtFlags::PRESENT.bits() == 0);
    let _pt_guard = pt_lock_for(pml4_phys).lock();
    // SAFETY: forwarded live-root contract, with the root lock held.
    let slot = unsafe { user_leaf_slot(pml4_phys, virt, Some(space)) }?;
    if slot.raw() != 0 {
        return Err(MapError::AlreadyMapped);
    }
    *slot = PageTableEntry::from_raw(raw);
    Ok(())
}

/// How many page tables are missing above the leaf of user page `virt`.
///
/// # Safety
/// As [`translate`], and the region lock keeps the tables.
pub(crate) unsafe fn missing_tables(pml4_phys: PhysAddr, virt: VirtAddr) -> usize {
    let idx = WalkIndices::from_virt(virt);
    let mut table = pml4_phys;
    for (index, missing) in [(idx.pml4, 3), (idx.pdpt, 2), (idx.pd, 1)] {
        // SAFETY: the root by the caller's contract, and below it a table that a
        // present entry of the one above names.
        let entry = unsafe { &*table.kernel_ptr::<PageTable>() }.entries[index];
        if !entry.is_present() {
            return missing;
        }
        if entry.flags().contains(PtFlags::HUGE_PAGE) {
            break;
        }
        table = entry.addr();
    }
    0
}

/// The level-1 slot of user page `virt`, building the tables above it, for which the
/// current task is charged, or whoever is for `space` if there is one.
///
/// # Safety
/// `pml4_phys` is a live, identity-reachable root whose [`pt_lock_for`] lock
/// the caller holds for as long as it uses the slot.
unsafe fn user_leaf_slot<'a>(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    space: Option<&crate::KernelCharge>,
) -> Result<&'a mut PageTableEntry, MapError> {
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let idx = WalkIndices::from_virt(virt);
    let table_flags = PtFlags::PRESENT | PtFlags::WRITABLE | PtFlags::USER;
    let mut table = pml4_phys;
    for index in [idx.pml4, idx.pdpt, idx.pd] {
        // SAFETY: `table` is the root, or a table a present entry of its
        // parent names; both are identity-reachable, and the root lock
        // excludes every other mutator.
        let entries = unsafe { &mut *table.kernel_mut_ptr::<PageTable>() };
        let slot = &mut entries.entries[index];
        // SAFETY: a live slot under the root lock.
        table = unsafe {
            next_table_charged(slot, table_flags, |phys| match space {
                Some(space) => {
                    space.charge_table(phys);
                    Ok(())
                }
                None => crate::kmem::charge_table(phys, false),
            })?
        };
        promote_intermediate_flags(slot, table_flags);
    }
    // SAFETY: as above, for the level-1 table.
    let leaves = unsafe { &mut *table.kernel_mut_ptr::<PageTable>() };
    Ok(&mut leaves.entries[idx.pt])
}

/// Add permissions required by a new descendant leaf to an existing table
/// descriptor. Leaf permissions remain authoritative: setting USER/WRITABLE
/// here cannot grant either permission through a supervisor/read-only leaf.
#[inline]
fn promote_intermediate_flags(slot: &mut PageTableEntry, required: PtFlags) {
    debug_assert!(slot.is_present());
    debug_assert!(!slot.flags().contains(PtFlags::HUGE_PAGE));
    *slot = PageTableEntry::from_raw(slot.raw() | required.bits());
}
