// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 VMSAv8-64 page-table types and helpers.
//!
//! Spec: `memory/specification/spec.md`. aarch64 uses 64-bit descriptors
//! in a 4-level walk (L0-L3) for 4 KiB pages.

use alloc::vec::Vec;
use core::ptr;

use crate::PhysAddr;

#[cfg(feature = "kernel-test")]
static PUBLISH_BARRIER_SEQUENCES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
static TLBI_BARRIER_SEQUENCES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
static RANGE_L3_WALKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
static TEARDOWN_DETACHED_L1S: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
static TEARDOWN_FREE_BATCHES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Test-only counters for proving multi-leaf helpers amortise architecture
/// barrier sequences. Production builds contain neither counter nor update.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __batch_barrier_counts_for_test() -> (u64, u64) {
    use core::sync::atomic::Ordering;
    (
        PUBLISH_BARRIER_SEQUENCES.load(Ordering::Relaxed),
        TLBI_BARRIER_SEQUENCES.load(Ordering::Relaxed),
    )
}

/// Number of upper-level walks performed by contiguous range helpers. One
/// walk covers every page sharing an L3 table (up to 512 leaves).
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __range_l3_walks_for_test() -> u64 {
    RANGE_L3_WALKS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Test-only cumulative counts for final-root subtree detachment and allocator
/// batches. Production builds contain neither counter nor update.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __teardown_batch_counts_for_test() -> (u64, u64) {
    use core::sync::atomic::Ordering;
    (
        TEARDOWN_DETACHED_L1S.load(Ordering::Relaxed),
        TEARDOWN_FREE_BATCHES.load(Ordering::Relaxed),
    )
}

/// A single 64-bit descriptor.
#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct PageTableEntry(u64);

impl core::fmt::Debug for PageTableEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PTE({:#018x})", self.0)
    }
}

/// Bits in a descriptor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PtFlags(u64);

impl PtFlags {
    pub const VALID: Self = Self(1 << 0);
    /// Bit 1 is 1 for Table (L0-L2) or Page (L3), 0 for Block (L1-L2).
    pub const TYPE_TABLE: Self = Self(1 << 1);
    pub const TYPE_PAGE: Self = Self(1 << 1);

    /// Access Permissions: 00=RW EL1, 01=RW EL1/EL0, 10=RO EL1, 11=RO EL1/EL0.
    pub const AP_RW_EL1: Self = Self(0b00 << 6);
    pub const AP_RW_EL0: Self = Self(0b01 << 6);
    pub const AP_RO_EL1: Self = Self(0b10 << 6);
    pub const AP_RO_EL0: Self = Self(0b11 << 6);

    /// Shareability: 10=Outer, 11=Inner.
    pub const SH_INNER: Self = Self(0b11 << 8);

    /// AP[2], which forbids every store: Linux `PTE_RDONLY`.
    pub const RDONLY: Self = Self(1 << 7);
    /// AP[1]: EL0 can reach the page.
    pub const USER: Self = Self(1 << 6);

    /// Access Flag. The first access to a page without it faults, or sets it
    /// on a CPU with FEAT_HAFDBS. The map functions add it to a kernel leaf;
    /// for a leaf with [`USER`](Self::USER) the caller decides.
    pub const AF: Self = Self(1 << 10);

    /// Dirty Bit Modifier, Linux `PTE_WRITE`: the mapping may write the page.
    /// With [`RDONLY`](Self::RDONLY) beside it the page has not been written
    /// yet, and the first store clears that bit: in hardware on a CPU with
    /// FEAT_HAFDBS level 2, else by way of a permission fault and
    /// [`set_access_flags_4kb`]. Only user leaves have it.
    pub const DBM: Self = Self(1 << 51);
    /// Software bit, Linux `PTE_DIRTY`: the page was written. Needed where the
    /// leaf is read-only now; a writable one says it with its access bits.
    pub const DIRTY: Self = Self(1 << 55);

    /// GP — Guarded Page (ARM DDI0487 D8.4, FEAT_BTI). An indirect branch whose
    /// target lies in a guarded page must land on a `BTI`, `PACIASP` or
    /// `PACIBSP` instruction; otherwise the CPU takes a Branch Target Exception.
    ///
    /// Only set for executable user pages belonging to an image that declared
    /// `GNU_PROPERTY_AARCH64_FEATURE_1_BTI`. The bit is ignored by hardware
    /// without FEAT_BTI, but the loader gates on `bti::caps()` anyway rather than
    /// relying on that.
    pub const GUARDED: Self = Self(1 << 50);

    /// MAIR attribute index (bits 4:2). These MUST match `MAIR_EL1` as
    /// programmed in `frame/src/aarch64/boot.S` and `smp_entry.S`:
    ///
    ///   Attr0 = 0xFF Normal WB, Attr1 = 0x04 Device-nGnRE,
    ///   Attr2 = 0xF0 Normal WB Tagged.
    ///
    /// They did not. `ATTR_NORMAL` named index 0 and `ATTR_DEVICE` index 2
    /// while MAIR had Device at 0 and Normal at 1, so every page this module
    /// mapped as "normal" was mapped Device-nGnRE: uncached, strongly
    /// ordered, faulting on unaligned access. `ATTR_TAGGED` named index 1,
    /// plain Normal WB, so a tagged mapping was never tagged.
    ///
    /// Normal is index 0 on purpose. `map_4kb` composes a leaf as
    /// `default | caller_flags` and an index field cannot be OR-ed, so the
    /// default must contribute zero to bits [4:2]; otherwise asking for
    /// Device would yield `Normal | Device` and map MMIO cacheable.
    ///
    /// Attr3 (Normal Non-cacheable, Linux `MT_NORMAL_NC`) and Attr4
    /// (Device-nGnRnE, Linux `MT_DEVICE_nGnRnE`) are the targets of
    /// `pgprot_writecombine` / `pgprot_noncached` for user leaves; see
    /// `narf_arch::aarch64::mair` for why NARF's indices differ from Linux's.
    pub const ATTR_NORMAL: Self = Self(0 << 2); // Attr0: Normal WB
    pub const ATTR_DEVICE: Self = Self(1 << 2); // Attr1: Device-nGnRE
    pub const ATTR_TAGGED: Self = Self(2 << 2); // Attr2: Normal WB Tagged
    pub const ATTR_NORMAL_NC: Self = Self(3 << 2); // Attr3: Normal Non-cacheable
    pub const ATTR_DEVICE_NGNRNE: Self = Self(4 << 2); // Attr4: Device-nGnRnE
    /// The whole `AttrIndx` field (bits 4:2).
    pub const ATTR_MASK: Self = Self(0b111 << 2);

    /// Execute-never bits.
    pub const UXN: Self = Self(1 << 54);
    pub const PXN: Self = Self(1 << 53);

    pub const EMPTY: Self = Self(0);

    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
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

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// `pte_young`.
    #[inline]
    pub const fn young(self) -> bool {
        self.contains(Self::AF)
    }
    /// `pte_write`, for a user leaf: a store is allowed, be it only after the
    /// access flags say that there was one.
    #[inline]
    pub const fn writable(self) -> bool {
        self.contains(Self::DBM)
    }
    /// `pte_dirty`, for a user leaf.
    #[inline]
    pub const fn dirty(self) -> bool {
        self.contains(Self::DIRTY) || self.writable() && !self.contains(Self::RDONLY)
    }
    /// `pte_mkold`.
    #[inline]
    #[must_use]
    pub const fn old(self) -> Self {
        self.without(Self::AF)
    }
    /// `pte_mkclean`. The next store has to say so again.
    #[inline]
    #[must_use]
    pub const fn clean(self) -> Self {
        Self(self.0 | Self::RDONLY.0).without(Self::DIRTY)
    }
    /// `pte_mkdirty`.
    #[inline]
    #[must_use]
    pub const fn written(self) -> Self {
        let dirty = Self(self.0 | Self::DIRTY.0);
        if self.writable() {
            dirty.without(Self::RDONLY)
        } else {
            dirty
        }
    }
    /// `pte_wrprotect`. What a writable leaf said with its access bits goes to
    /// [`DIRTY`](Self::DIRTY) first, so a dirty leaf stays dirty.
    #[inline]
    #[must_use]
    pub const fn write_protected(self) -> Self {
        let kept = if self.dirty() { Self::DIRTY.0 } else { 0 };
        Self(self.0 | Self::RDONLY.0 | kept).without(Self::DBM)
    }
    /// `pte_modify`: these flags for a leaf that had `old`, with the accessed
    /// and the dirty state it had.
    #[inline]
    #[must_use]
    pub const fn with_state_of(self, old: Self) -> Self {
        let young = Self(self.0 | old.0 & Self::AF.0);
        if old.dirty() {
            young.written()
        } else {
            young
        }
    }

    /// What a 4 KiB leaf has beside the caller's flags.
    #[inline]
    const fn with_page_base(self) -> Self {
        let af = if self.contains(Self::USER) {
            0
        } else {
            Self::AF.0
        };
        Self(
            self.0
                | Self::VALID.0
                | Self::TYPE_PAGE.0
                | Self::SH_INNER.0
                | Self::ATTR_NORMAL.0
                | af,
        )
    }
}

impl core::ops::BitOr for PtFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl PageTableEntry {
    pub const EMPTY: Self = Self(0);

    #[inline]
    pub const fn new(addr: PhysAddr, flags: PtFlags) -> Self {
        // [47:12] is the physical address.
        Self((addr.raw() & 0x0000_FFFF_FFFF_F000) | flags.bits())
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 & 1 == 1
    }
    #[inline]
    pub const fn addr(self) -> PhysAddr {
        PhysAddr::new(self.0 & 0x0000_FFFF_FFFF_F000)
    }
    #[inline]
    pub const fn flags(self) -> PtFlags {
        PtFlags(self.0 & !0x0000_FFFF_FFFF_F000)
    }

    /// Raw 64-bit descriptor.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Rebuild a descriptor from a raw 64-bit value.
    ///
    /// The counterpart of [`PageTableEntry::raw`], for callers that
    /// read-modify-write a live leaf in place — permission flips (`bpf_text`'s
    /// RW→RX seal clears `PXN` and rewrites `AP`) rather than fresh mappings,
    /// where the address bits and descriptor type must survive untouched.
    #[inline]
    pub const fn from_raw(v: u64) -> Self {
        Self(v)
    }
}

/// 4 KiB / 512 entries.
#[repr(C, align(4096))]
pub struct PageTable {
    pub entries: [PageTableEntry; 512],
}

impl core::fmt::Debug for PageTable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let present = self.entries.iter().filter(|e| e.is_valid()).count();
        f.debug_struct("PageTable")
            .field("present_entries", &present)
            .finish_non_exhaustive()
    }
}

impl PageTable {
    pub fn zero_at(ptr: *mut PageTable) {
        // SAFETY: `ptr` is a `*mut PageTable` the caller guarantees points
        // at owned, writable storage for a full `PageTable`; the byte count
        // equals `size_of::<PageTable>()` so the write stays in bounds, and
        // `PageTable` (all-zero `PageTableEntry`s) is valid when zeroed.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            ptr::write_bytes(ptr.cast::<u8>(), 0, core::mem::size_of::<PageTable>());
        }
    }
}

/// Write a value to physical memory using identity-mapped access.
///
/// # Safety
/// `phys` must be the start of writable storage of at least
/// `size_of::<T>()` bytes that is identity-mapped (kernel-window
/// reachable) and aligned for `T`; no other CPU may be reading or
/// writing it concurrently.
pub unsafe fn write_identity<T>(phys: PhysAddr, value: T) {
    // SAFETY: per the fn contract `phys` is identity-mapped writable
    // storage aligned for `T`, so `kernel_mut_ptr::<T>()` is a valid,
    // aligned destination for a single `T` volatile write.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        ptr::write_volatile(phys.kernel_mut_ptr::<T>(), value);
    }
}

use crate::VirtAddr;

/// Read the current TTBR0_EL1 (low-half / user) translation base.
///
/// # Safety
/// `MRS` to a system register at EL1 is always legal.
pub unsafe fn read_ttbr0_el1() -> PhysAddr {
    use core::arch::asm;
    use core::sync::atomic::{compiler_fence, Ordering};

    let v: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: register read at EL1 is defined.
    unsafe {
        asm!(
            "mrs {v}, ttbr0_el1",
            v = out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    // Low bits (ASID / CnP) are not part of the base; the BADDR
    // field lives in [47:1] — mask to page boundary.
    PhysAddr::new(v & 0x0000_FFFF_FFFF_F000)
}

/// Read TTBR1_EL1 (high-half / kernel).
///
/// # Safety
/// `MRS` from a system register at EL1 is always legal; this fn only
/// reads `TTBR1_EL1` and has no other precondition.
pub unsafe fn read_ttbr1_el1() -> PhysAddr {
    use core::arch::asm;
    use core::sync::atomic::{compiler_fence, Ordering};

    let v: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: register read at EL1 is defined.
    unsafe {
        asm!(
            "mrs {v}, ttbr1_el1",
            v = out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    PhysAddr::new(v & 0x0000_FFFF_FFFF_F000)
}

/// Install a fresh TTBR0_EL1. A `DSB ISH; ISB` pair ensures the
/// translation change is observable to later instructions.
///
/// # Safety
/// `root` must point at a valid root table for the low half
/// (user space). Installing garbage kills the low-half mappings
/// immediately, which takes down anything the kernel accesses
/// through identity/user virt — today the NARF kernel runs in the
/// high half (TTBR1) so swapping TTBR0 is safe from the kernel's
/// perspective.
pub unsafe fn write_ttbr0_el1(root: PhysAddr) {
    // SAFETY: forwarded contract; ASID 0 selects the flushing fallback.
    unsafe { write_ttbr0_el1_asid(root, 0) };
}

/// Install `root` in TTBR0_EL1 under a lifetime-scoped process ASID.
///
/// A nonzero ASID preserves cached translations belonging to other address
/// spaces. ASID 0 is the exhaustion/bootstrap fallback and performs a local
/// full EL1 invalidation whenever the root changes. Reinstalling the exact
/// `(root, ASID)` pair is a no-op, which avoids duplicate work when both the
/// scheduler and the user-task wrapper activate the same address space.
///
/// # Safety
/// `root` must remain a valid low-half root for every CPU that can execute
/// with `asid`. A nonzero `asid` must be owned exclusively by this root until
/// a system-wide tag invalidation completes.
pub(crate) unsafe fn write_ttbr0_el1_asid(root: PhysAddr, asid: u16) {
    use core::arch::asm;
    use core::sync::atomic::{compiler_fence, Ordering};

    let next = (root.raw() & 0x0000_FFFF_FFFF_F000) | ((asid as u64) << 48);
    let current: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: TTBR0_EL1 is readable at EL1 and has no memory side effects.
    unsafe {
        asm!(
            "mrs {current}, ttbr0_el1",
            current = out(reg) current,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    if current == next {
        return;
    }

    compiler_fence(Ordering::SeqCst);
    if asid == 0 {
        // SAFETY: ASID 0 may have described a different root on this CPU, so
        // switching it requires invalidating every local EL1 translation.
        unsafe {
            asm!(
                "dsb nsh",
                "msr ttbr0_el1, {next}",
                "isb",
                "tlbi vmalle1",
                "dsb nsh",
                "isb",
                next = in(reg) next,
                options(nostack, preserves_flags),
            );
        }
    } else {
        // SAFETY: the caller guarantees that this ASID is exclusive to `root`.
        // The pre-write DSB completes prior translation-table writes and the
        // ISB makes the new translation context effective before later access.
        unsafe {
            asm!(
                "dsb ish",
                "msr ttbr0_el1, {next}",
                "isb",
                next = in(reg) next,
                options(nostack, preserves_flags),
            );
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Make a freshly-written translation-table descriptor visible to the table
/// walker before the caller touches the VA it describes.
///
/// The architecture does not guarantee that a normal store to a page-table
/// entry is observed by the walker in program order: the walk is a separate
/// observer, so the descriptor write needs a `DSB ISHST` to be ordered ahead of
/// any subsequent access, and an `ISB` before an instruction fetch through the
/// new mapping can be relied on.
///
/// **This was missing from every `map_*` path** while `unmap_4kb` twelve lines
/// below correctly issued `dsb ishst; tlbi vaale1is; dsb ish; isb`. Callers
/// routinely map a page and write through the returned VA immediately —
/// `bpf_arena`'s populate does exactly that — so on real silicon the access
/// could be reordered ahead of the descriptor becoming visible and take a
/// spurious translation fault. QEMU's TCG walker re-reads the tables on every
/// access and so never reproduces it, which is why the boot smokes stayed green;
/// the justification here is the architecture, not the emulator.
///
/// No TLB maintenance: these paths install a mapping where the leaf was
/// **invalid**, and there is no stale valid entry to evict. Changing a live
/// valid entry is break-before-make and belongs with the caller that does it
/// (see `unmap_4kb`, and `bpf_text::seal`'s permission flip).
///
/// # Safety
/// `DSB`/`ISB` at EL1 are unconditional; the caller must have completed the
/// descriptor write before calling.
#[inline]
unsafe fn publish_table_write() {
    use core::sync::atomic::{compiler_fence, Ordering};
    compiler_fence(Ordering::SeqCst);
    #[cfg(feature = "kernel-test")]
    PUBLISH_BARRIER_SEQUENCES.fetch_add(1, Ordering::Relaxed);
    // SAFETY: barriers at EL1 are always legal and have no operands.
    unsafe {
        core::arch::asm!("dsb ishst", "isb", options(nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// Invalidate a single virtual address for every ASID via
/// `TLBI VAAE1IS, xN` with the required barrier dance.
///
/// # The `IS` is load-bearing
///
/// This used to issue `tlbi vae1` — the **non-shareable** form, which
/// invalidates on the issuing PE only. Every caller is mutating a *kernel-half*
/// (TTBR1) mapping, which every CPU shares, so a local-only invalidation leaves
/// peer CPUs holding the stale translation. That is a plain SMP correctness bug,
/// and it was reachable in several shapes:
///
///   * `bpf_text::seal` flips JIT text from `AP_RW | PXN` to `AP_RO`, PXN
///     clear. A peer CPU keeping the pre-flip leaf sees **PXN still set** (so an
///     instruction fetch at the program entry faults at a PC with no extable
///     entry — fatal by design) and **AP=RW** (so the W^X flip bought nothing
///     on that CPU).
///   * `unmap_2mb` / `unmap_1gb` / `bpf_text::unmap_pack` return the frame to
///     the hugepage pool while a peer CPU can still hold an **executable**
///     translation onto it — a stale RX window onto recycled memory. The
///     reclaim path's note that "its VA is never reissued, so a stale TLB entry
///     cannot alias a later mapping" was wrong in the direction that matters:
///     the *frame* is reissued, not the VA.
///
/// The tree already knew the difference — `unmap_4kb` uses an
/// inner-shareable invalidation, and `ioremap`'s module doc explicitly noted
/// that the old `vae1`
/// "covers the local CPU" while assuming a separate IPI paired with it. Nothing
/// issued that IPI for these paths.
///
/// `vaae1is` broadcasts to the whole inner-shareable domain and covers every
/// ASID. The all-ASID form is required because callers mutate both shared
/// TTBR1 mappings and arbitrary process TTBR0 roots while another ASID may be
/// active; encoding ASID 0 would leave nonzero process translations stale.
///
/// # Safety
/// `TLBI`/`DSB`/`ISB` at EL1 are unconditional, but dropping a stale
/// TLB entry only yields a coherent address space when `virt`'s
/// page-table entry has already been updated; the caller must order
/// the descriptor write before this call.
pub unsafe fn tlb_invalidate_va_all_asids_inner_shareable(virt: VirtAddr) {
    use core::arch::asm;
    use core::sync::atomic::{compiler_fence, Ordering};

    compiler_fence(Ordering::SeqCst);
    // SAFETY: TLBI at EL1 is always legal; the VA field is
    // bits [43:0] of the operand (shifted-down by 12).
    // SAFETY: Valid memory or trusted environment
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vaae1is, {a}",
            "dsb ish",
            "isb",
            a = in(reg) (virt.as_u64() >> 12),
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// Retire this CPU's last-level translations of `virt`, in every ASID. For a
/// leaf that became more permissive: another CPU that still has the old
/// translation takes a fault of its own.
///
/// # Safety
/// The descriptor write must precede the call; another CPU must not depend on
/// the old translation being gone.
pub(crate) unsafe fn tlb_invalidate_va_all_asids_local(virt: VirtAddr) {
    use core::arch::asm;
    use core::sync::atomic::{compiler_fence, Ordering};

    compiler_fence(Ordering::SeqCst);
    // SAFETY: EL1 barriers and TLBI are unconditional; the VA field is bits
    // [43:0] of the operand, shifted down by 12, and bits [63:48] (the TTL
    // hint and, for other operations, the ASID) stay zero.
    unsafe {
        asm!(
            "dsb nshst",
            "tlbi vaale1, {a}",
            "dsb nsh",
            "isb",
            a = in(reg) ((virt.as_u64() >> 12) & 0xFFF_FFFF_FFFF),
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// Invalidate a contiguous 4 KiB run for every ASID with one barrier pair.
///
/// The architecture still receives one last-level TLBI operand per page, but
/// the expensive `DSB ISHST` / `DSB ISH` / `ISB` sequence brackets the whole
/// transaction instead of every leaf. The caller must have cleared all leaves
/// before invoking this helper.
unsafe fn tlb_invalidate_4kb_range_all_asids_inner_shareable(base: VirtAddr, pages: u64) {
    use core::arch::asm;
    use core::sync::atomic::{compiler_fence, Ordering};

    if pages == 0 {
        return;
    }
    compiler_fence(Ordering::SeqCst);
    #[cfg(feature = "kernel-test")]
    TLBI_BARRIER_SEQUENCES.fetch_add(1, Ordering::Relaxed);
    // SAFETY: EL1 barrier and TLBI operations are unconditional. VAs are
    // page-aligned by the caller and encoded shifted down by 12.
    unsafe { asm!("dsb ishst", options(nostack, preserves_flags)) };
    for page in 0..pages {
        let va_page = (base.as_u64() >> 12) + page;
        // SAFETY: as above — unconditional EL1 TLBI over a page-aligned VA.
        unsafe {
            asm!(
                "tlbi vaale1is, {va}",
                va = in(reg) va_page,
                options(nostack, preserves_flags),
            );
        }
    }
    // SAFETY: as above — unconditional EL1 barrier pair.
    unsafe { asm!("dsb ish", "isb", options(nostack, preserves_flags)) };
    compiler_fence(Ordering::SeqCst);
}

// ── Errors ──────────────────────────────────────────────────────────

/// Errors from `new_user_ttbr0` and related primitives.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PageTableAllocError {
    NoFrame,
}

/// Errors from `map_4kb`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MapError {
    NonCanonical,
    UnalignedVirt,
    UnalignedPhys,
    AlreadyMapped,
    EncounteredBlock,
    NoFrame,
    /// No valid leaf covers the target virtual address. Raised by
    /// [`protect_4kb`], which rewrites an existing leaf rather than
    /// installing one.
    NotMapped,
}

// ── Allocation ──────────────────────────────────────────────────────

/// Allocate a fresh zeroed root for a user-mode address space.
/// aarch64's split translation (TTBR0 low, TTBR1 high) means the
/// low-half root starts empty — the kernel lives in TTBR1 and is
/// unaffected by whatever we install in TTBR0.
///
/// # Safety
/// Caller must run with the MMU up and the frame allocator's
/// output identity-mapped (standard NARF boot state).
pub unsafe fn new_user_ttbr0() -> Result<PhysAddr, PageTableAllocError> {
    let frame = crate::frame::alloc_frame().map_err(|_| PageTableAllocError::NoFrame)?;
    let phys = frame.start_address();
    // SAFETY: frame is identity-mapped per the allocator's
    // contract; 4 KiB write is aligned.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        ptr::write_bytes(
            phys.kernel_mut_ptr::<u8>(),
            0,
            core::mem::size_of::<PageTable>(),
        );
    }
    Ok(phys)
}

// ── 4 KiB mapping walk ──────────────────────────────────────────────

/// Indices into the 4-level walk for a 4 KiB page.
struct WalkIndices {
    l0: usize,
    l1: usize,
    l2: usize,
    l3: usize,
}

impl WalkIndices {
    fn from_virt(v: VirtAddr) -> Self {
        let a = v.as_u64();
        Self {
            l0: ((a >> 39) & 0x1FF) as usize,
            l1: ((a >> 30) & 0x1FF) as usize,
            l2: ((a >> 21) & 0x1FF) as usize,
            l3: ((a >> 12) & 0x1FF) as usize,
        }
    }
}

// ── Per-page-table-root mutation lock ──────────────────────────────
//
// Threads sharing one TTBR0 may fault, mprotect, and unmap concurrently on
// different CPUs. In particular, two `ensure_next_table` calls racing on the
// same empty descriptor can otherwise publish different child tables, leaking
// one and orphaning any leaves installed through it. Shard by root page so
// unrelated address spaces still mutate in parallel, matching x86_64.
const PT_LOCK_SHARDS: usize = 64;

#[repr(align(64))]
struct PtLock(narf_lib::sync::IrqSafeSpinLock<()>);

impl PtLock {
    const fn new() -> Self {
        Self(narf_lib::sync::IrqSafeSpinLock::new(()))
    }
}

static PT_LOCKS: [PtLock; PT_LOCK_SHARDS] = [const { PtLock::new() }; PT_LOCK_SHARDS];

#[inline]
pub(crate) fn pt_lock_for(root: PhysAddr) -> &'static narf_lib::sync::IrqSafeSpinLock<()> {
    &PT_LOCKS[((root.raw() >> 12) as usize) & (PT_LOCK_SHARDS - 1)].0
}

/// Tear down every subtree of a user-mode TTBR0 root and return the root frame
/// itself to the allocator after data-page backing has already been released.
///
/// This compatibility entry point ignores residual leaf descriptors. Final
/// address-space teardown uses [`free_user_ttbr0_tree_with_4kb_leaves`] so it
/// can retire reverse-map ownership before releasing backing.
///
/// # Safety
/// Same root-ownership contract as
/// [`free_user_ttbr0_tree_with_4kb_leaves`]. Every data-page owner must already
/// be retired and no CPU may be using `root` as its active TTBR0.
pub unsafe fn free_user_ttbr0_tree(root: PhysAddr) {
    // SAFETY: forwarded from the caller; no leaf state is consumed.
    unsafe { free_user_ttbr0_tree_with_4kb_leaves(root, |_, _, _| {}) };
}

/// Tear down every subtree of a user-mode TTBR0 root and return
/// the root frame itself to the allocator, visiting each present 4 KiB leaf
/// before its containing page table is reclaimed.
///
/// AArch64 user TTBR0 starts empty (the kernel lives in TTBR1 per
/// `new_user_ttbr0`'s comment) so every present entry in the root
/// is user-private — no kernel-half to skip. Walks all four levels
/// (L0 → L1 → L2 → L3), freeing intermediate page-table frames on
/// the way back up. Leaf L3 entries are reported to `visit_leaf`, with whether
/// the leaf was written, but their mapped data frames are never dereferenced
/// or freed here.
/// Valid L0 table descriptors are detached under the root shard; the inactive
/// subtrees are walked and batch-returned after that shard is released.
///
/// Reference: ARM ARM (DDI 0487 §D8) translation-table descriptor
/// formats — bit 0 = VALID, bit 1 = TYPE (1 = table at L0/L1/L2,
/// page at L3; 0 = block stop). Block entries at L1/L2 (1 GiB /
/// 2 MiB pages) are skipped.
///
/// # Safety
/// - `root` must be identity-reachable (allocator contract).
/// - Every 4 KiB data-page backing frame must remain live through its callback.
///   The callback must retire any external ownership before the caller releases
///   that backing. Block mappings are skipped and must already be retired.
/// - No CPU may be using `root` as its active TTBR0.
/// - Valid L0 table descriptors are detached before traversal, so
///   `visit_leaf` runs without a page-table lock held.
pub(crate) unsafe fn free_user_ttbr0_tree_with_4kb_leaves(
    root: PhysAddr,
    mut visit_leaf: impl FnMut(PhysAddr, VirtAddr, bool),
) {
    use crate::frame::{free_unique_frame_batch, PhysFrame};
    const FREE_BATCH_FRAMES: usize = 64;

    #[inline]
    fn flush_reclaimed(frames: &mut Vec<PhysFrame>) {
        if frames.is_empty() {
            return;
        }
        // SAFETY: TTBR0 tables are private to this final inactive root and
        // page-table frames are never COW-shared.
        unsafe { free_unique_frame_batch(frames) };
        frames.clear();
        #[cfg(feature = "kernel-test")]
        TEARDOWN_FREE_BATCHES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    fn queue_reclaimed(frames: &mut Vec<PhysFrame>, phys: PhysAddr) {
        frames.push(PhysFrame::new(phys));
        if frames.len() == FREE_BATCH_FRAMES {
            flush_reclaimed(frames);
        }
    }

    if root.raw() == 0 {
        return;
    }
    // Reserve before taking the IRQ-safe root shard so detachment cannot grow
    // the vector while interrupts are disabled.
    let mut detached_l1s = Vec::with_capacity(512);
    {
        let _guard = pt_lock_for(root).lock();
        // SAFETY: identity-reachable per caller contract.
        let l0 = unsafe { &mut *root.kernel_mut_ptr::<PageTable>() };
        for l0_idx in 0..512usize {
            let l0e = l0.entries[l0_idx];
            if !entry_is_table(l0e) {
                continue;
            }
            detached_l1s.push((l0_idx, l0e.addr()));
            l0.entries[l0_idx] = PageTableEntry::EMPTY;
        }
    }
    #[cfg(feature = "kernel-test")]
    TEARDOWN_DETACHED_L1S.fetch_add(
        detached_l1s.len() as u64,
        core::sync::atomic::Ordering::Relaxed,
    );

    // The final-owner contract guarantees this root is inactive. Reclaiming
    // detached tables and entering allocator/COW locks therefore needs no root
    // shard and cannot block unrelated mutations that hash to the same shard.
    let mut reclaimed = Vec::with_capacity(FREE_BATCH_FRAMES);
    for (l0_idx, l1_pa) in detached_l1s {
        // SAFETY: same.
        let l1 = unsafe { &mut *l1_pa.kernel_mut_ptr::<PageTable>() };
        for l1_idx in 0..512usize {
            let l1e = l1.entries[l1_idx];
            if !entry_is_table(l1e) {
                continue;
            }
            let l2_pa = l1e.addr();
            // SAFETY: same.
            let l2 = unsafe { &mut *l2_pa.kernel_mut_ptr::<PageTable>() };
            for l2_idx in 0..512usize {
                let l2e = l2.entries[l2_idx];
                if !entry_is_table(l2e) {
                    continue;
                }
                let l3_pa = l2e.addr();
                // L3 — visit valid Page descriptors while their backing stays
                // live, then reclaim the leaf-level table itself.
                // SAFETY: verified table descriptor in a detached, inactive
                // user tree.
                let l3 = unsafe { &*l3_pa.kernel_ptr::<PageTable>() };
                for l3_idx in 0..512usize {
                    let l3e = l3.entries[l3_idx];
                    if !l3e.is_valid() || l3e.raw() & 0b11 != 0b11 {
                        continue;
                    }
                    let va = VirtAddr::new(
                        ((l0_idx as u64) << 39)
                            | ((l1_idx as u64) << 30)
                            | ((l2_idx as u64) << 21)
                            | ((l3_idx as u64) << 12),
                    );
                    visit_leaf(l3e.addr(), va, l3e.flags().dirty());
                }
                queue_reclaimed(&mut reclaimed, l3_pa);
            }
            queue_reclaimed(&mut reclaimed, l2_pa);
        }
        queue_reclaimed(&mut reclaimed, l1_pa);
    }
    queue_reclaimed(&mut reclaimed, root);
    flush_reclaimed(&mut reclaimed);
}

/// aarch64 "canonical": top 16 bits are either all-0 (low half /
/// user) or all-1 (high half / kernel).
fn is_canonical(v: VirtAddr) -> bool {
    let top = v.as_u64() >> 48;
    top == 0x0000 || top == 0xFFFF
}

/// Install a next-level table descriptor at `entry`, allocating a
/// fresh frame if the entry is currently empty. Returns the phys
/// address of the next-level table.
unsafe fn ensure_next_table(entry: &mut PageTableEntry) -> Result<PhysAddr, MapError> {
    if entry.is_valid() {
        // Must be a TABLE (bit 1 = 1) — BLOCK entries stop the walk.
        if (entry.0 & 0b11) != 0b11 {
            return Err(MapError::EncounteredBlock);
        }
        return Ok(entry.addr());
    }
    let frame = crate::frame::alloc_frame().map_err(|_| MapError::NoFrame)?;
    let next = frame.start_address();
    // Zero the new table.
    // SAFETY: identity-mapped frame.
    unsafe {
        ptr::write_bytes(
            next.kernel_mut_ptr::<u8>(),
            0,
            core::mem::size_of::<PageTable>(),
        );
    }
    // Table descriptor: low bits 0b11 = valid + table.
    *entry = PageTableEntry(next.raw() | 0b11);
    Ok(next)
}

/// Map one naturally aligned 2 MiB L2 block.
///
/// # Safety
/// Same root/identity-map contract as [`map_4kb`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub unsafe fn map_2mb(
    root: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    let _guard = pt_lock_for(root).lock();
    unsafe { map_2mb_locked(root, virt, phys, flags) }
}

/// [`map_2mb`] with this root's mutation lock already held.
///
/// # Safety
/// The caller must uphold [`map_2mb`]'s contract and hold [`pt_lock_for`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub(crate) unsafe fn map_2mb_locked(
    root: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    const SIZE: u64 = 2 * 1024 * 1024;
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.as_u64() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedVirt);
    }
    if phys.raw() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedPhys);
    }
    let idx = WalkIndices::from_virt(virt);
    let l0 = unsafe { &mut *root.kernel_mut_ptr::<PageTable>() };
    let l1_phys = unsafe { ensure_next_table(&mut l0.entries[idx.l0])? };
    let l1 = unsafe { &mut *l1_phys.kernel_mut_ptr::<PageTable>() };
    let l2_phys = unsafe { ensure_next_table(&mut l1.entries[idx.l1])? };
    let l2 = unsafe { &mut *l2_phys.kernel_mut_ptr::<PageTable>() };
    if l2.entries[idx.l2].is_valid() {
        return Err(MapError::AlreadyMapped);
    }
    let base = PtFlags::VALID | PtFlags::AF | PtFlags::SH_INNER | PtFlags::ATTR_NORMAL;
    l2.entries[idx.l2] = PageTableEntry::new(phys, base | flags);
    // SAFETY: publish the descriptor before returning — see `publish_table_write`.
    unsafe { publish_table_write() };
    unsafe { tlb_invalidate_va_all_asids_inner_shareable(virt) };
    Ok(())
}

/// Map one naturally aligned 1 GiB L1 block.
///
/// # Safety
/// Same root/identity-map contract as [`map_4kb`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub unsafe fn map_1gb(
    root: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    let _guard = pt_lock_for(root).lock();
    unsafe { map_1gb_locked(root, virt, phys, flags) }
}

/// [`map_1gb`] with this root's mutation lock already held.
///
/// # Safety
/// The caller must uphold [`map_1gb`]'s contract and hold [`pt_lock_for`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub(crate) unsafe fn map_1gb_locked(
    root: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    const SIZE: u64 = 1024 * 1024 * 1024;
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.as_u64() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedVirt);
    }
    if phys.raw() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedPhys);
    }
    let idx = WalkIndices::from_virt(virt);
    let l0 = unsafe { &mut *root.kernel_mut_ptr::<PageTable>() };
    let l1_phys = unsafe { ensure_next_table(&mut l0.entries[idx.l0])? };
    let l1 = unsafe { &mut *l1_phys.kernel_mut_ptr::<PageTable>() };
    if l1.entries[idx.l1].is_valid() {
        return Err(MapError::AlreadyMapped);
    }
    let base = PtFlags::VALID | PtFlags::AF | PtFlags::SH_INNER | PtFlags::ATTR_NORMAL;
    l1.entries[idx.l1] = PageTableEntry::new(phys, base | flags);
    // SAFETY: publish the descriptor before returning — see `publish_table_write`.
    unsafe { publish_table_write() };
    unsafe { tlb_invalidate_va_all_asids_inner_shareable(virt) };
    Ok(())
}

/// Remove a 2 MiB L2 block and return its physical base.
///
/// # Safety
/// Same root/identity-map contract as [`unmap_4kb`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub unsafe fn unmap_2mb(root: PhysAddr, virt: VirtAddr) -> Result<PhysAddr, MapError> {
    let _guard = pt_lock_for(root).lock();
    unsafe { unmap_2mb_locked(root, virt) }
}

/// [`unmap_2mb`] with this root's mutation lock already held.
///
/// # Safety
/// The caller must uphold [`unmap_2mb`]'s contract and hold [`pt_lock_for`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub(crate) unsafe fn unmap_2mb_locked(
    root: PhysAddr,
    virt: VirtAddr,
) -> Result<PhysAddr, MapError> {
    const SIZE: u64 = 2 * 1024 * 1024;
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.as_u64() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let idx = WalkIndices::from_virt(virt);
    let l0 = unsafe { &mut *root.kernel_mut_ptr::<PageTable>() };
    let l0e = l0.entries[idx.l0];
    if !l0e.is_valid() || (l0e.0 & 0b11) != 0b11 {
        return Err(MapError::AlreadyMapped);
    }
    let l1 = unsafe { &mut *l0e.addr().kernel_mut_ptr::<PageTable>() };
    let l1e = l1.entries[idx.l1];
    if !l1e.is_valid() || (l1e.0 & 0b11) != 0b11 {
        return Err(MapError::AlreadyMapped);
    }
    let l2 = unsafe { &mut *l1e.addr().kernel_mut_ptr::<PageTable>() };
    let leaf = l2.entries[idx.l2];
    if !leaf.is_valid() || (leaf.0 & 0b10) != 0 {
        return Err(MapError::AlreadyMapped);
    }
    l2.entries[idx.l2] = PageTableEntry::EMPTY;
    unsafe { tlb_invalidate_va_all_asids_inner_shareable(virt) };
    Ok(leaf.addr())
}

/// Remove a 1 GiB L1 block and return its physical base.
///
/// # Safety
/// Same root/identity-map contract as [`unmap_4kb`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub unsafe fn unmap_1gb(root: PhysAddr, virt: VirtAddr) -> Result<PhysAddr, MapError> {
    let _guard = pt_lock_for(root).lock();
    unsafe { unmap_1gb_locked(root, virt) }
}

/// [`unmap_1gb`] with this root's mutation lock already held.
///
/// # Safety
/// The caller must uphold [`unmap_1gb`]'s contract and hold [`pt_lock_for`].
#[allow(clippy::undocumented_unsafe_blocks)]
pub(crate) unsafe fn unmap_1gb_locked(
    root: PhysAddr,
    virt: VirtAddr,
) -> Result<PhysAddr, MapError> {
    const SIZE: u64 = 1024 * 1024 * 1024;
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.as_u64() & (SIZE - 1) != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let idx = WalkIndices::from_virt(virt);
    let l0 = unsafe { &mut *root.kernel_mut_ptr::<PageTable>() };
    let l0e = l0.entries[idx.l0];
    if !l0e.is_valid() || (l0e.0 & 0b11) != 0b11 {
        return Err(MapError::AlreadyMapped);
    }
    let l1 = unsafe { &mut *l0e.addr().kernel_mut_ptr::<PageTable>() };
    let leaf = l1.entries[idx.l1];
    if !leaf.is_valid() || (leaf.0 & 0b10) != 0 {
        return Err(MapError::AlreadyMapped);
    }
    l1.entries[idx.l1] = PageTableEntry::EMPTY;
    unsafe { tlb_invalidate_va_all_asids_inner_shareable(virt) };
    Ok(leaf.addr())
}

/// Map `virt` to `phys` at 4 KiB granularity under `root`.
///
/// # Safety
/// - `root` must point at a valid aarch64 root translation table
///   whose storage is identity-mapped in the currently-active
///   mappings.
/// - The root must remain live; concurrent mutation is serialized by a
///   root-sharded IRQ-safe lock.
pub unsafe fn map_4kb(
    root: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    let _guard = pt_lock_for(root).lock();
    // SAFETY: the public contract is forwarded while the root lock is held.
    unsafe { map_4kb_locked(root, virt, phys, flags, true) }
}

/// Install one leaf with this root's mutation lock already held.
///
/// # Safety
/// The caller must uphold [`map_4kb`]'s contract and hold [`pt_lock_for`].
unsafe fn map_4kb_locked(
    root: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
    publish: bool,
) -> Result<(), MapError> {
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.as_u64() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    if phys.raw() & 0xFFF != 0 {
        return Err(MapError::UnalignedPhys);
    }

    let idx = WalkIndices::from_virt(virt);

    // SAFETY: `root` is identity-mapped per caller contract.
    let l0 = unsafe { &mut *(root.kernel_mut_ptr::<PageTable>()) };
    // SAFETY: `&mut l0.entries[idx.l0]` borrows a live L0 entry of the
    // table just dereferenced; `ensure_next_table` only allocates an
    // identity-mapped frame and writes a table descriptor through it.
    // SAFETY: Valid memory or trusted environment
    let l1_phys = unsafe { ensure_next_table(&mut l0.entries[idx.l0])? };

    // SAFETY: `l1_phys` is the L1 table phys addr `ensure_next_table`
    // just returned — an identity-mapped, page-aligned `PageTable`.
    // SAFETY: Valid memory or trusted environment
    let l1 = unsafe { &mut *(l1_phys.kernel_mut_ptr::<PageTable>()) };
    // SAFETY: as above; borrows a live entry of the L1 table.
    let l2_phys = unsafe { ensure_next_table(&mut l1.entries[idx.l1])? };

    // SAFETY: `l2_phys` is the identity-mapped L2 table phys addr
    // returned by `ensure_next_table`.
    // SAFETY: Valid memory or trusted environment
    let l2 = unsafe { &mut *(l2_phys.kernel_mut_ptr::<PageTable>()) };
    // SAFETY: as above; borrows a live entry of the L2 table.
    let l3_phys = unsafe { ensure_next_table(&mut l2.entries[idx.l2])? };

    // SAFETY: `l3_phys` is the identity-mapped L3 table phys addr
    // returned by `ensure_next_table`.
    // SAFETY: Valid memory or trusted environment
    let l3 = unsafe { &mut *(l3_phys.kernel_mut_ptr::<PageTable>()) };
    if l3.entries[idx.l3].is_valid() {
        return Err(MapError::AlreadyMapped);
    }
    l3.entries[idx.l3] = PageTableEntry::new(phys, flags.with_page_base());
    if publish {
        // SAFETY: publish the descriptor before returning — see
        // `publish_table_write`.
        unsafe { publish_table_write() };
    }
    Ok(())
}

/// Install scatter leaves while caching the current L3 table.
///
/// Returns whether any non-lazy backing entry was attempted plus the first
/// error. The caller holds the root lock and performs the publication barrier.
unsafe fn map_4kb_scatter_range_locked(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: &mut impl FnMut(usize, PhysAddr) -> PtFlags,
) -> (bool, Result<(), MapError>) {
    // SAFETY: root is identity-reachable and protected by its mutation lock.
    let l0 = unsafe { &mut *(root.kernel_mut_ptr::<PageTable>()) };
    let mut cached_key = usize::MAX;
    let mut cached_l3: *mut PageTable = core::ptr::null_mut();
    let mut attempted = false;

    for (index, phys) in backing.iter().copied().enumerate() {
        if phys.raw() == 0 {
            continue;
        }
        attempted = true;
        let flags = flags_for(index, phys);
        let virt = VirtAddr::new(base.as_u64() + index as u64 * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.l0 << 18) | (idx.l1 << 9) | idx.l2;
        if key != cached_key {
            cached_key = key;
            #[cfg(feature = "kernel-test")]
            RANGE_L3_WALKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);

            // SAFETY: each live table is identity-reachable and every missing
            // level is allocated while the root mutation lock remains held.
            let l1_phys = match unsafe { ensure_next_table(&mut l0.entries[idx.l0]) } {
                Ok(phys) => phys,
                Err(error) => return (attempted, Err(error)),
            };
            // SAFETY: ensure_next_table returned a verified table descriptor.
            let l1 = unsafe { &mut *(l1_phys.kernel_mut_ptr::<PageTable>()) };
            // SAFETY: as above — `l1` is root-locked and identity-reachable.
            let l2_phys = match unsafe { ensure_next_table(&mut l1.entries[idx.l1]) } {
                Ok(phys) => phys,
                Err(error) => return (attempted, Err(error)),
            };
            // SAFETY: ensure_next_table returned a verified table descriptor.
            let l2 = unsafe { &mut *(l2_phys.kernel_mut_ptr::<PageTable>()) };
            // SAFETY: as above — `l2` is root-locked and identity-reachable.
            let l3_phys = match unsafe { ensure_next_table(&mut l2.entries[idx.l2]) } {
                Ok(phys) => phys,
                Err(error) => return (attempted, Err(error)),
            };
            cached_l3 = l3_phys.kernel_mut_ptr::<PageTable>();
        }

        // SAFETY: cached_l3 was obtained for this complete upper-index tuple,
        // and the held root lock prevents descriptor replacement.
        let l3 = unsafe { &mut *cached_l3 };
        if l3.entries[idx.l3].is_valid() {
            return (attempted, Err(MapError::AlreadyMapped));
        }
        l3.entries[idx.l3] = PageTableEntry::new(phys, flags.with_page_base());
    }
    (attempted, Ok(()))
}

/// Map scatter backing while taking the root mutation lock and descriptor
/// publication barrier once. Zero physical entries are lazy holes.
///
/// On failure, earlier leaves remain installed; transactional callers must
/// tear them down, matching the x86_64 helper's contract.
///
/// # Safety
/// Same live-root and identity-map contract as [`map_4kb`] for the complete
/// range and every non-zero physical entry.
pub unsafe fn map_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    mut flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
) -> Result<(), MapError> {
    if !is_canonical(base) || base.as_u64() & 0xFFF != 0 {
        return Err(if is_canonical(base) {
            MapError::UnalignedVirt
        } else {
            MapError::NonCanonical
        });
    }
    let span = (backing.len() as u64)
        .checked_mul(4096)
        .ok_or(MapError::NonCanonical)?;
    let end = base
        .as_u64()
        .checked_add(span)
        .ok_or(MapError::NonCanonical)?;
    if !backing.is_empty() {
        let last = VirtAddr::new(end - 1);
        if !is_canonical(last) || ((base.as_u64() ^ last.as_u64()) & (1 << 47)) != 0 {
            return Err(MapError::NonCanonical);
        }
    }
    if backing
        .iter()
        .any(|phys| phys.raw() != 0 && phys.raw() & 0xFFF != 0)
    {
        return Err(MapError::UnalignedPhys);
    }

    let _guard = pt_lock_for(root).lock();
    // SAFETY: complete input validation and the root lock are above.
    let (attempted, result) =
        unsafe { map_4kb_scatter_range_locked(root, base, backing, &mut flags_for) };
    if attempted {
        // SAFETY: every descriptor write (including an intermediate table
        // created before a later error) precedes this batch publication.
        unsafe { publish_table_write() };
    }
    result
}

/// What [`update_4kb_range_existing`] makes of one present leaf.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LeafUpdate {
    Keep,
    /// The same frame with other flags. Only the access flag, the access
    /// permissions, DBM and the software bits may change: for the rest the
    /// architecture demands break-before-make.
    Flags(PtFlags),
    Remove,
}

/// Replace `leaf` by what `new` makes of it and return what was there. With
/// FEAT_HAFDBS the CPU sets AF and clears AP[2] on its own and does not know
/// the root lock, so the store is a compare-exchange: an update that lands
/// after `new` looked is seen by another look, and one that comes after the
/// store meets the new leaf (Linux `__ptep_set_wrprotect`,
/// `__ptep_test_and_clear_young`).
#[inline]
fn replace_leaf(
    leaf: &mut PageTableEntry,
    mut new: impl FnMut(PageTableEntry) -> PageTableEntry,
) -> PageTableEntry {
    use core::sync::atomic::{AtomicU64, Ordering};
    // `PageTableEntry` is a `repr(transparent)` u64.
    // SAFETY: the exclusive borrow is an aligned, live u64; every other access
    // to it while it lasts is the hardware walker's.
    let slot = unsafe { AtomicU64::from_ptr(core::ptr::from_mut(leaf).cast::<u64>()) };
    let mut old = slot.load(Ordering::Relaxed);
    loop {
        let wanted = new(PageTableEntry::from_raw(old)).raw();
        if wanted == old {
            return PageTableEntry::from_raw(old);
        }
        match slot.compare_exchange_weak(old, wanted, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return PageTableEntry::from_raw(old),
            Err(now) => old = now,
        }
    }
}

/// The L3 table that covers `idx`, or `None` where a level is missing.
///
/// # Safety
/// `root` must be live and kernel-reachable, with its mutation lock held.
unsafe fn existing_l3(
    root: PhysAddr,
    idx: &WalkIndices,
) -> Result<Option<*mut PageTable>, MapError> {
    let mut table = root;
    for index in [idx.l0, idx.l1, idx.l2] {
        // SAFETY: the root, or a verified table descriptor below it, which the
        // root lock keeps in place.
        let entry = unsafe { (*table.kernel_ptr::<PageTable>()).entries[index] };
        if !entry.is_valid() {
            return Ok(None);
        }
        if !entry_is_table(entry) {
            return Err(MapError::EncounteredBlock);
        }
        table = entry.addr();
    }
    Ok(Some(table.kernel_mut_ptr::<PageTable>()))
}

/// Whether `pages` pages from `base` are a run in one half of the address space.
fn check_range(base: VirtAddr, pages: u64) -> Result<(), MapError> {
    if !is_canonical(base) {
        return Err(MapError::NonCanonical);
    }
    if base.as_u64() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let span = pages.checked_mul(4096).ok_or(MapError::NonCanonical)?;
    let end = base
        .as_u64()
        .checked_add(span)
        .ok_or(MapError::NonCanonical)?;
    if pages != 0 {
        let last = VirtAddr::new(end - 1);
        if !is_canonical(last) || ((base.as_u64() ^ last.as_u64()) & (1 << 47)) != 0 {
            return Err(MapError::NonCanonical);
        }
    }
    Ok(())
}

/// Rewrite a scatter-backed 4 KiB run under one root lock and with one TLBI
/// sequence. Zero physical entries end up unmapped.
///
/// A leaf that keeps its frame and its memory type is changed in place, as
/// Linux `change_pte_range` does it: the architecture demands
/// break-before-make only for another output address, memory type or
/// shareability. Such a leaf keeps its accessed and dirty state, and
/// `kept(index, flags)` gets the flags it had. Where one of those does change,
/// the old leaf is cleared and its TLBI complete before the new one is stored.
/// A page without a leaf gets one.
///
/// This is the batched permission-rewrite primitive used by `mprotect`. On
/// failure, what was rewritten so far remains, and no stale translation of it.
///
/// # Safety
/// Same live-root and identity-map contract as [`map_4kb_scatter_range`]. The
/// caller must keep every non-zero backing frame live through the complete
/// transaction.
pub unsafe fn rewrite_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    mut flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
    mut kept: impl FnMut(usize, PtFlags),
) -> Result<(), MapError> {
    let pages = backing.len() as u64;
    check_range(base, pages)?;
    if backing
        .iter()
        .any(|phys| phys.raw() != 0 && phys.raw() & 0xFFF != 0)
    {
        return Err(MapError::UnalignedPhys);
    }

    let _guard = pt_lock_for(root).lock();
    let mut cached_key = usize::MAX;
    let mut cached_l3: Option<*mut PageTable> = None;
    let mut changed = false;
    let mut created = false;
    let mut result = Ok(());
    for (index, phys) in backing.iter().copied().enumerate() {
        let virt = VirtAddr::new(base.as_u64() + index as u64 * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.l0 << 18) | (idx.l1 << 9) | idx.l2;
        if key != cached_key {
            #[cfg(feature = "kernel-test")]
            RANGE_L3_WALKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            // SAFETY: the caller's live root, under its lock.
            match unsafe { existing_l3(root, &idx) } {
                Ok(l3) => cached_l3 = l3,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
            cached_key = key;
        }
        let Some(l3) = cached_l3 else {
            if phys.raw() == 0 {
                continue;
            }
            // SAFETY: the missing levels are created under the same lock.
            let mapped = unsafe { map_4kb_locked(root, virt, phys, flags_for(index, phys), false) };
            if let Err(error) = mapped {
                result = Err(error);
                break;
            }
            created = true;
            // The next page finds the table just created.
            cached_key = usize::MAX;
            continue;
        };
        // SAFETY: `l3` came from this key's verified descriptors and the root
        // lock keeps it in place.
        let leaf = unsafe { &mut (*l3).entries[idx.l3] };
        if phys.raw() == 0 {
            if leaf.is_valid() {
                replace_leaf(leaf, |_| PageTableEntry::EMPTY);
                changed = true;
            }
            continue;
        }
        let flags = flags_for(index, phys).with_page_base();
        let fixed = PtFlags::ATTR_MASK.bits() | PtFlags::SH_INNER.bits();
        let in_place =
            leaf.is_valid() && leaf.addr() == phys && (leaf.raw() ^ flags.bits()) & fixed == 0;
        if in_place {
            let old = replace_leaf(leaf, |old| {
                PageTableEntry::new(phys, flags.with_state_of(old.flags()))
            });
            kept(index, old.flags());
            changed = true;
            continue;
        }
        if leaf.is_valid() {
            replace_leaf(leaf, |_| PageTableEntry::EMPTY);
            // SAFETY: the break half for this one leaf, which is clear.
            unsafe { tlb_invalidate_4kb_range_all_asids_inner_shareable(virt, 1) };
        }
        *leaf = PageTableEntry::new(phys, flags);
        created = true;
    }
    if created {
        // SAFETY: every descriptor write precedes this publication.
        unsafe { publish_table_write() };
    }
    if changed {
        // SAFETY: the changed leaves are stored; the helper's leading DSB
        // orders them before the invalidation.
        unsafe { tlb_invalidate_4kb_range_all_asids_inner_shareable(base, pages) };
    }
    result
}

/// Change the present 4 KiB leaves of a contiguous user range in place.
///
/// `update(page, frame, flags)` decides on the leaf at `page` pages from
/// `base`, and can be asked again for the same page if the hardware changes
/// the leaf meanwhile; `done(page, frame, flags)` gets the leaf that a change
/// replaced, with every access and store the hardware recorded in it. Missing
/// leaves are passed over and nothing is ever allocated. Both run under the
/// root lock, so they must take no lock.
///
/// With `invalidate` one inner-shareable TLBI sequence retires the range on
/// every CPU before the return. Without it that is for the caller to do, except
/// for a change that only clears the access flag, which needs none.
///
/// Returns the number of leaves changed. A block mapping in the span is an
/// error; what was changed before it is invalidated.
///
/// # Safety
/// `root` must be a live, kernel-reachable root for the whole call, the range
/// must belong to the caller's address-space transaction, and no update may
/// give a page a right that its mapping does not have.
pub unsafe fn update_4kb_range_existing(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
    invalidate: bool,
    mut update: impl FnMut(u64, PhysAddr, PtFlags) -> LeafUpdate,
    mut done: impl FnMut(u64, PhysAddr, PtFlags),
) -> Result<u64, MapError> {
    check_range(base, pages)?;
    let _guard = pt_lock_for(root).lock();
    let mut cached_key = usize::MAX;
    let mut cached_l3: Option<*mut PageTable> = None;
    let mut changed = 0u64;
    let mut result = Ok(());
    for page in 0..pages {
        let virt = VirtAddr::new(base.as_u64() + page * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.l0 << 18) | (idx.l1 << 9) | idx.l2;
        if key != cached_key {
            cached_key = key;
            // SAFETY: the caller's live root, under its lock.
            match unsafe { existing_l3(root, &idx) } {
                Ok(l3) => cached_l3 = l3,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
        }
        let Some(l3) = cached_l3 else {
            continue;
        };
        // SAFETY: `l3` came from this key's verified descriptors and the root
        // lock keeps it in place.
        let leaf = unsafe { &mut (*l3).entries[idx.l3] };
        if !leaf.is_valid() {
            continue;
        }
        let mut stored = 0;
        let old = replace_leaf(leaf, |old| {
            let new = match update(page, old.addr(), old.flags()) {
                LeafUpdate::Keep => old,
                LeafUpdate::Flags(flags) => PageTableEntry::new(old.addr(), flags.with_page_base()),
                LeafUpdate::Remove => PageTableEntry::EMPTY,
            };
            stored = new.raw();
            new
        });
        if stored == old.raw() {
            continue;
        }
        done(page, old.addr(), old.flags());
        changed += 1;
    }
    if changed != 0 && invalidate {
        // SAFETY: the changed leaves are stored; the helper's leading DSB
        // orders them before the invalidation.
        unsafe { tlb_invalidate_4kb_range_all_asids_inner_shareable(base, pages) };
    }
    result.map(|()| changed)
}

/// Clear EL0 write permission on present 4 KiB leaves in a contiguous range,
/// for fork. `found(page, flags)` gets the flags of every present leaf,
/// read-only ones as well, and once more if the hardware changes them before
/// the leaf is protected: what the last call saw is what the leaf had. A leaf
/// that was dirty in hardware stays dirty in software.
///
/// Missing levels and leaves stay absent, so a fork write-protect pass does
/// not materialize inherited lazy backing. The restriction is an in-place
/// permission update followed by one inner-shareable TLBI for the range.
///
/// Returns the number of leaves changed. Encountering a block mapping is a
/// structural error because ordinary fork backing uses 4 KiB leaves.
///
/// # Safety
/// `root` must remain a live, kernel-reachable translation root for the call.
pub unsafe fn write_protect_4kb_range_existing(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
    mut found: impl FnMut(u64, PtFlags),
) -> Result<u64, MapError> {
    // SAFETY: the root is the caller's, and write protection only takes a
    // right away.
    unsafe {
        update_4kb_range_existing(
            root,
            base,
            pages,
            true,
            |page, _, flags| {
                found(page, flags);
                LeafUpdate::Flags(flags.write_protected())
            },
            |_, _, _| {},
        )
    }
}

/// What [`set_access_flags_4kb`] found.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AccessFault {
    /// The leaf allows the access now; run the instruction again.
    Resolved,
    /// A store to a page that the leaf does not let this mapping write.
    WriteProtected,
    /// No 4 KiB leaf.
    Unmapped,
}

/// Record an access that faulted because a leaf lacked its access flag, or a
/// store that faulted on a clean page of a writable mapping: the end of Linux
/// `handle_pte_fault` with `ptep_set_access_flags`. CPUs without FEAT_HAFDBS
/// come here for what the others do in hardware.
///
/// The leaf decides on its own, under the root lock: whoever takes a right
/// from a page changes the leaf under that lock, and DBM is set only in a leaf
/// whose mapping may write the page now (not for a page shared by fork, nor
/// for a file's page that has to be reported written first). AF grants no
/// right at all. Takes no other lock and never sleeps.
///
/// # Safety
/// `root` must be a live, kernel-reachable translation root.
pub unsafe fn set_access_flags_4kb(root: PhysAddr, virt: VirtAddr, write: bool) -> AccessFault {
    if !is_canonical(virt) {
        return AccessFault::Unmapped;
    }
    let idx = WalkIndices::from_virt(virt);
    let _guard = pt_lock_for(root).lock();
    // SAFETY: the caller's live root, under its lock.
    let Ok(Some(l3)) = (unsafe { existing_l3(root, &idx) }) else {
        return AccessFault::Unmapped;
    };
    // SAFETY: a verified table that the root lock keeps in place.
    let leaf = unsafe { &mut (*l3).entries[idx.l3] };
    if !leaf.is_valid() || !leaf.flags().contains(PtFlags::USER) {
        return AccessFault::Unmapped;
    }
    if write && !leaf.flags().writable() {
        return AccessFault::WriteProtected;
    }
    let old = replace_leaf(leaf, |old| {
        let young = old.flags() | PtFlags::AF;
        let flags = if write { young.written() } else { young };
        PageTableEntry::new(old.addr(), flags)
    });
    if old.flags().young() && (!write || old.flags().dirty()) {
        // Another CPU was here first, or this one has an older translation.
        // SAFETY: the leaf is stored, and dropping a translation is harmless.
        unsafe { tlb_invalidate_va_all_asids_local(virt) };
    } else if write && old.flags().contains(PtFlags::RDONLY) {
        // This CPU may have the read-only translation. One on another CPU
        // faults there and is dropped there, by the branch above
        // (`flush_tlb_fix_spurious_fault`).
        // SAFETY: as above.
        unsafe { tlb_invalidate_va_all_asids_local(virt) };
    } else {
        // Only AF was missing, and a translation without it is never cached.
        // SAFETY: as above.
        unsafe { publish_table_write() };
    }
    AccessFault::Resolved
}

/// Tear down a 4 KiB mapping at `virt` under `root`. Returns the
/// physical address that was mapped, or `MapError::AlreadyMapped`
/// if no leaf entry was present (overloaded for symmetry with
/// the x86_64 path; the meaning is "nothing was mapped here").
/// Intermediate tables are left intact — the eventual
/// refcounted-table sweep will reap them.
///
/// # Safety
/// Same identity-mapping precondition as `map_4kb`.
pub unsafe fn unmap_4kb(root: PhysAddr, virt: VirtAddr) -> Result<PhysAddr, MapError> {
    let _guard = pt_lock_for(root).lock();
    // SAFETY: the public contract is forwarded while the root lock is held.
    unsafe { unmap_4kb_locked(root, virt, true) }
}

/// Unmap `pages` kernel leaves from `base` and release each backing frame
/// after its invalidation completed. The x86_64 twin batches one cross-CPU
/// IPI per run; here every leaf's `TLBI ...IS` is already broadcast by the
/// inner-shareable domain and completes (`DSB ISH`) before `unmap_4kb`
/// returns, so the per-page loop is the batch. Returns leaves removed.
///
/// # Safety
/// As the x86_64 `unmap_kernel_pages`.
pub unsafe fn unmap_kernel_pages(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
    release: &mut dyn FnMut(PhysAddr),
) -> u64 {
    let mut removed = 0;
    for k in 0..pages {
        let va = VirtAddr::new(base.raw() + k * 4096);
        // SAFETY: forwarded caller contract.
        if let Ok(phys) = unsafe { unmap_4kb(root, va) } {
            if phys.raw() != 0 {
                removed += 1;
                release(phys);
            }
        }
    }
    removed
}

/// True when `e` is a valid TABLE descriptor rather than a block or an
/// invalid entry. Bit 1 distinguishes the two at L1/L2; at L0 with a 4 KiB
/// granule and a 48-bit VA every valid entry is a table per the ARM ARM.
#[inline]
fn entry_is_table(e: PageTableEntry) -> bool {
    e.is_valid() && (e.raw() & 0b10) != 0
}

/// Rewrite the permission bits of an existing 4 KiB leaf, preserving its
/// output address. The x86_64 twin carries the full rationale; the short
/// version is that `map_4kb` refuses a present leaf and unmap+remap would
/// leave the page transiently absent under a peer CPU's instruction fetch.
///
/// This is a permission *change*, not a translation change, so it is NOT a
/// break-before-make case: ARMv8 requires BBM when the output address, memory
/// type, or shareability changes, and none of those move here. Changing only
/// AP/XN in place is architecturally permitted, which is exactly why
/// `text_poke` can protect a 4 KiB leaf but cannot split a live 2 MiB block.
///
/// Linux ref: `arch/arm64/mm/pageattr.c::__change_memory_common`, same
/// in-place rewrite followed by a broadcast TLBI.
///
/// # Safety
/// Same contract as [`map_4kb`]. The caller must ensure no CPU depends on the
/// old permissions once this returns.
pub unsafe fn protect_4kb(root: PhysAddr, virt: VirtAddr, flags: PtFlags) -> Result<(), MapError> {
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.as_u64() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }

    let _guard = pt_lock_for(root).lock();
    let idx = WalkIndices::from_virt(virt);

    // SAFETY: `root` is a live, kernel-reachable translation root per the
    // caller's contract, and the mutation lock is held.
    let l0 = unsafe { &*(root.kernel_mut_ptr::<PageTable>()) };
    let l0e = l0.entries[idx.l0];
    if !entry_is_table(l0e) {
        return Err(if l0e.is_valid() {
            MapError::EncounteredBlock
        } else {
            MapError::NotMapped
        });
    }

    // SAFETY: a table descriptor names a live next-level table in kernel-
    // reachable memory.
    let l1 = unsafe { &*(l0e.addr().kernel_mut_ptr::<PageTable>()) };
    let l1e = l1.entries[idx.l1];
    if !entry_is_table(l1e) {
        return Err(if l1e.is_valid() {
            MapError::EncounteredBlock
        } else {
            MapError::NotMapped
        });
    }

    // SAFETY: as above.
    let l2 = unsafe { &*(l1e.addr().kernel_mut_ptr::<PageTable>()) };
    let l2e = l2.entries[idx.l2];
    if !entry_is_table(l2e) {
        return Err(if l2e.is_valid() {
            MapError::EncounteredBlock
        } else {
            MapError::NotMapped
        });
    }

    // SAFETY: as above — a live L3 table.
    let l3 = unsafe { &mut *(l2e.addr().kernel_mut_ptr::<PageTable>()) };
    let leaf = l3.entries[idx.l3];
    if !leaf.is_valid() {
        return Err(MapError::NotMapped);
    }

    // Same descriptor skeleton `map_4kb_locked` builds.
    l3.entries[idx.l3] = PageTableEntry::new(leaf.addr(), flags.with_page_base());

    // SAFETY: publish the descriptor, then retire the stale translation on
    // every PE in the inner-shareable domain — peers may hold the old,
    // more-permissive entry.
    unsafe {
        publish_table_write();
        tlb_invalidate_va_all_asids_inner_shareable(virt);
    }
    Ok(())
}

/// If the last-level (L3) table covering `virt` in `root` holds no valid
/// entries, free it and clear its L2 descriptor. The frame-backed vmalloc free
/// path calls this to FULLY reclaim page tables rather than retaining them; the
/// L0/L1/L2 levels are kept (the L1 under the reserved kernel L0 slot is shared
/// by every address space). Returns true if a table was freed. A no-op on block
/// descriptors or an already-empty subtree.
///
/// # Safety
/// `root` must be the live kernel root. The caller MUST have already unmapped
/// every valid leaf in this L3 with a broadcast TLBI (as `unmap_4kb` does), so
/// no CPU can walk the freed table frame after it is reused.
pub unsafe fn free_empty_pt(root: PhysAddr, virt: VirtAddr) -> bool {
    let _guard = pt_lock_for(root).lock();
    let idx = WalkIndices::from_virt(virt);
    // A descriptor is a table iff its low two bits are 0b11 (valid + table);
    // a block/invalid descriptor stops the walk with nothing to reclaim.
    // SAFETY: root is kernel-reachable and the mutation lock is held.
    let l0 = unsafe { &*root.kernel_mut_ptr::<PageTable>() };
    let l0e = l0.entries[idx.l0];
    if (l0e.0 & 0b11) != 0b11 {
        return false;
    }
    // The L1 under the reserved L0 slot is shared by every address space and is
    // never freed here, so this borrow is const.
    // SAFETY: a table descriptor names a kernel-reachable L1.
    let l1 = unsafe { &mut *l0e.addr().kernel_mut_ptr::<PageTable>() };
    let l1e = l1.entries[idx.l1];
    if (l1e.0 & 0b11) != 0b11 {
        return false;
    }
    // SAFETY: a table descriptor names a kernel-reachable L2.
    let l2 = unsafe { &mut *l1e.addr().kernel_mut_ptr::<PageTable>() };
    let l2e = l2.entries[idx.l2];
    if (l2e.0 & 0b11) != 0b11 {
        return false;
    }
    let l3_phys = l2e.addr();
    // SAFETY: a table descriptor names a kernel-reachable L3.
    let l3 = unsafe { &*l3_phys.kernel_mut_ptr::<PageTable>() };
    if l3.entries.iter().any(|e| e.is_valid()) {
        return false;
    }
    // Detach and free the now-empty L3. The caller's per-leaf broadcast TLBIs
    // already invalidated the walk caches covering this range.
    l2.entries[idx.l2] = PageTableEntry::EMPTY;
    crate::frame::__pagetable_unregister(l3_phys.raw());
    crate::frame::free_frame(crate::frame::PhysFrame::new(l3_phys));
    // Cascade: if that emptied the L2 too, free it and clear its L1 entry. Stop
    // at the L1 — it is the reserved L0 slot's shared child and must persist.
    //
    // The L2's own address comes from `l1e` — the entry in its PARENT that
    // names it. `l2e` is an entry *inside* the L2 and names the L3, so using
    // it here freed `l3_phys` a second time and leaked the real L2. The
    // x86_64 twin has always taken the parent entry (`pdpte.addr()`); this is
    // the same shape, and the mismatch was the bug.
    //
    // The double-freed frame lands on the buddy's free list twice and is
    // handed to two owners at once. It surfaces far away as a slab free-block
    // canary of 0x0 (`ensure_next_table` zeroes a fresh table) with a lone
    // page-table descriptor at offset 0 of the block's page.
    if !l2.entries.iter().any(|e| e.is_valid()) {
        let l2_phys = l1e.addr();
        l1.entries[idx.l1] = PageTableEntry::EMPTY;
        crate::frame::__pagetable_unregister(l2_phys.raw());
        crate::frame::free_frame(crate::frame::PhysFrame::new(l2_phys));
    }
    true
}

/// Remove one leaf with this root's mutation lock already held.
///
/// # Safety
/// The caller must uphold [`unmap_4kb`]'s contract and hold [`pt_lock_for`].
unsafe fn unmap_4kb_locked(
    root: PhysAddr,
    virt: VirtAddr,
    invalidate: bool,
) -> Result<PhysAddr, MapError> {
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.as_u64() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: `root` is identity-mapped per caller contract.
    let l0 = unsafe { &mut *(root.kernel_mut_ptr::<PageTable>()) };
    let e = l0.entries[idx.l0];
    if !e.is_valid() || (e.0 & 0b11) != 0b11 {
        return Err(MapError::AlreadyMapped);
    }
    // SAFETY: `e` was just checked to be a valid TABLE descriptor
    // (low bits `0b11`), so `e.addr()` is the identity-mapped phys
    // addr of the next-level `PageTable`.
    // SAFETY: Valid memory or trusted environment
    let l1 = unsafe { &mut *(e.addr().kernel_mut_ptr::<PageTable>()) };
    let e = l1.entries[idx.l1];
    if !e.is_valid() || (e.0 & 0b11) != 0b11 {
        return Err(MapError::AlreadyMapped);
    }
    // SAFETY: `e` is a verified L1 TABLE descriptor; `e.addr()` is the
    // identity-mapped L2 `PageTable`.
    // SAFETY: Valid memory or trusted environment
    let l2 = unsafe { &mut *(e.addr().kernel_mut_ptr::<PageTable>()) };
    let e = l2.entries[idx.l2];
    if !e.is_valid() || (e.0 & 0b11) != 0b11 {
        return Err(MapError::AlreadyMapped);
    }
    // SAFETY: `e` is a verified L2 TABLE descriptor; `e.addr()` is the
    // identity-mapped L3 `PageTable`.
    // SAFETY: Valid memory or trusted environment
    let l3 = unsafe { &mut *(e.addr().kernel_mut_ptr::<PageTable>()) };
    let leaf = l3.entries[idx.l3];
    if !leaf.is_valid() {
        return Err(MapError::AlreadyMapped);
    }
    let prev_phys = leaf.addr();
    l3.entries[idx.l3] = PageTableEntry::EMPTY;
    if invalidate {
        // SAFETY: the leaf is already clear and `virt` is page aligned.
        unsafe { tlb_invalidate_4kb_range_all_asids_inner_shareable(virt, 1) };
    }
    Ok(prev_phys)
}

/// Clear a validated contiguous span while caching its current L3 table.
///
/// Returns the present-leaf count plus the first structural error. Missing
/// upper levels and missing leaves are benign. The caller holds the root lock
/// and is responsible for invalidating the full span whenever `removed != 0`,
/// including on error.
unsafe fn clear_4kb_range_locked(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
) -> (u64, Result<(), MapError>) {
    // SAFETY: root is identity-reachable and protected by its mutation lock.
    let l0 = unsafe { &mut *(root.kernel_mut_ptr::<PageTable>()) };
    let mut cached_key = usize::MAX;
    let mut cached_l3: *mut PageTable = core::ptr::null_mut();
    let mut removed = 0;

    for page in 0..pages {
        let virt = VirtAddr::new(base.as_u64() + page * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.l0 << 18) | (idx.l1 << 9) | idx.l2;
        if key != cached_key {
            cached_key = key;
            cached_l3 = core::ptr::null_mut();
            #[cfg(feature = "kernel-test")]
            RANGE_L3_WALKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);

            let l0e = l0.entries[idx.l0];
            if !l0e.is_valid() {
                continue;
            }
            if l0e.raw() & 0b11 != 0b11 {
                return (removed, Err(MapError::EncounteredBlock));
            }
            // SAFETY: verified L0 table descriptor under the root lock.
            let l1 = unsafe { &mut *(l0e.addr().kernel_mut_ptr::<PageTable>()) };
            let l1e = l1.entries[idx.l1];
            if !l1e.is_valid() {
                continue;
            }
            if l1e.raw() & 0b11 != 0b11 {
                return (removed, Err(MapError::EncounteredBlock));
            }
            // SAFETY: verified L1 table descriptor under the root lock.
            let l2 = unsafe { &mut *(l1e.addr().kernel_mut_ptr::<PageTable>()) };
            let l2e = l2.entries[idx.l2];
            if !l2e.is_valid() {
                continue;
            }
            if l2e.raw() & 0b11 != 0b11 {
                return (removed, Err(MapError::EncounteredBlock));
            }
            cached_l3 = l2e.addr().kernel_mut_ptr::<PageTable>();
        }
        if cached_l3.is_null() {
            continue;
        }
        // SAFETY: cached_l3 came from the verified L2 descriptor for this key;
        // the held root lock prevents replacement during the range walk.
        let l3 = unsafe { &mut *cached_l3 };
        if l3.entries[idx.l3].is_valid() {
            l3.entries[idx.l3] = PageTableEntry::EMPTY;
            removed += 1;
        }
    }
    (removed, Ok(()))
}

/// Tear down a contiguous run under one root lock and one TLBI barrier pair.
/// Missing leaves are benign; the returned count includes only leaves that
/// were present and cleared.
///
/// # Safety
/// Same live-root and identity-map contract as [`unmap_4kb`] for every page in
/// the range. The root must not be destroyed during the transaction.
pub unsafe fn unmap_4kb_range(root: PhysAddr, base: VirtAddr, pages: u64) -> Result<u64, MapError> {
    if !is_canonical(base) {
        return Err(MapError::NonCanonical);
    }
    if base.as_u64() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let span = pages.checked_mul(4096).ok_or(MapError::NonCanonical)?;
    let end = base
        .as_u64()
        .checked_add(span)
        .ok_or(MapError::NonCanonical)?;
    if pages != 0 {
        let last = VirtAddr::new(end - 1);
        if !is_canonical(last) || ((base.as_u64() ^ last.as_u64()) & (1 << 47)) != 0 {
            return Err(MapError::NonCanonical);
        }
    }

    let _guard = pt_lock_for(root).lock();
    // SAFETY: complete range validation and the held root lock are above.
    let (removed, result) = unsafe { clear_4kb_range_locked(root, base, pages) };
    if removed != 0 {
        // SAFETY: every present leaf in the range is already clear.
        unsafe { tlb_invalidate_4kb_range_all_asids_inner_shareable(base, pages) };
    }
    result.map(|()| removed)
}

/// Walk the table at `root` and return the physical address mapped
/// at `virt`, or `None` if unmapped.
///
/// # Safety
/// `root` must point at a valid aarch64 root translation table whose
/// storage (and that of every table it transitively references) is
/// identity-mapped in the currently-active mappings; no other CPU may
/// concurrently mutate the walked tables.
pub unsafe fn translate(root: PhysAddr, virt: VirtAddr) -> Option<PhysAddr> {
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: root must be identity-mapped per caller contract;
    // callers hold this invariant.
    // SAFETY: Valid memory or trusted environment
    let l0 = unsafe { &*(root.kernel_ptr::<PageTable>()) };
    let e = l0.entries[idx.l0];
    if !e.is_valid() || (e.0 & 0b11) != 0b11 {
        return None;
    }

    // SAFETY: the L0 `e` was just checked to be a valid TABLE
    // descriptor (`0b11`), so `e.addr()` is the identity-mapped L1
    // `PageTable`; we only read through the shared reference.
    // SAFETY: Valid memory or trusted environment
    let l1 = unsafe { &*(e.addr().kernel_ptr::<PageTable>()) };
    let e = l1.entries[idx.l1];
    if !e.is_valid() {
        return None;
    }
    if (e.0 & 0b11) != 0b11 {
        /* block at L1 — 1 GiB */
        return Some(PhysAddr::new(
            e.addr().raw() + (virt.as_u64() & ((1 << 30) - 1)),
        ));
    }

    // SAFETY: `e` is a valid, non-block (`0b11`) L1 TABLE descriptor,
    // so `e.addr()` is the identity-mapped L2 `PageTable`.
    // SAFETY: Valid memory or trusted environment
    let l2 = unsafe { &*(e.addr().kernel_ptr::<PageTable>()) };
    let e = l2.entries[idx.l2];
    if !e.is_valid() {
        return None;
    }
    if (e.0 & 0b11) != 0b11 {
        /* block at L2 — 2 MiB */
        return Some(PhysAddr::new(
            e.addr().raw() + (virt.as_u64() & ((1 << 21) - 1)),
        ));
    }

    // SAFETY: `e` is a valid, non-block (`0b11`) L2 TABLE descriptor,
    // so `e.addr()` is the identity-mapped L3 `PageTable`.
    // SAFETY: Valid memory or trusted environment
    let l3 = unsafe { &*(e.addr().kernel_ptr::<PageTable>()) };
    let e = l3.entries[idx.l3];
    if !e.is_valid() {
        return None;
    }
    Some(e.addr())
}

/// The L3 slot of `virt` under existing tables, valid or not, or `None` where a
/// level is missing or is a block. Swap entries are read and written through
/// it, which `map_4kb` and `translate` do not know.
///
/// # Safety
/// `root` is live and kernel-reachable, and the caller keeps its tables in
/// place while it uses the slot (the root lock, or the region lock of the
/// address space for a slot that only that lock changes).
pub(crate) unsafe fn leaf_slot(root: PhysAddr, virt: VirtAddr) -> Option<*mut u64> {
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: forwarded.
    let l3 = unsafe { existing_l3(root, &idx) }.ok()??;
    // SAFETY: a live L3 table; `PageTableEntry` is a transparent u64.
    Some(unsafe { core::ptr::addr_of_mut!((*l3).entries[idx.l3]) }.cast::<u64>())
}

/// Store a swap entry, which is not a valid descriptor, in the empty L3 slot of
/// `virt`, making the tables above it where there are none: the `set_pte_at`
/// at the end of Linux `copy_nonpresent_pte` and `move_ptes`. Fails without a
/// change but for empty tables if the slot is not empty.
///
/// # Safety
/// As [`map_4kb`], with the root lock held. Nothing may hold a translation of
/// `virt`.
pub(crate) unsafe fn store_swap_leaf_locked(
    root: PhysAddr,
    virt: VirtAddr,
    raw: u64,
) -> Result<(), MapError> {
    if !is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.as_u64() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let idx = WalkIndices::from_virt(virt);
    let mut table = root;
    for index in [idx.l0, idx.l1, idx.l2] {
        // SAFETY: the root, or a table that a table descriptor below it names;
        // the root lock keeps them.
        let entry = unsafe { &mut (*table.kernel_mut_ptr::<PageTable>()).entries[index] };
        // SAFETY: as in `map_4kb_locked`.
        table = unsafe { ensure_next_table(entry)? };
    }
    // SAFETY: the L3 table just reached.
    let leaf = unsafe { &mut (*table.kernel_mut_ptr::<PageTable>()).entries[idx.l3] };
    if leaf.raw() != 0 {
        return Err(MapError::AlreadyMapped);
    }
    *leaf = PageTableEntry::from_raw(raw);
    // SAFETY: the tables made above are seen before any later descriptor.
    unsafe { publish_table_write() };
    Ok(())
}

/// Clear the access flag of the 4 KiB leaf of `virt` and say whether it was
/// set, or `None` without a valid leaf: the reference test of reclaim
/// (`ptep_test_and_clear_young`). No TLB invalidation: a CPU that has the old
/// translation may touch the page unseen for a while, which makes a hot page
/// look cold for one pass and is no hazard.
///
/// # Safety
/// `root` is live and kernel-reachable, and its range belongs to the caller's
/// address-space transaction.
pub unsafe fn test_and_clear_accessed(root: PhysAddr, virt: VirtAddr) -> Option<bool> {
    let mut young = None;
    // SAFETY: forwarded; clearing the access flag gives no right.
    let _ = unsafe {
        update_4kb_range_existing(
            root,
            virt,
            1,
            false,
            |_, _, flags| {
                young = Some(flags.young());
                if flags.young() {
                    LeafUpdate::Flags(flags.old())
                } else {
                    LeafUpdate::Keep
                }
            },
            |_, _, _| {},
        )
    };
    young
}

/// Flags of whichever descriptor actually maps `virt` — 1 GiB or 2 MiB block,
/// or 4 KiB page — together with that leaf's size in bytes.
///
/// [`flags_at`] returns `None` at a block descriptor, which makes it useless
/// for asking whether an address is executable: the kernel's own mappings are
/// blocks, so a `PXN` check built on `flags_at` silently passes on every
/// address it cannot see. The x86_64 twin is `x86_64::paging::leaf_flags_at`.
///
/// # Safety
/// Same contract as [`flags_at`].
pub unsafe fn leaf_flags_at(root: PhysAddr, virt: VirtAddr) -> Option<(PtFlags, u64)> {
    const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: `root` is the identity-mapped root `PageTable` per the contract.
    let l0 = unsafe { &*(root.kernel_ptr::<PageTable>()) };
    let e = l0.entries[idx.l0];
    if !e.is_valid() || (e.0 & 0b11) != 0b11 {
        return None;
    }
    // SAFETY: verified L0 TABLE descriptor.
    let l1 = unsafe { &*(e.addr().kernel_ptr::<PageTable>()) };
    let e = l1.entries[idx.l1];
    if !e.is_valid() {
        return None;
    }
    if (e.0 & 0b11) != 0b11 {
        return Some((PtFlags(e.0 & !ADDR_MASK), 1 << 30));
    }
    // SAFETY: verified L1 TABLE descriptor.
    let l2 = unsafe { &*(e.addr().kernel_ptr::<PageTable>()) };
    let e = l2.entries[idx.l2];
    if !e.is_valid() {
        return None;
    }
    if (e.0 & 0b11) != 0b11 {
        return Some((PtFlags(e.0 & !ADDR_MASK), 1 << 21));
    }
    // SAFETY: verified L2 TABLE descriptor.
    let l3 = unsafe { &*(e.addr().kernel_ptr::<PageTable>()) };
    let e = l3.entries[idx.l3];
    if !e.is_valid() {
        return None;
    }
    Some((PtFlags(e.0 & !ADDR_MASK), 1 << 12))
}

/// Walk the table at `root` and return the flags for `virt`, or
/// `None` if unmapped.
///
/// # Safety
/// `root` must point at a valid aarch64 root translation table whose
/// storage (and that of every table it transitively references) is
/// identity-mapped in the currently-active mappings; no other CPU may
/// concurrently mutate the walked tables.
pub unsafe fn flags_at(root: PhysAddr, virt: VirtAddr) -> Option<PtFlags> {
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: `root` is the identity-mapped root `PageTable` per the
    // fn contract; we only read through the shared reference.
    // SAFETY: Valid memory or trusted environment
    let l0 = unsafe { &*(root.kernel_ptr::<PageTable>()) };
    let e = l0.entries[idx.l0];
    if !e.is_valid() || (e.0 & 0b11) != 0b11 {
        return None;
    }

    // SAFETY: the L0 `e` was just checked to be a valid TABLE
    // descriptor (`0b11`), so `e.addr()` is the identity-mapped L1
    // `PageTable`.
    // SAFETY: Valid memory or trusted environment
    let l1 = unsafe { &*(e.addr().kernel_ptr::<PageTable>()) };
    let e = l1.entries[idx.l1];
    if !e.is_valid() || (e.0 & 0b11) != 0b11 {
        return None;
    }

    // SAFETY: `e` is a verified L1 TABLE descriptor; `e.addr()` is the
    // identity-mapped L2 `PageTable`.
    // SAFETY: Valid memory or trusted environment
    let l2 = unsafe { &*(e.addr().kernel_ptr::<PageTable>()) };
    let e = l2.entries[idx.l2];
    if !e.is_valid() || (e.0 & 0b11) != 0b11 {
        return None;
    }

    // SAFETY: `e` is a verified L2 TABLE descriptor; `e.addr()` is the
    // identity-mapped L3 `PageTable`.
    // SAFETY: Valid memory or trusted environment
    let l3 = unsafe { &*(e.addr().kernel_ptr::<PageTable>()) };
    let e = l3.entries[idx.l3];
    if !e.is_valid() {
        return None;
    }
    // Strip the phys-addr bits; keep the flag bits.
    Some(PtFlags(e.0 & !0x0000_FFFF_FFFF_F000))
}
