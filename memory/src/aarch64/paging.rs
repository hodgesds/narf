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
static ALL_LEVEL_TLBI: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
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

/// Number of invalidations that reached cached table walks, not only leaves.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __all_level_tlbi_for_test() -> u64 {
    ALL_LEVEL_TLBI.load(core::sync::atomic::Ordering::Relaxed)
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

    /// Access Flag: must be 1 to avoid Access Flag faults.
    pub const AF: Self = Self(1 << 10);
    /// [`Self::AF`] by the name that both architectures have for it.
    pub const ACCESSED: Self = Self::AF;

    /// nG: the translation belongs to the ASID it was made under. Every user page has it
    /// (Linux `PTE_NG` in `_PAGE_SHARED` and its like), so that another address space never
    /// finds it, and `TLBI ASIDE1IS`, which leaves global entries alone, retires it.
    pub const NOT_GLOBAL: Self = Self(1 << 11);

    /// Software MADV_FREE marker, one of the bits [58:55] that the hardware ignores. The
    /// leaf is read-only as long as it has the mark, since the CPU keeps no dirty bit for
    /// it here (Linux `pte_mkclean` sets `PTE_RDONLY` as well): a store faults, and
    /// `AddressSpace::serve_present_leaf` takes the mark away and lets it through.
    pub const LAZYFREE: Self = Self(1 << 55);
    /// The software marks of a leaf whose page was not written since.
    pub const UNWRITTEN: Self = Self::LAZYFREE;

    /// Only a request to [`map_4kb_scatter_range`], and never in a leaf: the page is
    /// mapped before anybody used it, so its access flag stays clear.
    pub const OLD: Self = Self(1 << 63);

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

    /// A user page of data that may be written.
    pub const USER_RW: Self =
        Self(Self::AP_RW_EL0.0 | Self::NOT_GLOBAL.0 | Self::UXN.0 | Self::PXN.0);

    /// AP[2], which takes the right to write from EL0 and EL1.
    const READ_ONLY: Self = Self::AP_RO_EL1;
    /// The whole AP field.
    const ACCESS: Self = Self::AP_RO_EL0;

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

    /// The same without the right to write.
    #[inline]
    pub const fn read_only(self) -> Self {
        Self(self.0 | Self::READ_ONLY.0)
    }

    /// Whether a program may write through a user leaf with these flags.
    #[inline]
    pub const fn may_write(self) -> bool {
        self.0 & Self::ACCESS.0 == Self::AP_RW_EL0.0
    }

    /// The same for a page that `MADV_FREE` gave up: neither used nor written.
    #[inline]
    pub(crate) const fn given_up(self) -> Self {
        Self(self.0 | Self::LAZYFREE.0 | Self::READ_ONLY.0).without(Self::AF)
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

    /// [`Self::is_valid`] by the name that both architectures have for it.
    #[inline]
    pub const fn is_present(self) -> bool {
        self.is_valid()
    }

    #[inline]
    pub const fn addr(self) -> PhysAddr {
        PhysAddr::new(self.0 & 0x0000_FFFF_FFFF_F000)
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

    /// The table that this entry above the last level names. `None` if it is empty or a
    /// block.
    #[inline]
    pub(crate) const fn next_table(self) -> Option<PhysAddr> {
        if entry_is_table(self) {
            Some(self.addr())
        } else {
            None
        }
    }

    /// The 4 KiB leaf of a user page in the frame `phys`, which counts as used. It belongs to
    /// its ASID, as every leaf that [`leaf_for`] makes in the low half.
    #[inline]
    pub(crate) const fn user_leaf(phys: PhysAddr, flags: PtFlags) -> Self {
        Self::new(
            phys,
            PtFlags(flags.0 | LEAF_DEFAULT.0 | PtFlags::NOT_GLOBAL.0),
        )
    }

    /// This leaf once MADV_FREE gave the page up: neither used nor written.
    #[inline]
    pub(crate) const fn given_up(self) -> Self {
        Self(PtFlags(self.0).given_up().0)
    }

    #[inline]
    pub(crate) const fn is_given_up(self) -> bool {
        self.0 & PtFlags::LAZYFREE.0 != 0
    }

    /// Never: Linux has no soft-dirty bit on this architecture (`HAVE_ARCH_SOFT_DIRTY`).
    #[inline]
    pub(crate) const fn is_soft_clean(self) -> bool {
        false
    }

    /// Itself: see [`Self::is_soft_clean`].
    #[inline]
    pub(crate) const fn soft_clean(self) -> Self {
        self
    }

    /// `pte_dirty`: a page counts as written once it can be.
    #[inline]
    pub(crate) const fn is_written(self) -> bool {
        PtFlags(self.0).may_write()
    }

    /// This leaf for the page once it lies at `phys` (`remove_migration_pte`). What it allows, and
    /// what is known of its use, stays: one that several mappings have could not be written to
    /// through this before either.
    #[inline]
    pub(crate) const fn moved_to(self, phys: PhysAddr) -> Self {
        Self((self.0 & !PTE_ADDR_MASK) | phys.raw())
    }
}

/// `leaf` is about to map user page `virt`: see [`sync_user_exec`].
///
/// # Safety
/// `leaf` names a live 4 KiB frame that the kernel's map of memory covers.
pub(crate) unsafe fn before_user_leaf(virt: VirtAddr, leaf: PageTableEntry) {
    // SAFETY: forwarded.
    unsafe {
        sync_user_exec(
            virt,
            leaf.addr(),
            4096,
            PtFlags(leaf.raw() & !PTE_ADDR_MASK),
        )
    };
}

/// What every 4 KiB leaf has: valid, a page, accessed and inner-shareable. The first use of a
/// page does not fault then. Normal memory is index 0, so it adds no bits.
const LEAF_DEFAULT: PtFlags =
    PtFlags(PtFlags::VALID.0 | PtFlags::TYPE_PAGE.0 | PtFlags::AF.0 | PtFlags::SH_INNER.0);

/// A swap entry stands in a leaf that is not valid, all of whose other bits the CPU ignores.
/// The fields are where Linux has them (`__swp_type`, `__swp_offset`), and the marker is one
/// of the two bits that it leaves free: 0 to 3 and 11 mean something else there.
/// `crate::swap::SwapPte` has the layout.
pub(crate) const SWP_MARKER: u64 = 1 << 4;
pub(crate) const SWP_TYPE_SHIFT: u64 = 6;
pub(crate) const SWP_OFFSET_SHIFT: u64 = 12;
pub(crate) const SWP_OFFSET_BITS: u64 = 50;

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
    #[cfg(feature = "kernel-test")]
    ALL_LEVEL_TLBI.fetch_add(1, Ordering::Relaxed);
    // SAFETY: TLBI at EL1 is always legal; the VA field is
    // bits [43:0] of the operand (shifted-down by 12).
    // SAFETY: Valid memory or trusted environment
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vaae1is, {a}",
            "dsb ish",
            "isb",
            a = in(reg) tlbi_va_operand(virt),
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// The operand of an all-ASID `TLBI VA*` for `virt`: VA[55:12] in bits [43:0].
/// The bits above are zero (Linux `__TLBI_VADDR`): bits [47:44] are the TTL field
/// of FEAT_TTL, where the sign bits of a kernel address would name a wrong
/// granule, and an entry of another granule need not be invalidated.
fn tlbi_va_operand(virt: VirtAddr) -> u64 {
    (virt.as_u64() >> 12) & ((1 << 44) - 1)
}

/// The leaf that maps `virt` to `phys` with `flags`. In the low half, which TTBR0
/// and its ASID translate, it has nG whatever its maker asked for, as every
/// protection of Linux has that a program's page or `efi_mm` is mapped with. Kernel
/// leaves are the same under every ASID and stay global.
fn leaf_for(virt: VirtAddr, phys: PhysAddr, flags: PtFlags) -> PageTableEntry {
    let scope = if virt.as_u64() >> 48 == 0 {
        PtFlags::NOT_GLOBAL
    } else {
        PtFlags::EMPTY
    };
    PageTableEntry::new(phys, flags | scope)
}

/// Before a leaf with `flags` maps `virt` to `phys`: if a program can run what is
/// there, its contents are known to the instruction caches (Linux
/// `__sync_cache_and_tags`). Kernel text is dealt with by whoever writes it. `len` is
/// the size of the leaf. One that is not aligned to it is refused after this.
///
/// # Safety
/// As for [`crate::icache::sync_icache_dcache`].
pub(crate) unsafe fn sync_user_exec(virt: VirtAddr, phys: PhysAddr, len: u64, flags: PtFlags) {
    let runs = virt.as_u64() >> 48 == 0 && flags.bits() & PtFlags::UXN.bits() == 0;
    if runs && phys.raw() & (len - 1) == 0 {
        // SAFETY: forwarded contract.
        unsafe { crate::icache::sync_icache_dcache(phys, len) };
    }
}

/// Largest run of 4 KiB pages invalidated one `TLBI` at a time. A longer one is
/// retired by a single wider `TLBI`. Linux goes over at `MAX_DVM_OPS`, 512
/// operations, without range TLBI (`__flush_tlb_range_limit_excess`), which is
/// not used here.
pub const TLB_SINGLE_PAGE_FLUSH_CEILING: u64 = 511;

/// Invalidate a contiguous 4 KiB run for every ASID with one barrier pair, or
/// everything when it is longer than [`TLB_SINGLE_PAGE_FLUSH_CEILING`] (Linux
/// `flush_tlb_kernel_range`).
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
    if pages > TLB_SINGLE_PAGE_FLUSH_CEILING {
        #[cfg(feature = "kernel-test")]
        ALL_LEVEL_TLBI.fetch_add(1, Ordering::Relaxed);
        // SAFETY: always legal at EL1; the caller cleared the leaves before.
        unsafe { narf_arch::aarch64::sysreg::tlbi_all_inner_shareable() };
        return;
    }
    // SAFETY: EL1 barrier and TLBI operations are unconditional. VAs are
    // page-aligned by the caller and encoded shifted down by 12.
    unsafe { asm!("dsb ishst", options(nostack, preserves_flags)) };
    for page in 0..pages {
        let va_page = tlbi_va_operand(VirtAddr::new(base.as_u64() + page * 4096));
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
    /// The memory cgroup of the task has no room for a page table: its `memory.max`. Only
    /// [`map_4kb_demand`] says so. The ticket is that of the reclaim to wait for.
    TableRefused(crate::reclaim::ReclaimTicket),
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
    // Never refused, and the caller makes up for it.
    let _ = crate::kmem::charge_table(phys, false);
    crate::frame::__pagetable_register(phys.raw());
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
    crate::leaf_lock::assert_none_held("page tables changed");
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
    unsafe { free_user_ttbr0_tree_with_4kb_leaves(root, |_, _| {}) };
}

/// Tear down every subtree of a user-mode TTBR0 root and return
/// the root frame itself to the allocator, visiting each present 4 KiB leaf
/// before its containing page table is reclaimed.
///
/// AArch64 user TTBR0 starts empty (the kernel lives in TTBR1 per
/// `new_user_ttbr0`'s comment) so every present entry in the root
/// is user-private — no kernel-half to skip. Walks all four levels
/// (L0 → L1 → L2 → L3), freeing intermediate page-table frames on
/// the way back up. Leaf L3 entries are reported to `visit_leaf`, but their
/// mapped data frames are never dereferenced or freed here.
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
    mut visit_leaf: impl FnMut(PhysAddr, VirtAddr),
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
        crate::frame::__pagetable_unregister(phys.raw());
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
                    visit_leaf(l3e.addr(), va);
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
pub(crate) fn is_canonical(v: VirtAddr) -> bool {
    let top = v.as_u64() >> 48;
    top == 0x0000 || top == 0xFFFF
}

/// Let `entry` lead to `table`, a frame that its owner has filled (Linux
/// `pmd_install`, `__pmd_populate`). A thread of the same address space may walk
/// through it on another CPU as soon as the descriptor is there: it finds what was
/// written to the table before, not what the frame held earlier.
fn link_table(entry: &mut PageTableEntry, table: PhysAddr) {
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    // Low bits 0b11 = valid + table.
    let descriptor = PageTableEntry(table.raw() | 0b11);
    // SAFETY: an exclusive reference is valid for a store. It is volatile because the
    // table walkers of other CPUs read the entry (`WRITE_ONCE`).
    unsafe { ptr::write_volatile(entry, descriptor) };
}

/// Install a next-level table descriptor at `entry`, allocating a
/// fresh frame if the entry is currently empty. Returns the phys
/// address of the next-level table. The memory cgroup of the current task is
/// charged for one that maps `virt` for a program.
unsafe fn ensure_next_table(
    entry: &mut PageTableEntry,
    virt: VirtAddr,
) -> Result<PhysAddr, MapError> {
    // SAFETY: forwarded caller contract.
    unsafe { next_table(entry, virt, false) }
}

/// [`ensure_next_table`]. With `refusable` a new table of a program that takes a memory
/// cgroup past its `memory.max` is [`MapError::TableRefused`].
///
/// # Safety
/// As [`ensure_next_table`].
unsafe fn next_table(
    entry: &mut PageTableEntry,
    virt: VirtAddr,
    refusable: bool,
) -> Result<PhysAddr, MapError> {
    // SAFETY: forwarded caller contract.
    unsafe {
        next_table_charged(entry, virt, |phys| {
            crate::kmem::charge_table(phys, refusable)
        })
    }
}

/// [`ensure_next_table`], where `charge` has somebody charged for a new table of a program.
///
/// # Safety
/// As [`ensure_next_table`].
unsafe fn next_table_charged(
    entry: &mut PageTableEntry,
    virt: VirtAddr,
    charge: impl FnOnce(PhysAddr) -> Result<(), crate::reclaim::ReclaimTicket>,
) -> Result<PhysAddr, MapError> {
    if entry.is_valid() {
        // Must be a TABLE (bit 1 = 1) — BLOCK entries stop the walk.
        if (entry.0 & 0b11) != 0b11 {
            return Err(MapError::EncounteredBlock);
        }
        return Ok(entry.addr());
    }
    let frame = crate::frame::alloc_frame().map_err(|_| MapError::NoFrame)?;
    let next = frame.start_address();
    if virt.as_u64() >> 48 == 0 {
        if let Err(ticket) = charge(next) {
            crate::frame::free_frame(frame);
            return Err(MapError::TableRefused(ticket));
        }
    }
    // Zero the new table.
    // SAFETY: identity-mapped frame.
    unsafe {
        ptr::write_bytes(
            next.kernel_mut_ptr::<u8>(),
            0,
            core::mem::size_of::<PageTable>(),
        );
    }
    crate::frame::__pagetable_register(next.raw());
    link_table(entry, next);
    Ok(next)
}

/// The leaf in `entry`, for one atomic update: the CPU may set its access flag at any moment
/// (`TCR_EL1.HA`) and does not know the lock of the page tables.
fn live_leaf(entry: &mut PageTableEntry) -> &core::sync::atomic::AtomicU64 {
    // SAFETY: a descriptor is an aligned `u64`, borrowed for as long as the result is.
    unsafe { core::sync::atomic::AtomicU64::from_ptr(ptr::from_mut(entry).cast::<u64>()) }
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
    unsafe { sync_user_exec(virt, phys, 2 * 1024 * 1024, flags) };
    let _guard = pt_lock_for(root).lock();
    unsafe { map_2mb_locked(root, virt, phys, flags) }
}

/// [`map_2mb`] with this root's mutation lock already held.
///
/// # Safety
/// The caller must uphold [`map_2mb`]'s contract, hold [`pt_lock_for`], and have
/// called [`sync_user_exec`] before it took the lock: that is long for a block.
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
    let l1_phys = unsafe { ensure_next_table(&mut l0.entries[idx.l0], virt)? };
    let l1 = unsafe { &mut *l1_phys.kernel_mut_ptr::<PageTable>() };
    let l2_phys = unsafe { ensure_next_table(&mut l1.entries[idx.l1], virt)? };
    let l2 = unsafe { &mut *l2_phys.kernel_mut_ptr::<PageTable>() };
    if l2.entries[idx.l2].is_valid() {
        return Err(MapError::AlreadyMapped);
    }
    let base = PtFlags::VALID | PtFlags::AF | PtFlags::SH_INNER | PtFlags::ATTR_NORMAL;
    l2.entries[idx.l2] = leaf_for(virt, phys, base | flags);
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
    unsafe { sync_user_exec(virt, phys, 1024 * 1024 * 1024, flags) };
    let _guard = pt_lock_for(root).lock();
    unsafe { map_1gb_locked(root, virt, phys, flags) }
}

/// [`map_1gb`] with this root's mutation lock already held.
///
/// # Safety
/// The caller must uphold [`map_1gb`]'s contract, hold [`pt_lock_for`], and have
/// called [`sync_user_exec`] before it took the lock: that is long for a block.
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
    let l1_phys = unsafe { ensure_next_table(&mut l0.entries[idx.l0], virt)? };
    let l1 = unsafe { &mut *l1_phys.kernel_mut_ptr::<PageTable>() };
    if l1.entries[idx.l1].is_valid() {
        return Err(MapError::AlreadyMapped);
    }
    let base = PtFlags::VALID | PtFlags::AF | PtFlags::SH_INNER | PtFlags::ATTR_NORMAL;
    l1.entries[idx.l1] = leaf_for(virt, phys, base | flags);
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
    unsafe { map_4kb_locked(root, virt, phys, flags, true, false) }
}

/// [`map_4kb`] for a page fault, which is tried again: if a page table that it needs takes
/// a memory cgroup past its `memory.max`, it is [`MapError::TableRefused`].
///
/// # Safety
/// As [`map_4kb`].
pub(crate) unsafe fn map_4kb_demand(
    root: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PtFlags,
) -> Result<(), MapError> {
    let _guard = pt_lock_for(root).lock();
    // SAFETY: the public contract is forwarded while the root lock is held.
    unsafe { map_4kb_locked(root, virt, phys, flags, true, true) }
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
    refusable: bool,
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
    let l1_phys = unsafe { next_table(&mut l0.entries[idx.l0], virt, refusable)? };

    // SAFETY: `l1_phys` is the L1 table phys addr `ensure_next_table`
    // just returned — an identity-mapped, page-aligned `PageTable`.
    // SAFETY: Valid memory or trusted environment
    let l1 = unsafe { &mut *(l1_phys.kernel_mut_ptr::<PageTable>()) };
    // SAFETY: as above; borrows a live entry of the L1 table.
    let l2_phys = unsafe { next_table(&mut l1.entries[idx.l1], virt, refusable)? };

    // SAFETY: `l2_phys` is the identity-mapped L2 table phys addr
    // returned by `ensure_next_table`.
    // SAFETY: Valid memory or trusted environment
    let l2 = unsafe { &mut *(l2_phys.kernel_mut_ptr::<PageTable>()) };
    // SAFETY: as above; borrows a live entry of the L2 table.
    let l3_phys = unsafe { next_table(&mut l2.entries[idx.l2], virt, refusable)? };

    // SAFETY: `l3_phys` is the identity-mapped L3 table phys addr
    // returned by `ensure_next_table`.
    // SAFETY: Valid memory or trusted environment
    let l3 = unsafe { &mut *(l3_phys.kernel_mut_ptr::<PageTable>()) };
    if l3.entries[idx.l3].is_valid() {
        return Err(MapError::AlreadyMapped);
    }
    // L3 entry for a 4 KiB page: valid + page (low bits = 0b11),
    // AF must be set to avoid Access Flag faults on first touch,
    // inner-shareable + normal memory attr.
    let base = PtFlags::VALID
        | PtFlags::TYPE_PAGE
        | PtFlags::AF
        | PtFlags::SH_INNER
        | PtFlags::ATTR_NORMAL;
    // SAFETY: the caller maps the frame, so it holds it.
    unsafe { sync_user_exec(virt, phys, 4096, flags) };
    l3.entries[idx.l3] = leaf_for(virt, phys, base | flags);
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
/// error, and tells `installed` the index of every leaf it wrote. The caller holds
/// the root lock and performs the publication barrier.
unsafe fn map_4kb_scatter_range_locked(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: &mut impl FnMut(usize, PhysAddr) -> PtFlags,
    installed: &mut impl FnMut(usize),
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
            let l1_phys = match unsafe { ensure_next_table(&mut l0.entries[idx.l0], virt) } {
                Ok(phys) => phys,
                Err(error) => return (attempted, Err(error)),
            };
            // SAFETY: ensure_next_table returned a verified table descriptor.
            let l1 = unsafe { &mut *(l1_phys.kernel_mut_ptr::<PageTable>()) };
            // SAFETY: as above — `l1` is root-locked and identity-reachable.
            let l2_phys = match unsafe { ensure_next_table(&mut l1.entries[idx.l1], virt) } {
                Ok(phys) => phys,
                Err(error) => return (attempted, Err(error)),
            };
            // SAFETY: ensure_next_table returned a verified table descriptor.
            let l2 = unsafe { &mut *(l2_phys.kernel_mut_ptr::<PageTable>()) };
            // SAFETY: as above — `l2` is root-locked and identity-reachable.
            let l3_phys = match unsafe { ensure_next_table(&mut l2.entries[idx.l2], virt) } {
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
        let mut flags = LEAF_DEFAULT | flags;
        if flags.contains(PtFlags::OLD) {
            flags = flags.without(PtFlags::OLD | PtFlags::AF);
        }
        // SAFETY: the caller maps the frame, so it holds it.
        unsafe { sync_user_exec(virt, phys, 4096, flags) };
        l3.entries[idx.l3] = leaf_for(virt, phys, flags);
        installed(index);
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
    let (attempted, result) = unsafe {
        map_4kb_scatter_range_locked(root, base, backing, &mut flags_for, &mut |_: usize| {})
    };
    if attempted {
        // SAFETY: every descriptor write (including an intermediate table
        // created before a later error) precedes this batch publication.
        unsafe { publish_table_write() };
    }
    result
}

/// Rewrite a scatter-backed 4 KiB run with one break-before-make transaction.
///
/// Every old leaf in the virtual span is cleared first, then one inner-
/// shareable TLBI sequence invalidates the complete run before any replacement
/// descriptor is installed. Non-zero backing entries are subsequently mapped
/// under the same root lock and published with one descriptor barrier. Zero
/// entries remain lazy holes. A page that stays where it is and was not used yet still counts
/// as unused, and one that `MADV_FREE` gave up and nobody has written to since still as given
/// up.
///
/// This is the batched permission-rewrite primitive used by `mprotect` and the
/// parent-side COW write-protect pass after `fork`. On failure, descriptors
/// already installed during the make phase remain present, matching
/// [`map_4kb_scatter_range`]'s partial-progress contract, and the leaves that
/// were cleared for the pages after them stay absent.
///
/// `cleared` gets the index of every page whose leaf the break half removed,
/// `installed` that of every page the make half mapped, both under the root
/// lock. A page in `installed` alone had no leaf before, one in `cleared` alone
/// has none any more: the caller brings its reverse-map owner in line once this
/// returned.
///
/// # Safety
/// Same live-root and identity-map contract as [`map_4kb_scatter_range`]. The
/// caller must keep every non-zero backing frame live through the complete
/// break-before-make transaction.
pub unsafe fn rewrite_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    mut flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
    mut cleared: impl FnMut(usize),
    mut installed: impl FnMut(usize),
) -> Result<(), MapError> {
    if !is_canonical(base) || base.as_u64() & 0xFFF != 0 {
        return Err(if is_canonical(base) {
            MapError::UnalignedVirt
        } else {
            MapError::NonCanonical
        });
    }
    let pages = backing.len() as u64;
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
    if backing
        .iter()
        .any(|phys| phys.raw() != 0 && phys.raw() & 0xFFF != 0)
    {
        return Err(MapError::UnalignedPhys);
    }

    let _guard = pt_lock_for(root).lock();
    // `pte_modify`: a leaf that keeps its frame keeps its access flag, and the mark of
    // `MADV_FREE`, with which it is read-only. A block of a mapping's backing, which is what
    // callers pass, is 64 pages.
    let mut unused = [0u64; 8];
    let mut given_up = [0u64; 8];
    let note = |page: u64, leaf: PageTableEntry| {
        let same = backing[page as usize] == leaf.addr();
        let add = |pages: &mut [u64; 8], says: bool| {
            if let Some(word) = pages.get_mut((page / 64) as usize) {
                *word |= u64::from(same && says) << (page % 64);
            }
        };
        add(&mut unused, leaf.raw() & PtFlags::AF.bits() == 0);
        add(&mut given_up, leaf.is_given_up() && !leaf.is_written());
        cleared(page as usize);
    };
    // SAFETY: complete range validation and the held root lock are above.
    let (removed, clear_result) = unsafe { clear_4kb_range_locked(root, base, pages, note) };
    if removed != 0 {
        // SAFETY: all old valid leaves are now clear. This is the break half;
        // the helper's trailing DSB/ISB completes it before any make store.
        unsafe { tlb_invalidate_4kb_range_all_asids_inner_shareable(base, pages) };
    }
    clear_result?;

    let mut flags_for = |index: usize, phys| {
        let is_in = |pages: &[u64; 8]| {
            let word = pages.get(index / 64);
            word.is_some_and(|word| (word >> (index % 64)) & 1 != 0)
        };
        let mut flags = flags_for(index, phys);
        if is_in(&given_up) {
            flags = flags.given_up();
        }
        if is_in(&unused) {
            flags = flags | PtFlags::OLD;
        }
        flags
    };
    // SAFETY: validated backing stays live and the root lock is held.
    let (attempted, result) = unsafe {
        map_4kb_scatter_range_locked(root, base, backing, &mut flags_for, &mut installed)
    };
    if attempted {
        // SAFETY: publish every replacement descriptor (and any intermediate
        // table created before an error) as the make half of the transaction.
        unsafe { publish_table_write() };
    }
    result
}

/// Clear EL0 write permission on present 4 KiB leaves in a contiguous range.
///
/// Missing levels and leaves stay absent, so a fork write-protect pass does
/// not materialize inherited lazy backing. AP-only restriction is an in-place
/// permission update (the output address and memory attributes do not change),
/// followed by one inner-shareable TLBI for the range. The L3 walk caches each
/// 2 MiB table.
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
) -> Result<u64, MapError> {
    if !is_canonical(base) || base.as_u64() & 0xFFF != 0 {
        return Err(if is_canonical(base) {
            MapError::UnalignedVirt
        } else {
            MapError::NonCanonical
        });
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
    // SAFETY: the root is kernel-reachable and mutation-locked.
    let l0 = unsafe { &*root.kernel_mut_ptr::<PageTable>() };
    let mut cached_key = usize::MAX;
    let mut cached_l3: *mut PageTable = core::ptr::null_mut();
    let mut changed = 0u64;
    let mut result = Ok(());

    for page in 0..pages {
        let virt = VirtAddr::new(base.as_u64() + page * 4096);
        let idx = WalkIndices::from_virt(virt);
        let key = (idx.l0 << 18) | (idx.l1 << 9) | idx.l2;
        if key != cached_key {
            cached_key = key;
            cached_l3 = core::ptr::null_mut();
            let l0e = l0.entries[idx.l0];
            if !l0e.is_valid() {
                continue;
            }
            if !entry_is_table(l0e) {
                result = Err(MapError::EncounteredBlock);
                break;
            }
            // SAFETY: verified table descriptor under the root lock.
            let l1 = unsafe { &*l0e.addr().kernel_ptr::<PageTable>() };
            let l1e = l1.entries[idx.l1];
            if !l1e.is_valid() {
                continue;
            }
            if !entry_is_table(l1e) {
                result = Err(MapError::EncounteredBlock);
                break;
            }
            // SAFETY: verified table descriptor under the root lock.
            let l2 = unsafe { &*l1e.addr().kernel_ptr::<PageTable>() };
            let l2e = l2.entries[idx.l2];
            if !l2e.is_valid() {
                continue;
            }
            if !entry_is_table(l2e) {
                result = Err(MapError::EncounteredBlock);
                break;
            }
            cached_l3 = l2e.addr().kernel_mut_ptr::<PageTable>();
        }
        if cached_l3.is_null() {
            continue;
        }
        // SAFETY: cached_l3 came from this key's verified L2 descriptor and
        // stays stable while the root mutation lock is held.
        let l3 = unsafe { &mut *cached_l3 };
        let leaf = l3.entries[idx.l3];
        if !leaf.is_valid() {
            continue;
        }
        if leaf.raw() & 0b11 != 0b11 {
            result = Err(MapError::EncounteredBlock);
            break;
        }
        const AP_MASK: u64 = 0b11 << 6;
        if leaf.raw() & AP_MASK == PtFlags::AP_RW_EL0.bits() {
            // `ptep_set_wrprotect`: the access flag stays as the hardware has it.
            live_leaf(&mut l3.entries[idx.l3]).fetch_or(
                PtFlags::AP_RO_EL1.bits(),
                core::sync::atomic::Ordering::Relaxed,
            );
            changed += 1;
        }
    }

    if changed != 0 {
        // SAFETY: publish every AP restriction before retiring cached writable
        // translations on all PEs in the inner-shareable domain.
        unsafe {
            publish_table_write();
            tlb_invalidate_4kb_range_all_asids_inner_shareable(base, pages);
        }
    }
    result.map(|()| changed)
}

/// Have every CPU forget the leaves of a run that changed. A leaf that lost a right, or is gone,
/// is no longer used by any of them once [`FlushRun::finish`] returns.
pub(crate) struct FlushRun {
    /// The first and the last page that changed.
    span: Option<(u64, u64)>,
}

impl FlushRun {
    /// For a run of `pages`.
    pub(crate) const fn new(_pages: u64) -> Self {
        Self { span: None }
    }

    /// The leaf of `virt` changed.
    pub(crate) fn page(&mut self, virt: VirtAddr) {
        let page = virt.as_u64();
        let (first, last) = self.span.unwrap_or((page, page));
        self.span = Some((first.min(page), last.max(page)));
    }

    /// The run is done.
    pub(crate) fn finish(self) {
        if let Some((first, last)) = self.span {
            let pages = ((last - first) >> 12) + 1;
            // SAFETY: the leaves changed before; an invalidation drops cached translations
            // and nothing else.
            unsafe {
                tlb_invalidate_4kb_range_all_asids_inner_shareable(VirtAddr::new(first), pages);
            }
        }
    }
}

/// `arch_tlbbatch_add_pending` for each of `pages`, user pages whose leaves were just taken away,
/// and `arch_tlbbatch_flush`: once this returns no CPU uses one of them any more, and every store
/// to them is done.
///
/// By address and for every ASID, like all changes of live mappings: an address space gets
/// another ASID after a rollover, and its root can be cached under a second one
/// ([`super::context::restore`]).
pub(crate) fn forget_unmapped(pages: impl Iterator<Item = VirtAddr>) {
    use core::arch::asm;
    use core::sync::atomic::{compiler_fence, Ordering};

    compiler_fence(Ordering::SeqCst);
    #[cfg(feature = "kernel-test")]
    TLBI_BARRIER_SEQUENCES.fetch_add(1, Ordering::Relaxed);
    // SAFETY: barriers are always legal.
    unsafe { asm!("dsb ishst", options(nostack, preserves_flags)) };
    let mut last = None;
    let mut done = 0;
    for virt in pages {
        // A page that a fork shares is mostly at one address for all.
        if last.replace(virt) == Some(virt) {
            continue;
        }
        if done == TLB_SINGLE_PAGE_FLUSH_CEILING {
            // As for a long range.
            // SAFETY: always legal at EL1.
            unsafe { narf_arch::aarch64::sysreg::tlbi_all_inner_shareable() };
            return;
        }
        // SAFETY: always legal at EL1; it drops cached translations and nothing else.
        unsafe {
            asm!(
                "tlbi vaale1is, {va}",
                va = in(reg) tlbi_va_operand(virt),
                options(nostack, preserves_flags),
            );
        }
        done += 1;
    }
    // SAFETY: barriers are always legal.
    unsafe { asm!("dsb ish", "isb", options(nostack, preserves_flags)) };
    compiler_fence(Ordering::SeqCst);
}

/// Whether a leaf that may be written tells if it was. Not here, where a page counts as written
/// while it is writable. One that the swap cache keeps comes back read-only, and its first
/// write takes a fault, as on Linux without `FEAT_HAFDBS` for dirty state.
pub(crate) const NOTES_WRITES: bool = false;

/// Write-protect the leaf at `virt` if it is writable and nobody has written to the page.
/// Nothing says that nobody has: see [`NOTES_WRITES`].
///
/// # Safety
/// As on x86_64, though nothing is touched here.
pub(crate) unsafe fn protect_unwritten_4kb(
    _root: PhysAddr,
    _virt: VirtAddr,
    _phys: PhysAddr,
) -> bool {
    false
}

/// Leaves of user pages were stored where none was valid. A translation that was not there is
/// never cached, so only the walker has to see them.
pub(crate) fn settle_absent(_count: usize, _pages: impl Iterator<Item = VirtAddr>) {
    // SAFETY: the leaves were stored before.
    unsafe { publish_table_write() };
}

/// Tell every CPU to forget the page at `virt`, whose access flag was cleared, so that its next
/// use sets it again. As `__ptep_clear_flush_young` this does not wait until they have: a page
/// that is used meanwhile may look idle once, and the next context switch ends that.
pub(crate) fn forget_accessed(virt: VirtAddr) {
    use core::sync::atomic::{compiler_fence, Ordering};
    compiler_fence(Ordering::SeqCst);
    // SAFETY: TLBI and barriers are always legal at EL1, and drop cached translations and
    // nothing else.
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vaale1is, {va}",
            va = in(reg) tlbi_va_operand(virt),
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// The fault on `virt` found its leaf valid: another CPU has just stored it.
pub(crate) fn forget_absent(virt: VirtAddr) {
    // SAFETY: an invalidation drops cached translations and nothing else.
    unsafe { tlb_invalidate_va_all_asids_inner_shareable(virt) };
}

/// `__ptep_set_access_flags`: the page at `virt` is used. Its leaf gets the access flag, and if
/// `write`, the right to be written, which takes the MADV_FREE mark with it. The caller has made
/// sure that the program may write to the page and has it alone. Returns the leaf as it is
/// then, or `None` without a valid 4 KiB leaf.
///
/// More rights for the same page need no break-before-make. A CPU may have the read-only
/// translation still, so all of them forget it.
///
/// # Safety
/// `root` must be live and identity-reachable.
pub(crate) unsafe fn set_access_flags(
    root: PhysAddr,
    virt: VirtAddr,
    write: bool,
) -> Option<PtFlags> {
    use core::sync::atomic::{AtomicU64, Ordering};
    let used = |leaf: &AtomicU64| {
        // Two atomic updates, as the hardware may set the access flag meanwhile.
        let mut now = leaf.fetch_or(PtFlags::AF.bits(), Ordering::Relaxed) | PtFlags::AF.bits();
        if write {
            let bits = PtFlags::READ_ONLY | PtFlags::LAZYFREE;
            now = leaf.fetch_and(!bits.bits(), Ordering::Relaxed) & !bits.bits();
        }
        now & !PTE_ADDR_MASK
    };
    // SAFETY: forwarded.
    let flags = unsafe { crate::leaf::with_leaf(root, virt, used) }?;
    // A leaf without the access flag is in no TLB, so the walker has to see the change and
    // nobody has to forget.
    if write {
        // SAFETY: the leaf was changed before.
        unsafe { tlb_invalidate_4kb_range_all_asids_inner_shareable(virt, 1) };
    } else {
        // SAFETY: as above.
        unsafe { publish_table_write() };
    }
    Some(PtFlags(flags))
}

/// The address field of a descriptor.
const PTE_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

/// [`ensure_next_table`] for a table above the leaf of a user page.
/// `space` is charged for a new one if it is there, and else the current task.
///
/// # Safety
/// `entry` is a live slot of a table whose lock ([`pt_lock_for`]) the caller holds.
pub(crate) unsafe fn ensure_user_table(
    entry: &mut PageTableEntry,
    virt: VirtAddr,
    space: Option<&crate::KernelCharge>,
) -> Result<PhysAddr, MapError> {
    // SAFETY: forwarded.
    unsafe {
        next_table_charged(entry, virt, |phys| {
            crate::kmem::charge_table_to(space, phys)
        })
    }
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

/// Leaves cleared per `pt_lock` hold in [`unmap_kernel_pages`],
/// mirroring the x86_64 twin's `KERNEL_UNMAP_BATCH`.
const KERNEL_UNMAP_BATCH: u64 = 32;

/// Unmap `pages` kernel leaves from `base` and release each backing
/// frame only after the invalidation covering it completed: Linux
/// `vunmap_range` + one `flush_tlb_kernel_range`, as the x86_64 twin
/// does. Each batch clears its leaves under `pt_lock`, drops the
/// lock, issues one `TLBI` run bracketed by a single barrier pair,
/// and only then releases the frames.
///
/// The old per-page loop took `pt_lock` and waited out a `DSB ISH`
/// broadcast completion for every leaf, holding the page-table lock
/// across each wait: a peer spinning on `pt_lock` (masked, servicing
/// nothing) and a `DSB` waiting on that peer's domain is the shape
/// that stalls, and a module image paid it once per page. Returns
/// leaves removed. Absent leaves are skipped.
///
/// # Safety
/// As the x86_64 `unmap_kernel_pages`.
pub unsafe fn unmap_kernel_pages(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
    release: &mut dyn FnMut(PhysAddr),
) -> u64 {
    let mut removed = 0u64;
    let mut done = 0u64;
    while done < pages {
        let end = pages.min(done + KERNEL_UNMAP_BATCH);
        let mut frames = [None; KERNEL_UNMAP_BATCH as usize];
        {
            let _guard = pt_lock_for(root).lock();
            for (k, frame) in (done..end).zip(frames.iter_mut()) {
                let va = VirtAddr::new(base.raw() + k * 4096);
                // SAFETY: forwarded caller contract; the root lock
                // is held and no invalidation is issued here, so
                // the lock is never held across a `DSB` wait. The
                // caller still owns the VA range, so nothing maps
                // there before the invalidation below.
                if let Ok(phys) = unsafe { unmap_4kb_locked(root, va, false) } {
                    if phys.raw() != 0 {
                        *frame = Some(phys);
                    }
                }
            }
        }
        if frames.iter().any(Option::is_some) {
            // SAFETY: every present leaf of this batch is already
            // clear; one barrier pair retires the whole batch on
            // every PE in the inner-shareable domain before any
            // frame is released.
            unsafe {
                tlb_invalidate_4kb_range_all_asids_inner_shareable(
                    VirtAddr::new(base.raw() + done * 4096),
                    end - done,
                )
            };
        }
        for frame in frames.into_iter().flatten() {
            removed += 1;
            release(frame);
        }
        done = end;
    }
    removed
}

/// Unmap `pages` kernel leaves from `base`, whose owner has its own list of
/// the frames and frees them once this returns. One barrier pair and one run
/// of broadcast `TLBI`s for each page table's worth. Returns leaves removed.
///
/// # Safety
/// As the x86_64 `unmap_kernel_range`.
pub unsafe fn unmap_kernel_range(root: PhysAddr, base: VirtAddr, pages: u64) -> u64 {
    let mut removed = 0;
    let mut done = 0u64;
    while done < pages {
        let n = (pages - done).min(512);
        let chunk = VirtAddr::new(base.as_u64() + done * 4096);
        // SAFETY: forwarded caller contract.
        removed += unsafe { unmap_4kb_range(root, chunk, n) }.unwrap_or(0);
        done += n;
    }
    removed
}

/// True when `e` is a valid TABLE descriptor rather than a block or an
/// invalid entry. Bit 1 distinguishes the two at L1/L2; at L0 with a 4 KiB
/// granule and a 48-bit VA every valid entry is a table per the ARM ARM.
#[inline]
const fn entry_is_table(e: PageTableEntry) -> bool {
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

    // Same descriptor skeleton `map_4kb_locked` builds: without AF the first
    // fetch after this takes an Access Flag fault, and without TYPE_PAGE at
    // L3 the descriptor decodes as reserved.
    let base = PtFlags::VALID
        | PtFlags::TYPE_PAGE
        | PtFlags::AF
        | PtFlags::SH_INNER
        | PtFlags::ATTR_NORMAL;
    // SAFETY: the frame is mapped here, so its owner holds it.
    unsafe { sync_user_exec(virt, leaf.addr(), 4096, flags) };
    l3.entries[idx.l3] = leaf_for(virt, leaf.addr(), base | flags);

    // SAFETY: publish the descriptor, then retire the stale translation on
    // every PE in the inner-shareable domain — peers may hold the old,
    // more-permissive entry.
    unsafe {
        publish_table_write();
        tlb_invalidate_va_all_asids_inner_shareable(virt);
    }
    Ok(())
}

/// Retype the 2 MiB block descriptor covering `virt` to Tagged
/// Normal (`ATTR_TAGGED`), break-before-make: clear the L2
/// descriptor, broadcast-invalidate, then install the same
/// block with only the AttrIndx field changed. This is the
/// alias-closure mechanism for whole-block owners (the TCB
/// arena's superchunks and its adopted early pool): the direct
/// -map alias of a tagged window page must itself be Tagged
/// Normal, or an untagged pointer through the alias reaches
/// the bytes unchecked and the window tagging is decorative.
///
/// Refuses (false, nothing changed) unless `virt` is 2 MiB
/// aligned and covered by a valid L2 block descriptor whose
/// output address is the block `virt` names in the direct map
/// shape the caller established. Idempotent when the block is
/// already Tagged Normal.
///
/// # Safety
/// `root` is the live kernel root and the caller exclusively
/// owns every page of the 2 MiB block: during the break half
/// the block is unmapped on every CPU, so no other code may
/// access any neighbour page in it, and no pointer into it may
/// be published until this returns. The caller stores the
/// allocation tags (`stg`) after this returns and before
/// publishing tagged pointers.
pub unsafe fn retag_block_2mb_tagged(root: PhysAddr, virt: VirtAddr) -> bool {
    let va = virt.as_u64();
    if va & ((1 << 21) - 1) != 0 {
        return false;
    }
    let _guard = pt_lock_for(root).lock();
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: root is kernel-reachable and the mutation lock
    // is held; table descriptors name kernel-reachable tables.
    let l0 = unsafe { &*root.kernel_mut_ptr::<PageTable>() };
    let l0e = l0.entries[idx.l0];
    if !entry_is_table(l0e) {
        return false;
    }
    // SAFETY: as above.
    let l1 = unsafe { &*l0e.addr().kernel_mut_ptr::<PageTable>() };
    let l1e = l1.entries[idx.l1];
    if !entry_is_table(l1e) {
        return false;
    }
    // SAFETY: as above.
    let l2 = unsafe { &mut *l1e.addr().kernel_mut_ptr::<PageTable>() };
    let block = l2.entries[idx.l2];
    // Valid block: bit0 set, bit1 clear. A table descriptor
    // here means the block was split; retyping per-page is a
    // different operation and this helper refuses it.
    if !block.is_valid() || (block.raw() & 0b10) != 0 {
        return false;
    }
    if block.raw() & PtFlags::ATTR_MASK.bits() == PtFlags::ATTR_TAGGED.bits() {
        return true;
    }
    // Break: clear the descriptor and retire every cached
    // translation of the block before the make half. The
    // caller owns the whole block, so the transient hole is
    // unobservable to any legitimate access.
    l2.entries[idx.l2] = PageTableEntry::EMPTY;
    // SAFETY: descriptor cleared above; broadcast TLBI is
    // unconditional at EL1.
    unsafe {
        publish_table_write();
        narf_arch::aarch64::sysreg::tlbi_all_inner_shareable();
    }
    // Make: same block, Tagged Normal attribute.
    let tagged = (block.raw() & !PtFlags::ATTR_MASK.bits()) | PtFlags::ATTR_TAGGED.bits();
    l2.entries[idx.l2] = PageTableEntry::from_raw(tagged);
    // SAFETY: publish the new descriptor before any access
    // through the block.
    unsafe { publish_table_write() };
    true
}

/// AttrIndx field of the L2 block descriptor covering `virt`,
/// or `None` when it is not a valid block. Read-only census
/// for alias-closure smokes.
///
/// # Safety
/// `root` is a live kernel-reachable root.
pub unsafe fn block_2mb_attr(root: PhysAddr, virt: VirtAddr) -> Option<u64> {
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: caller contract; read-only walk.
    let l0 = unsafe { &*root.kernel_mut_ptr::<PageTable>() };
    let l0e = l0.entries[idx.l0];
    if !entry_is_table(l0e) {
        return None;
    }
    // SAFETY: as above.
    let l1 = unsafe { &*l0e.addr().kernel_mut_ptr::<PageTable>() };
    let l1e = l1.entries[idx.l1];
    if !entry_is_table(l1e) {
        return None;
    }
    // SAFETY: as above.
    let l2 = unsafe { &*l1e.addr().kernel_mut_ptr::<PageTable>() };
    let block = l2.entries[idx.l2];
    if !block.is_valid() || (block.raw() & 0b10) != 0 {
        return None;
    }
    Some(block.raw() & PtFlags::ATTR_MASK.bits())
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
/// every valid leaf in this L3 with a broadcast TLBI (as `unmap_4kb` does). That
/// is a last-level one; what CPUs cached of the walk to the L3 is retired here,
/// before the table frame is freed (Linux `pmd_free_pte_page`).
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
    // Detach the now-empty L3. It is freed below, after the invalidation.
    l2.entries[idx.l2] = PageTableEntry::EMPTY;
    let mut detached = [Some(l3_phys), None];
    // Cascade: if that emptied the L2 too, detach it from its L1 entry. Stop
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
        l1.entries[idx.l1] = PageTableEntry::EMPTY;
        detached[1] = Some(l1e.addr());
    }
    // The callers' per-leaf TLBIs left cached table descriptors alone, and a
    // walker may have cached them again until just now. This one covers every
    // level of the walk to `virt`, which is the walk to both tables, on every
    // CPU: nothing reads the frames as tables when it is done.
    // SAFETY: the descriptors were cleared above; the helper orders the stores
    // before the TLBI.
    unsafe { tlb_invalidate_va_all_asids_inner_shareable(virt) };
    for table in detached.into_iter().flatten() {
        crate::frame::__pagetable_unregister(table.raw());
        crate::frame::free_frame(crate::frame::PhysFrame::new(table));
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

/// Clear a validated contiguous span while caching its current L3 table. `cleared` is told the
/// index and the old descriptor of each leaf.
///
/// Returns the present-leaf count plus the first structural error. Missing
/// upper levels and missing leaves are benign. The caller holds the root lock
/// and is responsible for invalidating the full span whenever `removed != 0`,
/// including on error.
unsafe fn clear_4kb_range_locked(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
    mut cleared: impl FnMut(u64, PageTableEntry),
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
            // `ptep_get_and_clear`: what the hardware set last is in the old descriptor.
            let old =
                live_leaf(&mut l3.entries[idx.l3]).swap(0, core::sync::atomic::Ordering::Relaxed);
            cleared(page, PageTableEntry::from_raw(old));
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
    let (removed, result) = unsafe { clear_4kb_range_locked(root, base, pages, |_, _| {}) };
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

/// Whether no page of `[lo, hi)`, both page aligned, is mapped. An entry without a
/// table is passed over as a whole, so a large empty range is cheap.
///
/// # Safety
/// As [`translate`].
pub unsafe fn range_is_unmapped(root: PhysAddr, lo: u64, hi: u64) -> bool {
    let mut at = lo;
    while at < hi {
        let idx = WalkIndices::from_virt(VirtAddr::new(at));
        let mut table = root;
        let absent = 'walk: {
            for (index, bytes) in [
                (idx.l0, 1u64 << 39),
                (idx.l1, 1 << 30),
                (idx.l2, 1 << 21),
                (idx.l3, 1 << 12),
            ] {
                // SAFETY: the root by the caller's contract, and below it a table that
                // a valid entry of the one above names.
                let entry = unsafe { &*table.kernel_ptr::<PageTable>() }.entries[index];
                if !entry.is_valid() {
                    break 'walk bytes;
                }
                if (entry.0 & 0b11) != 0b11 {
                    // A block.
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
