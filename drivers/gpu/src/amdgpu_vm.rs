// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! GPU virtual memory for GMC 11 — `amdgpu_vm.c`, `amdgpu_vm_pt.c`,
//! `gmc_v11_0.c`.
//!
//! Two things live here: the **address-space geometry** (how a GPU virtual
//! address decomposes into page-table indices) and the **page-table entry
//! encoding** (what a PTE's bits mean). Both are hardware contracts with no
//! room for approximation — a wrong index walks the GPU into someone else's
//! page table, and a wrong permission bit is the difference between a buffer a
//! shader may write and one it may not.
//!
//! None of it is guessed. Every number is derived the way `amdgpu_vm.c`
//! derives it, from the one call `gmc_v11_0.c` makes:
//!
//! ```text
//! amdgpu_vm_adjust_size(adev, 256 * 1024, 9, 3, 48);
//! //                          min_vm_size  ^  ^  ^ max_bits
//! //                          fragment_size_default
//! //                                          max_level
//! ```
//!
//! which resolves, for every GMC 11 part, to a 256 TiB address space over four
//! levels of 512 entries — see [`Geometry::GMC11`] for the arithmetic.
//!
//! ## Submission integration and remaining limits
//!
//! Tables live where `amdgpu_vm_pt_create` puts them: in VRAM on a card that
//! registered a [`TableHeap`] (a dGPU; written through the BAR and committed
//! with an HDP flush, `amdgpu_vm_cpu_commit`), else in system RAM. How they are
//! filled, split and freed is in `amdgpu_vm_pt`.
//!
//! Native submitters bind each client's materialised root to a per-job VMID
//! and emit ring-side invalidations when tlb_seq changes. A destructive VA
//! update changes the mappings at once and the live tables when this space's
//! jobs are gone, without holding up its ioctl (`amdgpu_vm_update`);
//! retaining only the removed BOs would not preserve their translations.
//! Later jobs run behind it, and the next grant flushes stale translations
//! before executing another IB.
//!
//! `AMDGPU_VM_DELAY_UPDATE` lets the kernel leave the tables until the next
//! submission. They are written as for any other request, which a client
//! cannot tell apart.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::amdgpu_uapi as uapi;
use crate::drm_ioctl_bridge::copy_in;
use crate::drm_uapi;

#[path = "amdgpu_vm_pt.rs"]
mod pt;
use narf_lib::tcb_arena::TcbArc;
use pt::Node;
#[path = "amdgpu_vm_update.rs"]
mod update;
pub(crate) use update::{make_edits, Update};

/// `AMDGPU_GPU_PAGE_SHIFT` / `AMDGPU_GPU_PAGE_SIZE`.
pub const GPU_PAGE_SHIFT: u32 = 12;
pub const GPU_PAGE_SIZE: u64 = 1 << GPU_PAGE_SHIFT;

// ── PTE and PDE bits (`amdgpu_vm.h`) ────────────────────────────────────

pub const PTE_VALID: u64 = 1 << 0;
/// The page lives in system memory rather than VRAM.
pub const PTE_SYSTEM: u64 = 1 << 1;
/// CPU caches are snooped for this page.
pub const PTE_SNOOPED: u64 = 1 << 2;
pub const PTE_TMZ: u64 = 1 << 3;
pub const PTE_EXECUTABLE: u64 = 1 << 4;
pub const PTE_READABLE: u64 = 1 << 5;
pub const PTE_WRITEABLE: u64 = 1 << 6;
/// `AMDGPU_PTE_PRT` — a partially-resident entry.
pub const PTE_PRT: u64 = 1 << 51;
/// `AMDGPU_PDE_PTE` — this directory entry is a leaf, mapping a huge page
/// directly instead of pointing at the next level.
pub const PDE_PTE: u64 = 1 << 54;
pub const PTE_LOG: u64 = 1 << 55;
/// Translate-further: fault instead of translating.
pub const PTE_TF: u64 = 1 << 56;
/// Do not allocate in the MALL (infinity cache).
pub const PTE_NOALLOC: u64 = 1 << 58;

/// `AMDGPU_PTE_FRAG(x)` — the fragment size, as a page-count log2.
pub const fn pte_frag(x: u64) -> u64 {
    (x & 0x1f) << 7
}

/// `AMDGPU_PDE_BFS(a)` — a directory's block-fragment size.
pub const fn pde_bfs(a: u64) -> u64 {
    a << 59
}

/// `AMDGPU_PTE_MTYPE_NV10` — the memory type, at bits 50:48 on GFX10/11.
///
/// GFX9 put it at 58:57 and GFX12 at 55:54, which is why Linux has three
/// separate macros; using the wrong one silently writes into neighbouring
/// fields (`NOALLOC` sits at 58).
pub const MTYPE_SHIFT: u32 = 48;
pub const MTYPE_MASK: u64 = 7 << MTYPE_SHIFT;

/// `MTYPE_*` from `navi10_enum.h`.
pub const MTYPE_NC: u64 = 0;
pub const MTYPE_WC: u64 = 1;
pub const MTYPE_CC: u64 = 2;
pub const MTYPE_UC: u64 = 3;

/// `AMDGPU_PTE_MTYPE_NV10(flags, mtype)`: clear the field, then set it.
pub const fn with_mtype(flags: u64, mtype: u64) -> u64 {
    (flags & !MTYPE_MASK) | ((mtype << MTYPE_SHIFT) & MTYPE_MASK)
}

/// `AMDGPU_PTE_PRT_GFX12`.
pub const PTE_PRT_GFX12: u64 = 1 << 56;
/// `AMDGPU_PDE_PTE_GFX12`, also `AMDGPU_PTE_IS_PTE`.
pub const PDE_PTE_GFX12: u64 = 1 << 63;
/// `AMDGPU_PTE_DCC`: the page is DCC-compressed (GFX12, shares bit 58 with
/// `NOALLOC`).
pub const PTE_DCC: u64 = 1 << 58;
/// `AMDGPU_PTE_MTYPE_GFX12`: the memory type at bits 55:54.
pub const MTYPE_GFX12_SHIFT: u32 = 54;
pub const MTYPE_GFX12_MASK: u64 = 3 << MTYPE_GFX12_SHIFT;

/// Where one GMC generation puts the bits that moved (`amdgpu_vm.h`):
/// everything else — VALID, SYSTEM, SNOOPED, the permissions, FRAG, the
/// address field and NOALLOC — is common to GMC 10, 11 and 12.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PteFormat {
    /// GMC 10 and 11 (`gmc_v10_0_get_vm_pte`, `gmc_v11_0_get_vm_pte`):
    /// MTYPE_NV10 at 50:48, PRT at 51, PDE_PTE at 54, the PDE block
    /// fragment size at 63:59.
    Nv10,
    /// GMC 12 (`gmc_v12_0_get_vm_pte`): MTYPE_GFX12 at 55:54, PRT at 56,
    /// PDE_PTE (IS_PTE) at 63, the block fragment size at 62:58, DCC at 58.
    Gfx12,
}

impl PteFormat {
    /// The format's MTYPE field set to `mtype`.
    pub const fn with_mtype(self, flags: u64, mtype: u64) -> u64 {
        match self {
            PteFormat::Nv10 => with_mtype(flags, mtype),
            PteFormat::Gfx12 => {
                (flags & !MTYPE_GFX12_MASK) | ((mtype << MTYPE_GFX12_SHIFT) & MTYPE_GFX12_MASK)
            }
        }
    }

    /// `AMDGPU_PDE_PTE_FLAG(adev)`: a directory entry that is a leaf, and
    /// what `amdgpu_vm_pt_clear` writes into an empty directory's entries.
    pub const fn pde_pte(self) -> u64 {
        match self {
            PteFormat::Nv10 => PDE_PTE,
            PteFormat::Gfx12 => PDE_PTE_GFX12,
        }
    }

    /// `AMDGPU_PDE_BFS_FLAG(adev, a)`: a directory's block-fragment size.
    pub const fn pde_bfs(self, a: u64) -> u64 {
        match self {
            PteFormat::Nv10 => pde_bfs(a),
            PteFormat::Gfx12 => (a & 0x1f) << 58,
        }
    }

    /// `gmc_v1x_0_get_vm_pte` — turn a client's `AMDGPU_VM_PAGE_*` word into
    /// PTE bits on top of `base`, for a buffer created with `bo_flags`
    /// (`AMDGPU_GEM_CREATE_*`).
    ///
    /// Transcribed arm for arm, because the negative cases matter as much as
    /// the positive ones: Linux CLEARS `EXECUTABLE` and `NOALLOC` when the
    /// request does not ask for them rather than leaving whatever was there,
    /// and PRT clears `VALID` — a PRT entry is deliberately not a valid
    /// translation. The generations differ in the memory types they honour
    /// (GMC 12 has only NC and UC), in which buffers force UC (GMC 11: the
    /// coherent ones too; GMC 12: only UNCACHED), and in GMC 12's DCC bit.
    pub fn pte_flags(self, base: u64, vm_flags: u32, bo_flags: u64) -> u64 {
        let mut flags = base;

        if vm_flags & uapi::AMDGPU_VM_PAGE_READABLE != 0 {
            flags |= PTE_READABLE;
        } else {
            flags &= !PTE_READABLE;
        }
        // amdgpu_ttm_tt_is_readonly: a READONLY userptr is never writable.
        if vm_flags & uapi::AMDGPU_VM_PAGE_WRITEABLE != 0
            && bo_flags & crate::amdgpu_gem::BO_GPU_READONLY == 0
        {
            flags |= PTE_WRITEABLE;
        } else {
            flags &= !PTE_WRITEABLE;
        }
        if vm_flags & uapi::AMDGPU_VM_PAGE_EXECUTABLE != 0 {
            flags |= PTE_EXECUTABLE;
        } else {
            flags &= !PTE_EXECUTABLE;
        }

        let mtype = match (self, vm_flags & uapi::AMDGPU_VM_MTYPE_MASK) {
            (_, uapi::AMDGPU_VM_MTYPE_UC) => MTYPE_UC,
            (PteFormat::Nv10, uapi::AMDGPU_VM_MTYPE_WC) => MTYPE_WC,
            (PteFormat::Nv10, uapi::AMDGPU_VM_MTYPE_CC) => MTYPE_CC,
            // DEFAULT, NC, and anything else: non-coherent.
            _ => MTYPE_NC,
        };
        flags = self.with_mtype(flags, mtype);

        if vm_flags & uapi::AMDGPU_VM_PAGE_NOALLOC != 0 {
            flags |= PTE_NOALLOC;
        } else {
            flags &= !PTE_NOALLOC;
        }

        if vm_flags & uapi::AMDGPU_VM_PAGE_PRT != 0 {
            flags |= match self {
                PteFormat::Nv10 => PTE_PRT | PTE_SNOOPED | PTE_LOG | PTE_SYSTEM,
                PteFormat::Gfx12 => PTE_PRT_GFX12 | PTE_SNOOPED | PTE_SYSTEM | PDE_PTE_GFX12,
            };
            flags &= !PTE_VALID;
        }

        // The buffer's own properties win, and are applied last for that
        // reason.
        let forced_uc = match self {
            PteFormat::Nv10 => {
                uapi::AMDGPU_GEM_CREATE_COHERENT
                    | uapi::AMDGPU_GEM_CREATE_EXT_COHERENT
                    | uapi::AMDGPU_GEM_CREATE_UNCACHED
            }
            PteFormat::Gfx12 => uapi::AMDGPU_GEM_CREATE_UNCACHED,
        };
        if self == PteFormat::Gfx12 && bo_flags & uapi::AMDGPU_GEM_CREATE_GFX12_DCC as u64 != 0 {
            flags |= PTE_DCC;
        }
        if bo_flags & forced_uc as u64 != 0 {
            flags = self.with_mtype(flags, MTYPE_UC);
        }
        flags
    }
}

// ── Address-space geometry ──────────────────────────────────────────────

/// Page-table level, outermost first. `amdgpu_vm.h`'s
/// `AMDGPU_VM_PDB3 .. AMDGPU_VM_PTB`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Pdb3 = 0,
    Pdb2 = 1,
    Pdb1 = 2,
    Pdb0 = 3,
    Ptb = 4,
}

impl Level {
    const ALL: [Level; 5] = [
        Level::Pdb3,
        Level::Pdb2,
        Level::Pdb1,
        Level::Pdb0,
        Level::Ptb,
    ];
}

/// The VM layout one ASIC family presents.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// `vm_manager.max_pfn` — one past the last mappable GPU page.
    pub max_pfn: u64,
    /// `vm_manager.root_level`.
    pub root_level: Level,
    /// `vm_manager.block_size` — log2 of the leaf table's entry count.
    pub block_size: u32,
    /// `vm_manager.fragment_size`.
    pub fragment_size: u32,
    /// How the generation encodes its entries.
    pub format: PteFormat,
}

impl Geometry {
    /// Every GMC 11 part, from `gmc_v11_0_sw_init`'s
    /// `amdgpu_vm_adjust_size(adev, 256 * 1024, 9, 3, 48)`.
    ///
    /// Worked through as `amdgpu_vm_adjust_size` does it:
    ///
    /// ```text
    /// max_size   = 1 << (48 - 30)          = 262144 GiB
    /// vm_size    = clamp(.., 256*1024, max_size)
    ///            = 262144 GiB              (min == max, so no RAM dependence)
    /// max_pfn    = vm_size << 18           = 2^36 pages = 256 TiB
    /// tmp        = roundup_pow_of_two(2^36) = 2^36
    /// num_level  = min(3, ceil((fls64(2^36) - 1) / 9) - 1)
    ///            = min(3, ceil(36/9) - 1)  = min(3, 3) = 3
    /// root_level = PDB2                     (num_level == 3)
    /// block_size = 9                        (num_level > 1)
    /// ```
    ///
    /// So: PDB2 → PDB1 → PDB0 → PTB, 512 entries each, 4 KiB pages, which is
    /// 2^(9*4 + 12) = 2^48 = 256 TiB. The uniform 512-entry shape is a
    /// coincidence of `block_size == 9` and not something to rely on — a part
    /// with a different block size has a differently sized leaf table, which
    /// is why [`entries_at`] computes it rather than returning 512.
    pub const GMC11: Geometry = Geometry {
        max_pfn: 1 << 36,
        root_level: Level::Pdb2,
        block_size: 9,
        fragment_size: 9,
        format: PteFormat::Nv10,
    };

    /// Navi4x (GC 12.0.x): `gmc_v12_0_sw_init` makes the same
    /// `amdgpu_vm_adjust_size(adev, 256 * 1024, 9, 3, 48)` call as GMC 11,
    /// so the walk is GMC 11's; only the entry encoding differs. (GC 12.1's
    /// five-level, 57-bit layout is a different part.)
    pub const GMC12: Geometry = Geometry {
        format: PteFormat::Gfx12,
        ..Geometry::GMC11
    };

    /// The geometry a family's GMC presents: GMC 12's for Navi4x, GMC 11's
    /// otherwise — the layout GMC 10 shares, and what an unknown device
    /// was always given.
    pub fn for_family(family: Option<crate::amdgpu::Family>) -> Geometry {
        match family {
            Some(crate::amdgpu::Family::Navi4) => Geometry::GMC12,
            _ => Geometry::GMC11,
        }
    }

    /// `amdgpu_vm_pt_level_shift` — how far to shift a PFN to get this
    /// level's index. In GPU pages, so the VA bit position is this plus 12.
    pub fn level_shift(&self, level: Level) -> u32 {
        match level {
            Level::Ptb => 0,
            _ => 9 * (Level::Pdb0 as u32 - level as u32) + self.block_size,
        }
    }

    /// `amdgpu_vm_pt_num_entries` — how many entries a table at this level
    /// has. The root is sized to cover `max_pfn` and no more; the leaf is
    /// `1 << block_size`; everything between is a fixed 512.
    pub fn entries_at(&self, level: Level) -> u64 {
        if level == self.root_level {
            let shift = self.level_shift(self.root_level);
            self.max_pfn.div_ceil(1u64 << shift)
        } else if level == Level::Ptb {
            1u64 << self.block_size
        } else {
            512
        }
    }

    /// The levels actually walked, root first.
    pub fn levels(&self) -> impl Iterator<Item = Level> + '_ {
        Level::ALL
            .into_iter()
            .filter(move |l| *l >= self.root_level)
    }

    /// This level's index for `va`.
    ///
    /// `va` must already have had the canonical hole removed (see
    /// [`strip_hole`]) — the hardware is programmed as though the hole does
    /// not exist, so an unstripped high address indexes off the end of the
    /// root table.
    pub fn index_at(&self, va: u64, level: Level) -> u64 {
        let pfn = va >> GPU_PAGE_SHIFT;
        (pfn >> self.level_shift(level)) & (self.entries_at(level) - 1)
    }

    /// `pte_fragment_size` as `DEV_INFO` reports it: bytes, not a log2.
    pub fn fragment_bytes(&self) -> u64 {
        (1u64 << self.fragment_size) * GPU_PAGE_SIZE
    }

    /// The usable address range, `[bottom, top)`.
    ///
    /// `amdgpu_gem_va_ioctl` rejects anything below `VA_RESERVED_BOTTOM` — the
    /// first 64 KiB, kept clear so a null GPU pointer faults — and anything at
    /// or above `max_pfn * PAGE - VA_RESERVED_TOP`, where the CSA, the seq64
    /// page and the trap handler live.
    pub fn usable(&self) -> (u64, u64) {
        (
            VA_RESERVED_BOTTOM,
            self.max_pfn * GPU_PAGE_SIZE - VA_RESERVED_TOP,
        )
    }

    /// The VA window `AMDGPU_INFO_DEV_INFO` reports, derived the way
    /// `amdgpu_kms.c` derives it rather than restated.
    ///
    /// The address space has a hole in its non-canonical middle, so the window
    /// is two ranges: `[low_offset, low_max)` below it and
    /// `[high_offset, high_max)` above. Linux reports the high pair only when
    /// the space is actually bigger than the hole's start, which on GMC 11 it
    /// is — 256 TiB against the hole at 128 TiB.
    ///
    /// `amdgpu_kms.c` has one clamp this does not: a VCE firmware older than
    /// 53.45 can only address 40 bits, and `vm_size` is clamped for it. No
    /// part this driver supports has a VCE block at all — VCE was replaced by
    /// VCN, and Phoenix is VCN 4.0.2 — so `adev->vce.fw_version` is zero and
    /// the clamp never fires.
    pub fn va_info(&self) -> VaInfo {
        let (low_offset, vm_size) = self.usable();
        let (high_offset, high_max) = if vm_size > GMC_HOLE_START {
            (GMC_HOLE_END, GMC_HOLE_END | vm_size)
        } else {
            (0, 0)
        };
        VaInfo {
            low_offset,
            low_max: vm_size.min(GMC_HOLE_START),
            high_offset,
            high_max,
            pte_fragment_size: self.fragment_bytes(),
        }
    }
}

/// The five `DEV_INFO` fields that describe the usable GPU address space.
/// See [`Geometry::va_info`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VaInfo {
    pub low_offset: u64,
    pub low_max: u64,
    /// Zero when the address space does not reach past the hole, which is how
    /// Linux leaves the pair it did not fill in.
    pub high_offset: u64,
    pub high_max: u64,
    pub pte_fragment_size: u64,
}

/// `AMDGPU_VA_RESERVED_BOTTOM` — 64 KiB, so a null GPU address faults.
pub const VA_RESERVED_BOTTOM: u64 = 1 << 16;
/// `AMDGPU_VA_RESERVED_TRAP_SIZE`.
pub const VA_RESERVED_TRAP: u64 = 1 << 16;
/// `AMDGPU_VA_RESERVED_SEQ64_SIZE`.
pub const VA_RESERVED_SEQ64: u64 = 2 << 20;
/// `AMDGPU_VA_RESERVED_CSA_SIZE`.
pub const VA_RESERVED_CSA: u64 = 2 << 20;
/// `AMDGPU_VA_RESERVED_TOP` — the trap handler, the seq64 page and the CSA.
pub const VA_RESERVED_TOP: u64 = VA_RESERVED_TRAP + VA_RESERVED_SEQ64 + VA_RESERVED_CSA;

/// `AMDGPU_GMC_HOLE_START` / `_END` / `_MASK` for a 48-bit space
/// (`max_level != 4`). The hole is the non-canonical middle of a 48-bit
/// address space, exactly as on the CPU side.
pub const GMC_HOLE_START: u64 = 0x0000_8000_0000_0000;
pub const GMC_HOLE_END: u64 = 0xffff_8000_0000_0000;
pub const GMC_HOLE_MASK: u64 = 0x0000_ffff_ffff_ffff;

/// `args->va_address &= AMDGPU_GMC_HOLE_MASK`.
///
/// "Hardware is programmed as if the hole doesn't exist", so a sign-extended
/// high address has its upper 16 bits dropped to yield the linear address the
/// page tables are indexed by.
pub const fn strip_hole(va: u64) -> u64 {
    va & GMC_HOLE_MASK
}

/// `amdgpu_gmc_sign_extend`: the canonical form of a [`strip_hole`]d
/// address. Linux emits client IB addresses as the client gave them
/// (`ib->gpu_addr = chunk_ib->va_start`), sign-extended above the hole; the
/// CP treats a stripped high-half address (`0x0000_8xxx_xxxx_xxxx`, inside
/// the hole) as outside the unified address space and raises
/// `CP_GFX_ERROR.SUA_ERROR` without fetching it.
pub const fn sign_extend(va: u64) -> u64 {
    if va >= GMC_HOLE_START {
        va | GMC_HOLE_END
    } else {
        va
    }
}

// ── PTE composition ────────────────────────────────────────────────────

/// Base flags for a mapping, before the per-request refinement.
///
/// `amdgpu_vm.c`: `flags = AMDGPU_PTE_VALID | AMDGPU_PTE_SNOOPED | ...` with
/// readable/writeable/executable added for a normal mapping.
pub fn base_flags(system: bool) -> u64 {
    // amdgpu_ttm_tt_pte_flags: system pages are SYSTEM and (cached) SNOOPED;
    // VRAM is neither.
    if system {
        PTE_VALID | PTE_SYSTEM | PTE_SNOOPED
    } else {
        PTE_VALID
    }
}

/// [`PteFormat::Nv10`]'s `pte_flags`, with `bo_uncached` standing for a
/// COHERENT, EXT_COHERENT or UNCACHED buffer.
pub fn pte_flags(base: u64, vm_flags: u32, bo_uncached: bool) -> u64 {
    let bo_flags = if bo_uncached {
        uapi::AMDGPU_GEM_CREATE_UNCACHED as u64
    } else {
        0
    };
    PteFormat::Nv10.pte_flags(base, vm_flags, bo_flags)
}

/// One leaf entry: a physical address with its flags.
///
/// The address occupies bits 47:12 of the entry, which is why it must be page
/// aligned — a misaligned address would spill into the flag bits below.
pub fn make_pte(phys: u64, flags: u64) -> Result<u64, FsError> {
    if phys & (GPU_PAGE_SIZE - 1) != 0 {
        return Err(FsError::InvalidData);
    }
    if phys & !GMC_HOLE_MASK != 0 {
        return Err(FsError::InvalidData);
    }
    Ok(phys | flags)
}

// ── AMDGPU_GEM_VA ──────────────────────────────────────────────────────

/// One recorded mapping.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub va: u64,
    pub size: u64,
    pub gem_handle: u32,
    pub offset: u64,
    pub vm_flags: u32,
}

/// Mapping records one hold of the records' lock removes. The lock is IRQ-safe,
/// so a range with many mappings is cleared in such steps; the card gate keeps
/// other edits of the space out between them.
const RECORDS_PER_HOLD: usize = 32;

/// Rings an address space tracks jobs on (`amdgpu_cs` ticket ring indices).
const RINGS: usize = 16;

/// A recorded mapping and the buffer it maps. The record keeps the buffer
/// alive (`amdgpu_bo_va` holds its BO in Linux): a client that closes the
/// handle while the mapping exists must not free pages the tables point at.
#[derive(Clone, Debug)]
struct Entry {
    mapping: Mapping,
    /// The buffer behind it; none for a PRT range (`AMDGPU_VM_PAGE_PRT`),
    /// which Linux maps through the open's buffer-less `prt_va`.
    object: Option<narf_lib::tcb_arena::TcbArc<MappedObject>>,
}

/// An address space's mappings by address, and which of them are of one buffer
/// (`bo_va->valids` and `bo_va->invalids`).
///
/// The records live in the TCB arena: a VM is created by one open and its
/// mappings are edited and read from other opens' ioctls and from relocation
/// work, so the table must not be keyed to the creating domain. Entries are
/// kept sorted by start address in one arena vector; neighbour and range
/// lookups binary-search it, and the per-buffer scan (`of`) walks it (the
/// relocation paths that use it already walk every registered VM).
#[derive(Debug, Default)]
struct Records {
    entries: narf_lib::tcb_arena::TcbVec<Entry>,
}
impl crate::tcb_map::Rows for Option<Records> {
    type Row = Entry;
    fn rows(&mut self) -> &mut narf_lib::tcb_arena::TcbVec<Entry> {
        &mut self.get_or_insert_with(Records::default).entries
    }
}
impl Records {
    fn len(&self) -> usize {
        self.entries.len()
    }
    fn values(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter()
    }
    /// Index of the first entry starting at or after `va`.
    fn lower_bound(&self, va: u64) -> usize {
        self.entries.partition_point(|entry| entry.mapping.va < va)
    }
    fn get(&self, va: &u64) -> Option<&Entry> {
        let at = self.lower_bound(*va);
        self.entries.get(at).filter(|entry| entry.mapping.va == *va)
    }
    /// Entries starting at or before `va`, by address.
    fn range_to(&self, va: u64) -> impl Iterator<Item = &Entry> {
        let hi = self.entries.partition_point(|entry| entry.mapping.va <= va);
        self.entries[..hi].iter()
    }
    /// Entries starting at or after `va`, by address.
    fn range_from(&self, va: u64) -> impl Iterator<Item = &Entry> {
        let lo = self.lower_bound(va);
        self.entries[lo..].iter()
    }
    /// Entries starting before `va`, by address.
    fn range_before(&self, va: u64) -> impl Iterator<Item = &Entry> {
        let hi = self.lower_bound(va);
        self.entries[..hi].iter()
    }
    /// Entries starting in `[va, end)`, by address.
    fn range_between(&self, va: u64, end: u64) -> impl Iterator<Item = &Entry> {
        let lo = self.lower_bound(va);
        let hi = self.lower_bound(end).max(lo);
        self.entries[lo..hi].iter()
    }
    /// The caller has checked that no record is at `entry`'s address.
    fn insert(&mut self, entry: Entry) {
        let at = self.lower_bound(entry.mapping.va);
        if self
            .entries
            .get(at)
            .is_some_and(|old| old.mapping.va == entry.mapping.va)
        {
            self.entries[at] = entry;
        } else {
            self.entries.insert(at, entry);
        }
    }
    fn remove(&mut self, va: u64) -> Option<Entry> {
        let at = self.lower_bound(va);
        if self
            .entries
            .get(at)
            .is_some_and(|entry| entry.mapping.va == va)
        {
            Some(self.entries.remove(at))
        } else {
            None
        }
    }
    /// The mappings of `object`, by address.
    fn of<'a>(
        &'a self,
        object: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
    ) -> impl Iterator<Item = &'a Entry> + 'a {
        self.entries.iter().filter(move |entry| {
            entry
                .object
                .as_ref()
                .is_some_and(|mapped| narf_lib::tcb_arena::TcbArc::ptr_eq(&mapped.object, object))
        })
    }
}

/// The identity used for reservation synchronization and its address lease.
#[derive(Debug)]
struct MappedObject {
    object: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
    placement:
        IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>>>,
}

/// Per-open GPU address space.
///
/// Keyed by start address so an overlap check is two neighbour lookups rather
/// than a scan. Linux keeps the same thing in an interval tree per
/// `amdgpu_vm`, one per DRM file.
#[derive(Clone, Debug)]
pub struct VmState(narf_lib::tcb_arena::TcbArc<VmInner>);

/// Per-entity lifetime receipt. A later ticket on another context can finish
/// first, even on the same hardware ring. Keep its predecessor's VM pinned.
#[derive(Debug)]
pub(crate) struct EntityReceipt {
    ticket: core::sync::atomic::AtomicU64,
    health: narf_lib::tcb_arena::TcbWeak<crate::amdgpu_ctx::Health>,
    engine: alloc::sync::Weak<dyn crate::amdgpu_cs::Submitter>,
}
impl EntityReceipt {
    pub fn record(&self, ticket: u64) {
        self.ticket
            .store(ticket, core::sync::atomic::Ordering::Release);
    }
    fn ticket(&self) -> u64 {
        self.ticket.load(core::sync::atomic::Ordering::Acquire)
    }
}
type EntityReceipts = crate::tcb_map::TcbMap<u64, narf_lib::tcb_arena::TcbArc<EntityReceipt>>;

/// Shared VM state, retained by a relocation transaction while its file closes.
#[doc(hidden)]
#[derive(Debug)]
pub struct VmInner {
    geometry: Geometry,
    mappings: IrqSafeSpinLock<Option<Records>>,
    /// The root page directory and the hierarchy beneath it. `None` until the
    /// first mapping, so an open that never submits allocates nothing.
    root: IrqSafeSpinLock<Option<Node>>,
    /// The DRM card whose engine runs this space's jobs.
    card: Option<u32>,
    /// The last job (ticket) submitted in this space on each ring, 0 for
    /// none. Memory the GPU may still reach is held until the card's engine
    /// completes all of them.
    last_job: [core::sync::atomic::AtomicU64; RINGS],
    entities: IrqSafeSpinLock<EntityReceipts>,
    /// This space's PASID, allocated on first use.
    pasid: IrqSafeSpinLock<Option<crate::amdgpu_vmid::PasidHandle>>,
    /// `amdgpu_vm_tlb_seq`: bumped whenever a mapping is removed, so a
    /// VMID that last flushed at an older value needs a TLB flush. New
    /// mappings fill entries that were invalid, which the GPU never caches.
    tlb_seq: core::sync::atomic::AtomicU64,
    /// A card-wide identity for VMID reuse (`amdgpu_vmid::VmidManager`),
    /// never shared with another space; assigned on first use.
    owner: core::sync::atomic::AtomicU64,
    /// Kernel work mapped buffers wait on (a clear of fresh VRAM), which
    /// every job in this space waits for: Linux's VM update syncs to its
    /// BOs' KERNEL fences, and each job to the VM update.
    kernel_fences: IrqSafeSpinLock<KernelFences>,
    /// The edits that wait for this space's jobs.
    edits: IrqSafeSpinLock<update::Edits>,
}

impl core::ops::Deref for VmState {
    type Target = VmInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

static VMS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbWeak<VmInner>>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// The live address spaces, or those of card `card` alone.
fn live_spaces(card: Option<u32>) -> Vec<narf_lib::tcb_arena::TcbArc<VmInner>> {
    let mut spaces = narf_lib::sync::snapshot_pre_reserved(
        || VMS.lock(),
        |vms| vms.len(),
        |vms, live| live.extend(vms.iter().filter_map(|vm| vm.upgrade())),
    );
    // Here, not above: this may drop the last hold on a space.
    spaces.retain(|vm| card.is_none() || vm.card == card);
    spaces
}

/// A synchronous relocation commit. Jobs and VA edits are excluded by the
/// caller's card gate. The entries are rewritten before releasing that gate,
/// even if copying or allocation fails, in tables that exist already
/// (`VmInner::prepare_move`).
struct Rebind {
    object: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
    bindings: narf_lib::tcb_arena::TcbVec<(
        narf_lib::tcb_arena::TcbArc<VmInner>,
        Mapping,
        narf_lib::tcb_arena::TcbArc<MappedObject>,
    )>,
}
impl Drop for Rebind {
    fn drop(&mut self) {
        let placement = self.object.placement();
        for (vm, mapping, entry) in &self.bindings {
            vm.rewrite(mapping, &placement, self.object.flags);
            *entry.placement.lock() = Some(placement.clone());
            vm.tlb_seq
                .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        }
    }
}

/// How long [`relocate`] waits for the buffer's jobs and fences before it
/// refuses the move `Busy`.
pub(crate) const RELOCATE_WAIT_NS: u64 = 5_000_000_000;

/// Wait for `fences` under the placement gate: `Busy` once `deadline` passed,
/// `Canceled` once a reset waits for that gate. A fence's job can be behind an
/// edit that needs the gate too.
async fn settle(
    gate: &crate::amdgpu_gem::PlacementGuard,
    fences: Vec<TcbArc<dyn narf_filesystem::DrmFence>>,
    deadline: u64,
) -> Result<(), FsError> {
    for fence in fences {
        while !fence.is_signalled() {
            if crate::amdgpu_cs::resetting(gate.card()) {
                return Err(FsError::Canceled);
            }
            if narf_time::monotonic_ns() >= deadline {
                return Err(FsError::Busy);
            }
            make_edits(gate);
            narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
        }
    }
    Ok(())
}

/// Wait under the placement gate until each of `jobs` has ended and no edit of
/// `spaces` is queued. With `gone` a job that failed counts once the hardware
/// has stopped using its buffers: `amdgpu_job_timedout` signals a hung job's
/// fence only after it reset the ring. The times to give up are those of
/// [`settle`]. `NoDevice` if a job ended with its device.
async fn jobs_ended(
    gate: &crate::amdgpu_gem::PlacementGuard,
    spaces: &[narf_lib::tcb_arena::TcbArc<VmInner>],
    engine: &dyn crate::amdgpu_cs::Submitter,
    jobs: &[u64],
    gone: bool,
    deadline: u64,
) -> Result<(), FsError> {
    let card = gate.card();
    loop {
        make_edits(gate);
        let running = jobs.iter().find(|&&ticket| {
            let ended = !gone && engine.signalled(ticket);
            !ended && !engine.gone(ticket)
        });
        if running.is_none() && spaces.iter().all(|vm| vm.last_update().is_none()) {
            return Ok(());
        }
        if crate::amdgpu_cs::resetting(card) {
            return Err(FsError::Canceled);
        }
        crate::amdgpu_gem::ensure_placement_live(card)?;
        if running.is_some_and(|&ticket| engine.error(ticket) == Some(FsError::NoDevice)) {
            return Err(FsError::NoDevice);
        }
        if narf_time::monotonic_ns() >= deadline {
            return Err(FsError::Busy);
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
    }
}

/// The fence of a move, in its buffer's reservation from before the first copy
/// until the copy is there or given up: what `amdgpu_move_blit` returns, over
/// all chunks. A mapping, an export's `sync_file` and another device's job find
/// it there. It signals when the move is over, however that ends; a chunk that
/// is still queued then has its own fence beside it.
struct MoveFence(narf_lib::tcb_arena::TcbArc<Moved>);
#[derive(Debug, Default)]
struct Moved(core::sync::atomic::AtomicBool);
impl MoveFence {
    fn publish(object: &crate::amdgpu_gem::GemObject) -> Self {
        let moved = narf_lib::tcb_arena::TcbArc::new(Moved::default());
        object.dma_buf().resv.add_fence(
            moved.clone(),
            narf_filesystem::dma_buf::DmaResvUsage::Kernel,
        );
        Self(moved)
    }
}
impl Drop for MoveFence {
    fn drop(&mut self) {
        self.0 .0.store(true, core::sync::atomic::Ordering::Release);
    }
}
impl narf_filesystem::DrmFence for Moved {
    fn is_signalled(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.0.load(core::sync::atomic::Ordering::Acquire)
    }
    fn wait(&self, timeout_ms: u64) -> bool {
        let deadline = narf_time::Deadline::after_ms(timeout_ms);
        // Iteration ceiling (#963): it only fires if the clock does not
        // advance as modelled.
        let ceiling = crate::fixture_deadline::ceiling_for_ms(timeout_ms, 100);
        let mut iterations = 0u64;
        while !self.is_signalled() {
            iterations += 1;
            if iterations >= ceiling || deadline.expired() {
                return false;
            }
            narf_scheduler::block_on_spin(narf_time::SleepUntil::new(
                narf_time::Deadline::after_us(100).as_instant(),
            ));
        }
        true
    }
    fn driver_name(&self) -> &str {
        "amdgpu"
    }
}

/// Move a BO and rebind every registered VM which maps it. Waiting occurs
/// before releasing any address lease; cancellation leaves mappings
/// untouched. CPU leases and unregistered VM mappings still pin backing.
///
/// The copy comes after every fence of the buffer's reservation
/// (`amdgpu_ttm_prepare_job`, up to BOOKKEEP) and after the
/// last job of every address space that maps the buffer, listed by its
/// submission or not: it copies what they wrote. The gate keeps later jobs
/// out, so these are all. When the card has a transfer engine for the
/// direction, the move is an SDMA copy under a [`MoveFence`]; otherwise the
/// CPU copies. An unmapping of the buffer that is still queued is made first.
///
/// A job can report an error before its ring has stopped. The CPU copies only
/// after that, as `ttm_bo_move_memcpy` does. An engine's copy does not wait for
/// it, so there the replaced backing is retained until the
/// buffer's outstanding fences signal (see
/// [`GemObject::retire_placement`](crate::amdgpu_gem::GemObject::retire_placement))
/// and those jobs have left the hardware (`amdgpu_cs::hold_for_jobs`).
///
/// LINUX-GAP: the gate is held until the copy is done. Linux queues the copy
/// and the page-table update behind it, and goes on.
pub(crate) async fn relocate(
    gate: &crate::amdgpu_gem::PlacementGuard,
    object: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
    to_vram: bool,
) -> Result<(), FsError> {
    let deadline = narf_time::monotonic_ns().saturating_add(RELOCATE_WAIT_NS);
    relocate_until(gate, object, to_vram, deadline).await
}

/// [`relocate`] that waits for jobs and fences until monotonic `deadline` at
/// most: one time for all moves under the same gate.
pub(crate) async fn relocate_until(
    gate: &crate::amdgpu_gem::PlacementGuard,
    object: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
    to_vram: bool,
    deadline: u64,
) -> Result<(), FsError> {
    use core::sync::atomic::Ordering;
    let card = gate.card();
    if object.card() != Some(card) {
        return Err(FsError::InvalidData);
    }
    if object.system() != to_vram {
        return Ok(());
    }
    // amdgpu_bo_pin: a pinned buffer (a framebuffer scanned out) never moves.
    if object.pinned() {
        return Err(FsError::Busy);
    }
    object.prune_retired();
    // Full VRAM refuses the move before it waits for anything: with more
    // buffers than fit, every submission asks for such a move.
    if to_vram && crate::amdgpu_gem::vram_full(card, object) {
        return Err(FsError::NoSpace);
    }
    let mut bindings = narf_lib::tcb_arena::TcbVec::new();
    let mut jobs = Vec::new();
    let mut spaces = Vec::new();
    for vm in live_spaces(Some(card)) {
        let mapped = narf_lib::sync::snapshot_pre_reserved(
            || vm.mappings.lock(),
            |mappings| mappings.as_ref().map_or(0, |m| m.of(object).count()),
            |mappings, mapped| {
                mapped.extend(
                    mappings
                        .iter()
                        .flat_map(|records| records.of(object))
                        .filter_map(|entry| Some((entry.mapping, entry.object.clone()?))),
                );
            },
        );
        if !mapped.is_empty() || vm.unmaps(object) {
            jobs.extend(vm.last_jobs());
            bindings.extend(mapped.into_iter().map(|(m, e)| (vm.clone(), m, e)));
            spaces.push(vm);
        }
    }
    // Decide the move path. A GFX12 DCC buffer moves through the card's
    // engine whatever its VRAM (amdgpu_ttm_copy_mem_to_mem's decompressing
    // read and compressing write), as an above-BAR one does; never by CPU
    // copy. A visible-VRAM buffer moves through the engine too when the
    // card registered a transfer engine for it.
    //
    // The decision reads the placement without retaining it: the commit
    // below counts the staged source plus the object's own lock (exactly
    // two refs), and the CPU-copy fallback counts the object's lock alone
    // (exactly one), so a clone held across the move would refuse every
    // move Busy.
    let transfer = crate::amdgpu_gem::vram_transfer(card);
    let engine = crate::amdgpu_gem::moves_by_engine(object);
    let engine_move = {
        let source = object.placement();
        if to_vram {
            source.system && (engine || transfer.is_some())
        } else {
            source.hidden_address().is_some()
                || engine
                || (transfer.is_some() && source.vram_address().is_some())
        }
    };
    let before = object
        .dma_buf()
        .resv
        .fences(narf_filesystem::dma_buf::DmaResvUsage::Bookkeep);
    if let Some(engine) = crate::amdgpu_cs::submitter(card) {
        jobs_ended(gate, &spaces, &*engine, &jobs, !engine_move, deadline).await?;
        crate::amdgpu_cs::retire(card, &|ticket| engine.gone(ticket));
    } else if (!engine_move && !jobs.is_empty())
        || spaces.iter().any(|vm| vm.last_update().is_some())
    {
        return Err(FsError::NoDevice);
    }
    settle(gate, before, deadline).await?;
    let moving = engine_move.then(|| MoveFence::publish(object));
    // Above-BAR sources and NO_CPU_ACCESS System sources have no CPU
    // mappings. Copy with GPU leases intact; cancellation preserves all PTEs.
    let mut leases: Vec<_> = bindings
        .iter()
        .map(|(_, _, entry)| &**entry as *const _ as usize)
        .collect();
    leases.sort_unstable();
    leases.dedup();
    let staged = if !to_vram {
        let source = object.placement();
        if source.hidden_address().is_some()
            || engine
            || (transfer.is_some() && source.vram_address().is_some())
        {
            object.check_transfer_source(&source, leases.len())?;
            if !object.allows_system() {
                return Err(FsError::Busy);
            }
            let mut destination = crate::amdgpu_gem::GemPlacement::new_system(object.byte_len)?;
            match crate::amdgpu_gem::readback(gate, object, &source, &mut destination).await {
                Ok(()) => Some((source, narf_lib::tcb_arena::TcbArc::new(destination))),
                // The engine went away (suspend withdrew it) between the
                // plan and the copy — no engine was registered, so fall
                // back to the CPU copy below. A NoDevice is different:
                // the engine was called and reported the device gone, so
                // the copy did not land; no CPU copy into dead VRAM can
                // save it.
                Err(FsError::Unsupported) => None,
                Err(error) => return Err(error),
            }
        } else {
            None
        }
    } else {
        let source = object.placement();
        if source.system {
            let mut staged = None;
            // A NO_CPU_ACCESS buffer goes to the hidden pool first (the
            // ~12 GiB past the BAR), never to scarce visible VRAM.
            match crate::amdgpu_gem::hidden_destination(card, object) {
                Ok(destination) => {
                    object.check_transfer_source(&source, leases.len())?;
                    let destination = narf_lib::tcb_arena::TcbArc::new(destination);
                    match crate::amdgpu_gem::upload(gate, object, &source, &destination).await {
                        Ok(()) => staged = Some((source.clone(), destination)),
                        // No engine was registered at copy time: fall
                        // through to the visible-VRAM attempt below. A
                        // NoDevice means the engine was called and
                        // reported the device gone — propagate it, do not
                        // misreport the lost upload as Unsupported.
                        Err(FsError::Unsupported) => {}
                        Err(error) => return Err(error),
                    }
                }
                Err(FsError::Unsupported | FsError::NoSpace) => {}
                Err(error) => return Err(error),
            }
            // Otherwise the engine moves it into visible VRAM (a DCC
            // buffer, or any buffer on a card with a transfer engine).
            if staged.is_none() && (engine || transfer.is_some()) {
                match crate::amdgpu_gem::cpu_mapping::destination(object, true) {
                    Ok(destination) => {
                        object.check_transfer_source(&source, leases.len())?;
                        let destination = narf_lib::tcb_arena::TcbArc::new(destination);
                        match crate::amdgpu_gem::upload(gate, object, &source, &destination).await {
                            Ok(()) => staged = Some((source, destination)),
                            Err(FsError::Unsupported) => {}
                            Err(error) => return Err(error),
                        }
                    }
                    Err(FsError::Unsupported | FsError::NoSpace) => {}
                    Err(error) => return Err(error),
                }
            }
            staged
        } else {
            None
        }
    };
    // No engine took the move after all. The copy that is left is the CPU's,
    // which needs the buffer idle: no failed job may still be on its ring.
    if staged.is_none() && engine_move && !engine {
        if let Some(engine) = crate::amdgpu_cs::submitter(card) {
            jobs_ended(gate, &spaces, &*engine, &jobs, true, deadline).await?;
        } else if !jobs.is_empty() {
            return Err(FsError::NoDevice);
        }
    }
    for (vm, mapping, _) in &bindings {
        vm.prepare_move(mapping)?;
    }
    // The fence signals once the mappings follow the move. The CPU's copy
    // below runs without one, since it refuses a buffer with a pending fence.
    let moving = moving.filter(|_| staged.is_some());
    // No await after this point. The gate keeps all registered PTE users
    // idle; another CPU acquiring a CPU lease makes relocate refuse Busy.
    let rebind = Rebind {
        object: object.clone(),
        bindings,
    };
    for (vm, _, entry) in &rebind.bindings {
        entry.placement.lock().take();
        vm.tlb_seq.fetch_add(1, Ordering::AcqRel);
    }
    let result = match staged.as_ref() {
        Some((source, destination)) => object.commit_transfer(source, destination.clone()),
        // A GFX12 DCC buffer moves through the card's engine whatever its
        // VRAM, never by CPU copy: with no engine to stage the move the
        // move is impossible, not merely busy. The CPU copy below would
        // only refuse it Busy (and invite a futile retry); before, the
        // engine's Unsupported propagated.
        None if engine => Err(FsError::Unsupported),
        None => crate::amdgpu_gem::cpu_mapping::relocate(object, to_vram),
    };
    drop(rebind);
    drop(moving);
    // An async move committed while jobs were in flight: retain the
    // replaced source until those jobs end, so the GPU never reaches freed
    // memory. The reservation knows the jobs that listed the buffer; `jobs`
    // are the last ones, sampled under this gate, of every space that maps
    // it. A move committed with nothing outstanding frees the source at once
    // with `staged` below.
    if result.is_ok() {
        if let Some((source, _)) = &staged {
            if !object
                .dma_buf()
                .resv
                .fences(narf_filesystem::dma_buf::DmaResvUsage::Bookkeep)
                .is_empty()
            {
                object.retire_placement(source.clone());
            }
            crate::amdgpu_cs::hold_for_jobs(card, jobs, alloc::boxed::Box::new(source.clone()));
        }
    }
    drop(staged);
    result
}

/// The last jobs of every address space of card `card` that maps `object` or
/// still has it in its tables: those that can still reach a backing it had,
/// listed by their submission or not.
pub(crate) fn jobs_reaching(
    card: u32,
    object: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
) -> Vec<u64> {
    live_spaces(Some(card))
        .iter()
        .filter(|vm| vm.maps(object) || vm.unmaps(object))
        .flat_map(|vm| vm.last_jobs())
        .collect()
}

/// VM update dependencies and the last complete, empty reservation scan.
#[derive(Default)]
struct KernelFences {
    held: narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::DrmFence>>,
    revision: u64,
    clear_at: Option<u64>,
    /// The last scan found a mapped buffer whose clear was given up.
    abandoned: bool,
}

impl KernelFences {
    fn invalidate(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.clear_at = None;
    }
}

impl crate::tcb_map::Rows for KernelFences {
    type Row = narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::DrmFence>;
    fn rows(&mut self) -> &mut narf_lib::tcb_arena::TcbVec<Self::Row> {
        &mut self.held
    }
}

impl core::fmt::Debug for KernelFences {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} kernel fences", self.held.len())
    }
}

impl Drop for VmInner {
    /// A closing file's tables and buffers wait out its last job too.
    fn drop(&mut self) {
        let root = self.root.lock().take();
        let mappings = self.mappings.lock().take();
        // The PASID too: a fault from a job still running must not be
        // charged to the next space given the same PASID.
        let pasid = self.pasid.lock().take();
        // An edit that is left has nothing more to do, but the jobs still use
        // what it unmapped.
        let edits = core::mem::take(&mut *self.edits.lock());
        self.release((root, mappings, pasid, edits));
        // Its media decode sessions close with it (amdgpu_uvd_free_handles).
        crate::amdgpu_vcn_navi22_cs::forget_owner(
            self.owner.load(core::sync::atomic::Ordering::Acquire),
        );
    }
}

impl Default for VmState {
    fn default() -> Self {
        Self::new()
    }
}

impl VmState {
    /// A GMC 11 address space.
    pub fn new() -> Self {
        Self::with_geometry(Geometry::GMC11)
    }

    /// Layout selected for the DRM card; registered for coordinated relocation.
    pub fn for_card(index: u32) -> Self {
        let family = crate::drm_registry::pci_id(index)
            .and_then(|(vid, did)| crate::amdgpu::family_for_pci_id(vid, did));
        Self::build(Geometry::for_family(family), Some(index))
    }

    pub fn with_geometry(geometry: Geometry) -> Self {
        Self::build(geometry, None)
    }

    fn build(geometry: Geometry, card: Option<u32>) -> Self {
        let state = Self(narf_lib::tcb_arena::TcbArc::new(VmInner::build(
            geometry, card,
        )));
        if card.is_some() {
            let mut vms = crate::tcb_map::lock_with_room(&VMS, 1).expect("address space registry");
            vms.retain(|vm| vm.strong_count() != 0);
            vms.push(narf_lib::tcb_arena::TcbArc::downgrade(&state.0));
        }
        state
    }
}

impl VmInner {
    /// Record that job `ticket` was submitted in this space (its ring is
    /// `ticket >> 32`, see `amdgpu_cs::Submitter`): from now on, buffers
    /// and page tables it drops wait for the card's engine to complete it
    /// (or a later job of the same ring) before they are freed.
    pub fn note_job(&self, ticket: u64) {
        let ring = (ticket >> 32) as usize % RINGS;
        self.last_job[ring].store(ticket, core::sync::atomic::Ordering::Release);
    }

    /// Allocate lifetime tracking before queue admission. On first use of a
    /// new entity, reclaim closed contexts only after their last jobs are
    /// gone. Backend callbacks run outside the VM lock.
    pub(crate) fn entity_receipt(
        &self,
        timeline: u64,
        health: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
        engine: &Arc<dyn crate::amdgpu_cs::Submitter>,
    ) -> Result<narf_lib::tcb_arena::TcbArc<EntityReceipt>, FsError> {
        if let Some(receipt) = self.entities.lock().get(&timeline) {
            return Ok(receipt.clone());
        }
        let gone = |r: &EntityReceipt| r.health.strong_count() == 0;
        let mut closed = narf_lib::sync::snapshot_pre_reserved(
            || self.entities.lock(),
            |entities| entities.values().filter(|r| gone(r)).count(),
            |entities, closed| {
                // `take`: a context may close after the count.
                closed.extend(
                    entities
                        .iter()
                        .filter(|(_, r)| gone(r))
                        .take(closed.capacity())
                        .map(|(k, r)| (*k, r.clone())),
                );
            },
        );
        // After a reset the engine that ran the job is gone, and the one that
        // replaced it knows that the job was stopped.
        closed.retain(|(_, r)| {
            r.ticket() == 0
                || engine.gone(r.ticket())
                || r.engine
                    .upgrade()
                    .is_some_and(|engine| engine.gone(r.ticket()))
        });
        let receipt = narf_lib::tcb_arena::TcbArc::new(EntityReceipt {
            ticket: core::sync::atomic::AtomicU64::new(0),
            health: narf_lib::tcb_arena::TcbArc::downgrade(health),
            engine: Arc::downgrade(engine),
        });
        let mut entities =
            crate::tcb_map::lock_with_room(&self.entities, 1).map_err(|()| FsError::OutOfMemory)?;
        for (key, _) in &closed {
            entities.remove(key);
        }
        if let Some(receipt) = entities.get(&timeline) {
            return Ok(receipt.clone());
        }
        entities.insert(timeline, receipt.clone());
        Ok(receipt)
    }

    /// This space's PASID — what the IH VMID LUT maps a job's VMID to, so a
    /// fault names its client — allocated on first use.
    pub fn pasid(&self) -> Option<crate::amdgpu_vmid::Pasid> {
        let mut pasid = self.pasid.lock();
        if pasid.is_none() {
            *pasid = crate::amdgpu_vmid::PasidHandle::alloc();
        }
        pasid.as_ref().map(crate::amdgpu_vmid::PasidHandle::get)
    }

    /// The last VM fault charged to this space's PASID (zeros for none or
    /// no PASID yet), for `AMDGPU_INFO_GPUVM_FAULT`.
    pub fn fault(&self) -> crate::amdgpu_vmid::FaultInfo {
        self.pasid
            .lock()
            .as_ref()
            .map(|p| crate::amdgpu_vmid::fault(p.get()))
            .unwrap_or_default()
    }

    /// Make every later job in this space wait for `fences` too.
    pub fn depend_on(
        &self,
        fences: Vec<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::DrmFence>>,
    ) {
        if fences.is_empty() {
            return;
        }
        let mut state = crate::tcb_map::lock_with_room(&self.kernel_fences, fences.len())
            .expect("kernel fences of an address space");
        state.invalidate();
        state.held.extend(fences);
    }

    /// The kernel fences a job here must still wait for, forgetting those
    /// that have signalled.
    pub fn kernel_fences(&self) -> Vec<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::DrmFence>> {
        let epoch = narf_filesystem::dma_buf::DmaResv::kernel_fence_epoch();
        let revision = {
            let state = self.kernel_fences.lock();
            if state.clear_at == Some(epoch) {
                return Vec::new();
            }
            state.revision
        };
        // One added after `revision` was read also changes it: the scan ends
        // without being remembered.
        let mut held = narf_lib::sync::snapshot_pre_reserved(
            || self.kernel_fences.lock(),
            |state| state.held.len(),
            |state, held| held.extend(state.held.iter().cloned()),
        );
        // Move fences can be attached after GEM_VA established a mapping.
        // Snapshot BO identities first; never query driver fences under the
        // mappings lock, since progress can retire resources from this VM.
        let mut objects = narf_lib::sync::snapshot_pre_reserved(
            || self.mappings.lock(),
            |mappings| mappings.as_ref().map_or(0, Records::len),
            |mappings, objects| {
                objects.extend(
                    mappings
                        .iter()
                        .flat_map(|mappings| mappings.values())
                        .filter_map(|entry| Some(entry.object.as_ref()?.object.clone())),
                );
            },
        );
        objects.sort_unstable_by_key(|object| &**object as *const _ as usize);
        objects.dedup_by(|a, b| narf_lib::tcb_arena::TcbArc::ptr_eq(a, b));
        for object in &objects {
            for fence in object
                .dma_buf()
                .resv
                .fences(narf_filesystem::dma_buf::DmaResvUsage::Kernel)
            {
                if !held
                    .iter()
                    .any(|other| narf_lib::tcb_arena::TcbArc::ptr_eq(other, &fence))
                {
                    held.push(fence);
                }
            }
        }
        // Sampled unlocked: a driver fence may take its device's locks.
        let (done, pending): (Vec<_>, Vec<_>) = held.into_iter().partition(|f| f.is_signalled());
        // After the fences: a clear given up signals as a finished one does.
        // The buffer itself is asked, as a failed move also ends a KERNEL
        // fence with an error but leaves the buffer's bytes in place.
        let abandoned = objects.iter().any(|object| object.clear_abandoned());
        let mut state = self.kernel_fences.lock();
        if !done.is_empty() {
            state.held.retain(|f| {
                !done
                    .iter()
                    .any(|d| narf_lib::tcb_arena::TcbArc::ptr_eq(d, f))
            });
        }
        // A mapping or VM dependency added while callbacks ran invalidates
        // this scan. A concurrent reservation publication changes the epoch,
        // so caching the *starting* epoch cannot hide that fence.
        if state.revision == revision {
            state.abandoned = abandoned;
            state.clear_at = (pending.is_empty() && !abandoned).then_some(epoch);
        }
        pending
    }

    /// Whether the last [`Self::kernel_fences`] scan found a mapped buffer
    /// whose clear was given up: no job may run here until it is unmapped.
    pub(crate) fn clear_abandoned(&self) -> bool {
        self.kernel_fences.lock().abandoned
    }

    /// Validate the unlocked dependency scan under placement admission. Mapping
    /// changes invalidate clear_at and a new kernel fence advances the epoch.
    pub(crate) fn kernel_fences_clear(&self) -> bool {
        let state = self.kernel_fences.lock();
        state.clear_at == Some(narf_filesystem::dma_buf::DmaResv::kernel_fence_epoch())
    }

    /// All independent execution timelines which may still use this VM.
    pub fn last_jobs(&self) -> Vec<u64> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.entities.lock(),
            |entities| RINGS + entities.len(),
            |entities, jobs| {
                jobs.extend(
                    self.last_job
                        .iter()
                        .map(|t| t.load(core::sync::atomic::Ordering::Acquire))
                        .chain(entities.values().map(|r| r.ticket()))
                        .filter(|&t| t != 0),
                );
            },
        )
    }

    /// Free `item` now, or — when a job ran in this space — once the card's
    /// engine has completed the last one (`amdgpu_cs::defer_until`), as
    /// Linux frees page tables and BOs only after the VM's fences.
    fn release<T: Send + Sync + 'static>(&self, item: T) {
        let jobs = self.last_jobs();
        match self.card {
            Some(card) if !jobs.is_empty() => {
                crate::amdgpu_cs::defer_until(card, jobs, alloc::boxed::Box::new(item))
            }
            _ => drop(item),
        }
    }

    fn build(geometry: Geometry, card: Option<u32>) -> Self {
        VmInner {
            geometry,
            mappings: IrqSafeSpinLock::new(None),
            root: IrqSafeSpinLock::new(None),
            card,
            entities: IrqSafeSpinLock::new(EntityReceipts::default()),
            last_job: [const { core::sync::atomic::AtomicU64::new(0) }; RINGS],
            pasid: IrqSafeSpinLock::new(None),
            tlb_seq: core::sync::atomic::AtomicU64::new(0),
            edits: IrqSafeSpinLock::new(update::Edits::default()),
            owner: core::sync::atomic::AtomicU64::new(0),
            kernel_fences: IrqSafeSpinLock::new(KernelFences::default()),
        }
    }

    /// The DRM card whose engine runs this space's jobs.
    pub fn card(&self) -> Option<u32> {
        self.card
    }

    /// This space's TLB sequence (see the field).
    pub fn tlb_seq(&self) -> u64 {
        self.tlb_seq.load(core::sync::atomic::Ordering::Acquire)
    }

    /// This space's owner identity for VMID reuse: nonzero, unique for the
    /// kernel's lifetime.
    pub fn owner(&self) -> u64 {
        use core::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let current = self.owner.load(Ordering::Acquire);
        if current != 0 {
            return current;
        }
        let fresh = NEXT.fetch_add(1, Ordering::Relaxed);
        match self
            .owner
            .compare_exchange(0, fresh, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => fresh,
            Err(set) => set,
        }
    }

    /// Note removed mappings in the TLB sequence, then release them.
    fn release_removed<T: Send + Sync + 'static>(&self, removed: T, any: bool) {
        if any {
            self.tlb_seq
                .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        }
        self.release(removed);
    }

    pub fn geometry(&self) -> Geometry {
        self.geometry
    }

    /// Whatever mapping covers `va`, if any.
    pub fn lookup(&self, va: u64) -> Option<Mapping> {
        let g = self.mappings.lock();
        let map = g.as_ref()?;
        map.range_to(va)
            .last()
            .map(|e| e.mapping)
            .filter(|m| va < m.va.saturating_add(m.size))
    }

    /// The buffer the mapping covering `va` holds alive, if any.
    pub fn mapped_object(
        &self,
        va: u64,
    ) -> Option<narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>> {
        let g = self.mappings.lock();
        g.as_ref()?
            .range_to(va)
            .last()
            .filter(|e| va < e.mapping.va.saturating_add(e.mapping.size))
            .and_then(|e| e.object.as_ref().map(|o| o.object.clone()))
    }

    fn overlaps(map: &Records, va: u64, size: u64) -> bool {
        let end = va.saturating_add(size);
        // The mapping starting at or before `va`, and the one after it.
        if let Some(prev) = map.range_to(va).last() {
            if va < prev.mapping.va.saturating_add(prev.mapping.size) {
                return true;
            }
        }
        if let Some(next) = map.range_from(va).next() {
            if next.mapping.va < end {
                return true;
            }
        }
        false
    }

    /// Whether a mapping here names `object`.
    fn maps(&self, object: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>) -> bool {
        self.mappings
            .lock()
            .as_ref()
            .is_some_and(|records| records.of(object).next().is_some())
    }

    /// Room for what one edit adds: its mapping, and the second half of one
    /// that it cuts in two. Made before the edit changes anything, with the
    /// lock free, as a program decides how long the table gets. The card's
    /// gate keeps other edits of this space from using it.
    fn make_room(&self) -> Result<(), FsError> {
        crate::tcb_map::make_room(&self.mappings, 2).map_err(|()| FsError::OutOfMemory)
    }

    fn insert(
        &self,
        mapping: Mapping,
        object: Option<narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>>,
        replace: bool,
    ) -> Result<(), FsError> {
        let object = object.map(|object| {
            narf_lib::tcb_arena::TcbArc::new(MappedObject {
                placement: IrqSafeSpinLock::new(Some(object.placement())),
                object,
            })
        });
        self.make_room()?;
        if replace {
            // Their entries are gone already (`dematerialise`).
            let removed = self.clear(mapping.va, mapping.size)?;
            let any = !removed.is_empty();
            self.release_removed(removed, any);
        }
        let mut g = self.mappings.lock();
        let map = g.get_or_insert_with(Records::default);
        // `amdgpu_vm_bo_map` returns -EINVAL for an overlap; REPLACE is the op
        // that asks for one to be dropped.
        if Self::overlaps(map, mapping.va, mapping.size) {
            return Err(FsError::InvalidData);
        }
        // An already-fenced BO may become visible without any new fence
        // publication. CLEAR and UNMAP only remove objects or split aliases.
        if object.is_some() {
            self.kernel_fences.lock().invalidate();
        }
        // [`Self::make_room`] had the memory, which another caller took.
        map.entries
            .try_reserve(1)
            .map_err(|()| FsError::OutOfMemory)?;
        map.insert(Entry { mapping, object });
        Ok(())
    }

    /// `amdgpu_vm_bo_clear_mappings`: remove `[va, va+size)` from every
    /// mapping it intersects. A mapping that reaches past either end keeps
    /// the remainder, its offset advanced for the right-hand piece, so the
    /// record still covers every entry left in the tables (the caller
    /// clears exactly the requested range's entries) and keeps its buffer.
    ///
    /// Looks at the mappings of the range only, as `amdgpu_vm_it_iter_first`
    /// does, and takes the first [`RECORDS_PER_HOLD`] of them: [`Self::clear`]
    /// takes them all. Returns the removed records' buffers, for the caller to
    /// release.
    fn clear_range(
        map: &mut Records,
        va: u64,
        size: u64,
        removed: &mut narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<MappedObject>>,
    ) {
        let end = va.saturating_add(size);
        // Records do not overlap: besides those that start inside the range,
        // only the last one before it can reach in.
        let mut doomed = [0; RECORDS_PER_HOLD];
        let mut count = 0;
        for key in map
            .range_before(va)
            .last()
            .filter(|e| va < e.mapping.va.saturating_add(e.mapping.size))
            .into_iter()
            .chain(map.range_between(va, end))
            .take(RECORDS_PER_HOLD)
            .map(|e| e.mapping.va)
        {
            doomed[count] = key;
            count += 1;
        }
        for &k in &doomed[..count] {
            let Some(Entry { mapping: m, object }) = map.remove(k) else {
                continue;
            };
            removed.extend(object.clone());
            let m_end = m.va.saturating_add(m.size);
            if m.va < va {
                let left = Mapping {
                    size: va - m.va,
                    ..m
                };
                map.insert(Entry {
                    mapping: left,
                    object: object.clone(),
                });
            }
            if end < m_end {
                let right = Mapping {
                    va: end,
                    size: m_end - end,
                    offset: m.offset + (end - m.va),
                    ..m
                };
                map.insert(Entry {
                    mapping: right,
                    object,
                });
            }
        }
    }

    /// The mapping at `va` of the buffer `object`, or of a PRT range.
    fn mapping_of(
        map: &Records,
        object: Option<&narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>>,
        va: u64,
    ) -> Result<Mapping, FsError> {
        map.get(&va)
            .filter(|entry| match (&entry.object, object) {
                (Some(mapped), Some(object)) => {
                    narf_lib::tcb_arena::TcbArc::ptr_eq(&mapped.object, object)
                }
                (None, None) => true,
                _ => false,
            })
            .map(|entry| entry.mapping)
            .ok_or(FsError::NotFound)
    }

    /// `amdgpu_vm_bo_unmap`: drop the mapping of `object` (a PRT range for
    /// `None`) that starts at `va`, whatever its size; ENOENT without one.
    /// The caller clears the entries of the mapping it gets back
    /// (`retire_range`) before it releases the buffer.
    fn unmap_object(
        &self,
        object: Option<&narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>>,
        va: u64,
    ) -> Result<
        (
            Mapping,
            narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<MappedObject>>,
        ),
        FsError,
    > {
        let mut g = self.mappings.lock();
        let map = g.get_or_insert_with(Records::default);
        let mapping = Self::mapping_of(map, object, va)?;
        let removed = map.remove(va).and_then(|entry| entry.object);
        Ok((mapping, removed.into_iter().collect()))
    }

    /// Take back the record of a mapping that was just made: the one that
    /// starts at `va` with exactly `size` bytes. Its buffer comes back to the
    /// caller, which must clear the entries (`retire_range`) before releasing
    /// it.
    fn unmap(
        &self,
        va: u64,
        size: u64,
    ) -> Result<narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<MappedObject>>, FsError>
    {
        let mut g = self.mappings.lock();
        let map = g.get_or_insert_with(Records::default);
        let removed = match map.get(&va).map(|e| e.mapping) {
            Some(m) if m.size == size => map.remove(va),
            Some(_) => return Err(FsError::InvalidData),
            None => return Err(FsError::NotFound),
        };
        Ok(removed.and_then(|e| e.object).into_iter().collect())
    }

    /// `amdgpu_vm_bo_clear_mappings` for `AMDGPU_VA_OP_CLEAR`: as `unmap`,
    /// the removed buffers are the caller's to release after `retire_range`.
    /// The lock is dropped after every [`RECORDS_PER_HOLD`] records; what a
    /// step puts back lies outside the range, so the steps end.
    fn clear(
        &self,
        va: u64,
        size: u64,
    ) -> Result<narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<MappedObject>>, FsError>
    {
        // The card gate excludes other edits. Count with binary searches:
        // mappings beginning in the interval and at most one predecessor.
        // Reserve the entire retirement list before removing the first row.
        let count = {
            let g = self.mappings.lock();
            let Some(map) = g.as_ref() else {
                return Ok(Default::default());
            };
            if size == 0 || !Self::overlaps(map, va, size) {
                return Ok(Default::default());
            }
            map.lower_bound(va.saturating_add(size)) - map.lower_bound(va) + 1
        };
        let mut removed = narf_lib::tcb_arena::TcbVec::new();
        removed
            .try_reserve_exact(count)
            .map_err(|_| FsError::OutOfMemory)?;
        loop {
            let mut g = self.mappings.lock();
            let Some(map) = g.as_mut() else {
                return Ok(removed);
            };
            if !Self::overlaps(map, va, size) {
                return Ok(removed);
            }
            Self::clear_range(map, va, size, &mut removed);
        }
    }

    /// Take back a mapping that was just made, whose range no submission has
    /// seen: count the removal in the TLB sequence (so any later job flushes
    /// its VMID), restore the invalid pattern over `[va, va+size)`, and only
    /// then release `removed` through the deferred lifetime path. What jobs may
    /// use goes through [`Self::clear_freed`] instead.
    fn retire_range(
        &self,
        va: u64,
        size: u64,
        removed: narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<MappedObject>>,
    ) {
        // Counts what it clears.
        self.dematerialise(va, size);
        self.release(removed);
    }

    /// `amdgpu_vm_bo_del` and `amdgpu_vm_clear_freed` for the closed buffer
    /// `object`: drop every mapping of it.
    fn unmap_all(&self, object: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>) {
        let jobs = self.running_jobs();
        loop {
            let mut doomed = [0; RECORDS_PER_HOLD];
            let count = {
                let mappings = self.mappings.lock();
                let Some(records) = mappings.as_ref() else {
                    return;
                };
                let mut count = 0;
                for entry in records.of(object).take(RECORDS_PER_HOLD) {
                    doomed[count] = entry.mapping.va;
                    count += 1;
                }
                count
            };
            if count == 0 {
                return;
            }
            // Final-handle cleanup has no errno channel. Reserve before
            // removing records, then revalidate identity after relocking.
            let mut ranges = Vec::with_capacity(count);
            let mut removed = narf_lib::tcb_arena::TcbVec::new();
            removed.reserve(count);
            {
                let mut mappings = self.mappings.lock();
                let Some(records) = mappings.as_mut() else {
                    return;
                };
                for &va in &doomed[..count] {
                    if Self::mapping_of(records, Some(object), va).is_err() {
                        continue;
                    }
                    if let Some(entry) = records.remove(va) {
                        ranges.push((va, entry.mapping.size));
                        removed.extend(entry.object);
                    }
                }
            }
            if ranges.is_empty() {
                continue;
            }
            self.clear_freed(jobs.clone(), ranges, removed);
        }
    }

    /// Map one exclusively owned kernel diagnostic BO through the same
    /// client page-table builder. No user pointer is read. Admission and both
    /// identities must name this card; mappings retain their address lease.
    pub(crate) fn map_kernel_object(
        &self,
        gate: &crate::amdgpu_gem::PlacementGuard,
        handle: u32,
        object: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
        va: u64,
        flags: u32,
    ) -> Result<(), FsError> {
        if self.card() != Some(gate.card()) || object.card() != self.card() {
            return Err(FsError::InvalidData);
        }
        let size = object.byte_len;
        let va = validate_va(&self.geometry, va, size, flags)?;
        if size == 0
            || size % GPU_PAGE_SIZE != 0
            || va % GPU_PAGE_SIZE != 0
            || flags & uapi::AMDGPU_VM_PAGE_PRT != 0
        {
            return Err(FsError::InvalidData);
        }
        let mapping = Mapping {
            va,
            size,
            gem_handle: handle,
            offset: 0,
            vm_flags: flags,
        };
        let placement = object.placement();
        self.insert(mapping, Some(object.clone()), false)?;
        if let Err(error) = self.materialise(
            &mapping,
            &|offset| placement.gpu_run(offset),
            placement.system,
            object.flags,
        ) {
            let removed = self.unmap(va, size)?;
            self.retire_range(va, size, removed);
            return Err(error);
        }
        Ok(())
    }

    /// How many mappings this address space holds.
    ///
    /// Ungated: the kernel-test modules compile in the plain build too, so a
    /// `cfg(feature = "kernel-test")` gate would leave them unable to see it.
    /// Named for what it counts rather than `len`, which would invite the
    /// `len_without_is_empty` lint for an accessor nothing iterates.
    pub fn mapping_count(&self) -> usize {
        self.mappings.lock().as_ref().map_or(0, |m| m.len())
    }
}

/// `amdgpu_gem_va_ioctl`'s validation, in its order.
///
/// The order is ABI: a request that is wrong in two ways gets the errno of the
/// first check, and a client bisecting its own bug sees that one.
pub fn validate_va(
    geometry: &Geometry,
    va_raw: u64,
    size: u64,
    flags: u32,
) -> Result<u64, FsError> {
    if va_raw < VA_RESERVED_BOTTOM {
        return Err(FsError::InvalidData);
    }
    // Linux writes this as two comparisons; the range is the same test.
    if (GMC_HOLE_START..GMC_HOLE_END).contains(&va_raw) {
        return Err(FsError::InvalidData);
    }
    let va = strip_hole(va_raw);

    let (_, top) = geometry.usable();
    let end = va.checked_add(size).ok_or(FsError::InvalidData)?;
    if end > top {
        return Err(FsError::InvalidData);
    }

    // `valid_flags` and `prt_flags` are alternatives, not a union: a request
    // must satisfy one of them wholly. PRT is its own mode and cannot be
    // combined with the ordinary page permissions.
    const VALID_FLAGS: u32 = uapi::AMDGPU_VM_DELAY_UPDATE
        | uapi::AMDGPU_VM_PAGE_READABLE
        | uapi::AMDGPU_VM_PAGE_WRITEABLE
        | uapi::AMDGPU_VM_PAGE_EXECUTABLE
        | uapi::AMDGPU_VM_MTYPE_MASK
        | uapi::AMDGPU_VM_PAGE_NOALLOC;
    const PRT_FLAGS: u32 = uapi::AMDGPU_VM_DELAY_UPDATE | uapi::AMDGPU_VM_PAGE_PRT;
    if flags & !VALID_FLAGS != 0 && flags & !PRT_FLAGS != 0 {
        return Err(FsError::InvalidData);
    }
    Ok(va)
}

/// `amdgpu_vm_verify_parameters`: MAP, REPLACE and CLEAR take whole GPU
/// pages, at least one, that lie inside the buffer when one is named.
///
/// Mapping records are kept to the byte and page-table entries to the page.
/// A record that starts or ends inside a page would leave the two disagreeing
/// about that page, so none is ever made: every entry stays covered by the
/// record that holds its buffer. `validate_va` has checked the top of the
/// range against the address space (Linux's `max_pfn` test here).
fn verify_parameters(
    object_len: Option<u64>,
    va: u64,
    offset: u64,
    size: u64,
) -> Result<(), FsError> {
    if (va | offset | size) & (GPU_PAGE_SIZE - 1) != 0 {
        return Err(FsError::InvalidData);
    }
    if size == 0 || va.checked_add(size).is_none() {
        return Err(FsError::InvalidData);
    }
    let end = offset.checked_add(size).ok_or(FsError::InvalidData)?;
    if object_len.is_some_and(|len| end > len) {
        return Err(FsError::InvalidData);
    }
    Ok(())
}

/// `DRM_IOCTL_AMDGPU_GEM_VA` for one open.
pub fn dispatch(
    cmd: u32,
    arg: usize,
    vm: &VmState,
    gem: &crate::amdgpu_gem::GemState,
    syncobjs: Option<&narf_lib::sync::SharedRegistryLock<crate::drm::syncobj::SyncObjTable>>,
) -> Result<u64, FsError> {
    if drm_uapi::ioc_nr(cmd) != drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_VA {
        return Err(FsError::Unsupported);
    }
    let bytes = copy_va_request(cmd, arg)?;
    check_va_request(&bytes, vm, gem)?;
    let fences = snapshot_input_fences(&bytes, syncobjs)?;
    // A synchronous caller cannot park. In particular, do not take the
    // card gate and then wait for a producer which needs it to submit.
    if fences.iter().any(|f| !f.is_signalled()) {
        return Err(FsError::Busy);
    }
    let _placement = match vm.card() {
        Some(card) => Some(crate::amdgpu_gem::try_placement_live(card)?.ok_or(FsError::Busy)?),
        None => None,
    };
    dispatch_placed(&bytes, vm, gem, syncobjs, &fences)
}

/// User ioctl path: parks for input-fence syncobjs, before it takes the card's
/// gate, which their producers need to submit, and for the gate itself.
///
/// As in Linux it does not wait for the address space's jobs. What a
/// destructive edit takes away stays in the tables until they are gone, and a
/// submission made after the edit runs behind it (`amdgpu_vm_update`).
pub async fn dispatch_async(
    cmd: u32,
    arg: usize,
    vm: &VmState,
    gem: &crate::amdgpu_gem::GemState,
    syncobjs: Option<&narf_lib::sync::SharedRegistryLock<crate::drm::syncobj::SyncObjTable>>,
) -> Option<Result<u64, FsError>> {
    if drm_uapi::ioc_nr(cmd) != drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_VA {
        return None;
    }
    // Snapshot before parking and execute that same request afterwards. A
    // second user copy could turn a MAP into an unchecked destructive edit.
    let bytes = match copy_va_request(cmd, arg) {
        Ok(bytes) => bytes,
        Err(error) => return Some(Err(error)),
    };
    // A bad address, flag, operation or handle is refused before anything is
    // waited for.
    if let Err(error) = check_va_request(&bytes, vm, gem) {
        return Some(Err(error));
    }
    // Linux amdgpu_gem_add_input_fence waits before drm_exec takes any
    // buffer reservations. Here placement admission excludes submissions,
    // including the producer of an input fence, so it must follow the wait.
    // Retain both the request and these exact fence references while parked.
    let fences = match snapshot_input_fences(&bytes, syncobjs) {
        Ok(fences) => fences,
        Err(error) => return Some(Err(error)),
    };
    if let Err(error) = wait_input_fences(&fences, vm.card()).await {
        return Some(Err(error));
    }
    let _placement = match vm.card() {
        Some(card) => match crate::amdgpu_cs::lock_serving(card).await {
            Ok(guard) => Some(guard),
            Err(error) => return Some(Err(error)),
        },
        None => None,
    };
    Some(dispatch_placed(&bytes, vm, gem, syncobjs, &fences))
}

/// [`dispatch_inner`] under the card's gate, which is held from the look at the
/// space's jobs through the edit: nobody else submits or edits meanwhile.
fn dispatch_placed(
    bytes: &[u8],
    vm: &VmState,
    gem: &crate::amdgpu_gem::GemState,
    syncobjs: Option<&narf_lib::sync::SharedRegistryLock<crate::drm::syncobj::SyncObjTable>>,
    fences: &[TcbArc<dyn crate::drm::syncobj::DmaFence>],
) -> Result<u64, FsError> {
    vm.make_edits();
    let jobs = unfinished_jobs(vm, bytes)?;
    let result = dispatch_inner(bytes, vm, gem, syncobjs, fences, jobs);
    vm.serve_edits();
    result
}

/// The handle that a GEM_CLOSE (or, with `dumb`, a DESTROY_DUMB) names.
/// `None` for any other ioctl.
pub(crate) fn closed_handle(cmd: u32, arg: usize, dumb: bool) -> Option<Result<u32, FsError>> {
    let size = if drm_uapi::ioc_nr(cmd) == crate::amdgpu_gem::DRM_GEM_CLOSE_NR {
        8
    } else if dumb && cmd == drm_uapi::DRM_IOCTL_MODE_DESTROY_DUMB && arg != 0 {
        4
    } else {
        return None;
    };
    // SAFETY: `arg` is the ioctl pointer the trap layer validated; `copy_in`
    // bounds-checks and brackets the read.
    let bytes = unsafe { copy_in(arg, size) };
    Some(bytes.map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])))
}

/// `drm_gem_handle_delete` with `amdgpu_gem_object_close`: close `handle` of
/// this open, and with the last handle that it has for a buffer, however it got
/// them, every mapping of that buffer in its address space. False if the open
/// has no such handle.
///
/// The mappings go as a GEM_VA UNMAP takes them: their entries are cleared, and
/// the buffer released, once this space's jobs are gone. The call does not wait
/// for that. If the card is lost or the task killed first, the mappings go with
/// the address space.
pub(crate) async fn close_handle(
    handle: u32,
    vm: &VmState,
    gem: &crate::amdgpu_gem::GemState,
) -> bool {
    let Some(object) = gem.take(handle) else {
        return false;
    };
    // After the handle is gone: see the end of MAP in `dispatch_inner`.
    if !vm.maps(&object) || gem.names(&object) {
        return true;
    }
    let _placement = match vm.card() {
        Some(card) => match crate::amdgpu_cs::lock_serving(card).await {
            Ok(guard) => Some(guard),
            Err(_) => return true,
        },
        None => None,
    };
    // An import of its dma-buf may have given it a new handle.
    if !gem.names(&object) {
        vm.make_edits();
        vm.unmap_all(&object);
        vm.serve_edits();
    }
    true
}

/// The jobs that may use what the request takes away: Linux
/// `amdgpu_vm_clear_freed` collects same-VM submissions. None once all of them
/// are gone. MAP adds a disjoint range and does not need to drain work already
/// using other ranges. `NoDevice` on a card with no engine and no reset that
/// brings one.
fn unfinished_jobs(vm: &VmState, bytes: &[u8]) -> Result<Vec<u64>, FsError> {
    let operation = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if !matches!(
        operation,
        uapi::AMDGPU_VA_OP_UNMAP | uapi::AMDGPU_VA_OP_CLEAR | uapi::AMDGPU_VA_OP_REPLACE
    ) {
        return Ok(Vec::new());
    }
    let jobs = vm.running_jobs();
    let served = || {
        crate::amdgpu_ctx::in_reset()
            || vm
                .card()
                .is_some_and(|card| crate::amdgpu_cs::submitter(card).is_some())
    };
    if !jobs.is_empty() && !served() {
        return Err(FsError::NoDevice);
    }
    Ok(jobs)
}

fn copy_va_request(cmd: u32, arg: usize) -> Result<Vec<u8>, FsError> {
    // `struct drm_amdgpu_gem_va`: handle u32, _pad u32, operation u32,
    // flags u32, va_address u64, offset_in_bo u64, map_size u64,
    // vm_timeline_point u64, vm_timeline_syncobj_out u32, num_syncobj_handles u32,
    // input_fence_syncobj_handles u64.
    // Modern Mesa/libdrm with DRM >= 3.64 passes the 64-byte layout.
    let in_size = if drm_uapi::ioc_size(cmd) >= 64 {
        64
    } else {
        40
    };
    // SAFETY: `arg` is the ioctl pointer the trap layer validated (or
    // kernel-owned on the test path); `copy_in` bounds-checks and brackets it.
    unsafe { copy_in(arg, in_size) }
}

/// What `amdgpu_gem_va_ioctl` checks before it waits for anything: the
/// address, then the flags, then the operation, then that a delayed update
/// asks for no fence (EINVAL), then the buffer's handle (ENOENT). CLEAR and a
/// PRT range name no buffer. Returns the address without its sign extension.
fn check_va_request(
    bytes: &[u8],
    vm: &VmState,
    gem: &crate::amdgpu_gem::GemState,
) -> Result<u64, FsError> {
    let handle = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let operation = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let va = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let size = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let va = validate_va(&vm.geometry, va, size, flags)?;
    let buffer = match operation {
        uapi::AMDGPU_VA_OP_MAP | uapi::AMDGPU_VA_OP_UNMAP | uapi::AMDGPU_VA_OP_REPLACE => {
            flags & uapi::AMDGPU_VM_PAGE_PRT == 0
        }
        uapi::AMDGPU_VA_OP_CLEAR => false,
        _ => return Err(FsError::InvalidData),
    };
    let fence_out = bytes.len() >= 64 && bytes[48..52] != [0u8; 4];
    if fence_out && flags & uapi::AMDGPU_VM_DELAY_UPDATE != 0 {
        return Err(FsError::InvalidData);
    }
    if buffer && !gem.owns(handle) {
        return Err(FsError::NotFound);
    }
    Ok(va)
}

/// The GEM_VA input-fence syncobjs (`input_fence_syncobj_handles`), if any:
/// the handles the 64-byte `drm_amdgpu_gem_va` layout in `bytes` names,
/// resolved to their current fences. No waiting — the caller waits in its
/// own context. `bytes` is the single snapshot `copy_va_request` took: the
/// handles are read from it, never from a second user copy. An unknown
/// handle is -ENOENT, a zero handle or missing fence payload is -EINVAL,
/// and a nonempty array with a null pointer is -EFAULT, as Linux's
/// `amdgpu_gem_add_input_fence` and `drm_syncobj_find_fence` require.
/// A short (40-byte) layout or no input handles is an empty list.
fn snapshot_input_fences(
    bytes: &[u8],
    syncobjs: Option<&narf_lib::sync::SharedRegistryLock<crate::drm::syncobj::SyncObjTable>>,
) -> Result<Vec<TcbArc<dyn crate::drm::syncobj::DmaFence>>, FsError> {
    if bytes.len() < 64 {
        return Ok(Vec::new());
    }
    let num = u32::from_le_bytes(bytes[52..56].try_into().unwrap()) as usize;
    let ptr = u64::from_le_bytes(bytes[56..64].try_into().unwrap());
    if num == 0 {
        return Ok(Vec::new());
    }
    if ptr == 0 {
        return Err(FsError::BadAddress);
    }
    let syncobjs = syncobjs.ok_or(FsError::NotFound)?;
    // SAFETY: bounds-checked copy of input syncobj handle array
    let handle_bytes = unsafe { copy_in(ptr as usize, num * 4)? };
    let handles: Vec<u32> = handle_bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let mut fences = Vec::with_capacity(handles.len());
    let table = syncobjs.lock();
    for h in handles {
        // amdgpu_gem_add_input_fence rejects zero, and
        // drm_syncobj_find_fence rejects an object with no submitted payload.
        if h == 0 {
            return Err(FsError::InvalidData);
        }
        let obj = table.get(h).map_err(|_| FsError::NotFound)?;
        fences.push(obj.fence().ok_or(FsError::InvalidData)?);
    }
    Ok(fences)
}

/// Parked wait for GEM_VA input fences — the `nap()` discipline from
/// `amdgpu_cs` (`wait_change` with a 100 µs deadline): sample, then park
/// until the next fence interrupt or the deadline, whichever is first. The
/// sequence is taken before sampling and `wait_change` registers before
/// re-checking, so a completion between the sample and the registration
/// cannot be lost. Engines without a direct IRQ wake still re-sample at
/// most 100 µs after completion, since polling remains mandatory.
/// Unbounded while the card is live, as Linux's input-fence wait: a VA op
/// must not proceed before its dependencies, however long they take.
async fn wait_input_fences(
    fences: &[TcbArc<dyn crate::drm::syncobj::DmaFence>],
    card: Option<u32>,
) -> Result<(), FsError> {
    loop {
        let observed = crate::amdgpu_fence_navi22::change_sequence();
        if let Some(card) = card {
            crate::amdgpu_gem::ensure_placement_live(card)?;
        }
        if fences.iter().all(|f| f.is_signalled()) {
            return Ok(());
        }
        crate::amdgpu_fence_navi22::wait_change(
            observed,
            narf_time::monotonic_ns().saturating_add(100_000),
        )
        .await;
    }
}

/// The checks of a request before anything changes: [`check_va_request`], and
/// what the operation asks of its buffer, range or mapping. Returns its address
/// without the hole.
fn check_request(
    bytes: &[u8],
    vm: &VmState,
    gem: &crate::amdgpu_gem::GemState,
) -> Result<u64, FsError> {
    let va = check_va_request(bytes, vm, gem)?;
    let handle = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let operation = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let offset = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let size = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let prt = flags & uapi::AMDGPU_VM_PAGE_PRT != 0;
    match operation {
        uapi::AMDGPU_VA_OP_MAP | uapi::AMDGPU_VA_OP_REPLACE => {
            // A mapping must name a live buffer in THIS open's table, and must
            // fit inside it: `offset + size` past the end would map pages the
            // buffer does not own. A PRT range names no buffer.
            let len = if prt {
                None
            } else {
                Some(gem.object(handle).ok_or(FsError::NotFound)?.byte_len)
            };
            verify_parameters(len, va, offset, size)?;
        }
        uapi::AMDGPU_VA_OP_UNMAP => {
            let object = if prt {
                None
            } else {
                Some(gem.object_unvalidated(handle).ok_or(FsError::NotFound)?)
            };
            let mut mappings = vm.mappings.lock();
            let map = mappings.get_or_insert_with(Records::default);
            VmInner::mapping_of(map, object.as_ref(), va & !(GPU_PAGE_SIZE - 1))?;
        }
        // CLEAR: `check_va_request` has refused every other operation.
        _ => verify_parameters(None, va, 0, size)?,
    }
    Ok(va)
}

/// Make the edit that `bytes` asks for. `jobs` may use what it takes away.
fn dispatch_inner(
    bytes: &[u8],
    vm: &VmState,
    gem: &crate::amdgpu_gem::GemState,
    syncobjs: Option<&narf_lib::sync::SharedRegistryLock<crate::drm::syncobj::SyncObjTable>>,
    input_fences: &[TcbArc<dyn crate::drm::syncobj::DmaFence>],
    jobs: Vec<u64>,
) -> Result<u64, FsError> {
    let handle = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let operation = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let offset = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let size = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let (
        vm_timeline_point,
        vm_timeline_syncobj_out,
        _num_syncobj_handles,
        _input_fence_syncobj_handles,
    ) = if bytes.len() >= 64 {
        let point = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
        let syncobj_out = u32::from_le_bytes(bytes[48..52].try_into().unwrap());
        let num_in = u32::from_le_bytes(bytes[52..56].try_into().unwrap());
        let in_handles = u64::from_le_bytes(bytes[56..64].try_into().unwrap());
        (point, syncobj_out, num_in, in_handles)
    } else {
        (0, 0, 0, 0)
    };

    // Async admission already waited for these one-shot fences. A
    // synchronous caller reports Busy rather than spinning under admission.
    if input_fences.iter().any(|f| !f.is_signalled()) {
        return Err(FsError::Busy);
    }

    // Again after a wait: another edit or a closed handle may have come first.
    let va = check_request(bytes, vm, gem)?;
    // amdgpu_gem_update_timeline_node: an output syncobj that does not exist
    // is ENOENT before the address space changes.
    let timeline = if vm_timeline_syncobj_out == 0 {
        None
    } else {
        let table = syncobjs.ok_or(FsError::NotFound)?.lock();
        let obj = table
            .get(vm_timeline_syncobj_out)
            .map_err(|_| FsError::NotFound)?;
        Some(obj.core().clone())
    };

    if operation != uapi::AMDGPU_VA_OP_UNMAP {
        vm.make_room()?;
    }
    let queued = vm.queues_edit(&jobs);
    match operation {
        // amdgpu_gem_va_ioctl: a PRT range names no buffer (the handle is
        // not looked up) and maps through the open's `prt_va`; its entries
        // carry PRT without VALID, so the GPU reads zeros and drops writes
        // there instead of faulting — Vulkan's sparse residency.
        uapi::AMDGPU_VA_OP_MAP | uapi::AMDGPU_VA_OP_REPLACE
            if flags & uapi::AMDGPU_VM_PAGE_PRT != 0 =>
        {
            let replace = operation == uapi::AMDGPU_VA_OP_REPLACE;
            let mapping = Mapping {
                va,
                size,
                gem_handle: 0,
                offset: 0,
                vm_flags: flags,
            };
            let at = |_: u64| Some((0, u64::MAX));
            if queued {
                vm.queue_mapping(mapping, None, &at, false, 0, replace, jobs, &|| true)?;
            } else {
                if replace {
                    vm.cut_range(va, size)?;
                    vm.dematerialise(va, size);
                }
                vm.insert(mapping, None, replace)?;
                if let Err(error) = vm.materialise(&mapping, &at, false, 0) {
                    vm.dematerialise(va, size);
                    let _ = vm.unmap(va, size);
                    return Err(error);
                }
            }
        }
        uapi::AMDGPU_VA_OP_MAP | uapi::AMDGPU_VA_OP_REPLACE => {
            let object = gem.object(handle).ok_or(FsError::NotFound)?;
            // The buffer's bytes are not known to be its own. A clear given
            // up later stops the space's jobs (`VmInner::clear_abandoned`).
            if object.clear_abandoned() {
                return Err(FsError::NoDevice);
            }
            let replace = operation == uapi::AMDGPU_VA_OP_REPLACE;
            let mapping = Mapping {
                va,
                size,
                gem_handle: handle,
                offset,
                vm_flags: flags,
            };
            // Hold the exact backing throughout record insertion and PTE
            // construction, including if another ioctl removes the record.
            let placement = object.placement();
            // The buffer's creation flags can force the memory type (and on
            // GMC 12 set DCC), whatever the mapping asked for; its placement
            // decides the entry address and whether it is system memory.
            let at = |offset| placement.gpu_run(offset);
            // Its last handle may have been closed since the look-up. Either
            // this sees that, or the closing saw the mapping ([`close_handle`]).
            let kept = || gem.owns(handle) || gem.names(&object);
            if queued {
                vm.queue_mapping(
                    mapping,
                    Some(object.clone()),
                    &at,
                    placement.system,
                    object.flags,
                    replace,
                    jobs,
                    &kept,
                )?;
            } else {
                if replace {
                    // REPLACE drops whatever it covers, so the old translations
                    // must go before the new ones are written — otherwise a page
                    // the old mapping owned stays reachable under the new one.
                    vm.cut_range(va, size)?;
                    vm.dematerialise(va, size);
                }
                vm.insert(mapping, Some(object.clone()), replace)?;
                if let Err(error) = vm.materialise(&mapping, &at, placement.system, object.flags) {
                    // Leave neither half-written tables nor a mapping record
                    // claiming translations that do not exist.
                    if let Ok(removed) = vm.unmap(va, size) {
                        vm.retire_range(va, size, removed);
                    } else {
                        vm.dematerialise(va, size);
                    }
                    return Err(error);
                }
                if !kept() {
                    let removed = vm.unmap(va, size)?;
                    vm.retire_range(va, size, removed);
                    return Err(FsError::NotFound);
                }
            }
            // Jobs that can now reach the buffer wait for its kernel work.
            vm.depend_on(
                object
                    .dma_buf()
                    .resv
                    .fences(narf_filesystem::dma_buf::DmaResvUsage::Kernel),
            );
        }
        // The buffer outlives its entries: amdgpu_vm_bo_unmap only moves the
        // mapping to the freed list; amdgpu_vm_clear_freed clears the PTEs
        // and the BO reference goes after that.
        uapi::AMDGPU_VA_OP_UNMAP => {
            let object = if flags & uapi::AMDGPU_VM_PAGE_PRT != 0 {
                None
            } else {
                Some(gem.object_unvalidated(handle).ok_or(FsError::NotFound)?)
            };
            // The request's size is not looked at, and its address is taken
            // to the page (`saddr /= AMDGPU_GPU_PAGE_SIZE`).
            let page = va & !(GPU_PAGE_SIZE - 1);
            let (mapping, removed) = vm.unmap_object(object.as_ref(), page)?;
            vm.clear_freed(jobs, alloc::vec![(mapping.va, mapping.size)], removed);
        }
        uapi::AMDGPU_VA_OP_CLEAR => {
            vm.cut_range(va, size)?;
            let removed = vm.clear(va, size)?;
            vm.clear_freed(jobs, alloc::vec![(va, size)], removed);
        }
        _ => unreachable!("operation validated above"),
    }

    // amdgpu_gem_va_update_vm: the fence of the last update, a signalled one
    // if none is left.
    if let Some(timeline) = timeline {
        let fence: TcbArc<dyn crate::drm::syncobj::DmaFence> = match vm.last_update() {
            Some(update) => update,
            None => crate::drm::syncobj::stub(),
        };
        if vm_timeline_point != 0 {
            timeline.add_point(fence, vm_timeline_point);
        } else {
            timeline.replace_fence(Some(fence));
        }
    }

    Ok(0)
}

// ── Page-table placement (`amdgpu_vm_pt_create`) ───────────────────────

/// Flushes a card's HDP write cache, `amdgpu_device_flush_hdp(adev, NULL)`:
/// CPU stores through the VRAM BAR reach memory before the GPU reads it.
pub trait HdpFlush: Send + Sync + core::fmt::Debug {
    fn flush(&self) -> Result<(), FsError>;
}

/// A dGPU card's page-table memory: CPU-visible VRAM and what places and
/// commits tables in it.
#[derive(Clone, Debug)]
pub struct TableHeap {
    /// CPU-visible VRAM (the card's client heap).
    pub pool: crate::amdgpu_vram::Pool,
    /// `vram_start` and `vram_base_offset`: an MC address `mc` is PA
    /// `mc - fb_base + fb_offset` (`amdgpu_gmc_vram_mc2pa`).
    pub fb_base: u64,
    pub fb_offset: u64,
    pub hdp: Arc<dyn HdpFlush>,
}

/// Cards whose client page tables live in VRAM, and their heaps.
static TABLE_HEAPS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u32, TableHeap)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Give DRM card `card` VRAM page tables, as Linux has them on a dGPU from
/// the start: tables allocated from now on live in `heap`, and every
/// registered space of the card is brought in line before this returns —
/// one whose tables are still in system RAM moves them into VRAM, one
/// whose VRAM tables were lost (S3, a recovery) has them rewritten from the
/// CPU's copy. Either bumps the space's TLB sequence, so its next job
/// flushes. Call it before the card takes jobs again.
pub fn register_table_heap(card: u32, heap: TableHeap) {
    {
        let mut heaps = TABLE_HEAPS.lock();
        heaps.retain(|(c, _)| *c != card);
        heaps.push((card, heap.clone()));
    }
    for space in live_spaces(Some(card)) {
        if let Err(error) = space.place_tables(&heap) {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: card {card} page tables not placed in VRAM: {error:?}"
            );
        }
    }
}

/// Withdraw card `card`'s table heap (recovery, suspend). Spaces keep their
/// tables; nothing new is allocated for a VRAM-placed space until the heap
/// is registered again.
pub fn unregister_table_heap(card: u32) {
    TABLE_HEAPS.lock().retain(|(c, _)| *c != card);
}

fn table_heap(card: u32) -> Option<TableHeap> {
    TABLE_HEAPS
        .lock()
        .iter()
        .find(|(c, _)| *c == card)
        .map(|(_, heap)| heap.clone())
}

/// `amdgpu_vm_cpu_commit`: `mb()`, then the HDP flush, so the CPU's table
/// stores through the BAR reach VRAM before a hub walks them. A device that
/// stopped answering loses nothing here: its tables are rewritten when its
/// heap is registered again.
fn commit(heap: &TableHeap) {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    let _ = heap.hdp.flush();
}

/// The VRAM half of a table on a card with a [`TableHeap`].
#[derive(Debug)]
struct VramTable {
    /// CPU-visible VRAM (`AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED`, as Linux
    /// requires for tables the CPU updates). Never published: like a GEM
    /// buffer it is freed only after the space's jobs completed
    /// (`VmInner::release`).
    memory: crate::amdgpu_vram::Reservation,
    /// `amdgpu_gmc_vram_mc2pa` of its MC address: what a PDE or the context
    /// base carries.
    device: u64,
}

/// One allocated page table: `entries_at(level)` 64-bit entries.
///
/// Every level's table is one GPU page here. That is exact for GMC 11, where
/// each level holds 512 entries of 8 bytes; a part whose `block_size` made a
/// level larger would need a higher-order allocation, which [`PageTable::new`]
/// computes rather than assumes.
///
/// Where the hardware walks it follows `amdgpu_vm_pt_create`: on a card
/// with a [`TableHeap`] (a dGPU, `AMDGPU_GEM_DOMAIN_VRAM`) the table is
/// VRAM written through the BAR and its system-RAM page is the CPU's copy
/// (reads, and the source that rewrites VRAM after a loss); elsewhere the
/// hub walks the system-RAM page itself.
#[derive(Debug)]
struct PageTable {
    phys: u64,
    memory: narf_io::DmaBuffer,
    order: u8,
    entries: u64,
    vram: Option<VramTable>,
}

impl PageTable {
    /// Allocate and clear a table for `level` (`amdgpu_vm_pt_clear`).
    ///
    /// A fresh table is filled with the INVALID pattern, not with zeros.
    /// `amdgpu_vm_pt_clear` writes `AMDGPU_PTE_EXECUTABLE` into a leaf's
    /// entries on everything from Vega 10 on — a fault-priority workaround —
    /// and `AMDGPU_PDE_PTE` into a directory's. Neither carries `PTE_VALID`,
    /// so neither translates; the difference is which fault the hardware
    /// reports, and reporting the wrong one sends a future debugging session
    /// in the wrong direction.
    fn new(geometry: &Geometry, level: Level, heap: Option<&TableHeap>) -> Result<Self, FsError> {
        let invalid = geometry.format.invalid(level);
        Self::filled(geometry, level, heap, &|_| invalid)
    }

    /// Allocate a table for `level` whose entry `i` is `value(i)`, in `heap`'s
    /// VRAM when given. A VRAM table is committed (HDP flush) before it is
    /// returned, as `amdgpu_vm_pt_clear` commits its clear before the parent's
    /// PDE is written.
    ///
    /// The number of tables has no limit of its own. Like the pages of a GTT
    /// buffer, each counts against the system memory that the GPU may hold
    /// (`amdgpu_gem::charge_table`), and is ENOMEM beyond it. LINUX-GAP: with
    /// VRAM full Linux evicts buffers for a table; here the table stays in
    /// system memory, which its parent's entry says.
    fn filled(
        geometry: &Geometry,
        level: Level,
        heap: Option<&TableHeap>,
        value: &dyn Fn(u64) -> u64,
    ) -> Result<Self, FsError> {
        let entries = geometry.entries_at(level);
        let bytes = entries * 8;
        let pages = bytes.div_ceil(GPU_PAGE_SIZE);
        let mut order = 0u8;
        while (1u64 << order) < pages {
            order += 1;
        }
        crate::amdgpu_gem::charge_table(GPU_PAGE_SIZE << order)?;
        let Ok(memory) = crate::amdgpu_dma::alloc_coherent(
            (GPU_PAGE_SIZE << order) as usize,
            narf_lib::id::DomainId::DRIVER_2,
        ) else {
            crate::amdgpu_gem::uncharge_table(GPU_PAGE_SIZE << order);
            return Err(FsError::OutOfMemory);
        };
        let mut table = PageTable {
            phys: memory.phys_addr().raw(),
            memory,
            order,
            entries,
            vram: None,
        };
        for i in 0..entries {
            // SAFETY: `i` is bounded by the table's entry count and the
            // allocation covers that many 8-byte entries.
            unsafe { table.write_copy(i, value(i), heap.is_none()) };
        }
        match heap.map(|heap| table.attach(heap)) {
            None | Some(Ok(())) => {}
            // No VRAM is left: the hubs walk the system-memory page.
            Some(Err(FsError::OutOfMemory)) => {
                for i in 0..entries {
                    // SAFETY: as above.
                    unsafe { table.write_copy(i, table.read(i), true) };
                }
            }
            Some(Err(error)) => return Err(error),
        }
        Ok(table)
    }

    /// Give this table its VRAM half: reserve CPU-visible VRAM, copy every
    /// entry into it and commit.
    fn attach(&mut self, heap: &TableHeap) -> Result<(), FsError> {
        let bytes = (1u64 << self.order) * GPU_PAGE_SIZE;
        let memory = heap
            .pool
            .reserve_aligned(bytes, GPU_PAGE_SIZE)
            .map_err(|_| FsError::OutOfMemory)?;
        let device = memory
            .address()
            .checked_sub(heap.fb_base)
            .and_then(|a| a.checked_add(heap.fb_offset))
            .ok_or(FsError::InvalidData)?;
        // gmc_v10_0_get_vm_pde: BUG_ON(*addr & 0xFFFF00000000003FULL).
        if device & 0xFFFF_0000_0000_003F != 0 {
            return Err(FsError::InvalidData);
        }
        self.vram = Some(VramTable { memory, device });
        self.restore();
        commit(heap);
        Ok(())
    }

    /// Rewrite the VRAM half from the CPU's copy (after a VRAM loss).
    fn restore(&self) {
        for i in 0..self.entries {
            // SAFETY: `i` is bounded by the table's entry count.
            let value = unsafe { self.read(i) };
            self.write_vram(i, value);
        }
    }

    /// This table as its parent's PDE or a context base
    /// (`amdgpu_gmc_get_pde_for_bo` with the level's `get_vm_pde`): a VRAM
    /// table's MC→PA address with VALID (`amdgpu_ttm_tt_pde_flags` for a
    /// VRAM placement), else the system-RAM page with VALID|SYSTEM|SNOOPED.
    fn pde(&self) -> Result<u64, FsError> {
        match &self.vram {
            Some(vram) => Ok(vram.device | PTE_VALID),
            None => make_pde(self.memory.dma_addr().raw()),
        }
    }

    /// Write entry `index` where the hardware walks it: the BAR (committed
    /// by the caller, `amdgpu_vm_cpu_commit`) for a VRAM table, else the
    /// system-RAM page.
    ///
    /// # Safety
    /// `index` must be within the table's entry count.
    unsafe fn write(&self, index: u64, value: u64) {
        let in_vram = self.vram.is_some();
        // SAFETY: forwarded bound.
        unsafe { self.write_copy(index, value, !in_vram) };
        self.write_vram(index, value);
    }

    /// One 64-bit store of entry `index` into the VRAM half, if any
    /// (`amdgpu_gmc_set_pte_pde`'s writeq: never torn).
    fn write_vram(&self, index: u64, value: u64) {
        if let Some(vram) = &self.vram {
            if index < self.entries {
                // SAFETY: the reservation maps this table's VRAM and `index`
                // is inside its entries.
                unsafe { vram.memory.mapping().write64(index * 8, value) };
            }
        }
    }

    /// Store entry `index` in the system-RAM page; `walked` when the hub
    /// reads that page itself, so the store must leave the CPU cache.
    ///
    /// # Safety
    /// `index` must be within the table's entry count.
    unsafe fn write_copy(&self, index: u64, value: u64, walked: bool) {
        use narf_arch::barrier::{dma_mb, dma_wmb};
        // SAFETY: physical memory is kernel-mapped at a fixed offset, and the
        // caller bounds `index` against the allocation.
        let entry = unsafe {
            let base = self.memory.cpu_mut_ptr::<u64>();
            let entry = base.add(index as usize);
            entry.write_volatile(value);
            entry
        };
        if !walked {
            return;
        }
        // A table that the hub walks in system RAM: push the entry
        // out of the CPU cache before any walk can read it, as the Intel GTT
        // path does. On RX 6750 XT the GC walker read a fresh PTB's invalid
        // pattern after the CPU had written a valid PTE (CPG read fault,
        // PERMISSION_FAULTS valid|read, walk valid in RAM).
        dma_wmb();
        #[cfg(target_arch = "x86_64")]
        if narf_arch::x86_64::cache::caps().clflush {
            // SAFETY: `entry` is inside this table's direct-mapped frames.
            unsafe { narf_arch::x86_64::cache::clflush(entry.cast::<u8>()) };
        }
        #[cfg(target_arch = "aarch64")]
        // SAFETY: as above; one 8-byte entry.
        unsafe {
            narf_arch::aarch64::cache::clean_inval_to_poc(entry as usize, 8);
        }
        dma_mb();
    }

    /// Read entry `index` from the CPU's copy.
    ///
    /// # Safety
    /// As [`PageTable::write`].
    unsafe fn read(&self, index: u64) -> u64 {
        // SAFETY: as above.
        unsafe {
            let base = self.memory.cpu_ptr::<u64>();
            base.add(index as usize).read_volatile()
        }
    }
}

impl Drop for PageTable {
    fn drop(&mut self) {
        crate::amdgpu_gem::uncharge_table(GPU_PAGE_SIZE << self.order);
    }
}

/// `amdgpu_gmc_get_pde_for_bo` + `gmc_v11_0_get_vm_pde`, for a table in system
/// memory (a card without a [`TableHeap`]; `PageTable::pde` gives a VRAM
/// table's).
///
/// `amdgpu_ttm_tt_pde_flags` gives `VALID | SYSTEM | SNOOPED` for a cached
/// TT placement, and `gmc_v11_0_get_vm_pde` then skips the VRAM MC→PA
/// conversion precisely because `SYSTEM` is set. `AMDGPU_PDE_PTE` is NOT set:
/// that marks a directory entry as a leaf mapping a huge page, and this one
/// points at a child table.
fn make_pde(table_phys: u64) -> Result<u64, FsError> {
    // `BUG_ON(*addr & 0xFFFF00000000003FULL)` — the address field is bits
    // 47:6, so a PDE address must be 64-byte aligned and inside 48 bits.
    if table_phys & 0xFFFF_0000_0000_003F != 0 {
        return Err(FsError::InvalidData);
    }
    Ok(table_phys | PTE_VALID | PTE_SYSTEM | PTE_SNOOPED)
}

impl VmInner {
    /// The page-directory base a VM flush writes for this address space
    /// (`amdgpu_gmc_pd_addr`): the root as a directory entry — MC→PA|VALID
    /// for a VRAM root, VALID|SYSTEM|SNOOPED for a system-RAM one. `None`
    /// until something is mapped.
    pub fn root_pde(&self) -> Option<u64> {
        self.root.lock().as_ref()?.table.pde().ok()
    }

    /// Physical address of the root's system-RAM page: the table itself on a
    /// card without a [`TableHeap`], the CPU's copy otherwise.
    pub fn root_phys(&self) -> Option<u64> {
        self.root.lock().as_ref().map(|n| n.table.phys)
    }

    /// Tables currently allocated, root included.
    pub fn table_count(&self) -> u64 {
        self.root.lock().as_ref().map_or(0, Node::tables)
    }

    /// The heap new tables of this space go to: the card's [`TableHeap`] if it
    /// has one. A VRAM space whose card's heap is withdrawn takes no new
    /// mappings until it returns.
    fn heap_for(&self, root: Option<&Node>) -> Result<Option<TableHeap>, FsError> {
        let heap = self.committed_heap();
        if heap.is_none() && root.is_some_and(|root| root.table.vram.is_some()) {
            return Err(FsError::Busy);
        }
        Ok(heap)
    }

    /// The heap that updates are committed to; `None` for a card without one or
    /// while it is withdrawn.
    fn committed_heap(&self) -> Option<TableHeap> {
        self.card.and_then(table_heap)
    }

    /// Bring this space's tables into `heap` (`register_table_heap`): a
    /// system-RAM tree moves into VRAM bottom-up, each parent's PDEs
    /// rewritten to its children's VRAM addresses; a VRAM tree is rewritten
    /// from the CPU's copy. Then commit and bump the TLB sequence.
    fn place_tables(&self, heap: &TableHeap) -> Result<(), FsError> {
        let queued = self.place_queued(heap);
        let mut root = self.root.lock();
        let Some(node) = root.as_mut() else {
            return queued;
        };
        let result = queued.and(Self::place_node(node, heap));
        commit(heap);
        drop(root);
        self.tlb_seq
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        result
    }

    /// Every table is brought in line, whatever becomes of another. One that
    /// finds no VRAM stays in system memory, where its parent's entry leads.
    /// Returns the first error.
    fn place_node(node: &mut Node, heap: &TableHeap) -> Result<(), FsError> {
        let mut result = Ok(());
        for (&index, child) in node.children.iter_mut() {
            result = result.and(Self::place_node(child, heap));
            match child.table.pde() {
                Ok(pde) => {
                    // SAFETY: child indices come from `index_at`, inside the
                    // table.
                    unsafe { node.table.write_copy(index, pde, node.table.vram.is_none()) };
                }
                Err(error) => result = result.and(Err(error)),
            }
        }
        if node.table.vram.is_some() {
            node.table.restore();
            result
        } else {
            result.and(node.table.attach(heap))
        }
    }

    /// What this space holds at `va` (hole-stripped) for a fault report:
    /// the entries are read from the tables themselves, root first, as a
    /// hub walking from `root_pde` reads them.
    pub fn describe_va(&self, va: u64) -> FaultVa {
        let geometry = self.geometry;
        let mut levels = geometry.levels().count();
        let mut walk = Vec::with_capacity(levels);
        {
            let g = self.root.lock();
            let mut node = g.as_ref();
            for level in geometry.levels() {
                let Some(table) = node else {
                    break;
                };
                let index = geometry.index_at(va, level);
                let entry = table.read(index);
                walk.push(entry);
                node = table.children.get(&index);
                // An entry above the leaf table that translates ends the walk.
                if node.is_none() && geometry.format.translates(entry) {
                    levels = walk.len();
                }
            }
        }
        FaultVa {
            root: self.root_pde(),
            mapping: self.lookup(va),
            system: self.mapped_object(va).map(|object| object.system()),
            walk,
            levels,
        }
    }

    /// The entry that decides about `va`, for tests: that of its leaf table,
    /// or the one of a directory that translates by itself (`PDE_PTE`), which
    /// holds the address of the first page it covers. `None` without either.
    pub fn leaf_entry(&self, va: u64) -> Option<u64> {
        let geometry = self.geometry;
        let g = self.root.lock();
        let mut node = g.as_ref()?;
        for level in geometry.levels() {
            let index = geometry.index_at(va, level);
            if let Some(child) = node.children.get(&index) {
                node = child;
                continue;
            }
            let entry = node.read(index);
            return (level == Level::Ptb || geometry.format.translates(entry)).then_some(entry);
        }
        None
    }

    /// Read a directory entry at `level` for `va`.
    pub fn directory_entry(&self, va: u64, level: Level) -> Option<u64> {
        let geometry = self.geometry;
        let g = self.root.lock();
        let mut node = g.as_ref()?;
        for window in geometry.levels().collect::<Vec<_>>().windows(2) {
            if window[0] == level {
                // SAFETY: as above.
                return Some(unsafe { node.table.read(geometry.index_at(va, level)) });
            }
            node = node.children.get(&geometry.index_at(va, window[0]))?;
        }
        None
    }
}

// ── Fault evidence ─────────────────────────────────────────────────────

/// What a client address space holds at a faulting GPU address: the
/// mapping covering it, where the mapped buffer lives, the root a job's VM
/// flush programs (`root_pde`) and the entries a hub walking from that root
/// reads, root directory first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FaultVa {
    pub root: Option<u64>,
    pub mapping: Option<Mapping>,
    /// The mapped buffer's backing is system memory (GTT), not VRAM.
    pub system: Option<bool>,
    /// One entry per level down to the one that translates; shorter when a
    /// table on the path is absent.
    pub walk: Vec<u64>,
    /// Levels a complete walk reads.
    pub levels: usize,
}
impl FaultVa {
    /// Every level's entry is VALID down to the leaf PTE.
    pub fn translates(&self) -> bool {
        self.levels != 0
            && self.walk.len() == self.levels
            && self.walk.iter().all(|entry| entry & PTE_VALID != 0)
    }
}

/// The registered address space whose PASID is `pasid`, described at
/// `va` (hole-stripped); `None` when no live space holds the PASID.
/// Spaces that never allocated a PASID match nothing, PASID 0 included.
pub fn describe_fault(pasid: crate::amdgpu_vmid::Pasid, va: u64) -> Option<FaultVa> {
    let spaces = live_spaces(None);
    let space = spaces.into_iter().find(|vm| {
        vm.pasid
            .lock()
            .as_ref()
            .is_some_and(|handle| handle.get() == pasid)
    })?;
    Some(space.describe_va(va))
}

// ── Activating an address space on the hardware ─────────────────────────

/// Why an address space could not be made live.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ActivateError {
    /// Nothing is mapped, so there is no root page directory to point at.
    NoPageTables,
    /// Every user VMID is bound and none could be evicted.
    Vmid(crate::amdgpu_vmid::VmidError),
    /// The TLB invalidate did not acknowledge within its budget.
    Tlb(crate::amdgpu_vmhub_regs::TlbInvalidateError),
}

impl Geometry {
    /// `vm_manager.num_level` — directory levels ABOVE the leaf, which is what
    /// `PAGE_TABLE_DEPTH` holds. 3 on GMC 11, where four levels are walked.
    ///
    /// Writing 4 here would make the MMU expect a fifth level that does not
    /// exist and treat the root's entries as pointers to tables that are
    /// really leaves.
    pub fn num_level(&self) -> u8 {
        (Level::Ptb as u8) - (self.root_level as u8)
    }
}

/// Make `vm`'s page tables the ones the GPU walks for a VMID.
///
/// The sequence is `gfxhub_v3_0_setup_vmid_config` plus
/// `gmc_v11_0_flush_gpu_tlb`, in that order, and the order is not negotiable:
/// the page-table base and the address bounds must be in place before the
/// context is enabled, and the TLB must be invalidated after, or the MMU
/// serves translations cached for whatever previously held this VMID. That
/// last point is the whole reason this is one function rather than three calls
/// a caller sequences itself — a forgotten invalidate is one process reading
/// another's memory, and it does not fail loudly.
///
/// Both hubs are programmed. The GFX hub serves the shader engines and the MM
/// hub serves the display and multimedia blocks; a VMID bound in one and not
/// the other translates for some engines and faults for others.
///
/// LINUX-GAP: `fault_on_invalid` is always true here — RETRY is never set. A
/// compute client that prefetches past a buffer wants the retry behaviour, and
/// choosing it needs the per-context flag `AMDGPU_VM_PAGE_PRT` and friends
/// carry; until a submission can express it, faulting is the safer default.
#[allow(clippy::too_many_arguments)]
pub fn activate<MG, MM>(
    vm: &VmState,
    pool: &mut crate::amdgpu_vmid::VmidPool,
    pasid: crate::amdgpu_vmid::Pasid,
    mmio_gfx: &mut MG,
    regs_gfx: &crate::amdgpu_vmhub_regs::VmHubRegs,
    mmio_mm: &mut MM,
    regs_mm: &crate::amdgpu_vmhub_regs::VmHubRegs,
) -> Result<u8, ActivateError>
where
    MG: crate::amdgpu_vmhub_regs::VmHubMmio,
    MM: crate::amdgpu_vmhub_regs::VmHubMmio,
{
    use crate::amdgpu_vmhub_regs as hub;

    // An address space with nothing mapped has no root directory. Binding a
    // VMID to address 0 would point the MMU at physical page 0.
    let root = vm.root_pde().ok_or(ActivateError::NoPageTables)?;
    let geometry = vm.geometry();
    // The pool tracks the aligned device address. The hub registers need the
    // complete directory descriptor, including SYSTEM/SNOOPED/VALID below.
    let vmid = pool
        .bind(pasid, root & !(GPU_PAGE_SIZE - 1))
        .map_err(ActivateError::Vmid)?;

    let depth = geometry.num_level();
    let block_size = geometry.block_size as u8;
    let end_pfn = geometry.max_pfn - 1;

    // Written out twice rather than looped over a trait object: `VmHubMmio`'s
    // helpers are generic, and the two hubs have different concrete MMIO types
    // because they are different register windows.
    fn program_hub<M: hub::VmHubMmio>(
        mmio: &mut M,
        regs: &hub::VmHubRegs,
        vmid: u8,
        root: u64,
        end_pfn: u64,
        depth: u8,
        block_size: u8,
    ) {
        hub::write_vmid_pt_base(mmio, regs, vmid, root);
        hub::write_vmid_aperture(mmio, regs, vmid, 0, end_pfn);
        hub::write_vmid_cntl(mmio, regs, vmid, depth, block_size, true);
    }
    program_hub(mmio_gfx, regs_gfx, vmid, root, end_pfn, depth, block_size);
    program_hub(mmio_mm, regs_mm, vmid, root, end_pfn, depth, block_size);

    hub::invalidate_vmid_full(mmio_gfx, regs_gfx, mmio_mm, regs_mm, vmid)
        .map_err(ActivateError::Tlb)?;
    Ok(vmid)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_vm_tables_tests.rs"]
mod tables_tests;

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dma_vm_tests.rs"]
mod dma_vm_tests;

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_vm_retirement_tests.rs"]
mod retirement_tests;
