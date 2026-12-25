// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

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
//! with an HDP flush, `amdgpu_vm_cpu_commit`), else in system RAM.
//!
//! Native submitters bind each client's materialised root to a per-job VMID
//! and emit ring-side invalidations when tlb_seq changes. Destructive VA
//! updates wait for this space's jobs before changing its live tables;
//! retaining only the removed BOs would not preserve their translations.
//! The next grant flushes stale translations before executing another IB.
//!
//! LINUX-GAP: `AMDGPU_VM_DELAY_UPDATE` is honoured for the output syncobj
//! only, which then gets no fence. It asks the kernel to batch the page-table
//! write until the next submission; this implementation performs CPU updates
//! synchronously with the VA ioctl, so a delayed UNMAP, CLEAR or REPLACE waits
//! for the space's jobs as well.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::amdgpu_uapi as uapi;
use crate::drm_ioctl_bridge::copy_in;
use crate::drm_uapi;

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
const RECORDS_PER_HOLD: usize = 512;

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
    object: Option<alloc::sync::Arc<MappedObject>>,
}

/// The identity used for reservation synchronization and its address lease.
#[derive(Debug)]
struct MappedObject {
    object: alloc::sync::Arc<crate::amdgpu_gem::GemObject>,
    placement: IrqSafeSpinLock<Option<alloc::sync::Arc<crate::amdgpu_gem::GemPlacement>>>,
}

/// Per-open GPU address space.
///
/// Keyed by start address so an overlap check is two neighbour lookups rather
/// than a scan. Linux keeps the same thing in an interval tree per
/// `amdgpu_vm`, one per DRM file.
#[derive(Clone, Debug)]
pub struct VmState(alloc::sync::Arc<VmInner>);

/// Per-entity lifetime receipt. A later ticket on another context can finish
/// first, even on the same hardware ring. Keep its predecessor's VM pinned.
#[derive(Debug)]
pub(crate) struct EntityReceipt {
    ticket: core::sync::atomic::AtomicU64,
    health: alloc::sync::Weak<crate::amdgpu_ctx::Health>,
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
type EntityReceipts = hashbrown::HashMap<u64, Arc<EntityReceipt>, rustc_hash::FxBuildHasher>;

/// Shared VM state, retained by a relocation transaction while its file closes.
#[doc(hidden)]
#[derive(Debug)]
pub struct VmInner {
    geometry: Geometry,
    mappings: IrqSafeSpinLock<Option<BTreeMap<u64, Entry>>>,
    /// The root page directory and the hierarchy beneath it. `None` until the
    /// first mapping, so an open that never submits allocates nothing.
    root: IrqSafeSpinLock<Option<Node>>,
    /// Tables allocated, bounded by [`MAX_TABLES`].
    tables: IrqSafeSpinLock<u64>,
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
    /// GEM_VA edits that wait for this space's jobs ([`EditHold`]).
    edits: core::sync::atomic::AtomicU32,
}

/// Keeps new submissions of one address space out while an edit waits for the
/// earlier ones, as Linux's edit does with the VM root's reservation. Take it
/// before the card's gate: a submission looks for it under the gate.
struct EditHold<'a>(&'a VmInner);
impl Drop for EditHold<'_> {
    fn drop(&mut self) {
        self.0
            .edits
            .fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
    }
}

impl core::ops::Deref for VmState {
    type Target = VmInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

static VMS: IrqSafeSpinLock<Vec<alloc::sync::Weak<VmInner>>> = IrqSafeSpinLock::new(Vec::new());

/// A synchronous relocation commit. Jobs and VA edits are excluded by the
/// caller's card gate. Existing page tables stay allocated and are rewritten
/// before releasing that gate, even if copying or allocation fails.
struct Rebind {
    object: alloc::sync::Arc<crate::amdgpu_gem::GemObject>,
    bindings: Vec<(
        alloc::sync::Arc<VmInner>,
        Mapping,
        alloc::sync::Arc<MappedObject>,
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
/// `Canceled` once a reset waits for that gate.
async fn settle(
    card: u32,
    fences: Vec<Arc<dyn narf_filesystem::DrmFence>>,
    deadline: u64,
) -> Result<(), FsError> {
    for fence in fences {
        while !fence.is_signalled() {
            if crate::amdgpu_cs::resetting(card) {
                return Err(FsError::Canceled);
            }
            if narf_time::monotonic_ns() >= deadline {
                return Err(FsError::Busy);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
        }
    }
    Ok(())
}

/// Move a BO and rebind every registered VM which maps it. Waiting occurs
/// before releasing any address lease; cancellation leaves mappings
/// untouched. CPU leases and unregistered VM mappings still pin backing.
///
/// Two move paths, as in Linux's TTM: when the card has a transfer engine
/// for the direction, the move is a single async SDMA copy with a move
/// fence, and it does NOT wait for the buffer to go idle — only for its
/// KERNEL fences (a clear still landing, a prior move), so a buffer in
/// flight every frame can still be promoted. The replaced source backing
/// is retained until the buffer's outstanding fences signal (see
/// [`GemObject::retire_placement`](crate::amdgpu_gem::GemObject::retire_placement))
/// and until every job of every address space that maps the buffer has left
/// the hardware (`amdgpu_cs::hold_for_jobs`): a job reaches whatever its
/// space maps, listed by its submission or not, and keeps the translations
/// it started with. When no engine can move the buffer, the CPU copy runs
/// instead, and it waits for idle first: a CPU copy cannot run under a live
/// reader.
///
/// LINUX-GAP: Linux queues the copy behind the jobs of the buffer's
/// reservation (`amdgpu_ttm_prepare_job`, BOOKKEEP), so it copies what they
/// wrote. Here the copy does not wait for them, and what a job writes to
/// the buffer while it is copied can be missing from the new backing.
pub(crate) async fn relocate(
    gate: &crate::amdgpu_gem::PlacementGuard,
    object: &alloc::sync::Arc<crate::amdgpu_gem::GemObject>,
    to_vram: bool,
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
    let vms: Vec<_> = VMS
        .lock()
        .iter()
        .filter_map(|vm| vm.upgrade())
        .filter(|vm| vm.card == Some(card))
        .collect();
    let mut bindings = Vec::new();
    let mut jobs = Vec::new();
    for vm in vms {
        let mapped: Vec<_> = {
            let mappings = vm.mappings.lock();
            mappings
                .as_ref()
                .into_iter()
                .flat_map(|m| m.values())
                .filter_map(|entry| {
                    let mapped = entry.object.as_ref()?;
                    alloc::sync::Arc::ptr_eq(&mapped.object, object)
                        .then(|| (entry.mapping, mapped.clone()))
                })
                .collect()
        };
        if !mapped.is_empty() {
            jobs.extend(vm.last_jobs());
            bindings.extend(mapped.into_iter().map(|(m, e)| (vm.clone(), m, e)));
        }
    }
    // Decide the move path before waiting: an engine copy needs no idle
    // wait, a CPU copy does. A GFX12 DCC buffer moves through the card's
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
    let deadline = narf_time::monotonic_ns().saturating_add(RELOCATE_WAIT_NS);
    if engine_move {
        // Async move: wait only for KERNEL fences — a clear still landing,
        // a prior move — never for the jobs still reading the source.
        settle(
            card,
            object
                .dma_buf()
                .resv
                .fences(narf_filesystem::dma_buf::DmaResvUsage::Kernel),
            deadline,
        )
        .await?;
    } else {
        if let Some(engine) = crate::amdgpu_cs::submitter(card) {
            for &ticket in &jobs {
                if engine.gone(ticket) {
                    continue;
                }
                if !engine.wait(ticket, deadline).await? {
                    return Err(FsError::Busy);
                }
                if let Some(error) = engine.error(ticket) {
                    return Err(error);
                }
            }
            crate::amdgpu_cs::retire(card, &|ticket| engine.gone(ticket));
        } else if !jobs.is_empty() {
            return Err(FsError::NoDevice);
        }
        settle(
            card,
            object
                .dma_buf()
                .resv
                .fences(narf_filesystem::dma_buf::DmaResvUsage::Bookkeep),
            deadline,
        )
        .await?;
    }
    // Above-BAR sources and NO_CPU_ACCESS System sources have no CPU
    // mappings. Copy with GPU leases intact; cancellation preserves all PTEs.
    let mut leases: Vec<_> = bindings
        .iter()
        .map(|(_, _, entry)| alloc::sync::Arc::as_ptr(entry) as usize)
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
                Ok(()) => Some((source, alloc::sync::Arc::new(destination))),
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
                    let destination = alloc::sync::Arc::new(destination);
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
                        let destination = alloc::sync::Arc::new(destination);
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
    // which needs the buffer idle, and this path has not waited for the jobs
    // that can reach it. NoSpace lets a caller that must have VRAM reclaim.
    if staged.is_none() && engine_move && !engine && !crate::amdgpu_cs::jobs_gone(card, &jobs) {
        return Err(if to_vram {
            FsError::NoSpace
        } else {
            FsError::Busy
        });
    }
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

/// The last jobs of every address space of card `card` that maps `object`:
/// those that can still reach a backing it had, listed by their submission
/// or not.
pub(crate) fn jobs_reaching(
    card: u32,
    object: &alloc::sync::Arc<crate::amdgpu_gem::GemObject>,
) -> Vec<u64> {
    let spaces: Vec<_> = VMS
        .lock()
        .iter()
        .filter_map(|vm| vm.upgrade())
        .filter(|vm| vm.card == Some(card))
        .collect();
    spaces
        .iter()
        .filter(|vm| vm.maps(object))
        .flat_map(|vm| vm.last_jobs())
        .collect()
}

/// VM update dependencies and the last complete, empty reservation scan.
#[derive(Default)]
struct KernelFences {
    held: Vec<alloc::sync::Arc<dyn narf_filesystem::DrmFence>>,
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
        self.release((root, mappings, pasid));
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
        let state = Self(alloc::sync::Arc::new(VmInner::build(geometry, card)));
        if card.is_some() {
            let mut vms = VMS.lock();
            vms.retain(|vm| vm.strong_count() != 0);
            vms.push(alloc::sync::Arc::downgrade(&state.0));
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
        health: &Arc<crate::amdgpu_ctx::Health>,
        engine: &Arc<dyn crate::amdgpu_cs::Submitter>,
    ) -> Result<Arc<EntityReceipt>, FsError> {
        let closed: Vec<_> = {
            let entities = self.entities.lock();
            if let Some(receipt) = entities.get(&timeline) {
                return Ok(receipt.clone());
            }
            entities
                .iter()
                .filter(|(_, r)| r.health.strong_count() == 0)
                .map(|(k, r)| (*k, r.clone()))
                .collect()
        };
        let mut closed = closed;
        // After a reset the engine that ran the job is gone, and the one that
        // replaced it knows that the job was stopped.
        closed.retain(|(_, r)| {
            r.ticket() == 0
                || engine.gone(r.ticket())
                || r.engine
                    .upgrade()
                    .is_some_and(|engine| engine.gone(r.ticket()))
        });
        let mut entities = self.entities.lock();
        for (key, _) in &closed {
            entities.remove(key);
        }
        if let Some(receipt) = entities.get(&timeline) {
            return Ok(receipt.clone());
        }
        entities.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
        let receipt = Arc::new(EntityReceipt {
            ticket: core::sync::atomic::AtomicU64::new(0),
            health: Arc::downgrade(health),
            engine: Arc::downgrade(engine),
        });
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
    pub fn depend_on(&self, fences: Vec<alloc::sync::Arc<dyn narf_filesystem::DrmFence>>) {
        if !fences.is_empty() {
            let mut state = self.kernel_fences.lock();
            state.invalidate();
            state.held.extend(fences);
        }
    }

    /// The kernel fences a job here must still wait for, forgetting those
    /// that have signalled.
    pub fn kernel_fences(&self) -> Vec<alloc::sync::Arc<dyn narf_filesystem::DrmFence>> {
        let epoch = narf_filesystem::dma_buf::DmaResv::kernel_fence_epoch();
        let (mut held, revision) = {
            let state = self.kernel_fences.lock();
            if state.clear_at == Some(epoch) {
                return Vec::new();
            }
            (state.held.clone(), state.revision)
        };
        // Move fences can be attached after GEM_VA established a mapping.
        // Snapshot BO identities first; never query driver fences under the
        // mappings lock, since progress can retire resources from this VM.
        let mut objects: Vec<_> = self
            .mappings
            .lock()
            .as_ref()
            .into_iter()
            .flat_map(|mappings| mappings.values())
            .filter_map(|entry| entry.object.as_ref().map(|object| object.object.clone()))
            .collect();
        objects.sort_unstable_by_key(|object| alloc::sync::Arc::as_ptr(object) as usize);
        objects.dedup_by(|a, b| alloc::sync::Arc::ptr_eq(a, b));
        for object in &objects {
            for fence in object
                .dma_buf()
                .resv
                .fences(narf_filesystem::dma_buf::DmaResvUsage::Kernel)
            {
                if !held
                    .iter()
                    .any(|other| alloc::sync::Arc::ptr_eq(other, &fence))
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
            state
                .held
                .retain(|f| !done.iter().any(|d| alloc::sync::Arc::ptr_eq(d, f)));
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

    fn hold_submissions(&self) -> EditHold<'_> {
        self.edits
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        EditHold(self)
    }

    /// Whether an edit keeps new submissions of this space out.
    pub(crate) fn editing(&self) -> bool {
        self.edits.load(core::sync::atomic::Ordering::Acquire) != 0
    }

    /// Wait until no edit keeps new submissions out. Says whether one did.
    /// `Restart` if the calling task has a signal to take or must freeze.
    pub(crate) async fn edits_done(&self) -> Result<bool, FsError> {
        let mut waited = false;
        while self.editing() {
            waited = true;
            let sleep = crate::amdgpu_fence_navi22::wait_change(
                crate::amdgpu_fence_navi22::change_sequence(),
                narf_time::monotonic_ns().saturating_add(100_000),
            );
            narf_filesystem::killable::interruptible(sleep)
                .await
                .ok_or(FsError::Restart)?;
        }
        Ok(waited)
    }

    /// All independent execution timelines which may still use this VM.
    pub fn last_jobs(&self) -> Vec<u64> {
        self.last_job
            .iter()
            .map(|t| t.load(core::sync::atomic::Ordering::Acquire))
            .chain(self.entities.lock().values().map(|r| r.ticket()))
            .filter(|&t| t != 0)
            .collect()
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
            tables: IrqSafeSpinLock::new(0),
            card,
            entities: IrqSafeSpinLock::new(EntityReceipts::default()),
            last_job: [const { core::sync::atomic::AtomicU64::new(0) }; RINGS],
            pasid: IrqSafeSpinLock::new(None),
            tlb_seq: core::sync::atomic::AtomicU64::new(0),
            edits: core::sync::atomic::AtomicU32::new(0),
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
        map.range(..=va)
            .next_back()
            .map(|(_, e)| e.mapping)
            .filter(|m| va < m.va.saturating_add(m.size))
    }

    /// The buffer the mapping covering `va` holds alive, if any.
    pub fn mapped_object(&self, va: u64) -> Option<alloc::sync::Arc<crate::amdgpu_gem::GemObject>> {
        let g = self.mappings.lock();
        g.as_ref()?
            .range(..=va)
            .next_back()
            .filter(|(_, e)| va < e.mapping.va.saturating_add(e.mapping.size))
            .and_then(|(_, e)| e.object.as_ref().map(|o| o.object.clone()))
    }

    fn overlaps(map: &BTreeMap<u64, Entry>, va: u64, size: u64) -> bool {
        let end = va.saturating_add(size);
        // The mapping starting at or before `va`, and the one after it.
        if let Some((_, prev)) = map.range(..=va).next_back() {
            if va < prev.mapping.va.saturating_add(prev.mapping.size) {
                return true;
            }
        }
        if let Some((next_va, _)) = map.range(va..).next() {
            if *next_va < end {
                return true;
            }
        }
        false
    }

    /// Whether a mapping here names `object`.
    fn maps(&self, object: &alloc::sync::Arc<crate::amdgpu_gem::GemObject>) -> bool {
        self.mappings.lock().as_ref().is_some_and(|map| {
            map.values()
                .filter_map(|entry| entry.object.as_ref())
                .any(|mapped| alloc::sync::Arc::ptr_eq(&mapped.object, object))
        })
    }

    fn insert(
        &self,
        mapping: Mapping,
        object: Option<alloc::sync::Arc<crate::amdgpu_gem::GemObject>>,
        replace: bool,
    ) -> Result<(), FsError> {
        let object = object.map(|object| {
            alloc::sync::Arc::new(MappedObject {
                placement: IrqSafeSpinLock::new(Some(object.placement())),
                object,
            })
        });
        if replace {
            // Their entries are gone already (`dematerialise`).
            let removed = self.clear(mapping.va, mapping.size);
            let any = !removed.is_empty();
            self.release_removed(removed, any);
        }
        let mut g = self.mappings.lock();
        let map = g.get_or_insert_with(BTreeMap::new);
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
        map.insert(mapping.va, Entry { mapping, object });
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
        map: &mut BTreeMap<u64, Entry>,
        va: u64,
        size: u64,
    ) -> Vec<alloc::sync::Arc<MappedObject>> {
        let end = va.saturating_add(size);
        let mut removed = Vec::new();
        // Records do not overlap: besides those that start inside the range,
        // only the last one before it can reach in.
        let doomed: Vec<u64> = map
            .range(..va)
            .next_back()
            .filter(|(_, e)| va < e.mapping.va.saturating_add(e.mapping.size))
            .into_iter()
            .chain(map.range(va..end))
            .take(RECORDS_PER_HOLD)
            .map(|(k, _)| *k)
            .collect();
        for k in doomed {
            let Some(Entry { mapping: m, object }) = map.remove(&k) else {
                continue;
            };
            removed.extend(object.clone());
            let m_end = m.va.saturating_add(m.size);
            if m.va < va {
                let left = Mapping {
                    size: va - m.va,
                    ..m
                };
                map.insert(
                    left.va,
                    Entry {
                        mapping: left,
                        object: object.clone(),
                    },
                );
            }
            if end < m_end {
                let right = Mapping {
                    va: end,
                    size: m_end - end,
                    offset: m.offset + (end - m.va),
                    ..m
                };
                map.insert(
                    right.va,
                    Entry {
                        mapping: right,
                        object,
                    },
                );
            }
        }
        removed
    }

    /// The mapping at `va` of the buffer `object`, or of a PRT range.
    fn mapping_of(
        map: &BTreeMap<u64, Entry>,
        object: Option<&alloc::sync::Arc<crate::amdgpu_gem::GemObject>>,
        va: u64,
    ) -> Result<Mapping, FsError> {
        map.get(&va)
            .filter(|entry| match (&entry.object, object) {
                (Some(mapped), Some(object)) => alloc::sync::Arc::ptr_eq(&mapped.object, object),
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
        object: Option<&alloc::sync::Arc<crate::amdgpu_gem::GemObject>>,
        va: u64,
    ) -> Result<(Mapping, Vec<alloc::sync::Arc<MappedObject>>), FsError> {
        let mut g = self.mappings.lock();
        let map = g.get_or_insert_with(BTreeMap::new);
        let mapping = Self::mapping_of(map, object, va)?;
        let removed = map.remove(&va).and_then(|entry| entry.object);
        Ok((mapping, removed.into_iter().collect()))
    }

    /// Take back the record of a mapping that was just made: the one that
    /// starts at `va` with exactly `size` bytes. Its buffer comes back to the
    /// caller, which must clear the entries (`retire_range`) before releasing
    /// it.
    fn unmap(&self, va: u64, size: u64) -> Result<Vec<alloc::sync::Arc<MappedObject>>, FsError> {
        let mut g = self.mappings.lock();
        let map = g.get_or_insert_with(BTreeMap::new);
        let removed = match map.get(&va).map(|e| e.mapping) {
            Some(m) if m.size == size => map.remove(&va),
            Some(_) => return Err(FsError::InvalidData),
            None => return Err(FsError::NotFound),
        };
        Ok(removed.and_then(|e| e.object).into_iter().collect())
    }

    /// `amdgpu_vm_bo_clear_mappings` for `AMDGPU_VA_OP_CLEAR`: as `unmap`,
    /// the removed buffers are the caller's to release after `retire_range`.
    /// The lock is dropped after every [`RECORDS_PER_HOLD`] records; what a
    /// step puts back lies outside the range, so the steps end.
    fn clear(&self, va: u64, size: u64) -> Vec<alloc::sync::Arc<MappedObject>> {
        let mut removed = Vec::new();
        loop {
            let mut g = self.mappings.lock();
            let map = g.get_or_insert_with(BTreeMap::new);
            if size == 0 || !Self::overlaps(map, va, size) {
                return removed;
            }
            let step = Self::clear_range(map, va, size);
            drop(g);
            removed.extend(step);
        }
    }

    /// `amdgpu_vm_clear_freed` and then the BO references: count the removal
    /// in the TLB sequence (so any later job flushes its VMID), restore the
    /// invalid pattern over `[va, va+size)`, and only then release `removed`
    /// through the deferred lifetime path. A destructive ioctl must retire
    /// this space's jobs before reaching here; retaining the BO alone cannot
    /// keep a running shader's translation valid. MAP rollback only removes
    /// a fresh range that was never admitted for submission.
    fn retire_range(&self, va: u64, size: u64, removed: Vec<alloc::sync::Arc<MappedObject>>) {
        // Counts what it clears.
        self.dematerialise(va, size);
        self.release(removed);
    }

    /// Map one exclusively owned kernel diagnostic BO through the same
    /// client page-table builder. No user pointer is read. Admission and both
    /// identities must name this card; mappings retain their address lease.
    pub(crate) fn map_kernel_object(
        &self,
        gate: &crate::amdgpu_gem::PlacementGuard,
        handle: u32,
        object: alloc::sync::Arc<crate::amdgpu_gem::GemObject>,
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
            &|offset| placement.locate(offset),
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
    syncobjs: Option<&IrqSafeSpinLock<crate::drm::syncobj::SyncObjTable>>,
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
    if let Some((card, _)) = unfinished_jobs(vm, &bytes) {
        if crate::amdgpu_cs::submitter(card).is_none() {
            return Err(FsError::NoDevice);
        }
        return Err(FsError::Busy);
    }
    dispatch_inner(&bytes, vm, gem, syncobjs, &fences)
}

/// User ioctl path parks for relocation admission and, for destructive
/// updates, the VM's outstanding jobs before editing live page tables.
/// Input-fence syncobjs park before the edit keeps submissions out, allowing
/// their producers to submit. A destructive edit then samples all VM jobs,
/// including any published while those input fences were pending.
///
/// How the jobs end does not matter, as in Linux (`amdgpu_sync_wait`): the
/// edit is made once the hardware is done with them, by itself or by a reset.
/// Card loss, or a signal that the task takes first, ends the wait without it.
/// While it waits, this address space gets no new jobs and the rest of the
/// card goes on.
pub async fn dispatch_async(
    cmd: u32,
    arg: usize,
    vm: &VmState,
    gem: &crate::amdgpu_gem::GemState,
    syncobjs: Option<&IrqSafeSpinLock<crate::drm::syncobj::SyncObjTable>>,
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
    // A request that cannot succeed is refused before anything is waited for.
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
    // Refuse a bad request before it waits for any job.
    if let Err(error) = check_request(&bytes, vm, gem) {
        return Some(Err(error));
    }
    let _hold = vm.hold_submissions();
    loop {
        let placement = match vm.card() {
            Some(card) => match crate::amdgpu_cs::lock_serving(card).await {
                Ok(guard) => Some(guard),
                Err(error) => return Some(Err(error)),
            },
            None => None,
        };
        // Sample only after admission, retained through the actual edit: a
        // submission that had the gate before the hold has published its job.
        let Some((card, jobs)) = unfinished_jobs(vm, &bytes) else {
            return Some(dispatch_inner(&bytes, vm, gem, syncobjs, &fences));
        };
        // Others submit meanwhile, and a reset may need the gate.
        drop(placement);
        if let Err(error) = crate::amdgpu_cs::wait_gone(card, &jobs).await {
            return Some(Err(error));
        }
    }
}

/// The jobs that [`mapping_dependencies`] names, unless all of them are gone.
/// A failed fence wakes its clients before the hardware has stopped using the
/// mapping, so only that permits the edit.
fn unfinished_jobs(vm: &VmState, bytes: &[u8]) -> Option<(u32, Vec<u64>)> {
    mapping_dependencies(vm, bytes).filter(|(card, jobs)| {
        crate::amdgpu_cs::submitter(*card)
            .is_none_or(|engine| !jobs.iter().all(|&ticket| engine.gone(ticket)))
    })
}

/// Linux `amdgpu_vm_clear_freed` collects same-VM submissions, and
/// `amdgpu_vm_cpu_prepare` waits for them before the first CPU PTE store.
/// Placement admission covers sampling through mutation, excluding new CS
/// publication (including `note_job`), VA edits and relocation. MAP adds a
/// disjoint range and does not need to drain work already using other ranges.
/// `None` if the request waits for no job.
fn mapping_dependencies(vm: &VmState, bytes: &[u8]) -> Option<(u32, Vec<u64>)> {
    let operation = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if !matches!(
        operation,
        uapi::AMDGPU_VA_OP_UNMAP | uapi::AMDGPU_VA_OP_CLEAR | uapi::AMDGPU_VA_OP_REPLACE
    ) {
        return None;
    }
    let jobs = vm.last_jobs();
    (!jobs.is_empty()).then_some((vm.card()?, jobs))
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
/// address, then the flags, then the operation (EINVAL), then the buffer's
/// handle (ENOENT). CLEAR and a PRT range name no buffer. Returns the address
/// without its sign extension.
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
    syncobjs: Option<&IrqSafeSpinLock<crate::drm::syncobj::SyncObjTable>>,
) -> Result<Vec<Arc<dyn crate::drm::syncobj::DmaFence>>, FsError> {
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
    let table = syncobjs.lock();
    let mut fences = Vec::new();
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
    fences: &[Arc<dyn crate::drm::syncobj::DmaFence>],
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

/// The checks of a request that need no job to end: [`check_va_request`], and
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
            let map = mappings.get_or_insert_with(BTreeMap::new);
            VmInner::mapping_of(map, object.as_ref(), va & !(GPU_PAGE_SIZE - 1))?;
        }
        // CLEAR: `check_va_request` has refused every other operation.
        _ => verify_parameters(None, va, 0, size)?,
    }
    Ok(va)
}

fn dispatch_inner(
    bytes: &[u8],
    vm: &VmState,
    gem: &crate::amdgpu_gem::GemState,
    syncobjs: Option<&IrqSafeSpinLock<crate::drm::syncobj::SyncObjTable>>,
    input_fences: &[Arc<dyn crate::drm::syncobj::DmaFence>],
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

    match operation {
        // amdgpu_gem_va_ioctl: a PRT range names no buffer (the handle is
        // not looked up) and maps through the open's `prt_va`; its entries
        // carry PRT without VALID, so the GPU reads zeros and drops writes
        // there instead of faulting — Vulkan's sparse residency.
        uapi::AMDGPU_VA_OP_MAP | uapi::AMDGPU_VA_OP_REPLACE
            if flags & uapi::AMDGPU_VM_PAGE_PRT != 0 =>
        {
            let replace = operation == uapi::AMDGPU_VA_OP_REPLACE;
            if replace {
                vm.check_span(va, size)?;
                vm.dematerialise(va, size);
            }
            let mapping = Mapping {
                va,
                size,
                gem_handle: 0,
                offset: 0,
                vm_flags: flags,
            };
            vm.insert(mapping, None, replace)?;
            if let Err(error) = vm.materialise(&mapping, &|_| Some((0, GPU_PAGE_SIZE)), false, 0) {
                vm.dematerialise(va, size);
                let _ = vm.unmap(va, size);
                return Err(error);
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
            if replace {
                // REPLACE drops whatever it covers, so the old translations
                // must go before the new ones are written — otherwise a page
                // the old mapping owned stays reachable under the new one.
                vm.check_span(va, size)?;
                vm.dematerialise(va, size);
            }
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
            vm.insert(mapping, Some(object.clone()), replace)?;
            // The buffer's creation flags can force the memory type (and on
            // GMC 12 set DCC), whatever the mapping asked for; its placement
            // decides the entry address and whether it is system memory.
            let at = |offset| placement.locate(offset);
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
            vm.retire_range(mapping.va, mapping.size, removed);
        }
        uapi::AMDGPU_VA_OP_CLEAR => {
            let removed = vm.clear(va, size);
            vm.retire_range(va, size, removed);
        }
        _ => unreachable!("operation validated above"),
    }

    // The update is complete: its fence is a signalled one. With DELAY_UPDATE
    // Linux updates no page table here and gives the syncobj nothing.
    if let Some(timeline) = timeline.filter(|_| flags & uapi::AMDGPU_VM_DELAY_UPDATE == 0) {
        let fence = crate::drm::syncobj::stub();
        if vm_timeline_point != 0 {
            timeline.add_point(fence, vm_timeline_point);
        } else {
            timeline.replace_fence(Some(fence));
        }
    }

    Ok(0)
}

// ── Page-table materialisation ──────────────────────────────────────────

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
static TABLE_HEAPS: IrqSafeSpinLock<Vec<(u32, TableHeap)>> = IrqSafeSpinLock::new(Vec::new());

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
    let spaces: Vec<_> = VMS
        .lock()
        .iter()
        .filter_map(|vm| vm.upgrade())
        .filter(|vm| vm.card == Some(card))
        .collect();
    for space in spaces {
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
    order: u8,
    entries: u64,
    vram: Option<VramTable>,
}

impl PageTable {
    /// Allocate and clear a table for `level`, in `heap`'s VRAM when given.
    ///
    /// A fresh table is filled with the INVALID pattern, not with zeros.
    /// `amdgpu_vm_pt_clear` writes `AMDGPU_PTE_EXECUTABLE` into a leaf's
    /// entries on everything from Vega 10 on — a fault-priority workaround —
    /// and `AMDGPU_PDE_PTE` into a directory's. Neither carries `PTE_VALID`,
    /// so neither translates; the difference is which fault the hardware
    /// reports, and reporting the wrong one sends a future debugging session
    /// in the wrong direction. A VRAM table is committed (HDP flush) before
    /// it is returned, as `amdgpu_vm_pt_clear` commits its clear before the
    /// parent's PDE is written.
    fn new(geometry: &Geometry, level: Level, heap: Option<&TableHeap>) -> Result<Self, FsError> {
        let entries = geometry.entries_at(level);
        let bytes = entries * 8;
        let pages = bytes.div_ceil(GPU_PAGE_SIZE);
        let mut order = 0u8;
        while (1u64 << order) < pages {
            order += 1;
        }
        let frame =
            narf_memory::frame::alloc_pages_on(0, order).map_err(|_| FsError::OutOfMemory)?;
        let mut table = PageTable {
            phys: frame.start_address().raw(),
            order,
            entries,
            vram: None,
        };
        let invalid: u64 = if level == Level::Ptb {
            PTE_EXECUTABLE
        } else {
            geometry.format.pde_pte()
        };
        let in_vram = heap.is_some();
        for i in 0..entries {
            // SAFETY: `i` is bounded by the table's entry count and the
            // allocation covers that many 8-byte entries.
            unsafe { table.write_copy(i, invalid, !in_vram) };
        }
        if let Some(heap) = heap {
            table.attach(heap)?;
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
            None => make_pde(self.phys),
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
        use core::sync::atomic::{compiler_fence, fence, Ordering};
        // SAFETY: physical memory is kernel-mapped at a fixed offset, and the
        // caller bounds `index` against the allocation.
        let entry = unsafe {
            let base = narf_memory::PhysAddr::new(self.phys).kernel_mut_ptr::<u64>();
            let entry = base.add(index as usize);
            entry.write_volatile(value);
            entry
        };
        if !walked {
            return;
        }
        // A system-RAM table on a card without a table heap: push the entry
        // out of the CPU cache before any walk can read it, as the Intel GTT
        // path does. On RX 6750 XT the GC walker read a fresh PTB's invalid
        // pattern after the CPU had written a valid PTE (CPG read fault,
        // PERMISSION_FAULTS valid|read, walk valid in RAM).
        compiler_fence(Ordering::SeqCst);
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
        fence(Ordering::SeqCst);
        compiler_fence(Ordering::SeqCst);
    }

    /// Read entry `index` from the CPU's copy.
    ///
    /// # Safety
    /// As [`PageTable::write`].
    unsafe fn read(&self, index: u64) -> u64 {
        // SAFETY: as above.
        unsafe {
            let base = narf_memory::PhysAddr::new(self.phys).kernel_ptr::<u64>();
            base.add(index as usize).read_volatile()
        }
    }
}

impl Drop for PageTable {
    fn drop(&mut self) {
        let frame = narf_memory::PhysFrame::containing(narf_memory::PhysAddr::new(self.phys));
        narf_memory::frame::free_pages(frame, self.order);
    }
}

/// A directory and the children it points at, keyed by entry index.
#[derive(Debug)]
struct Node {
    table: PageTable,
    children: BTreeMap<u64, Node>,
    /// Live leaf entries beneath this node, so an emptied subtree can be freed
    /// without walking it.
    live: u64,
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

/// A bound on the tables one address space may hold.
///
/// GMC 11 can address 256 TiB, and a client that mapped all of it would ask
/// for 2^27 leaf tables — half a terabyte of page tables. Linux survives that
/// because TTM evicts page tables under pressure; nothing here does, so the
/// allocation is capped and a map beyond it is ENOMEM. 4096 tables is 16 MiB
/// of tables, enough for 8 GiB of mappings at 4 KiB granularity.
const MAX_TABLES: u64 = 4096;

/// Pages one hold of the table locks writes: a leaf table's worth. The locks
/// are IRQ-safe, so a long range is written and cleared in such steps; the
/// card gate keeps other edits of the space out between them.
const PAGES_PER_HOLD: usize = 512;

/// Leaf PTE fragments as in Linux amdgpu_vm_pt.c (amdgpu_vm_fragment,
/// ecd997b0189a). Bound each fragment to a single NARF leaf table, mapping,
/// and retained physical run. Use base pages for scatter/gather and sparse VA.
fn mapping_ptes<'a>(
    geometry: Geometry,
    mapping: &'a Mapping,
    address: &'a dyn Fn(u64) -> Option<(u64, u64)>,
    flags: u64,
) -> impl Iterator<Item = Result<(u64, u64), FsError>> + 'a {
    let pages = mapping.size / GPU_PAGE_SIZE;
    let fragmentable = flags & (PTE_VALID | PTE_SYSTEM) == PTE_VALID;
    let mut end = 0;
    let mut fragment = 0;
    (0..pages).map(move |page| {
        let delta = page * GPU_PAGE_SIZE;
        let va = mapping.va + delta;
        let (phys, bytes) = address(mapping.offset + delta).ok_or(FsError::InvalidData)?;
        if bytes < GPU_PAGE_SIZE {
            return Err(FsError::InvalidData);
        }
        if fragmentable && page == end {
            let available = (bytes / GPU_PAGE_SIZE).min(pages - page);
            let aligned = ((va | phys) >> GPU_PAGE_SHIFT).trailing_zeros();
            let order = available
                .ilog2()
                .min(aligned)
                .min(geometry.block_size)
                .min(geometry.fragment_size);
            end = page + (1u64 << order);
            fragment = pte_frag(u64::from(order));
        }
        Ok((va, make_pte(phys, flags | fragment)?))
    })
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
        *self.tables.lock()
    }

    /// Write the leaf entries for `mapping`, creating directories as needed.
    ///
    /// Each base page retains its PTE. A contiguous VRAM fragment lets the GPU
    /// cache a single translation for multiple pages within one leaf table.
    fn materialise(
        &self,
        mapping: &Mapping,
        address: &dyn Fn(u64) -> Option<(u64, u64)>,
        system: bool,
        bo_flags: u64,
    ) -> Result<(), FsError> {
        self.check_span(mapping.va, mapping.size)?;
        let geometry = self.geometry;
        let flags = geometry
            .format
            .pte_flags(base_flags(system), mapping.vm_flags, bo_flags);
        let mut entries = mapping_ptes(geometry, mapping, address, flags);
        loop {
            let mut root_guard = self.root.lock();
            let mut tables = self.tables.lock();
            let heap = self.heap_for(root_guard.as_ref())?;
            let more = (|| {
                if root_guard.is_none() {
                    *root_guard = Some(Node {
                        table: PageTable::new(&geometry, geometry.root_level, heap.as_ref())?,
                        children: BTreeMap::new(),
                        live: 0,
                    });
                    *tables += 1;
                }
                self.materialise_pages(&mut root_guard, &mut tables, heap.as_ref(), &mut entries)
            })();
            if let Some(heap) = &heap {
                commit(heap);
            }
            if !more? {
                return Ok(());
            }
        }
    }

    /// Refuse a range that needs more than [`MAX_TABLES`] tables by itself,
    /// before anything is changed for it. A PRT range has no buffer to bound
    /// it.
    fn check_span(&self, va: u64, size: u64) -> Result<(), FsError> {
        let last = va.saturating_add(size.saturating_sub(1));
        // Below the root, one table for every directory entry the range is
        // under.
        let below: u64 = self
            .geometry
            .levels()
            .filter(|&level| level != Level::Ptb)
            .map(|level| {
                let shift = GPU_PAGE_SHIFT + self.geometry.level_shift(level);
                (last >> shift) - (va >> shift) + 1
            })
            .sum();
        if below >= MAX_TABLES {
            return Err(FsError::OutOfMemory);
        }
        Ok(())
    }

    /// The heap new tables of this space go to: the root's placement once a
    /// root exists (a VRAM space whose card's heap is withdrawn takes no new
    /// tables until it returns), else the card's [`TableHeap`] if it has one.
    fn heap_for(&self, root: Option<&Node>) -> Result<Option<TableHeap>, FsError> {
        let registered = self.card.and_then(table_heap);
        match root {
            Some(root) if root.table.vram.is_some() => registered.ok_or(FsError::Busy).map(Some),
            Some(_) => Ok(None),
            None => Ok(registered),
        }
    }

    /// The card's heap a VRAM-placed space commits to; `None` for a
    /// system-RAM space or while the heap is withdrawn.
    fn committed_heap(&self, root: Option<&Node>) -> Option<TableHeap> {
        root.filter(|root| root.table.vram.is_some())
            .and(self.card)
            .and_then(table_heap)
    }

    /// Bring this space's tables into `heap` (`register_table_heap`): a
    /// system-RAM tree moves into VRAM bottom-up, each parent's PDEs
    /// rewritten to its children's VRAM addresses; a VRAM tree is rewritten
    /// from the CPU's copy. Then commit and bump the TLB sequence.
    fn place_tables(&self, heap: &TableHeap) -> Result<(), FsError> {
        let mut root = self.root.lock();
        let Some(node) = root.as_mut() else {
            return Ok(());
        };
        let result = Self::place_node(node, heap);
        commit(heap);
        drop(root);
        self.tlb_seq
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        result
    }

    fn place_node(node: &mut Node, heap: &TableHeap) -> Result<(), FsError> {
        for (&index, child) in node.children.iter_mut() {
            Self::place_node(child, heap)?;
            let pde = child.table.pde()?;
            // SAFETY: child indices come from `index_at`, inside the table.
            unsafe { node.table.write_copy(index, pde, node.table.vram.is_none()) };
        }
        if node.table.vram.is_some() {
            node.table.restore();
            Ok(())
        } else {
            node.table.attach(heap)
        }
    }

    /// Write the next [`PAGES_PER_HOLD`] of `entries`; false once none is left.
    fn materialise_pages(
        &self,
        root_guard: &mut Option<Node>,
        tables: &mut u64,
        heap: Option<&TableHeap>,
        entries: &mut dyn Iterator<Item = Result<(u64, u64), FsError>>,
    ) -> Result<bool, FsError> {
        let geometry = self.geometry;
        let levels: Vec<Level> = geometry.levels().collect();
        for _ in 0..PAGES_PER_HOLD {
            let Some(entry) = entries.next() else {
                return Ok(false);
            };
            let (va, pte) = entry?;

            // Descend, creating each missing directory and linking it into its
            // parent as we go.
            let mut node = root_guard.as_mut().expect("root just ensured");
            for window in levels.windows(2) {
                let (level, child_level) = (window[0], window[1]);
                let index = geometry.index_at(va, level);
                if !node.children.contains_key(&index) {
                    if *tables >= MAX_TABLES {
                        return Err(FsError::OutOfMemory);
                    }
                    let child = PageTable::new(&geometry, child_level, heap)?;
                    let pde = child.pde()?;
                    // SAFETY: `index` is masked to the level's entry count by
                    // `index_at`.
                    unsafe { node.table.write(index, pde) };
                    *tables += 1;
                    node.children.insert(
                        index,
                        Node {
                            table: child,
                            children: BTreeMap::new(),
                            live: 0,
                        },
                    );
                }
                node.live += 1;
                node = node.children.get_mut(&index).expect("just inserted");
            }

            let leaf = geometry.index_at(va, Level::Ptb);
            // SAFETY: as above.
            unsafe { node.table.write(leaf, pte) };
            node.live += 1;
        }
        Ok(true)
    }

    /// Rewrite an existing mapping after a coordinated move. Its directories
    /// and accounting remain unchanged; the card gate excludes VA mutation
    /// and all jobs have retired before any backing lease was released.
    fn rewrite(
        &self,
        mapping: &Mapping,
        placement: &crate::amdgpu_gem::GemPlacement,
        bo_flags: u64,
    ) {
        let geometry = self.geometry;
        let flags =
            geometry
                .format
                .pte_flags(base_flags(placement.system), mapping.vm_flags, bo_flags);
        let levels: Vec<Level> = geometry.levels().collect();
        let address = |offset| placement.locate(offset);
        let mut entries = mapping_ptes(geometry, mapping, &address, flags).peekable();
        while entries.peek().is_some() {
            let root = self.root.lock();
            for entry in entries.by_ref().take(PAGES_PER_HOLD) {
                let (va, pte) = entry.expect("relocation validates destination addresses");
                let mut node = root
                    .as_ref()
                    .expect("mapped VM retains root during relocation");
                for window in levels.windows(2) {
                    node = node
                        .children
                        .get(&geometry.index_at(va, window[0]))
                        .expect("relocation retains existing page tables");
                }
                // SAFETY: existing page table and geometry-bounded leaf index;
                // the card gate excludes other edits and the placement lease
                // owns the page.
                unsafe { node.table.write(geometry.index_at(va, Level::Ptb), pte) };
            }
            if let Some(heap) = self.committed_heap(root.as_ref()) {
                commit(&heap);
            }
        }
    }

    /// A partial CLEAR or REPLACE may cut a live fragment. Strip the hint
    /// from its leaves before changing any address or permission in the run.
    /// Only the two boundaries can cut fragments; fully covered runs disappear.
    fn split_fragment(geometry: &Geometry, mut node: &Node, va: u64) {
        let index = geometry.index_at(va, Level::Ptb);
        if index == 0 {
            return;
        }
        for level in geometry.levels().take_while(|&level| level != Level::Ptb) {
            let Some(child) = node.children.get(&geometry.index_at(va, level)) else {
                return;
            };
            node = child;
        }
        let mask = pte_frag(0x1f);
        // SAFETY: index_at bounds the index by the size of this leaf.
        let entry = unsafe { node.table.read(index) };
        let order = (entry & mask) >> 7;
        let count = (1u64 << order).min(node.table.entries);
        let start = index & !(count - 1);
        if start != index {
            for i in start..(start + count).min(node.table.entries) {
                // SAFETY: this range is bounded by the same live leaf table.
                unsafe { node.table.write(i, node.table.read(i) & !mask) };
            }
        }
    }

    /// Restore the invalid pattern over `[va, va+size)` and free directories
    /// that no longer hold anything. The work follows the tables that exist,
    /// not the size of the range, and one hold of the locks covers one leaf
    /// table. Entries that were live, a PRT range's too, count in the TLB
    /// sequence, as Linux flushes for every mapping `amdgpu_vm_clear_freed`
    /// clears.
    fn dematerialise(&self, va: u64, size: u64) {
        let pages = size / GPU_PAGE_SIZE;
        if pages == 0 {
            return;
        }
        let geometry = self.geometry;
        let levels: Vec<Level> = geometry.levels().collect();
        let first = va / GPU_PAGE_SIZE;
        let last = first + (pages - 1);
        {
            let root_guard = self.root.lock();
            let Some(root) = root_guard.as_ref() else {
                return;
            };
            Self::split_fragment(&geometry, root, va);
            Self::split_fragment(&geometry, root, va + size);
            if let Some(heap) = self.committed_heap(Some(root)) {
                commit(&heap);
            }
        }
        let mut freed = Vec::new();
        let mut cleared = false;
        let mut next = Some(first);
        while let Some(page) = next {
            let mut root_guard = self.root.lock();
            let mut tables = self.tables.lock();
            let heap = self.committed_heap(root_guard.as_ref());
            let Some(root) = root_guard.as_mut() else {
                break;
            };
            next = match Self::next_leaf(&geometry, root, &levels, page, last) {
                Some(from) => {
                    let to = last.min(from | ((1 << geometry.block_size) - 1));
                    cleared |= Self::clear_leaf(
                        &geometry,
                        root,
                        &levels,
                        from,
                        to,
                        &mut tables,
                        &mut freed,
                    );
                    (to < last).then_some(to + 1)
                }
                None => None,
            };
            if root.live == 0 {
                *tables -= 1;
                freed.extend(root_guard.take());
                next = None;
            }
            if let Some(heap) = heap {
                commit(&heap);
            }
        }
        if cleared {
            self.tlb_seq
                .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        }
        // The tables a running job may still walk outlive it.
        self.release(freed);
    }

    /// The first page from `page` to `last` whose leaf table exists. A
    /// directory with nothing further below it is stepped over as a whole,
    /// as `amdgpu_vm_pt_next_dfs` visits existing tables only.
    fn next_leaf(
        geometry: &Geometry,
        root: &Node,
        levels: &[Level],
        mut page: u64,
        last: u64,
    ) -> Option<u64> {
        'walk: while page <= last {
            let mut node = root;
            // log2 of the pages `node` covers; the root covers all of them.
            let mut span = None;
            for &level in levels.iter().take_while(|&&level| level != Level::Ptb) {
                let shift = geometry.level_shift(level);
                let index = geometry.index_at(page * GPU_PAGE_SIZE, level);
                match node.children.range(index..).next() {
                    Some((&found, child)) => {
                        if found > index {
                            page = ((page >> shift) - index + found) << shift;
                        }
                        node = child;
                        span = Some(shift);
                    }
                    None => {
                        let span = span?;
                        page = ((page >> span) + 1) << span;
                        continue 'walk;
                    }
                }
            }
            return (page <= last).then_some(page);
        }
        None
    }

    /// Clear pages `first..=last` of the one leaf table that holds them, then
    /// unwind towards the root: only once a child is done does its parent
    /// know whether it became empty. Returns whether an entry was live.
    fn clear_leaf(
        geometry: &Geometry,
        root: &mut Node,
        levels: &[Level],
        first: u64,
        last: u64,
        tables: &mut u64,
        freed: &mut Vec<Node>,
    ) -> bool {
        let va = first * GPU_PAGE_SIZE;
        let Some((_, directories)) = levels.split_last() else {
            return false;
        };
        let mut leaf = &mut *root;
        for &level in directories {
            let Some(child) = leaf.children.get_mut(&geometry.index_at(va, level)) else {
                return false;
            };
            leaf = child;
        }
        // A PRT entry is live without VALID (`materialise` counted it).
        let prt = match geometry.format {
            PteFormat::Nv10 => PTE_PRT,
            PteFormat::Gfx12 => PTE_PRT_GFX12,
        };
        let start = geometry.index_at(va, Level::Ptb);
        let end = geometry.index_at(last * GPU_PAGE_SIZE, Level::Ptb);
        let mut cleared = 0;
        for index in start..=end {
            // SAFETY: `index_at` masks both ends to the table's entry count.
            let current = unsafe { leaf.table.read(index) };
            if current & (PTE_VALID | prt) == 0 {
                continue;
            }
            // SAFETY: as above.
            unsafe { leaf.table.write(index, PTE_EXECUTABLE) };
            cleared += 1;
        }
        leaf.live = leaf.live.saturating_sub(cleared);
        for depth in (0..directories.len()).rev() {
            let mut node = &mut *root;
            for &level in &directories[..depth] {
                let Some(child) = node.children.get_mut(&geometry.index_at(va, level)) else {
                    return cleared != 0;
                };
                node = child;
            }
            node.live = node.live.saturating_sub(cleared);
            let index = geometry.index_at(va, directories[depth]);
            if node
                .children
                .get(&index)
                .is_some_and(|child| child.live == 0)
            {
                // SAFETY: `index` is masked to the table's entry count.
                unsafe { node.table.write(index, geometry.format.pde_pte()) };
                freed.extend(node.children.remove(&index));
                *tables -= 1;
            }
        }
        cleared != 0
    }

    /// What this space holds at `va` (hole-stripped) for a fault report:
    /// the entries are read from the tables themselves, root first, as a
    /// hub walking from `root_pde` reads them.
    pub fn describe_va(&self, va: u64) -> FaultVa {
        let geometry = self.geometry;
        let levels: Vec<Level> = geometry.levels().collect();
        let mut walk = Vec::new();
        {
            let g = self.root.lock();
            let mut node = g.as_ref();
            for &level in &levels {
                let Some(table) = node else {
                    break;
                };
                let index = geometry.index_at(va, level);
                // SAFETY: `index_at` masks to the table's entry count.
                walk.push(unsafe { table.table.read(index) });
                node = table.children.get(&index);
            }
        }
        FaultVa {
            root: self.root_pde(),
            mapping: self.lookup(va),
            system: self.mapped_object(va).map(|object| object.system()),
            walk,
            levels: levels.len(),
        }
    }

    /// Read a leaf entry for `va`, for tests and for a future fault handler.
    pub fn leaf_entry(&self, va: u64) -> Option<u64> {
        let geometry = self.geometry;
        let g = self.root.lock();
        let mut node = g.as_ref()?;
        let levels: Vec<Level> = geometry.levels().collect();
        for window in levels.windows(2) {
            let index = geometry.index_at(va, window[0]);
            node = node.children.get(&index)?;
        }
        // SAFETY: `index_at` masks to the table's entry count.
        Some(unsafe { node.table.read(geometry.index_at(va, Level::Ptb)) })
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
    /// One entry per level down to the leaf; shorter when a table on the
    /// path is absent.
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
    let spaces: Vec<_> = VMS.lock().iter().filter_map(|vm| vm.upgrade()).collect();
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
    let root = vm.root_phys().ok_or(ActivateError::NoPageTables)?;
    let geometry = vm.geometry();
    let vmid = pool.bind(pasid, root).map_err(ActivateError::Vmid)?;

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
#[path = "amdgpu_vm_retirement_tests.rs"]
mod retirement_tests;
