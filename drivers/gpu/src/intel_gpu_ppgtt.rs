// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Modified 2026-12-26: separate Intel CPU backing from requester DMA addresses.

//! PPGTT walker — per-process / per-context page tables for
//! Gen12 (issue #1012).
//!
//! Reference: **Tiger Lake PRM Vol. 5 §"Memory Views"** — the
//! PPGTT is a 4-level radix walk over 48-bit GPU virtual
//! addresses, sharing the 64-bit GFX PTE layout defined in
//! [`crate::intel_gpu_gtt`]:
//!
//! ```text
//!   VA bits 47:39  PML4 index    (512 entries)
//!   VA bits 38:30  PDPT index    (512 entries)
//!   VA bits 29:21  PD index      (512 entries)
//!   VA bits 20:12  PT index      (512 entries)
//!   VA bits 11:0   page offset
//! ```
//!
//! Every table is one 4 KiB page of 512 8-byte entries. An
//! intermediate entry is `PRESENT | RW | PAT[1:0] | phys` of the next-level
//! table ([`crate::intel_gpu_gtt::encode_table_entry`]); a leaf
//! entry is an engine PTE
//! ([`crate::intel_gpu_gtt::encode_engine_pte`]). The execlists
//! context of a process programs the PML4 root through its PDP
//! register pairs — that half lives in
//! [`crate::intel_gpu_rcs::RcsEngine::attach_ppgtt`].
//!
//! ## Ownership
//!
//! A [`Ppgtt`] owns every table page it allocates: intermediate
//! tables are created on first use, freed again when an unmap
//! leaves them empty, and [`Ppgtt::teardown`] returns the whole
//! tree. Leaf pages are the *caller's* frames — the walker maps
//! and unmaps them but never frees them. Table pages come from
//! a [`PtMemory`] seam: production allocates host frames (the
//! walker runs on physical addresses, exactly as the hardware
//! walk does), fixtures allocate from a modelled physical
//! memory so the full conversation runs without silicon.
//!
//! ## Tamper discipline
//!
//! The walker validates every entry it follows: a present entry
//! whose bits fall outside the level's documented encoding
//! (reserved bits set, or a zero physical address) is a
//! [`WalkOutcome::Corrupt`] at that level, never silently
//! followed. A driver that programs these tables itself should
//! only ever produce well-formed entries, so a corrupt entry
//! means the table was written by someone else — firmware, a
//! peer engine, a bug — and the honest answer is to say so.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::intel_gpu_gtt::{
    encode_table_entry_with_pat, pte_phys, pte_present, GttError, PatSlot, PteFormat,
    GTT_PAGE_SIZE, PTE_PAT0, PTE_PAT1, PTE_PAT2, PTE_PAT3, PTE_PAT4, PTE_PHYS_MASK, PTE_PRESENT,
    PTE_RW,
};

/// Virtual-address width of the Gen12 PPGTT (PRM Vol. 5).
pub const PPGTT_VA_BITS: u32 = 48;
/// Total PPGTT virtual space: 256 TiB.
pub const PPGTT_VA_SIZE: u64 = 1 << PPGTT_VA_BITS;
/// Entries per table page, every level.
pub const ENTRIES_PER_TABLE: usize = 512;
/// Number of walk levels: PML4, PDPT, PD, PT.
pub const LEVELS: usize = 4;
/// Index shift of each level, root first.
pub const LEVEL_SHIFTS: [u32; LEVELS] = [39, 30, 21, 12];
/// Level numbers used in [`WalkOutcome`]: 0 = PML4, 1 = PDPT,
/// 2 = PD, 3 = PT (the leaf level).
pub const LEVEL_PML4: u8 = 0;
/// PDPT level number (see [`LEVEL_PML4`]).
pub const LEVEL_PDPT: u8 = 1;
/// PD level number (see [`LEVEL_PML4`]).
pub const LEVEL_PD: u8 = 2;
/// PT (leaf) level number (see [`LEVEL_PML4`]).
pub const LEVEL_PT: u8 = 3;

/// Non-leaf entries have PRESENT, RW, two PAT bits and a physical address.
const TABLE_ENTRY_ALLOWED: u64 = PTE_PRESENT | PTE_RW | PTE_PHYS_MASK | PTE_PAT0 | PTE_PAT1;
const PTE_NULL: u64 = 1 << 9; // MIT xe_gtt_defs.h: reads zero, writes discarded.
/// XE_PDE_PS_2M and XE_PDPE_PS_1G: an entry above the leaf tables is a page
/// itself. Only NULL pages are installed that way here.
const PTE_HUGE: u64 = 1 << 7;
/// XE_PPGTT_PDE_PDPE_PAT2: where a huge entry has the PAT bit whose place
/// [`PTE_HUGE`] takes.
const PTE_HUGE_PAT2: u64 = 1 << 12;
/// How many levels above the leaf tables an entry can be a page: 1 GiB
/// (`MAX_HUGEPTE_LEVEL`).
const MAX_HUGE: u8 = 2;
/// Bits of a well-formed huge NULL entry. It has no address.
const HUGE_NULL_ALLOWED: u64 = PTE_PRESENT
    | PTE_RW
    | PTE_PAT0
    | PTE_PAT1
    | PTE_PAT3
    | PTE_PAT4
    | PTE_NULL
    | PTE_HUGE
    | PTE_HUGE_PAT2;
pub(crate) const PTE_DM: u64 = 1 << 11; // XE_PPGTT_PTE_DM: device (local) memory.
pub(crate) const PTE_PS64: u64 = 1 << 8; // Xe-HPG contiguous 64 KiB TLB hint.
/// Bits a well-formed *leaf* entry may carry: every flag the
/// GFX PTE definition assigns, plus the physical address.
const LEAF_ENTRY_ALLOWED: u64 =
    PTE_PRESENT | PTE_RW | PTE_PHYS_MASK | PTE_PAT0 | PTE_PAT1 | PTE_PAT2;

/// The page [`Ppgtt::rebind`] installs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Rebind {
    /// A system page.
    System(u64),
    /// A local-memory (VRAM) device address (XE_PPGTT_PTE_DM).
    Device(u64),
}

/// The NULL entry of a leaf table, as the entry of a table above it that is one
/// page of 2 MiB or 1 GiB.
fn widen_null(leaf: u64) -> u64 {
    let pat2 = if leaf & PTE_PAT2 != 0 {
        PTE_HUGE_PAT2
    } else {
        0
    };
    (leaf & !PTE_PAT2) | PTE_HUGE | pat2
}

/// The reverse of [`widen_null`].
fn narrow_null(huge: u64) -> u64 {
    let pat2 = if huge & PTE_HUGE_PAT2 != 0 {
        PTE_PAT2
    } else {
        0
    };
    (huge & !(PTE_HUGE | PTE_HUGE_PAT2)) | pat2
}

/// Failure modes of the PPGTT walker.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PpgttError {
    /// Virtual address at or beyond the 48-bit PPGTT space.
    VaOutOfRange,
    /// Virtual or physical address not 4 KiB aligned.
    Unaligned,
    /// Physical address outside the documented 46-bit space.
    PhysOutOfRange,
    /// The leaf slot already maps a page.
    AlreadyMapped,
    /// [`Ppgtt::unmap`] named a VA with no leaf mapping.
    NotMapped,
    /// Table-page allocation failed.
    OutOfMemory,
    /// PAT index is unavailable for this page-table format.
    InvalidPatIndex,
    /// Only source-selected root levels 3 and 4 are supported.
    InvalidRootLevel,
    /// An intermediate entry on the map path is present but not
    /// well-formed (see [`WalkOutcome::Corrupt`]); the walker
    /// will not overwrite foreign state silently. `level` is
    /// the level whose entry failed validation.
    CorruptEntry {
        /// Level whose entry failed validation.
        level: u8,
    },
}

impl From<GttError> for PpgttError {
    fn from(e: GttError) -> Self {
        match e {
            GttError::UnalignedPhys => PpgttError::Unaligned,
            GttError::PhysOutOfRange => PpgttError::PhysOutOfRange,
            GttError::OutOfMemory => PpgttError::OutOfMemory,
            GttError::OutOfBounds => PpgttError::VaOutOfRange,
            GttError::InvalidPatIndex => PpgttError::InvalidPatIndex,
        }
    }
}

/// Result of walking one virtual address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WalkOutcome {
    /// Hardware NULL mapping: reads return zero and writes are discarded.
    Null,
    /// Fully walked: the physical address, page base plus the
    /// VA's in-page offset.
    Mapped(u64),
    /// The walk stopped at `level`: that level's entry is not
    /// present, so nothing below it is mapped.
    NotMapped {
        /// Level whose entry was absent (0 = PML4 .. 3 = PT).
        level: u8,
    },
    /// The walk stopped at `level`: the entry is present but is
    /// not a well-formed encoding for that level (reserved bits
    /// set, or a zero physical address). The walker refuses to
    /// follow it.
    Corrupt {
        /// Level whose entry failed validation.
        level: u8,
    },
}

/// Decompose a 48-bit VA into its four table indices, root
/// first. The caller validates the range; this is pure bit math.
pub fn va_indices(va: u64) -> [usize; LEVELS] {
    let mut idx = [0usize; LEVELS];
    for (i, shift) in LEVEL_SHIFTS.iter().enumerate() {
        idx[i] = ((va >> shift) & 0x1FF) as usize;
    }
    idx
}

/// Physical memory the walker runs over. Table pages are
/// allocated and freed through this seam and entries are read
/// and written by physical address — the same view the hardware
/// walker has. The accounting counter exists so fixtures (and
/// teardown) can assert exact balance.
pub trait PtMemory {
    /// Allocate one zeroed 4 KiB page for a page table; returns
    /// its physical address.
    fn alloc_table(&mut self) -> Result<u64, PpgttError>;
    /// Release a table page previously returned by
    /// [`Self::alloc_table`].
    fn free_table(&mut self, phys: u64);
    /// Read entry `index` of the table page at `table_phys`.
    fn read_entry(&self, table_phys: u64, index: usize) -> u64;
    /// Write entry `index` of the table page at `table_phys`.
    fn write_entry(&mut self, table_phys: u64, index: usize, val: u64);
    /// Table pages currently allocated through this seam.
    fn live_tables(&self) -> u32;
}

/// Production table pages keep CPU backing separate from their GPU address.
/// Private graphs begin in staging memory; admission binds them exactly once
/// to a requester before rewriting/publishing the PDP/PDE/PTE graph. Later
/// fault-path tables allocate directly from that retained requester.
#[derive(Debug)]
pub struct FramePtMemory {
    frames: BTreeMap<u64, Arc<narf_io::DmaBuffer>>,
    mapped: Vec<Arc<narf_io::sg::PageList>>,
    dma: Option<narf_io::DmaDevice>,
}

impl FramePtMemory {
    pub fn new() -> Self {
        Self {
            frames: BTreeMap::new(),
            mapped: Vec::new(),
            dma: None,
        }
    }

    pub(crate) fn publish_for_device(&self) -> bool {
        // SAFETY: all table buffers and their CPU aliases remain retained;
        // private construction/fault publication excludes concurrent CPU edits.
        unsafe {
            crate::intel_gpu_gtt::publish_system_cpu(
                self.frames.values().map(|buffer| buffer.cpu_ptr::<u8>()),
            )
        }
    }

    /// CPU-owned frames for crash capture, independent of table entry bits.
    pub(crate) fn diagnostic_tables(&self) -> impl ExactSizeIterator<Item = u64> + '_ {
        self.frames.values().map(|buffer| buffer.phys_addr().raw())
    }

    pub(crate) fn read_cpu_entry(&self, physical: u64, index: usize) -> u64 {
        let buffer = self
            .frames
            .values()
            .find(|buffer| buffer.phys_addr().raw() == physical)
            .expect("diagnostic page is owned");
        assert!(index < ENTRIES_PER_TABLE);
        // SAFETY: retained CPU view, one aligned dword-pair inside this page.
        unsafe { core::ptr::read_volatile(buffer.cpu_ptr_at::<u64>((index * 8) as u64)) }
    }

    pub(crate) fn cpu_table_address(&self, address: u64) -> u64 {
        self.frames
            .get(&address)
            .expect("owned table")
            .phys_addr()
            .raw()
    }

    pub(crate) fn requester(&self) -> Option<&narf_io::DmaDevice> {
        self.dma.as_ref()
    }

    pub(crate) fn addresses_fit(&self, bits: u32) -> bool {
        self.frames.keys().all(|address| address >> bits == 0)
    }

    /// Bind a private graph only once. A mapped graph must never be retargeted
    /// while a GPU could retain its root or translations.
    pub(crate) fn bind_requester(
        &mut self,
        tables: &mut Ppgtt,
        dma: &narf_io::DmaDevice,
        leaves: &BTreeMap<u64, u64>,
    ) -> Result<(), PpgttError> {
        if self.dma.is_some() {
            return Err(PpgttError::AlreadyMapped);
        }
        let mut relocations = BTreeMap::new();
        let mut buffers = BTreeMap::new();
        let mut mapped = Vec::new();
        for (&old, buffer) in &self.frames {
            let view = dma
                .map_buffer(buffer.clone())
                .map_err(|_| PpgttError::OutOfMemory)?;
            let address = view.dma_addr(0).ok_or(PpgttError::OutOfMemory)?;
            encode_table_entry_with_pat(address, tables.table_pat)?;
            relocations.insert(old, address);
            buffers.insert(address, buffer.clone());
            mapped.push(view);
        }
        // Full validation precedes the first rewrite; failure leaves the
        // original graph intact and safe to tear down using its old keys.
        tables.relocate(self, &relocations, leaves)?;
        self.frames = buffers;
        self.mapped = mapped;
        self.dma = Some(dma.clone());
        Ok(())
    }

    unsafe fn entry_ptr(&self, address: u64, index: usize) -> *mut u64 {
        assert!(index < ENTRIES_PER_TABLE);
        self.frames
            .get(&address)
            .expect("table page owned by allocator")
            .cpu_mut_ptr_at::<u64>((index * 8) as u64)
    }
}

impl Default for FramePtMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl PtMemory for FramePtMemory {
    fn alloc_table(&mut self) -> Result<u64, PpgttError> {
        // A program chooses how many tables there are, and the small pieces of
        // memory that keep track of them cannot be refused.
        if self.frames.len() % 16 == 15 {
            crate::intel_gpu_gem::pages::check_reserve().map_err(|_| PpgttError::OutOfMemory)?;
        }
        let buffer = Arc::new(
            match &self.dma {
                Some(dma) => dma.alloc_coherent(4096, narf_lib::id::DomainId::DRIVER_2),
                None => narf_io::alloc_staging(4096, narf_lib::id::DomainId::DRIVER_2),
            }
            .map_err(|_| PpgttError::OutOfMemory)?,
        );
        let address = if self.dma.is_some() {
            buffer.dma_addr().raw()
        } else {
            buffer.phys_addr().raw()
        };
        self.frames.insert(address, buffer);
        Ok(address)
    }
    fn free_table(&mut self, address: u64) {
        self.frames.remove(&address);
    }
    fn read_entry(&self, address: u64, index: usize) -> u64 {
        // SAFETY: only owned table keys and in-page slots reach this seam.
        unsafe { core::ptr::read_volatile(self.entry_ptr(address, index)) }
    }
    fn write_entry(&mut self, address: u64, index: usize, value: u64) {
        // SAFETY: same owned-page contract as read_entry.
        unsafe { core::ptr::write_volatile(self.entry_ptr(address, index), value) }
    }
    fn live_tables(&self) -> u32 {
        self.frames.len() as u32
    }
}

/// One per-process / per-context PPGTT: a PML4 root plus the
/// intermediate tables created under it. Owns its tables (see
/// module docs); leaf frames belong to the caller.
#[derive(Debug)]
pub struct Ppgtt {
    format: PteFormat,
    table_pat: u8,
    root: u64,
    tables: u32,
    mapped: u64,
    scratch: [u64; 4],
    leaf_level: u8,
    null_pat: u8,
    nulls: BTreeSet<u64>,
}

/// `va` names a page of the PPGTT's space.
fn check_page_va(va: u64) -> Result<(), PpgttError> {
    check_pages_va(va, 1)
}

/// `count` pages from `va` on lie in the PPGTT's space.
fn check_pages_va(va: u64, count: u64) -> Result<(), PpgttError> {
    if va % GTT_PAGE_SIZE != 0 {
        return Err(PpgttError::Unaligned);
    }
    if va >= PPGTT_VA_SIZE || count > (PPGTT_VA_SIZE - va) / GTT_PAGE_SIZE {
        return Err(PpgttError::VaOutOfRange);
    }
    Ok(())
}

impl Ppgtt {
    /// Replace CPU-backing addresses by requester addresses in a private
    /// graph, preserving device-local and NULL leaves and every PAT/permission
    /// bit. Linux gen8_ppgtt.c encodes dma_addr_t in both PDEs and PTEs.
    fn relocate<M: PtMemory>(
        &mut self,
        memory: &mut M,
        tables: &BTreeMap<u64, u64>,
        leaves: &BTreeMap<u64, u64>,
    ) -> Result<(), PpgttError> {
        let root = *tables.get(&self.root).ok_or(PpgttError::NotMapped)?;
        let mut scratch = self.scratch;
        for address in &mut scratch {
            if *address != 0 {
                *address = *tables.get(address).ok_or(PpgttError::NotMapped)?;
            }
        }
        // The new entries of each table, a list per table: nothing is written
        // before all are valid, and a VM has as many entries as a program likes.
        let mut images: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut pending = alloc::vec![(self.root, 0u8)];
        while let Some((table, level)) = pending.pop() {
            if images.contains_key(&table) {
                continue;
            }
            let mut image = Vec::new();
            image
                .try_reserve_exact(ENTRIES_PER_TABLE)
                .map_err(|_| PpgttError::OutOfMemory)?;
            for index in 0..ENTRIES_PER_TABLE {
                let entry = memory.read_entry(table, index);
                let leaf = level == self.leaf_level;
                // A NULL page has no address, and local memory keeps its own.
                if !pte_present(entry) || entry & PTE_NULL != 0 || (leaf && entry & PTE_DM != 0) {
                    image.push(entry);
                    continue;
                }
                let old = pte_phys(entry);
                let address = if leaf {
                    *leaves.get(&old).ok_or(PpgttError::NotMapped)?
                } else {
                    let next = *tables.get(&old).ok_or(PpgttError::NotMapped)?;
                    pending.push((old, level + 1));
                    next
                };
                if address & !PTE_PHYS_MASK != 0 {
                    return Err(PpgttError::PhysOutOfRange);
                }
                image.push((entry & !PTE_PHYS_MASK) | address);
            }
            images.insert(table, image);
        }
        for (table, image) in images {
            for (index, entry) in image.into_iter().enumerate() {
                if memory.read_entry(table, index) != entry {
                    memory.write_entry(table, index, entry);
                }
            }
        }
        self.root = root;
        self.scratch = scratch;
        Ok(())
    }

    /// Create an empty PPGTT: allocate and zero the PML4 root.
    pub fn new<M: PtMemory>(mem: &mut M) -> Result<Self, PpgttError> {
        Self::with_format(mem, PteFormat::Gen12)
    }

    /// A walker for Xe-LP or Xe-LPG PPGTT leaf encodings.
    pub fn with_format<M: PtMemory>(mem: &mut M, format: PteFormat) -> Result<Self, PpgttError> {
        Self::with_table_pat(mem, format, 0)
    }

    /// Select the independently programmed cache policy for every non-leaf
    /// page and the context root descriptor. Leaves retain their own PAT.
    pub fn with_table_pat<M: PtMemory>(
        mem: &mut M,
        format: PteFormat,
        table_pat: u8,
    ) -> Result<Self, PpgttError> {
        Self::with_root_level(mem, format, table_pat, 3)
    }

    /// Root level uses the xe numbering: 3 = four levels, 4 = five levels.
    /// BMG/LNL/PTL/WCL/NVL-S xe_pci descriptors select level 4 even with their
    /// 48-bit VA limits. Existing constructors retain their four-level contract.
    pub fn with_root_level<M: PtMemory>(
        mem: &mut M,
        format: PteFormat,
        table_pat: u8,
        root_level: u8,
    ) -> Result<Self, PpgttError> {
        if !(3..=4).contains(&root_level) || (root_level == 4 && format != PteFormat::Xe2) {
            return Err(PpgttError::InvalidRootLevel);
        }
        if table_pat > 3 {
            return Err(PpgttError::InvalidPatIndex);
        }
        let root = mem.alloc_table()?;
        if let Err(error) = encode_table_entry_with_pat(root, table_pat) {
            mem.free_table(root);
            return Err(error.into());
        }
        Ok(Self {
            format,
            table_pat,
            root,
            tables: 1,
            mapped: 0,
            scratch: [0; 4],
            leaf_level: root_level,
            null_pat: 0,
            nulls: BTreeSet::new(),
        })
    }

    /// A bounded shared scratch tree covers the entire 48-bit VA space.
    /// Mapping a real page copies only its path, never modifies shared tables.
    pub fn with_scratch<M: PtMemory>(
        mem: &mut M,
        format: PteFormat,
        table_pat: u8,
        leaf_pat: u8,
    ) -> Result<Self, PpgttError> {
        Self::with_scratch_root_level(mem, format, table_pat, leaf_pat, 3)
    }

    pub fn with_scratch_root_level<M: PtMemory>(
        mem: &mut M,
        format: PteFormat,
        table_pat: u8,
        leaf_pat: u8,
        root_level: u8,
    ) -> Result<Self, PpgttError> {
        format.encode_ppgtt(0, leaf_pat, true)?;
        let mut result = Self::with_root_level(mem, format, table_pat, root_level)?;
        result.null_pat = leaf_pat;
        for level in (1..=root_level).rev() {
            let table = match mem.alloc_table() {
                Ok(table) => table,
                Err(error) => {
                    result.teardown(mem);
                    return Err(error);
                }
            };
            if let Err(error) = encode_table_entry_with_pat(table, table_pat) {
                mem.free_table(table);
                result.teardown(mem);
                return Err(error.into());
            }
            let empty = if level == result.leaf_level {
                format
                    .encode_ppgtt(0, leaf_pat, true)
                    .expect("validated PAT")
                    | PTE_NULL
            } else {
                result.empty(level)
            };
            for index in 0..512 {
                mem.write_entry(table, index, empty);
            }
            result.scratch[level as usize - 1] = table;
            result.tables += 1;
        }
        for index in 0..512 {
            mem.write_entry(result.root, index, result.empty(0));
        }
        Ok(result)
    }

    fn empty(&self, level: u8) -> u64 {
        if level == self.leaf_level {
            if self.scratch[self.leaf_level as usize - 1] == 0 {
                return 0;
            }
            self.format
                .encode_ppgtt(0, self.null_pat, true)
                .expect("validated PAT")
                | PTE_NULL
        } else if self.scratch[level as usize] != 0 {
            encode_table_entry_with_pat(self.scratch[level as usize], self.table_pat)
                .expect("validated table")
        } else {
            0
        }
    }

    /// Physical address of the PML4 root — the value an
    /// execlists context programs into its PDP0 pair
    /// ([`crate::intel_gpu_rcs::RcsEngine::attach_ppgtt`]).
    pub fn root_phys(&self) -> u64 {
        self.root
    }

    /// Hardware root level, independent of the 48-bit userspace VA ceiling.
    pub fn root_level(&self) -> u8 {
        self.leaf_level
    }

    fn indices(&self, va: u64) -> [usize; 5] {
        let mut result = [0; 5];
        for (level, index) in result
            .iter_mut()
            .enumerate()
            .take(self.leaf_level as usize + 1)
        {
            *index = ((va >> (12 + 9 * (self.leaf_level as usize - level))) & 511) as usize;
        }
        result
    }

    /// Encoded PDP0/PTBP, including PRESENT, RW and the non-leaf PAT bits.
    pub fn root_descriptor(&self) -> u64 {
        // Creation/map validate the allocator's physical field.
        self.root | PTE_PRESENT | PTE_RW | ((self.table_pat as u64) << 3)
    }

    /// Table pages this PPGTT owns, root included.
    pub fn table_pages(&self) -> u32 {
        self.tables
    }

    /// Leaf pages currently mapped.
    pub fn mapped_pages(&self) -> u64 {
        self.mapped
    }

    /// Validate one entry read during a walk at `level` (leaf
    /// validation only at the PT level). Returns the next
    /// physical address to follow, or the outcome that stops
    /// the walk.
    fn follow(&self, entry: u64, level: u8) -> Result<u64, WalkOutcome> {
        if !pte_present(entry) {
            return Err(WalkOutcome::NotMapped { level });
        }
        let allowed = if level == self.leaf_level {
            LEAF_ENTRY_ALLOWED
                | PTE_NULL
                | PTE_DM
                | PTE_PS64
                | if self.format == PteFormat::Xe2 {
                    PTE_PAT3 | PTE_PAT4
                } else if self.format == PteFormat::XeLpg {
                    PTE_PAT3
                } else {
                    0
                }
        } else {
            TABLE_ENTRY_ALLOWED
        };
        let phys = pte_phys(entry);
        if level < self.leaf_level && entry & PTE_NULL != 0 {
            // Before the check below, which knows only entries that lead on.
            return Err(
                if level + MAX_HUGE >= self.leaf_level
                    && self.format != PteFormat::Gen8
                    && entry & PTE_HUGE != 0
                    && entry & !HUGE_NULL_ALLOWED == 0
                {
                    WalkOutcome::Null
                } else {
                    WalkOutcome::Corrupt { level }
                },
            );
        }
        if entry & !allowed != 0 {
            return Err(WalkOutcome::Corrupt { level });
        }
        if level == self.leaf_level && entry & PTE_NULL != 0 {
            return Err(if phys == 0 && entry & (PTE_DM | PTE_PS64) == 0 {
                WalkOutcome::Null
            } else {
                WalkOutcome::Corrupt { level }
            });
        }
        if entry & PTE_PS64 != 0 && (self.format != PteFormat::Gen12 || entry & PTE_DM == 0) {
            return Err(WalkOutcome::Corrupt { level });
        }
        if phys == 0 && entry & PTE_DM == 0 {
            return Err(WalkOutcome::Corrupt { level });
        }
        Ok(phys)
    }

    /// Map the 4 KiB page at physical `phys` into the PPGTT at
    /// virtual `va`, creating intermediate tables on first use.
    /// Both addresses must be page-aligned; `phys` must fit the
    /// 46-bit GFX space. Mapping over a live leaf is
    /// [`PpgttError::AlreadyMapped`] — unmap first.
    pub fn map<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        phys: u64,
        pat: PatSlot,
        writable: bool,
    ) -> Result<(), PpgttError> {
        self.map_with_pat(mem, va, phys, pat as u8, writable)
    }

    /// Full generation-specific PAT index (three bits on Gen12, four on
    /// Xe-LPG). The index names a PAT entry programmed by the GT owner.
    pub fn map_with_pat<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        phys: u64,
        pat_index: u8,
        writable: bool,
    ) -> Result<(), PpgttError> {
        if va >= PPGTT_VA_SIZE {
            return Err(PpgttError::VaOutOfRange);
        }
        if va % GTT_PAGE_SIZE != 0 {
            return Err(PpgttError::Unaligned);
        }
        // Encode first: a bad physical address fails before any
        // table is created, leaving the tree untouched.
        let leaf = self.format.encode_ppgtt(phys, pat_index, writable)?;
        self.map_encoded(mem, va, leaf)
    }

    /// As [`Self::map_with_pat`] for a local-memory (VRAM) device address:
    /// sets XE_PPGTT_PTE_DM (bit 11), outside the PAT and address fields.
    pub fn map_device_with_pat<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        device_address: u64,
        pat_index: u8,
        writable: bool,
    ) -> Result<(), PpgttError> {
        if va >= PPGTT_VA_SIZE {
            return Err(PpgttError::VaOutOfRange);
        }
        if va % GTT_PAGE_SIZE != 0 {
            return Err(PpgttError::Unaligned);
        }
        let leaf = self
            .format
            .encode_ppgtt(device_address, pat_index, writable)?
            | PTE_DM;
        self.map_encoded(mem, va, leaf)
    }

    /// Xe-HPG VRAM requires aligned, contiguous 64 KiB regions. Linux
    /// xe_pt.c::xe_pt_stage_bind_entry uses sixteen ordinary 4 KiB PTEs,
    /// each with PS64, when a compact whole-2MiB table is not selected.
    /// This builder owns unpublished tables; no live GPU observes rollback.
    pub fn map_device_64k_with_pat<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        device_address: u64,
        pat_index: u8,
        writable: bool,
    ) -> Result<(), PpgttError> {
        if self.format != PteFormat::Gen12 || va & 65535 != 0 || device_address & 65535 != 0 {
            return Err(PpgttError::Unaligned);
        }
        if va.checked_add(65536).is_none_or(|end| end > PPGTT_VA_SIZE) {
            return Err(PpgttError::VaOutOfRange);
        }
        // Validate the entire physical extent before allocating any table.
        self.format.encode_ppgtt(
            device_address
                .checked_add(61440)
                .ok_or(PpgttError::PhysOutOfRange)?,
            pat_index,
            writable,
        )?;
        for lane in 0..16 {
            let offset = lane * GTT_PAGE_SIZE;
            let leaf = self
                .format
                .encode_ppgtt(device_address + offset, pat_index, writable)?
                | PTE_DM
                | PTE_PS64;
            if let Err(error) = self.map_encoded(mem, va + offset, leaf) {
                for old in (0..lane).rev() {
                    let _ = self.unmap(mem, va + old * GTT_PAGE_SIZE);
                }
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn map_null<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        pat_index: u8,
    ) -> Result<(), PpgttError> {
        let leaf = self.format.encode_ppgtt(0, pat_index, true)? | PTE_NULL;
        self.map_encoded(mem, va, leaf)?;
        self.note_null(va);
        Ok(())
    }

    /// Bind `page` at `va` in tables a running GPU job may be walking (the
    /// `xe_pt` rebind of a faulted range): an absent or scratch leaf is mapped
    /// as by [`Self::map_with_pat`] or [`Self::map_device_with_pat`]; a live leaf
    /// is overwritten in place, and a huge NULL page around it is split first.
    /// Nothing is unmapped, pruned or freed, so every table the hardware may hold
    /// in its walk caches stays valid until the caller invalidates the TLB.
    /// Returns whether the leaf changed.
    pub(crate) fn rebind<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        page: Rebind,
        pat_index: u8,
        writable: bool,
    ) -> Result<bool, PpgttError> {
        let leaf = match page {
            Rebind::System(phys) => self.format.encode_ppgtt(phys, pat_index, writable)?,
            Rebind::Device(address) => {
                self.format.encode_ppgtt(address, pat_index, writable)? | PTE_DM
            }
        };
        check_page_va(va)?;
        let table = self.descend(mem, va, self.leaf_level, true)?;
        let index = self.indices(va)[self.leaf_level as usize];
        let old = mem.read_entry(table, index);
        if old == leaf {
            return Ok(false);
        }
        if !self.is_mapped(old, va) {
            self.mapped += 1;
        }
        mem.write_entry(table, index, leaf);
        self.nulls.remove(&va);
        Ok(true)
    }

    /// [`Self::rebind`] of `count` pages at `va` to NULL pages, of any size that
    /// fits. A table that is there already stays, and has its entries changed.
    pub(crate) fn rebind_null_pages<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        count: u64,
        pat_index: u8,
    ) -> Result<bool, PpgttError> {
        let leaf = self.format.encode_ppgtt(0, pat_index, true)? | PTE_NULL;
        check_pages_va(va, count)?;
        let mut changed = false;
        let mut done = 0;
        while done < count {
            let at = va + done * GTT_PAGE_SIZE;
            let mut above = self.null_level(at, count - done);
            loop {
                let level = self.leaf_level - above;
                let table = self.descend(mem, at, level, true)?;
                let index = self.indices(at)[level as usize];
                let old = mem.read_entry(table, index);
                let new = if above == 0 { leaf } else { widen_null(leaf) };
                if above != 0 && pte_present(old) && old & PTE_NULL == 0 {
                    // A table that the hardware may be walking.
                    above -= 1;
                    continue;
                }
                let mapped = if above == 0 {
                    self.is_mapped(old, at)
                } else {
                    pte_present(old)
                };
                if !mapped {
                    self.mapped += 1 << (9 * u32::from(above));
                }
                if !mapped || old != new {
                    mem.write_entry(table, index, new);
                    changed = true;
                }
                if above == 0 {
                    self.note_null(at);
                }
                break;
            }
            done += 1 << (9 * u32::from(above));
        }
        Ok(changed)
    }

    /// How far above the leaf tables one entry can be a NULL page at `va`, with
    /// `pages` to map from there (`xe_pt_hugepte_possible`). A tree with scratch
    /// pages has small ones alone, which [`Self::nulls`] tells from scratch.
    fn null_level(&self, va: u64, pages: u64) -> u8 {
        if self.format == PteFormat::Gen8 || self.scratch[0] != 0 {
            return 0;
        }
        (1..=MAX_HUGE)
            .rev()
            .find(|above| {
                let span = 1u64 << (9 * u32::from(*above));
                pages >= span && (va / GTT_PAGE_SIZE) % span == 0
            })
            .unwrap_or(0)
    }

    /// Remember an explicit NULL page, whose entry can be the same as that of a
    /// scratch page. Without scratch pages there is nothing to mix it up with.
    fn note_null(&mut self, va: u64) {
        if self.scratch[0] != 0 {
            self.nulls.insert(va);
        }
    }

    /// Whether `leaf`, the entry for `va`, maps something other than scratch.
    fn is_mapped(&self, leaf: u64, va: u64) -> bool {
        pte_present(leaf) && (leaf != self.empty(self.leaf_level) || self.nulls.contains(&va))
    }

    /// Descend to the table at level `to` on the way to `va`, creating tables on
    /// first use. A huge NULL page in the way is split into smaller ones if the
    /// caller says so, and is a mapping that is there already otherwise. The
    /// caller validates `va` first.
    fn descend<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        to: u8,
        split: bool,
    ) -> Result<u64, PpgttError> {
        let idx = self.indices(va);
        let mut table = self.root;
        for (level, &index) in idx.iter().enumerate().take(to as usize) {
            let entry = mem.read_entry(table, index);
            if pte_present(entry) && (self.scratch[level] == 0 || entry != self.empty(level as u8))
            {
                // An existing intermediate entry must be
                // well-formed to descend into; a corrupt one is
                // not ours to overwrite silently.
                match self.follow(entry, level as u8) {
                    Ok(next) => table = next,
                    Err(WalkOutcome::Null) if split => {
                        let fill = if level + 1 == self.leaf_level as usize {
                            narrow_null(entry)
                        } else {
                            entry
                        };
                        table = self.add_table(mem, table, index, fill)?;
                    }
                    Err(WalkOutcome::Null) => return Err(PpgttError::AlreadyMapped),
                    Err(WalkOutcome::Corrupt { level }) => {
                        return Err(PpgttError::CorruptEntry { level });
                    }
                    Err(_) => unreachable!("present entry cannot be NotMapped"),
                }
            } else {
                let fill = self.empty(level as u8 + 1);
                table = self.add_table(mem, table, index, fill)?;
            }
        }
        Ok(table)
    }

    /// A new table of 512 times `fill`, which entry `index` of `parent` then
    /// leads to. It is complete before the hardware can find it.
    fn add_table<M: PtMemory>(
        &mut self,
        mem: &mut M,
        parent: u64,
        index: usize,
        fill: u64,
    ) -> Result<u64, PpgttError> {
        let table = mem.alloc_table()?;
        let encoded = match encode_table_entry_with_pat(table, self.table_pat) {
            Ok(value) => value,
            Err(error) => {
                mem.free_table(table);
                return Err(error.into());
            }
        };
        if fill != 0 {
            for index in 0..ENTRIES_PER_TABLE {
                mem.write_entry(table, index, fill);
            }
        }
        mem.write_entry(parent, index, encoded);
        self.tables += 1;
        Ok(table)
    }

    fn map_leaf<M: PtMemory>(
        &mut self,
        mem: &mut M,
        table: u64,
        va: u64,
        leaf: u64,
    ) -> Result<(), PpgttError> {
        let index = self.indices(va)[self.leaf_level as usize];
        if self.is_mapped(mem.read_entry(table, index), va) {
            return Err(PpgttError::AlreadyMapped);
        }
        mem.write_entry(table, index, leaf);
        self.mapped += 1;
        Ok(())
    }

    fn map_encoded<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        leaf: u64,
    ) -> Result<(), PpgttError> {
        check_page_va(va)?;
        let table = self.descend(mem, va, self.leaf_level, false)?;
        self.map_leaf(mem, table, va, leaf)
    }

    /// Map consecutive pages starting at `va` in one pass, descending
    /// once per leaf table instead of once per page (the exec table
    /// build maps whole objects this way; Linux `xe_pt` stages binds
    /// per table page). `leaves` yields each page's encoded leaf.
    /// Unpublished-builder semantics: on error the pages before it stay
    /// mapped and the caller drops the whole space, as the per-page
    /// loops already did. Returns the number of pages mapped.
    fn map_leaves<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        leaves: impl Iterator<Item = Result<u64, PpgttError>>,
        null: bool,
    ) -> Result<u64, PpgttError> {
        if va % GTT_PAGE_SIZE != 0 {
            return Err(PpgttError::Unaligned);
        }
        let mut count = 0u64;
        let mut table = 0u64;
        let mut table_va = u64::MAX;
        for leaf in leaves {
            let page_va = va
                .checked_add(count * GTT_PAGE_SIZE)
                .filter(|end| *end < PPGTT_VA_SIZE)
                .ok_or(PpgttError::VaOutOfRange)?;
            let leaf = leaf?;
            // One leaf table covers 512 pages; re-descend only when
            // the run crosses into the next one.
            if page_va & !(512 * GTT_PAGE_SIZE - 1) != table_va {
                table = self.descend(mem, page_va, self.leaf_level, false)?;
                table_va = page_va & !(512 * GTT_PAGE_SIZE - 1);
            }
            self.map_leaf(mem, table, page_va, leaf)?;
            if null {
                self.note_null(page_va);
            }
            count += 1;
        }
        Ok(count)
    }

    /// [`Self::map_with_pat`] for a run of consecutive pages at `va`;
    /// see [`Self::map_leaves`] for the error semantics.
    pub fn map_pages_with_pat<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        pages: impl Iterator<Item = u64>,
        pat_index: u8,
        writable: bool,
    ) -> Result<u64, PpgttError> {
        let format = self.format;
        self.map_leaves(
            mem,
            va,
            pages.map(|phys| {
                format
                    .encode_ppgtt(phys, pat_index, writable)
                    .map_err(PpgttError::from)
            }),
            false,
        )
    }

    /// [`Self::map_null`] for `count` consecutive pages at `va`. One entry maps
    /// 2 MiB or 1 GiB of them where that much is left and aligned, as Xe maps a
    /// sparse range: a program can have terabytes of it.
    pub fn map_null_pages<M: PtMemory>(
        &mut self,
        mem: &mut M,
        va: u64,
        count: u64,
        pat_index: u8,
    ) -> Result<u64, PpgttError> {
        let leaf = self.format.encode_ppgtt(0, pat_index, true)? | PTE_NULL;
        check_pages_va(va, count)?;
        let mut done = 0;
        while done < count {
            let at = va + done * GTT_PAGE_SIZE;
            let above = self.null_level(at, count - done);
            if above == 0 {
                // To the end of the leaf table, where more may fit.
                let left = 512 - (at / GTT_PAGE_SIZE) % 512;
                let run = left.min(count - done);
                done += self.map_leaves(mem, at, (0..run).map(|_| Ok(leaf)), true)?;
                continue;
            }
            let level = self.leaf_level - above;
            let table = self.descend(mem, at, level, false)?;
            let index = self.indices(at)[level as usize];
            if pte_present(mem.read_entry(table, index)) {
                return Err(PpgttError::AlreadyMapped);
            }
            mem.write_entry(table, index, widen_null(leaf));
            let pages = 1 << (9 * u32::from(above));
            self.mapped += pages;
            done += pages;
        }
        Ok(count)
    }

    /// Remove the mapping at `va`, returning the physical page
    /// that was mapped. Intermediate tables the unmap leaves
    /// empty are freed back to `mem` (the root always stays).
    pub fn unmap<M: PtMemory>(&mut self, mem: &mut M, va: u64) -> Result<u64, PpgttError> {
        if va >= PPGTT_VA_SIZE {
            return Err(PpgttError::VaOutOfRange);
        }
        if va % GTT_PAGE_SIZE != 0 {
            return Err(PpgttError::Unaligned);
        }
        let idx = self.indices(va);
        // Descend, recording the path for the pruning pass.
        let mut tables = [0u64; 5];
        let mut table = self.root;
        for level in 0..self.leaf_level as usize {
            tables[level] = table;
            let entry = mem.read_entry(table, idx[level]);
            match self.follow(entry, level as u8) {
                Ok(next) => table = next,
                // The rest of a huge NULL page stays, in smaller ones.
                Err(WalkOutcome::Null) => {
                    table = self.descend(mem, va, level as u8 + 1, true)?;
                }
                Err(WalkOutcome::Corrupt { level }) => {
                    return Err(PpgttError::CorruptEntry { level });
                }
                Err(_) => return Err(PpgttError::NotMapped),
            }
        }
        tables[self.leaf_level as usize] = table;
        let leaf = mem.read_entry(table, idx[self.leaf_level as usize]);
        if !self.is_mapped(leaf, va) {
            return Err(PpgttError::NotMapped);
        }
        let phys = pte_phys(leaf);
        self.nulls.remove(&va);
        mem.write_entry(
            table,
            idx[self.leaf_level as usize],
            self.empty(self.leaf_level),
        );
        self.mapped -= 1;
        // Prune empty tables bottom-up: a freed table's parent
        // entry is cleared, which may empty the parent in turn.
        for level in (1..=self.leaf_level as usize).rev() {
            let t = tables[level];
            let mut empty = true;
            for i in 0..ENTRIES_PER_TABLE {
                if mem.read_entry(t, i) != self.empty(level as u8) {
                    empty = false;
                    break;
                }
            }
            if !empty {
                break;
            }
            mem.write_entry(
                tables[level - 1],
                idx[level - 1],
                self.empty(level as u8 - 1),
            );
            mem.free_table(t);
            self.tables -= 1;
        }
        Ok(phys)
    }

    /// Walk `va` without allocating: the translation the
    /// hardware walker would produce, with the stopping level
    /// named when there is none.
    pub fn translate<M: PtMemory>(&self, mem: &M, va: u64) -> Result<WalkOutcome, PpgttError> {
        if va >= PPGTT_VA_SIZE {
            return Err(PpgttError::VaOutOfRange);
        }
        let idx = self.indices(va);
        let mut table = self.root;
        for (level, &index) in idx.iter().enumerate().take(self.leaf_level as usize) {
            let entry = mem.read_entry(table, index);
            match self.follow(entry, level as u8) {
                Ok(next) => table = next,
                Err(outcome) => return Ok(outcome),
            }
        }
        let leaf = mem.read_entry(table, idx[self.leaf_level as usize]);
        let first = idx[self.leaf_level as usize] & !15;
        // A corrupted queried leaf may have lost its hint while another
        // entry still identifies this as a contiguous 64 KiB group.
        if leaf & PTE_PS64 != 0
            || (self.format == PteFormat::Gen12
                && (0..16).any(|i| mem.read_entry(table, first + i) & PTE_PS64 != 0))
        {
            let base = pte_phys(leaf) & !65535;
            let flags = leaf & !PTE_PHYS_MASK;
            if leaf & PTE_PS64 == 0
                || (0..16).any(|i| {
                    mem.read_entry(table, first + i) != ((base + i as u64 * GTT_PAGE_SIZE) | flags)
                })
            {
                return Ok(WalkOutcome::Corrupt {
                    level: self.leaf_level,
                });
            }
        }
        match self.follow(leaf, self.leaf_level) {
            Ok(page) => Ok(WalkOutcome::Mapped(page | (va & 0xFFF))),
            Err(outcome) => Ok(outcome),
        }
    }

    /// Free every table this PPGTT owns, root last. Mappings
    /// are abandoned, not unmapped one by one; leaf frames were
    /// never ours to free.
    pub fn teardown<M: PtMemory>(self, mem: &mut M) {
        Self::free_subtree(mem, self.root, LEVEL_PML4, self.leaf_level, &self.scratch);
        for table in self.scratch {
            if table != 0 {
                mem.free_table(table);
            }
        }
    }

    fn free_subtree<M: PtMemory>(
        mem: &mut M,
        table: u64,
        level: u8,
        leaf_level: u8,
        scratch: &[u64; 4],
    ) {
        if level < leaf_level {
            let mut children = Vec::new();
            for i in 0..ENTRIES_PER_TABLE {
                let entry = mem.read_entry(table, i);
                // A huge NULL page is no table.
                if pte_present(entry)
                    && entry & PTE_NULL == 0
                    && pte_phys(entry) != 0
                    && !scratch.contains(&pte_phys(entry))
                {
                    children.push(pte_phys(entry));
                }
            }
            for child in children {
                Self::free_subtree(mem, child, level + 1, leaf_level, scratch);
            }
        }
        mem.free_table(table);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    //! Fixtures for the PPGTT walker. The fake physical memory
    //! is a *model of system RAM*, not of the walker: table
    //! pages live at physical addresses in a byte store, and an
    //! independent reference walk — written directly from the
    //! PRM level/index definition, sharing no code with the
    //! production walker — cross-checks every translation. One
    //! full chain is pinned byte-for-byte against hand-computed
    //! PRM entry values.

    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::rc::Rc;
    use core::cell::RefCell;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// First physical address the fake RAM hands out.
    const FAKE_PHYS_BASE: u64 = 0x4000_0000;

    fn smoke_null_scratch_tree_isolation_and_reclamation() -> TestResult {
        let mut mem = FakePtMemory::new();
        let mut vm = Ppgtt::with_scratch(&mut mem, PteFormat::XeLpg, 2, 3).unwrap();
        assert_eq!(vm.table_pages(), 4);
        assert_eq!(mem.live, 4);
        // Fixed wire values: scratch PT is first after root, WB PAT3+RW+NULL.
        assert_eq!(mem.raw_read(FAKE_PHYS_BASE + 4096, 17), 0x21b);
        for va in [0, 0x1234_5678, (1u64 << 48) - 1] {
            assert_eq!(vm.translate(&mem, va), Ok(WalkOutcome::Null));
        }
        vm.map_with_pat(&mut mem, 0x1234_0000_0000, 0x1000_0000, 3, true)
            .unwrap();
        assert_eq!(vm.table_pages(), 7);
        assert_eq!(
            vm.translate(&mem, 0x1234_0000_0080),
            Ok(WalkOutcome::Mapped(0x1000_0080))
        );
        assert_eq!(vm.translate(&mem, 0x1234_0000_1080), Ok(WalkOutcome::Null));
        assert_eq!(vm.translate(&mem, 0x2234_0000_0080), Ok(WalkOutcome::Null));
        assert_eq!(vm.unmap(&mut mem, 0x1234_0000_0000), Ok(0x1000_0000));
        assert_eq!(vm.table_pages(), 4);
        assert_eq!(
            vm.unmap(&mut mem, 0x1234_0000_0000),
            Err(PpgttError::NotMapped)
        );
        vm.map_null(&mut mem, 0x1234_0000_0000, 3).unwrap();
        assert_eq!(
            vm.map_with_pat(&mut mem, 0x1234_0000_0000, 0x1000_0000, 3, true),
            Err(PpgttError::AlreadyMapped)
        );
        assert_eq!(vm.unmap(&mut mem, 0x1234_0000_0000), Ok(0));
        vm.teardown(&mut mem);
        assert_eq!(mem.live, 0);
        for limit in 1..4 {
            let mut mem = FakePtMemory::new();
            mem.limit = limit;
            assert!(Ppgtt::with_scratch(&mut mem, PteFormat::XeLpg, 2, 3).is_err());
            assert_eq!(mem.live, 0);
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_ppgtt",
        smoke_null_scratch_tree_isolation_and_reclamation
    );

    fn smoke_lnl_five_level_private_vm_and_xe2_pat_literals() -> TestResult {
        let mut memory = FakePtMemory::new();
        let mut vm = Ppgtt::with_scratch_root_level(&mut memory, PteFormat::Xe2, 2, 2, 4).unwrap();
        assert_eq!((vm.root_level(), vm.table_pages()), (4, 5));
        let va = 0x1234_5678_9000;
        vm.map_with_pat(&mut memory, va, 0x1234_5000, 31, true)
            .unwrap();
        let mut table = vm.root_phys();
        // Independent Linux level4 tree: VA48 still selects entry0 at shift48.
        for shift in [48, 39, 30, 21] {
            let entry = memory.raw_read(table, ((va >> shift) & 511) as usize);
            assert_eq!(entry & 0xfff, 0x13);
            table = entry & 0x00003ffffffff000;
        }
        let leaf = memory.raw_read(table, ((va >> 12) & 511) as usize);
        assert_eq!(leaf, 0x600000001234509b);
        assert_eq!(
            vm.translate(&memory, va + 31),
            Ok(WalkOutcome::Mapped(0x1234501f))
        );
        assert_eq!(vm.translate(&memory, va + 4096), Ok(WalkOutcome::Null));
        memory.raw_write(table, ((va >> 12) & 511) as usize, leaf | (1 << 60));
        assert_eq!(
            vm.translate(&memory, va),
            Ok(WalkOutcome::Corrupt { level: 4 })
        );
        memory.raw_write(table, ((va >> 12) & 511) as usize, leaf);
        assert_eq!(vm.unmap(&mut memory, va), Ok(0x12345000));
        assert_eq!(vm.table_pages(), 5);
        vm.teardown(&mut memory);
        assert_eq!(memory.live, 0);
        let old = Ppgtt::with_format(&mut memory, PteFormat::XeLpg).unwrap();
        assert_eq!(old.root_level(), 3);
        old.teardown(&mut memory);
        for limit in 1..5 {
            let mut m = FakePtMemory::new();
            m.limit = limit;
            assert!(Ppgtt::with_scratch_root_level(&mut m, PteFormat::Xe2, 2, 2, 4).is_err());
            assert_eq!(m.live, 0);
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_ppgtt",
        smoke_lnl_five_level_private_vm_and_xe2_pat_literals
    );

    struct FakePtMemory {
        pages: BTreeMap<u64, Rc<RefCell<alloc::vec::Vec<u8>>>>,
        free_list: alloc::vec::Vec<u64>,
        next: u64,
        live: u32,
        limit: u32,
    }

    impl FakePtMemory {
        fn new() -> Self {
            Self {
                pages: BTreeMap::new(),
                free_list: alloc::vec::Vec::new(),
                next: FAKE_PHYS_BASE,
                live: 0,
                limit: u32::MAX,
            }
        }
        /// Write a raw entry directly into fake RAM — the
        /// tamper path: it bypasses the walker's encoders the
        /// way a foreign writer of the table would.
        fn raw_write(&mut self, table: u64, index: usize, val: u64) {
            self.write_entry(table, index, val);
        }
        fn raw_read(&self, table: u64, index: usize) -> u64 {
            self.read_entry(table, index)
        }
    }

    impl PtMemory for FakePtMemory {
        fn alloc_table(&mut self) -> Result<u64, PpgttError> {
            if self.live >= self.limit {
                return Err(PpgttError::OutOfMemory);
            }
            let phys = match self.free_list.pop() {
                Some(p) => p,
                None => {
                    let p = self.next;
                    self.next += GTT_PAGE_SIZE;
                    p
                }
            };
            self.pages
                .insert(phys, Rc::new(RefCell::new(alloc::vec![0u8; 4096])));
            self.live += 1;
            Ok(phys)
        }
        fn free_table(&mut self, phys: u64) {
            if self.pages.remove(&phys).is_some() {
                self.free_list.push(phys);
                self.live -= 1;
            }
        }
        fn read_entry(&self, table_phys: u64, index: usize) -> u64 {
            let page = self
                .pages
                .get(&table_phys)
                .expect("fake RAM: read of unallocated table");
            let m = page.borrow();
            let off = index * 8;
            u64::from_le_bytes(m[off..off + 8].try_into().unwrap())
        }
        fn write_entry(&mut self, table_phys: u64, index: usize, val: u64) {
            let page = self
                .pages
                .get(&table_phys)
                .expect("fake RAM: write of unallocated table");
            let mut m = page.borrow_mut();
            let off = index * 8;
            m[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
        fn live_tables(&self) -> u32 {
            self.live
        }
    }

    fn smoke_ppgtt_requester_relocation_nonidentity() -> TestResult {
        for format in [
            PteFormat::Gen8,
            PteFormat::Gen12,
            PteFormat::XeLpg,
            PteFormat::Xe2,
        ] {
            let mut memory = FakePtMemory::new();
            let level = if format == PteFormat::Xe2 { 4 } else { 3 };
            let mut vm = Ppgtt::with_scratch_root_level(&mut memory, format, 2, 1, level).unwrap();
            // Physical RAM above a 39-bit requester mask remains valid backing
            // when its independently allocated IOVAs fit that mask.
            let physical = 1u64 << 40;
            let va = 0x1234_0000_0000;
            vm.map_pages_with_pat(
                &mut memory,
                va,
                [physical, physical + 4096].into_iter(),
                1,
                true,
            )
            .unwrap();
            vm.map_device_with_pat(&mut memory, va + 8192, 0x45600000, 1, false)
                .unwrap();
            let old_root = vm.root_phys();
            let tables: BTreeMap<_, _> = memory
                .pages
                .keys()
                .enumerate()
                .map(|(index, &old)| (old, 0x60000000 + index as u64 * 0x3000))
                .collect();
            let leaves = BTreeMap::from([(physical, 0x21000000), (physical + 4096, 0x32000000)]);
            vm.relocate(&mut memory, &tables, &leaves).unwrap();
            assert_eq!(vm.root_descriptor(), tables[&old_root] | 3 | (2 << 3));
            assert_ne!(vm.root_phys(), old_root);
            // CPU byte arrays stay the same allocations; only the device key
            // changes. A CPU pointer derived from the IOVA cannot pass this.
            let old = core::mem::take(&mut memory.pages);
            for (physical, bytes) in old {
                memory.pages.insert(tables[&physical], bytes);
            }
            assert_eq!(
                vm.translate(&memory, va + 127),
                Ok(WalkOutcome::Mapped(0x2100007f))
            );
            assert_eq!(
                vm.translate(&memory, va + 4096 + 9),
                Ok(WalkOutcome::Mapped(0x32000009))
            );
            assert_eq!(
                vm.translate(&memory, va + 8192),
                Ok(WalkOutcome::Mapped(0x45600000))
            );
            assert_eq!(vm.translate(&memory, va + 12288), Ok(WalkOutcome::Null));
            vm.teardown(&mut memory);
            assert_eq!(memory.live_tables(), 0);
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel/dma",
        smoke_ppgtt_requester_relocation_nonidentity
    );

    fn smoke_ppgtt_requester_relocation_failure_is_atomic() -> TestResult {
        let mut memory = FakePtMemory::new();
        let mut vm = Ppgtt::new(&mut memory).unwrap();
        vm.map_pages_with_pat(
            &mut memory,
            0x100000,
            [0x50000000, 0x50001000].into_iter(),
            1,
            true,
        )
        .unwrap();
        let root = vm.root_phys();
        let before: BTreeMap<_, _> = memory
            .pages
            .iter()
            .map(|(&page, bytes)| (page, bytes.borrow().clone()))
            .collect();
        let tables = memory
            .pages
            .keys()
            .map(|&page| (page, page + 0x20000000))
            .collect();
        let leaves = BTreeMap::from([(0x50000000, 0x30000000)]); // second page missing
        assert_eq!(
            vm.relocate(&mut memory, &tables, &leaves),
            Err(PpgttError::NotMapped)
        );
        assert_eq!(vm.root_phys(), root);
        for (&page, bytes) in &memory.pages {
            assert_eq!(*bytes.borrow(), before[&page]);
        }
        assert_eq!(
            vm.translate(&memory, 0x101055),
            Ok(WalkOutcome::Mapped(0x50001055))
        );
        vm.teardown(&mut memory);
        assert_eq!(memory.live_tables(), 0);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel/dma",
        smoke_ppgtt_requester_relocation_failure_is_atomic
    );

    /// Independent reference walk, written from the PRM
    /// definition alone (shifts 39/30/21/12, 9-bit indices,
    /// supported phys bits 45:12, PRESENT bit 0). Shares no code with the
    /// production walker.
    fn ref_translate(mem: &FakePtMemory, root: u64, va: u64) -> Option<u64> {
        let mut table = root;
        for shift in [39u32, 30, 21] {
            let e = mem.read_entry(table, ((va >> shift) & 0x1FF) as usize);
            if e & 1 == 0 {
                return None;
            }
            table = e & 0x0000_3FFF_FFFF_F000;
        }
        let e = mem.read_entry(table, ((va >> 12) & 0x1FF) as usize);
        if e & 1 == 0 {
            return None;
        }
        Some((e & 0x0000_3FFF_FFFF_F000) | (va & 0xFFF))
    }

    fn smoke_ppgtt_nonleaf_cache_policy() -> TestResult {
        // xe_vm.c::pde_encode_pat_index/xelp_pde_encode_bo: low two PAT
        // bits occupy 4:3 at every non-leaf and in the context root descriptor.
        for pat in 0..=3 {
            let mut memory = FakePtMemory::new();
            let mut vm = Ppgtt::with_table_pat(&mut memory, PteFormat::XeLpg, pat).unwrap();
            let root = vm.root_phys();
            assert_eq!(vm.root_descriptor(), root | 3 | ((pat as u64) << 3));
            vm.map_with_pat(&mut memory, 0x1234_0000_0000, 0x12345000, 9, false)
                .unwrap();
            let mut page = root;
            for index in [36, 208, 0] {
                let entry = memory.raw_read(page, index);
                assert_eq!(entry & 0xfff, 3 | ((pat as u64) << 3));
                page = entry & 0x0000_3fff_ffff_f000;
            }
            assert_eq!(memory.raw_read(page, 0), 0x4000_0000_1234_5009);
            assert_eq!(
                vm.translate(&memory, 0x1234_0000_0123),
                Ok(WalkOutcome::Mapped(0x12345123))
            );
            assert_eq!(vm.unmap(&mut memory, 0x1234_0000_0000), Ok(0x12345000));
            assert_eq!(memory.live_tables(), 1);
            vm.teardown(&mut memory);
            assert_eq!(memory.live_tables(), 0);
        }
        let mut memory = FakePtMemory::new();
        assert!(matches!(
            Ppgtt::with_table_pat(&mut memory, PteFormat::XeLpg, 4),
            Err(PpgttError::InvalidPatIndex)
        ));
        assert_eq!(memory.live_tables(), 0);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_ppgtt",
        smoke_ppgtt_nonleaf_cache_policy
    );

    fn smoke_ppgtt_va_decomposition() -> TestResult {
        // Hand-decomposed: indices 3 / 5 / 7 / 9, offset 0xABC.
        let va = (3u64 << 39) | (5 << 30) | (7 << 21) | (9 << 12) | 0xABC;
        if va_indices(va) != [3, 5, 7, 9] {
            return TestResult::Fail("VA decomposition disagrees with the PRM levels");
        }
        if va_indices(0) != [0, 0, 0, 0] {
            return TestResult::Fail("zero VA must decompose to zero indices");
        }
        if va_indices(PPGTT_VA_SIZE - GTT_PAGE_SIZE) != [511, 511, 511, 511] {
            return TestResult::Fail("top VA must decompose to all-511 indices");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_ppgtt", smoke_ppgtt_va_decomposition);

    fn smoke_ppgtt_map_translate_roundtrip() -> TestResult {
        let mut mem = FakePtMemory::new();
        let mut vm = match Ppgtt::new(&mut mem) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("ppgtt create"),
        };
        // The fake hands tables out in order from FAKE_PHYS_BASE,
        // so the chain for this VA is fully determined — pin
        // every entry byte-for-byte against the PRM encoding.
        let va = (3u64 << 39) | (5 << 30) | (7 << 21) | (9 << 12);
        let phys = 0x0000_0000_00C0_F000u64;
        if vm.map(&mut mem, va, phys, PatSlot::Slot1, true).is_err() {
            return TestResult::Fail("map");
        }
        if vm.root_phys() != FAKE_PHYS_BASE {
            return TestResult::Fail("root must be the first table");
        }
        if mem.raw_read(vm.root_phys(), 3) != (FAKE_PHYS_BASE + 0x1000) | 3 {
            return TestResult::Fail("PML4 entry must be PDPT phys | PRESENT");
        }
        if mem.raw_read(FAKE_PHYS_BASE + 0x1000, 5) != (FAKE_PHYS_BASE + 0x2000) | 3 {
            return TestResult::Fail("PDPT entry must be PD phys | PRESENT");
        }
        if mem.raw_read(FAKE_PHYS_BASE + 0x2000, 7) != (FAKE_PHYS_BASE + 0x3000) | 3 {
            return TestResult::Fail("PD entry must be PT phys | PRESENT");
        }
        // Leaf: PRESENT | RW | phys | PAT index 1 (bit 3)
        // for a writable mapping — hand-computed literal.
        if mem.raw_read(FAKE_PHYS_BASE + 0x3000, 9) != 0x0000_0000_00C0_F00B {
            return TestResult::Fail("leaf entry disagrees with the PRM PTE layout");
        }
        match vm.translate(&mem, va + 0x123) {
            Ok(WalkOutcome::Mapped(p)) if p == phys + 0x123 => {}
            _ => return TestResult::Fail("translate must return phys + offset"),
        }
        if ref_translate(&mem, vm.root_phys(), va + 0x123) != Some(phys + 0x123) {
            return TestResult::Fail("reference walk disagrees with production walk");
        }
        if vm.table_pages() != 4 || vm.mapped_pages() != 1 {
            return TestResult::Fail("accounting: one chain = 4 tables, 1 leaf");
        }
        if mem.live_tables() != 4 {
            return TestResult::Fail("allocator accounting disagrees");
        }
        vm.teardown(&mut mem);
        if mem.live_tables() != 0 {
            return TestResult::Fail("teardown must release every table");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_ppgtt",
        smoke_ppgtt_map_translate_roundtrip
    );

    /// Bulk mapping is byte-equivalent to the per-page loop across a
    /// leaf-table boundary, with the same accounting and refusal.
    fn smoke_ppgtt_bulk_map_matches_per_page() -> TestResult {
        // Start 8 pages before a 2 MiB leaf-table boundary, run 600.
        let va = (5u64 << 21) - 8 * 4096;
        let pages: Vec<u64> = (0..600u64).map(|i| 0x20_0000 + i * 0x3000).collect();
        let mut bulk_mem = FakePtMemory::new();
        let mut bulk = Ppgtt::new(&mut bulk_mem).unwrap();
        assert_eq!(
            bulk.map_pages_with_pat(&mut bulk_mem, va, pages.iter().copied(), 1, true),
            Ok(600)
        );
        let mut page_mem = FakePtMemory::new();
        let mut per_page = Ppgtt::new(&mut page_mem).unwrap();
        for (i, phys) in pages.iter().enumerate() {
            per_page
                .map_with_pat(&mut page_mem, va + i as u64 * 4096, *phys, 1, true)
                .unwrap();
        }
        assert_eq!(bulk.table_pages(), per_page.table_pages());
        assert_eq!(bulk.mapped_pages(), 600);
        assert_eq!(bulk_mem.live_tables(), page_mem.live_tables());
        for (i, phys) in pages.iter().enumerate() {
            let at = va + i as u64 * 4096 + 0x42;
            assert_eq!(
                bulk.translate(&bulk_mem, at),
                Ok(WalkOutcome::Mapped(phys + 0x42))
            );
            assert_eq!(
                bulk.translate(&bulk_mem, at),
                per_page.translate(&page_mem, at)
            );
        }
        // Overlap refuses; a null run maps and translates as Null.
        assert_eq!(
            bulk.map_pages_with_pat(&mut bulk_mem, va, [0x9000].into_iter(), 1, true),
            Err(PpgttError::AlreadyMapped)
        );
        let null_va = 9u64 << 21;
        assert_eq!(bulk.map_null_pages(&mut bulk_mem, null_va, 3, 1), Ok(3));
        assert_eq!(
            bulk.translate(&bulk_mem, null_va + 4096),
            Ok(WalkOutcome::Null)
        );
        bulk.teardown(&mut bulk_mem);
        per_page.teardown(&mut page_mem);
        assert_eq!(bulk_mem.live_tables(), 0);
        assert_eq!(page_mem.live_tables(), 0);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_ppgtt",
        smoke_ppgtt_bulk_map_matches_per_page
    );

    /// `xe_pt_hugepte_possible` for a NULL mapping: one entry for each aligned
    /// 2 MiB or 1 GiB, however long the range is. A page inside gets its own entry
    /// when something else is bound there, and the rest stays NULL.
    fn smoke_ppgtt_null_ranges_take_huge_entries() -> TestResult {
        const GIB: u64 = 1 << 30;
        const TWO_MIB: u64 = 2 << 20;
        let mut memory = FakePtMemory::new();
        let mut vm = Ppgtt::with_root_level(&mut memory, PteFormat::Xe2, 2, 4).unwrap();
        // 4 KiB, 2 MiB, 512 times 1 GiB, 2 MiB and 4 KiB. PAT 7 has the bit that
        // lies elsewhere in a huge entry.
        let va = 64 * GIB - TWO_MIB - 4096;
        let length = 512 * GIB + 2 * TWO_MIB + 2 * 4096;
        assert_eq!(
            vm.map_null_pages(&mut memory, va, length / 4096, 7),
            Ok(length / 4096)
        );
        assert_eq!(vm.mapped_pages(), length / 4096);
        // The root and the table under it, two of 1 GiB entries, and at each end
        // one of 2 MiB entries and one of pages.
        assert_eq!(vm.table_pages(), 8);
        for at in [va, va + 4096, 64 * GIB, 576 * GIB - 1, va + length - 1] {
            assert_eq!(vm.translate(&memory, at), Ok(WalkOutcome::Null));
        }
        for at in [va - 1, va + length] {
            assert!(matches!(
                vm.translate(&memory, at),
                Ok(WalkOutcome::NotMapped { .. })
            ));
        }
        let at = 65 * GIB + 3 * TWO_MIB + 5 * 4096;
        assert_eq!(
            vm.map_with_pat(&mut memory, at, 0x1234_5000, 2, true),
            Err(PpgttError::AlreadyMapped)
        );
        // The GPU page-fault path binds a page in place.
        assert_eq!(
            vm.rebind(&mut memory, at, Rebind::System(0x1234_5000), 2, true),
            Ok(true)
        );
        assert_eq!(
            vm.translate(&memory, at + 8),
            Ok(WalkOutcome::Mapped(0x1234_5008))
        );
        for at in [at - 1, at + 4096, 65 * GIB, 66 * GIB - 1] {
            assert_eq!(vm.translate(&memory, at), Ok(WalkOutcome::Null));
        }
        assert_eq!(vm.mapped_pages(), length / 4096);
        // Its split entries carry PAT 7 as a leaf table does.
        let leaf = PteFormat::Xe2.encode_ppgtt(0, 7, true).unwrap() | PTE_NULL;
        assert_eq!(narrow_null(widen_null(leaf)), leaf);
        assert_eq!(widen_null(leaf) & PTE_HUGE_PAT2, PTE_HUGE_PAT2);
        // Bound to NULL again, the tables stay: a job may be walking them.
        let tables = vm.table_pages();
        assert_eq!(
            vm.rebind_null_pages(&mut memory, va, length / 4096, 7),
            Ok(true)
        );
        assert_eq!(vm.translate(&memory, at), Ok(WalkOutcome::Null));
        assert_eq!(
            vm.rebind_null_pages(&mut memory, va, length / 4096, 7),
            Ok(false)
        );
        assert_eq!(vm.table_pages(), tables);
        assert_eq!(vm.unmap(&mut memory, 100 * GIB), Ok(0));
        assert!(matches!(
            vm.translate(&memory, 100 * GIB),
            Ok(WalkOutcome::NotMapped { .. })
        ));
        assert_eq!(
            vm.translate(&memory, 100 * GIB + 4096),
            Ok(WalkOutcome::Null)
        );
        // A requester's view moves the tables and leaves NULL pages alone.
        let moved: BTreeMap<u64, u64> = memory.pages.keys().map(|&page| (page, page)).collect();
        assert_eq!(vm.relocate(&mut memory, &moved, &BTreeMap::new()), Ok(()));
        vm.teardown(&mut memory);
        assert_eq!(memory.live_tables(), 0);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_ppgtt",
        smoke_ppgtt_null_ranges_take_huge_entries
    );

    fn smoke_ppgtt_boundary_crossings() -> TestResult {
        let mut mem = FakePtMemory::new();
        let mut vm = match Ppgtt::new(&mut mem) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("ppgtt create"),
        };
        // Last page of one PT and first page of the next PD
        // entry; last page of a PDPT span and the first of the
        // next; the very top page of the 48-bit space.
        let cases: [(u64, u64); 5] = [
            ((1 << 21) - GTT_PAGE_SIZE, 0x1000_0000),
            (1 << 21, 0x1001_0000),
            ((1 << 30) - GTT_PAGE_SIZE, 0x1002_0000),
            (1 << 30, 0x1003_0000),
            (PPGTT_VA_SIZE - GTT_PAGE_SIZE, 0x1004_0000),
        ];
        for (va, phys) in cases {
            if vm.map(&mut mem, va, phys, PatSlot::Slot2, false).is_err() {
                return TestResult::Fail("boundary map refused");
            }
        }
        for (va, phys) in cases {
            match vm.translate(&mem, va + 0x77) {
                Ok(WalkOutcome::Mapped(p)) if p == phys + 0x77 => {}
                _ => return TestResult::Fail("boundary translate wrong"),
            }
            if ref_translate(&mem, vm.root_phys(), va + 0x77) != Some(phys + 0x77) {
                return TestResult::Fail("reference walk disagrees at a boundary");
            }
        }
        // The page just below a mapped boundary page is not
        // mapped (no off-by-one bleed across the boundary).
        match vm.translate(&mem, (1 << 21) - 2 * GTT_PAGE_SIZE) {
            Ok(WalkOutcome::NotMapped { level: LEVEL_PT }) => {}
            _ => return TestResult::Fail("neighbour page must be NotMapped at PT"),
        }
        vm.teardown(&mut mem);
        if mem.live_tables() != 0 {
            return TestResult::Fail("teardown balance");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_ppgtt",
        smoke_ppgtt_boundary_crossings
    );

    fn smoke_ppgtt_full_page_table_masking() -> TestResult {
        // Masking-defeating: fill every entry of one PT with a
        // distinct physical page. A walker that masked an index
        // wrong would alias entries and fail somewhere in 512.
        let mut mem = FakePtMemory::new();
        let mut vm = match Ppgtt::new(&mut mem) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("ppgtt create"),
        };
        let base_va = 0x40_0000u64; // PD index 2, PT indices 0..511
        for i in 0..512u64 {
            let phys = 0x2000_0000 + i * GTT_PAGE_SIZE;
            if vm
                .map(
                    &mut mem,
                    base_va + i * GTT_PAGE_SIZE,
                    phys,
                    PatSlot::Slot1,
                    true,
                )
                .is_err()
            {
                return TestResult::Fail("fill map refused");
            }
        }
        if vm.mapped_pages() != 512 {
            return TestResult::Fail("512 leaves must be accounted");
        }
        for i in 0..512u64 {
            let va = base_va + i * GTT_PAGE_SIZE + 0x5A;
            let expect = 0x2000_0000 + i * GTT_PAGE_SIZE + 0x5A;
            match vm.translate(&mem, va) {
                Ok(WalkOutcome::Mapped(p)) if p == expect => {}
                _ => return TestResult::Fail("full-table translate wrong"),
            }
            if ref_translate(&mem, vm.root_phys(), va) != Some(expect) {
                return TestResult::Fail("reference walk disagrees in full table");
            }
        }
        vm.teardown(&mut mem);
        if mem.live_tables() != 0 {
            return TestResult::Fail("teardown balance after full table");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_ppgtt",
        smoke_ppgtt_full_page_table_masking
    );

    fn smoke_ppgtt_unmap_and_prune() -> TestResult {
        let mut mem = FakePtMemory::new();
        let mut vm = match Ppgtt::new(&mut mem) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("ppgtt create"),
        };
        let va_a = (2u64 << 30) | (3 << 21) | (4 << 12);
        let va_b = va_a + GTT_PAGE_SIZE; // same PT, next leaf
        let va_far = (9u64 << 39) | (1 << 12); // disjoint chain
        for (va, phys) in [
            (va_a, 0x3000_0000u64),
            (va_b, 0x3001_0000),
            (va_far, 0x3002_0000),
        ] {
            if vm.map(&mut mem, va, phys, PatSlot::Slot1, true).is_err() {
                return TestResult::Fail("map");
            }
        }
        // Two chains: root + (PDPT,PD,PT) + (PDPT,PD,PT) = 7.
        if vm.table_pages() != 7 || mem.live_tables() != 7 {
            return TestResult::Fail("two chains must own 7 tables");
        }
        // Unmap one of two leaves sharing a PT: no table freed.
        match vm.unmap(&mut mem, va_a) {
            Ok(0x3000_0000) => {}
            _ => return TestResult::Fail("unmap must return the leaf phys"),
        }
        if vm.table_pages() != 7 {
            return TestResult::Fail("shared PT must survive a sibling unmap");
        }
        match vm.translate(&mem, va_b) {
            Ok(WalkOutcome::Mapped(0x3001_0000)) => {}
            _ => return TestResult::Fail("sibling mapping must survive"),
        }
        // Unmap the last leaf of the far chain: its whole chain
        // prunes back to the root.
        match vm.unmap(&mut mem, va_far) {
            Ok(0x3002_0000) => {}
            _ => return TestResult::Fail("far unmap"),
        }
        if vm.table_pages() != 4 || mem.live_tables() != 4 {
            return TestResult::Fail("empty chain must prune to root + one chain");
        }
        match vm.translate(&mem, va_far) {
            Ok(WalkOutcome::NotMapped { level: LEVEL_PML4 }) => {}
            _ => return TestResult::Fail("pruned chain must stop at the PML4"),
        }
        // Unmapping it again is an error, not a no-op.
        match vm.unmap(&mut mem, va_far) {
            Err(PpgttError::NotMapped) => {}
            _ => return TestResult::Fail("double unmap must be NotMapped"),
        }
        vm.teardown(&mut mem);
        if mem.live_tables() != 0 {
            return TestResult::Fail("teardown balance");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_ppgtt", smoke_ppgtt_unmap_and_prune);

    fn smoke_ppgtt_rejects_invalid() -> TestResult {
        let mut mem = FakePtMemory::new();
        let mut vm = match Ppgtt::new(&mut mem) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("ppgtt create"),
        };
        let va = 0x20_0000u64;
        match vm.map(&mut mem, PPGTT_VA_SIZE, 0x1000, PatSlot::Slot1, true) {
            Err(PpgttError::VaOutOfRange) => {}
            _ => return TestResult::Fail("VA at 2^48 must be refused"),
        }
        match vm.map(&mut mem, va + 1, 0x1000, PatSlot::Slot1, true) {
            Err(PpgttError::Unaligned) => {}
            _ => return TestResult::Fail("unaligned VA must be refused"),
        }
        match vm.map(&mut mem, va, 0x1800, PatSlot::Slot1, true) {
            Err(PpgttError::Unaligned) => {}
            _ => return TestResult::Fail("unaligned phys must be refused"),
        }
        match vm.map(&mut mem, va, 1u64 << 46, PatSlot::Slot1, true) {
            Err(PpgttError::PhysOutOfRange) => {}
            _ => return TestResult::Fail(">46-bit phys must be refused"),
        }
        // None of the refused maps may have created tables.
        if vm.table_pages() != 1 || mem.live_tables() != 1 {
            return TestResult::Fail("refused maps must leave the tree untouched");
        }
        if vm.map(&mut mem, va, 0x1000, PatSlot::Slot1, true).is_err() {
            return TestResult::Fail("clean map refused");
        }
        match vm.map(&mut mem, va, 0x2000, PatSlot::Slot1, true) {
            Err(PpgttError::AlreadyMapped) => {}
            _ => return TestResult::Fail("double map must be AlreadyMapped"),
        }
        match vm.translate(&mem, PPGTT_VA_SIZE) {
            Err(PpgttError::VaOutOfRange) => {}
            _ => return TestResult::Fail("translate past the space must be refused"),
        }
        vm.teardown(&mut mem);
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_ppgtt", smoke_ppgtt_rejects_invalid);

    fn smoke_ppgtt_tampered_entries_are_corrupt() -> TestResult {
        let mut mem = FakePtMemory::new();
        let mut vm = match Ppgtt::new(&mut mem) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("ppgtt create"),
        };
        let va = (1u64 << 39) | (2 << 30) | (3 << 21) | (4 << 12);
        if vm
            .map(&mut mem, va, 0x4000_0000, PatSlot::Slot1, true)
            .is_err()
        {
            return TestResult::Fail("map");
        }
        let root = vm.root_phys();
        let pdpt = pte_phys(mem.raw_read(root, 1));
        let pd = pte_phys(mem.raw_read(pdpt, 2));
        let pt = pte_phys(mem.raw_read(pd, 3));
        // (a) Reserved bit set in the PD entry (bit 5 is not
        // assigned by the GFX PTE definition): the walk must
        // stop Corrupt at the PD level, not follow the entry.
        // The PD entry is the one *in* the PD table (index 3,
        // pointing at the PT): `level` names the table that
        // holds the offending entry, the convention
        // `WalkOutcome` documents and the PML4/PT cases pin.
        let pd_entry = mem.raw_read(pd, 3);
        mem.raw_write(pd, 3, pd_entry | (1 << 5));
        match vm.translate(&mem, va) {
            Ok(WalkOutcome::Corrupt { level: LEVEL_PD }) => {}
            _ => return TestResult::Fail("reserved-bit PD entry must be Corrupt at PD"),
        }
        mem.raw_write(pd, 3, pd_entry);
        // (b) Same tamper one level up: the entry in the PDPT
        // (index 2, pointing at the PD) must stop the walk
        // Corrupt at the PDPT level.
        let pdpt_entry = mem.raw_read(pdpt, 2);
        mem.raw_write(pdpt, 2, pdpt_entry | (1 << 5));
        match vm.translate(&mem, va) {
            Ok(WalkOutcome::Corrupt { level: LEVEL_PDPT }) => {}
            _ => return TestResult::Fail("reserved-bit PDPT entry must be Corrupt at PDPT"),
        }
        mem.raw_write(pdpt, 2, pdpt_entry);
        // (c) Present leaf with a zero physical address.
        let leaf = mem.raw_read(pt, 4);
        mem.raw_write(pt, 4, PTE_PRESENT);
        match vm.translate(&mem, va) {
            Ok(WalkOutcome::Corrupt { level: LEVEL_PT }) => {}
            _ => return TestResult::Fail("zero-phys leaf must be Corrupt at PT"),
        }
        mem.raw_write(pt, 4, leaf);
        // (d) Reserved bit in the leaf (bit 46 is outside the
        // 46-bit phys field and unassigned in a leaf).
        mem.raw_write(pt, 4, leaf | (1 << 46));
        match vm.translate(&mem, va) {
            Ok(WalkOutcome::Corrupt { level: LEVEL_PT }) => {}
            _ => return TestResult::Fail("reserved-bit leaf must be Corrupt at PT"),
        }
        mem.raw_write(pt, 4, leaf);
        // Restored table walks clean again.
        match vm.translate(&mem, va) {
            Ok(WalkOutcome::Mapped(0x4000_0000)) => {}
            _ => return TestResult::Fail("restored table must walk clean"),
        }
        vm.teardown(&mut mem);
        if mem.live_tables() != 0 {
            return TestResult::Fail("teardown balance");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_ppgtt",
        smoke_ppgtt_tampered_entries_are_corrupt
    );

    fn smoke_ppgtt_oom_mid_map_is_consistent() -> TestResult {
        // Room for the root + one intermediate table only: the
        // map must fail OutOfMemory partway, and the partial
        // chain must stay well-formed (translate = NotMapped,
        // teardown balanced).
        let mut mem = FakePtMemory::new();
        mem.limit = 2;
        let mut vm = match Ppgtt::new(&mut mem) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("ppgtt create"),
        };
        let va = (1u64 << 39) | (2 << 30) | (3 << 21) | (4 << 12);
        match vm.map(&mut mem, va, 0x5000_0000, PatSlot::Slot1, true) {
            Err(PpgttError::OutOfMemory) => {}
            _ => return TestResult::Fail("map past the table budget must be OutOfMemory"),
        }
        match vm.translate(&mem, va) {
            Ok(WalkOutcome::NotMapped { .. }) => {}
            _ => return TestResult::Fail("partial chain must translate NotMapped"),
        }
        if ref_translate(&mem, vm.root_phys(), va).is_some() {
            return TestResult::Fail("reference walk must agree on the partial chain");
        }
        if vm.mapped_pages() != 0 {
            return TestResult::Fail("failed map must not count a leaf");
        }
        vm.teardown(&mut mem);
        if mem.live_tables() != 0 {
            return TestResult::Fail("teardown must free the partial chain too");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_ppgtt",
        smoke_ppgtt_oom_mid_map_is_consistent
    );
}
