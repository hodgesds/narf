// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Generic second-level address translation (SLAT) table
//! builder shared by EPT (`super::ept`) and NPT (`super::npt`).
//!
//! Both mechanisms walk a 4-level, 512-entry-per-table hierarchy
//! indexed by 9-bit GPA slices ([47:39], [38:30], [29:21],
//! [20:12]) with 1 GiB / 2 MiB large leaves at PDPT/PD level —
//! the geometry is identical, only the entry encoding differs.
//! This module owns the geometry; a `SlatCodec` owns the bits.
//!
//! Tables come from a caller-supplied `PagePool`: the builder
//! never allocates physical memory itself and never touches
//! hardware. That keeps it fixture-testable against an in-memory
//! pool and leaves frame allocation, TLB invalidation
//! (INVEPT/INVLPGA), and root installation (VMCS EPTP /
//! VMCB.N_CR3) to the VMX/SVM lanes that own those mechanisms.
//! A software `lookup` is provided for tests and fault handling
//! diagnostics; it is NOT a hardware walk and must not be used
//! to claim a translation the CPU would perform.
//!
//! Deferred, deliberately: 5-level EPT (walk-length plumbing
//! exists in `ept::Eptp`), large-leaf splitting on partial
//! unmap (returns `PartialLargeLeaf`), and A/D-bit harvesting.

#![allow(dead_code)]

use super::ept::{mem_type, EptEntry};
use super::npt::NptEntry;

pub const PAGE_SIZE: u64 = 0x1000;
pub const LARGE_2M: u64 = 0x20_0000;
pub const LARGE_1G: u64 = 0x4000_0000;
pub const ENTRIES_PER_TABLE: usize = 512;
/// 4-level GPA space: 48 bits.
pub const GPA_LIMIT: u64 = 1 << 48;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl Perms {
    pub const RWX: Self = Self {
        read: true,
        write: true,
        exec: true,
    };
    pub const RW: Self = Self {
        read: true,
        write: true,
        exec: false,
    };
    pub const RX: Self = Self {
        read: true,
        write: false,
        exec: true,
    };
    pub const RO: Self = Self {
        read: true,
        write: false,
        exec: false,
    };
}

/// Entry encoding for one SLAT mechanism. `cache` is
/// mechanism-specific: for EPT it is the EPT memory type
/// (`ept::mem_type::*`, ignore-PAT set); for NPT it is a mask
/// of `npt::NPT_PWT | npt::NPT_PCD` (PAT clear). The builder
/// passes it through untouched.
pub trait SlatCodec {
    fn table_entry(next_table_phys: u64, perms: Perms) -> u64;
    fn leaf_entry(page_phys: u64, perms: Perms, cache: u8, large: bool) -> u64;
    fn is_present(raw: u64) -> bool;
    fn is_large(raw: u64) -> bool;
    fn entry_phys(raw: u64) -> u64;
    fn entry_perms(raw: u64) -> Perms;
}

#[derive(Debug)]
pub struct EptCodec;
impl SlatCodec for EptCodec {
    fn table_entry(next_table_phys: u64, perms: Perms) -> u64 {
        EptEntry::table(next_table_phys, perms.read, perms.write, perms.exec).raw
    }
    fn leaf_entry(page_phys: u64, perms: Perms, cache: u8, large: bool) -> u64 {
        EptEntry::leaf(
            page_phys,
            perms.read,
            perms.write,
            perms.exec,
            cache,
            true,
            large,
        )
        .raw
    }
    fn is_present(raw: u64) -> bool {
        EptEntry { raw }.is_present()
    }
    fn is_large(raw: u64) -> bool {
        EptEntry { raw }.is_large()
    }
    fn entry_phys(raw: u64) -> u64 {
        EptEntry { raw }.phys()
    }
    fn entry_perms(raw: u64) -> Perms {
        let e = EptEntry { raw };
        Perms {
            read: e.read(),
            write: e.write(),
            exec: e.exec(),
        }
    }
}

/// Default EPT leaf cache argument: write-back, ignore PAT.
pub const EPT_CACHE_WB: u8 = mem_type::WB;

#[derive(Debug)]
pub struct NptCodec;
impl SlatCodec for NptCodec {
    fn table_entry(next_table_phys: u64, perms: Perms) -> u64 {
        // NPT has no read bit; a read=false mapping cannot be
        // expressed except as not-present, which the builder
        // never requests for non-leaf entries. Leaf read=false
        // is likewise inexpressible and is documented on
        // `map_range`: on NPT it degrades to readable.
        NptEntry::table(next_table_phys, perms.write, perms.exec).raw
    }
    fn leaf_entry(page_phys: u64, perms: Perms, cache: u8, large: bool) -> u64 {
        NptEntry::leaf(
            page_phys,
            perms.write,
            perms.exec,
            cache as u64,
            false,
            large,
        )
        .raw
    }
    fn is_present(raw: u64) -> bool {
        NptEntry { raw }.is_present()
    }
    fn is_large(raw: u64) -> bool {
        NptEntry { raw }.is_large()
    }
    fn entry_phys(raw: u64) -> u64 {
        NptEntry { raw }.phys()
    }
    fn entry_perms(raw: u64) -> Perms {
        let e = NptEntry { raw };
        Perms {
            read: e.is_present(),
            write: e.write(),
            exec: e.exec(),
        }
    }
}

/// Caller-owned table storage. Indices are opaque pool handles;
/// `phys` is the host-physical address the CPU would walk to,
/// `resolve` maps an entry's physical address back to a handle.
pub trait PagePool {
    fn alloc(&mut self) -> Option<usize>;
    fn phys(&self, idx: usize) -> u64;
    fn resolve(&self, phys: u64) -> Option<usize>;
    fn table(&self, idx: usize) -> &[u64; ENTRIES_PER_TABLE];
    fn table_mut(&mut self, idx: usize) -> &mut [u64; ENTRIES_PER_TABLE];
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SlatError {
    /// GPA/HPA/length not page-aligned, length zero, or range
    /// escapes the 48-bit GPA space.
    BadRange,
    /// Pool exhausted while allocating intermediate tables.
    OutOfTables,
    /// Range overlaps a large leaf partially (unmap), or a
    /// large mapping would overwrite existing finer mappings.
    PartialLargeLeaf,
    /// Entry points at a table the pool does not own.
    ForeignTable,
}

#[derive(Debug)]
pub struct SlatBuilder<C: SlatCodec> {
    root: usize,
    _codec: core::marker::PhantomData<C>,
}

const fn index(gpa: u64, level: u32) -> usize {
    // level 4=PML4 [47:39] .. level 1=PT [20:12]
    ((gpa >> (12 + 9 * (level - 1))) & 0x1FF) as usize
}

impl<C: SlatCodec> SlatBuilder<C> {
    /// Allocate and zero the root (PML4) table from the pool.
    pub fn new(pool: &mut impl PagePool) -> Result<Self, SlatError> {
        let root = pool.alloc().ok_or(SlatError::OutOfTables)?;
        pool.table_mut(root).fill(0);
        Ok(Self {
            root,
            _codec: core::marker::PhantomData,
        })
    }

    pub fn root_phys(&self, pool: &impl PagePool) -> u64 {
        pool.phys(self.root)
    }

    /// Map `[gpa, gpa+len)` to `[hpa, hpa+len)`. Uses 1 GiB /
    /// 2 MiB leaves where GPA, HPA, and remaining length all
    /// align. Non-leaf entries get RWX so leaf permissions are
    /// the only restriction (both mechanisms AND permissions
    /// down the walk). On NPT, `perms.read == false` cannot be
    /// expressed and the page stays readable (see `NptCodec`).
    /// Re-mapping an already-mapped page replaces the leaf.
    ///
    /// On error no leaf this call wrote is left: the part of
    /// the range it had reached is unmapped again, so the
    /// caller may release the frames at `hpa`. Intermediate
    /// tables stay allocated, as after [`Self::unmap_range`].
    pub fn map_range(
        &mut self,
        pool: &mut impl PagePool,
        gpa: u64,
        hpa: u64,
        len: u64,
        perms: Perms,
        cache: u8,
    ) -> Result<(), SlatError> {
        if len == 0
            || gpa & (PAGE_SIZE - 1) != 0
            || hpa & (PAGE_SIZE - 1) != 0
            || len & (PAGE_SIZE - 1) != 0
            || gpa.checked_add(len).is_none_or(|end| end > GPA_LIMIT)
        {
            return Err(SlatError::BadRange);
        }
        let mut done = 0u64;
        while done < len {
            let (g, h, rem) = (gpa + done, hpa + done, len - done);
            let (level, step) =
                if g & (LARGE_1G - 1) == 0 && h & (LARGE_1G - 1) == 0 && rem >= LARGE_1G {
                    (3, LARGE_1G)
                } else if g & (LARGE_2M - 1) == 0 && h & (LARGE_2M - 1) == 0 && rem >= LARGE_2M {
                    (2, LARGE_2M)
                } else {
                    (1, PAGE_SIZE)
                };
            if let Err(e) = self.map_one(pool, g, h, level, perms, cache) {
                if done != 0 {
                    // Cannot fail: `[gpa, gpa+done)` is exactly
                    // the whole leaves written above.
                    let _ = self.unmap_range(pool, gpa, done);
                }
                return Err(e);
            }
            done += step;
        }
        Ok(())
    }

    /// Install one leaf at `level` (3=1 GiB, 2=2 MiB, 1=4 KiB),
    /// allocating intermediate tables as needed.
    fn map_one(
        &mut self,
        pool: &mut impl PagePool,
        gpa: u64,
        hpa: u64,
        level: u32,
        perms: Perms,
        cache: u8,
    ) -> Result<(), SlatError> {
        let mut cur = self.root;
        let mut lvl = 4;
        while lvl > level {
            let i = index(gpa, lvl);
            let raw = pool.table(cur)[i];
            if C::is_present(raw) {
                if C::is_large(raw) {
                    return Err(SlatError::PartialLargeLeaf);
                }
                cur = pool
                    .resolve(C::entry_phys(raw))
                    .ok_or(SlatError::ForeignTable)?;
            } else {
                let next = pool.alloc().ok_or(SlatError::OutOfTables)?;
                pool.table_mut(next).fill(0);
                let phys = pool.phys(next);
                pool.table_mut(cur)[i] = C::table_entry(phys, Perms::RWX);
                cur = next;
            }
            lvl -= 1;
        }
        let i = index(gpa, level);
        // Refuse to silently drop a finer-grained subtree.
        let old = pool.table(cur)[i];
        if level > 1 && C::is_present(old) && !C::is_large(old) {
            return Err(SlatError::PartialLargeLeaf);
        }
        pool.table_mut(cur)[i] = C::leaf_entry(hpa, perms, cache, level > 1);
        Ok(())
    }

    /// Clear leaves covering `[gpa, gpa+len)` at 4 KiB
    /// granularity. A large leaf fully inside the range is
    /// cleared; one only partially covered is an error (no
    /// splitting in this slice). Intermediate tables are left
    /// allocated. Caller owes the CPU a TLB invalidation.
    pub fn unmap_range(
        &mut self,
        pool: &mut impl PagePool,
        gpa: u64,
        len: u64,
    ) -> Result<(), SlatError> {
        if len == 0 || gpa & (PAGE_SIZE - 1) != 0 || len & (PAGE_SIZE - 1) != 0 {
            return Err(SlatError::BadRange);
        }
        let mut done = 0u64;
        while done < len {
            let g = gpa + done;
            let step = self.unmap_one(pool, g, len - done)?;
            done += step;
        }
        Ok(())
    }

    fn unmap_one(
        &mut self,
        pool: &mut impl PagePool,
        gpa: u64,
        rem: u64,
    ) -> Result<u64, SlatError> {
        let mut cur = self.root;
        let mut lvl = 4;
        loop {
            let i = index(gpa, lvl);
            let raw = pool.table(cur)[i];
            if !C::is_present(raw) {
                // Nothing mapped here; skip to the end of this
                // level's coverage (bounded by the range).
                let cover = PAGE_SIZE << (9 * (lvl - 1));
                let next_boundary = (gpa & !(cover - 1)) + cover;
                return Ok(core::cmp::min(rem, next_boundary - gpa));
            }
            if lvl == 1 || C::is_large(raw) {
                let cover = PAGE_SIZE << (9 * (lvl - 1));
                if gpa & (cover - 1) != 0 || rem < cover {
                    return Err(SlatError::PartialLargeLeaf);
                }
                pool.table_mut(cur)[i] = 0;
                return Ok(cover);
            }
            cur = pool
                .resolve(C::entry_phys(raw))
                .ok_or(SlatError::ForeignTable)?;
            lvl -= 1;
        }
    }

    /// Software lookup for tests/diagnostics: returns the HPA
    /// and effective leaf permissions for `gpa`, or None if any
    /// level is not present. Not a hardware walk.
    pub fn lookup(&self, pool: &impl PagePool, gpa: u64) -> Option<(u64, Perms)> {
        let mut cur = self.root;
        let mut lvl = 4;
        loop {
            let raw = pool.table(cur)[index(gpa, lvl)];
            if !C::is_present(raw) {
                return None;
            }
            if lvl == 1 || C::is_large(raw) {
                let cover_mask = (PAGE_SIZE << (9 * (lvl - 1))) - 1;
                let hpa = (C::entry_phys(raw) & !cover_mask) | (gpa & cover_mask);
                return Some((hpa, C::entry_perms(raw)));
            }
            cur = pool.resolve(C::entry_phys(raw))?;
            lvl -= 1;
        }
    }
}

pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const POOL_TABLES: usize = 8;
    const POOL_BASE: u64 = 0x10_0000;

    // Fixture pool in static storage: 8 tables x 4 KiB is too
    // large for a kernel-test stack. Tests are single-threaded
    // fixture runs; each resets `used` before use.
    static mut TABLES: [[u64; ENTRIES_PER_TABLE]; POOL_TABLES] =
        [[0; ENTRIES_PER_TABLE]; POOL_TABLES];

    struct FixturePool {
        used: usize,
    }

    impl PagePool for FixturePool {
        fn alloc(&mut self) -> Option<usize> {
            if self.used >= POOL_TABLES {
                return None;
            }
            let idx = self.used;
            self.used += 1;
            Some(idx)
        }
        fn phys(&self, idx: usize) -> u64 {
            POOL_BASE + (idx as u64) * PAGE_SIZE
        }
        fn resolve(&self, phys: u64) -> Option<usize> {
            if phys < POOL_BASE {
                return None;
            }
            let idx = ((phys - POOL_BASE) / PAGE_SIZE) as usize;
            if idx < self.used && phys & (PAGE_SIZE - 1) == 0 {
                Some(idx)
            } else {
                None
            }
        }
        fn table(&self, idx: usize) -> &[u64; ENTRIES_PER_TABLE] {
            // SAFETY: fixture-only static, single-threaded tests.
            unsafe { &*core::ptr::addr_of!(TABLES[idx]) }
        }
        fn table_mut(&mut self, idx: usize) -> &mut [u64; ENTRIES_PER_TABLE] {
            // SAFETY: fixture-only static, single-threaded tests.
            unsafe { &mut *core::ptr::addr_of_mut!(TABLES[idx]) }
        }
    }

    fn smoke_slat_ept_map_lookup_unmap() -> TestResult {
        let mut pool = FixturePool { used: 0 };
        let mut b = match SlatBuilder::<EptCodec>::new(&mut pool) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("EPT builder root alloc failed"),
        };
        if b.root_phys(&pool) != POOL_BASE {
            return TestResult::Fail("EPT root phys mismatch");
        }
        // 3 pages at GPA 0x200000 -> HPA 0x400000, RW.
        if b.map_range(
            &mut pool,
            0x20_0000,
            0x40_0000,
            0x3000,
            Perms::RW,
            EPT_CACHE_WB,
        )
        .is_err()
        {
            return TestResult::Fail("EPT map_range failed");
        }
        match b.lookup(&pool, 0x20_1234) {
            Some((0x40_1234, p)) if p == Perms::RW => {}
            _ => return TestResult::Fail("EPT lookup mismatch"),
        }
        if b.lookup(&pool, 0x20_3000).is_some() {
            return TestResult::Fail("EPT lookup past mapping must miss");
        }
        if b.unmap_range(&mut pool, 0x20_1000, 0x1000).is_err()
            || b.lookup(&pool, 0x20_1000).is_some()
            || b.lookup(&pool, 0x20_0000).is_none()
        {
            return TestResult::Fail("EPT unmap mismatch");
        }
        TestResult::Pass
    }

    fn smoke_slat_npt_large_and_errors() -> TestResult {
        let mut pool = FixturePool { used: 0 };
        let mut b = match SlatBuilder::<NptCodec>::new(&mut pool) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("NPT builder root alloc failed"),
        };
        // 2 MiB RX large leaf at GPA 0x40000000.
        if b.map_range(&mut pool, 0x4000_0000, 0x8000_0000, LARGE_2M, Perms::RX, 0)
            .is_err()
        {
            return TestResult::Fail("NPT large map failed");
        }
        match b.lookup(&pool, 0x4000_0000 + 0x1F_FFFF) {
            Some((hpa, p)) if hpa == 0x8000_0000 + 0x1F_FFFF && p == Perms::RX => {}
            _ => return TestResult::Fail("NPT large lookup mismatch"),
        }
        // Partial unmap of the large leaf must refuse.
        if b.unmap_range(&mut pool, 0x4000_0000, PAGE_SIZE) != Err(SlatError::PartialLargeLeaf) {
            return TestResult::Fail("NPT partial large unmap must error");
        }
        // Misaligned range must refuse.
        if b.map_range(&mut pool, 0x1234, 0x4000, PAGE_SIZE, Perms::RW, 0)
            != Err(SlatError::BadRange)
        {
            return TestResult::Fail("misaligned map must error");
        }
        // Full unmap works.
        if b.unmap_range(&mut pool, 0x4000_0000, LARGE_2M).is_err()
            || b.lookup(&pool, 0x4000_0000).is_some()
        {
            return TestResult::Fail("NPT large unmap mismatch");
        }
        TestResult::Pass
    }

    /// A mapping that runs out of tables part-way leaves none of
    /// its leaves behind, keeps what was mapped before it, and
    /// leaves the builder usable.
    fn slat_failed_map_leaves_nothing<C: SlatCodec>(cache: u8) -> Result<(), &'static str> {
        // Room for the root and one table of each lower level.
        let mut pool = FixturePool {
            used: POOL_TABLES - 4,
        };
        let mut b =
            SlatBuilder::<C>::new(&mut pool).map_err(|_| "rollback builder root alloc failed")?;
        b.map_range(&mut pool, 0x1F_0000, 0x90_0000, PAGE_SIZE, Perms::RW, cache)
            .map_err(|_| "map before the failing one failed")?;
        // One contiguous run across a 2 MiB boundary: its first
        // two pages fit the table there is, the third needs a new
        // one.
        if b.map_range(&mut pool, 0x1F_E000, 0x40_0000, 0x4000, Perms::RW, cache)
            != Err(SlatError::OutOfTables)
        {
            return Err("a map without tables must report OutOfTables");
        }
        for page in 0..4 {
            if b.lookup(&pool, 0x1F_E000 + page * PAGE_SIZE).is_some() {
                return Err("a failed map left a leaf behind");
            }
        }
        if b.lookup(&pool, 0x1F_0000).map(|(hpa, _)| hpa) != Some(0x90_0000) {
            return Err("a failed map removed an earlier mapping");
        }
        // The part that fits maps once it is asked for alone.
        b.map_range(&mut pool, 0x1F_E000, 0x40_0000, 0x2000, Perms::RW, cache)
            .map_err(|_| "map after the failed one failed")?;
        if b.lookup(&pool, 0x1F_F000).map(|(hpa, _)| hpa) != Some(0x40_1000) {
            return Err("map after the failed one mismatch");
        }
        Ok(())
    }

    fn smoke_slat_failed_map_leaves_nothing() -> TestResult {
        for outcome in [
            slat_failed_map_leaves_nothing::<EptCodec>(EPT_CACHE_WB),
            slat_failed_map_leaves_nothing::<NptCodec>(0),
        ] {
            if let Err(what) = outcome {
                return TestResult::Fail(what);
            }
        }
        TestResult::Pass
    }

    kernel_test_in!("arch/slat", smoke_slat_failed_map_leaves_nothing);
    kernel_test_in!("arch/slat", smoke_slat_ept_map_lookup_unmap);
    kernel_test_in!("arch/slat", smoke_slat_npt_large_and_errors);
}
