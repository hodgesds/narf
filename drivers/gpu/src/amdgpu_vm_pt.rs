// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: GPU mappings use requester DMA runs, not CPU backing.

//! Walks and updates of a client's page tables, after Linux's
//! `amdgpu_vm_pt.c`.
//!
//! A mapping is written fragment by fragment (`amdgpu_vm_pte_fragment`): the
//! largest naturally aligned blocks that are contiguous on both sides. A
//! fragment goes to the highest level whose entry is no larger than it
//! (`amdgpu_vm_ptes_update`), so 2 MiB of contiguous memory is one entry of
//! PDB0, marked `AMDGPU_PDE_PTE`, and has no table of its own.
//!
//! Tables come with the first entry in them and go with the last one. Every
//! table that leaves the tree is handed to `VmInner::release`, which keeps it
//! until no job of this space can walk it. The TLB sequence is raised before,
//! so that the next job flushes what the hubs cached of it.
use super::*;
use narf_lib::tcb_map::{TcbChunks, TcbMap};

/// `max_frag` of `amdgpu_vm_pte_fragment` from Vega 10 on: the most that
/// `AMDGPU_PTE_FRAG` holds.
const MAX_FRAGMENT: u32 = 31;

/// Entries that one hold of the table lock writes, at least. The lock is
/// IRQ-safe, so a long range is written and cleared in steps; the card gate
/// keeps other edits of the space out between them.
const ENTRIES_PER_HOLD: u64 = 512;

/// The address field of an entry.
const ADDRESS: u64 = GMC_HOLE_MASK & !(GPU_PAGE_SIZE - 1);

impl Level {
    /// The level that entries of this one point at.
    pub(super) fn below(self) -> Option<Level> {
        Level::ALL.get(self as usize + 1).copied()
    }
}

impl PteFormat {
    /// Whether `entry`, which points at no table, translates by itself: a
    /// valid entry, or one of a PRT range.
    pub(super) const fn translates(self, entry: u64) -> bool {
        let prt = match self {
            PteFormat::Nv10 => PTE_PRT,
            PteFormat::Gfx12 => PTE_PRT_GFX12,
        };
        entry & (PTE_VALID | prt) != 0
    }

    /// What `amdgpu_vm_pt_clear` writes into the entries of `level`.
    pub(super) const fn invalid(self, level: Level) -> u64 {
        match level {
            Level::Ptb => PTE_EXECUTABLE,
            _ => self.pde_pte(),
        }
    }
}

/// Naturally aligned pages that lie in a row on both sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Fragment {
    /// The first page, as a number in the address space.
    pub(super) first: u64,
    /// log2 of the number of pages.
    pub(super) order: u32,
    pub(super) phys: u64,
}

/// The fragments of `mapping`, in order. `address` gives the device address
/// of a byte of the buffer and how many device bytes from there are contiguous.
pub(super) fn fragments<'a>(
    mapping: &'a Mapping,
    address: &'a dyn Fn(u64) -> Option<(u64, u64)>,
) -> impl Iterator<Item = Result<Fragment, FsError>> + 'a {
    let pages = mapping.size / GPU_PAGE_SIZE;
    let mut page = 0;
    core::iter::from_fn(move || {
        if page >= pages {
            return None;
        }
        let fragment = fragment_at(mapping, address, page, pages - page);
        page = match &fragment {
            Ok(fragment) => page + (1 << fragment.order),
            Err(_) => pages,
        };
        Some(fragment)
    })
}

fn fragment_at(
    mapping: &Mapping,
    address: &dyn Fn(u64) -> Option<(u64, u64)>,
    page: u64,
    left: u64,
) -> Result<Fragment, FsError> {
    let delta = page * GPU_PAGE_SIZE;
    let (phys, bytes) = address(mapping.offset + delta).ok_or(FsError::InvalidData)?;
    let run = (bytes / GPU_PAGE_SIZE).min(left);
    if run == 0 {
        return Err(FsError::InvalidData);
    }
    make_pte(phys, 0)?;
    let first = (mapping.va + delta) >> GPU_PAGE_SHIFT;
    let aligned = (first | (phys >> GPU_PAGE_SHIFT)).trailing_zeros();
    let order = run.ilog2().min(aligned).min(MAX_FRAGMENT);
    make_pte(phys + ((1u64 << order) - 1) * GPU_PAGE_SIZE, 0)?;
    Ok(Fragment { first, order, phys })
}

// The ioctl grows the tree under the VM lock and a worker can retire it.
// Keep both sets of owners in the shared arena. A single B-tree node used
// a whole 4 KiB atomic slab block, and one walk can need three of them.
// NARF (https://github.com/hodgesds/narf), lib/src/tcb_map.rs at a4e7cff508.
type Detached = TcbChunks<Node>;

/// A table and those that its entries point at, by entry.
#[derive(Debug)]
pub(super) struct Node {
    pub(super) table: PageTable,
    pub(super) children: TcbMap<u64, Node>,
    /// Entries of this table that translate by themselves.
    leaves: u64,
}

/// What a clear took out of the tree.
#[derive(Default)]
struct Cleared {
    tables: Detached,
    /// An entry that a hub may have cached is gone.
    any: bool,
}

impl Node {
    pub(super) fn new(table: PageTable) -> Self {
        Node {
            table,
            children: TcbMap::new(),
            leaves: 0,
        }
    }

    /// The tables of this subtree, this one included.
    pub(super) fn tables(&self) -> u64 {
        1 + self.children.values().map(Node::tables).sum::<u64>()
    }

    fn is_empty(&self) -> bool {
        self.leaves == 0 && self.children.is_empty()
    }

    pub(super) fn read(&self, index: u64) -> u64 {
        assert!(index < self.table.entries, "page table index");
        // SAFETY: just checked.
        unsafe { self.table.read(index) }
    }

    fn set(&self, index: u64, value: u64) {
        assert!(index < self.table.entries, "page table index");
        // SAFETY: just checked.
        unsafe { self.table.write(index, value) };
    }

    /// The table that entry `index` of this one, at `level`, points at
    /// (`amdgpu_vm_pt_alloc`). In place of an entry that translates by itself
    /// comes a table that translates the same, complete before the entry
    /// points at it: jobs may run meanwhile.
    fn descend(
        &mut self,
        geometry: &Geometry,
        level: Level,
        index: u64,
        heap: Option<&TableHeap>,
    ) -> Result<&mut Node, FsError> {
        if !self.children.contains_key(&index) {
            let below = level.below().ok_or(FsError::InvalidData)?;
            let old = self.read(index);
            let split = geometry.format.translates(old);
            let table = if split {
                PageTable::filled(geometry, below, heap, &|i| {
                    split_entry(geometry, level, below, old, i)
                })?
            } else {
                PageTable::new(geometry, below, heap)?
            };
            let pde = table.pde()?;
            let mut child = Node::new(table);
            if split {
                child.leaves = child.table.entries;
                self.leaves -= 1;
            }
            // Retain the table before publishing its address to the hub.
            self.children.insert(index, child);
            self.set(index, pde);
        }
        self.children.get_mut(&index).ok_or(FsError::InvalidData)
    }

    /// Write `fragment` below this root, at the highest level whose entries
    /// are no larger. A table that it takes the place of goes to `freed`.
    /// Returns how many entries it took.
    fn map(
        &mut self,
        geometry: &Geometry,
        fragment: Fragment,
        flags: u64,
        heap: Option<&TableHeap>,
        freed: &mut Detached,
    ) -> Result<u64, FsError> {
        let va = fragment.first << GPU_PAGE_SHIFT;
        let mut node = self;
        let mut level = geometry.root_level;
        while geometry.level_shift(level) > fragment.order {
            node = node.descend(geometry, level, geometry.index_at(va, level), heap)?;
            level = level.below().ok_or(FsError::InvalidData)?;
        }
        let shift = geometry.level_shift(level);
        let mut entry = flags | pte_frag(u64::from(fragment.order));
        if level != Level::Ptb {
            entry |= geometry.format.pde_pte();
        }
        let first = geometry.index_at(va, level);
        let count = 1u64 << (fragment.order - shift);
        for i in 0..count {
            let index = first + i;
            let table = node.children.remove(&index);
            if table.is_some() || !geometry.format.translates(node.read(index)) {
                node.leaves += 1;
            }
            // A PRT entry has no address.
            let step = if flags & PTE_VALID != 0 {
                (i << shift) * GPU_PAGE_SIZE
            } else {
                0
            };
            node.set(index, entry | (fragment.phys + step));
            freed.extend(table);
        }
        Ok(count)
    }

    /// Give the pages `from..to` of this table, which one fragment covered,
    /// the fragments that they form without the rest of it.
    fn refragment(&self, geometry: &Geometry, level: Level, from: u64, to: u64) {
        let shift = geometry.level_shift(level);
        let mut page = from;
        while page < to {
            let order = (to - page).ilog2().min(page.trailing_zeros());
            let end = page + (1 << order);
            while page < end {
                let index = geometry.index_at(page << GPU_PAGE_SHIFT, level);
                let entry = self.read(index) & !pte_frag(0x1f);
                self.set(index, entry | pte_frag(u64::from(order)));
                page += 1 << shift;
            }
        }
    }

    /// Let no entry and no fragment reach across the start of page `page`, so
    /// that what lies on one side of it can change alone. Every translation
    /// stays as it is.
    pub(super) fn cut(
        &mut self,
        geometry: &Geometry,
        page: u64,
        heap: Option<&TableHeap>,
    ) -> Result<(), FsError> {
        let va = page << GPU_PAGE_SHIFT;
        let mut node = self;
        let mut level = geometry.root_level;
        loop {
            let index = geometry.index_at(va, level);
            if !node.children.contains_key(&index) {
                let entry = node.read(index);
                if !geometry.format.translates(entry) {
                    return Ok(());
                }
                let shift = geometry.level_shift(level);
                let order = (((entry >> 7) & 0x1f) as u32).max(shift);
                let start = (page >> order) << order;
                if start == page {
                    return Ok(());
                }
                let end = start + (1 << order);
                let here = (page >> shift) << shift;
                node.refragment(geometry, level, start, here);
                if here == page {
                    node.refragment(geometry, level, here, end);
                    return Ok(());
                }
                let next = here + (1 << shift);
                node.refragment(geometry, level, here, next);
                node.refragment(geometry, level, next, end);
            }
            node = node.descend(geometry, level, index, heap)?;
            level = level.below().ok_or(FsError::InvalidData)?;
        }
    }

    /// Give page `page`, if it is mapped, an entry of a leaf table. Returns the
    /// first page after that table.
    fn expand(
        &mut self,
        geometry: &Geometry,
        page: u64,
        heap: Option<&TableHeap>,
    ) -> Result<u64, FsError> {
        let va = page << GPU_PAGE_SHIFT;
        let mut node = self;
        let mut level = geometry.root_level;
        while let Some(below) = level.below() {
            let index = geometry.index_at(va, level);
            if !node.children.contains_key(&index) && !geometry.format.translates(node.read(index))
            {
                break;
            }
            node = node.descend(geometry, level, index, heap)?;
            level = below;
        }
        // The end of the entry above, or of the hole.
        let span = match level {
            Level::Ptb => geometry.block_size,
            _ => geometry.level_shift(level),
        };
        Ok(((page >> span) + 1) << span)
    }

    /// Take over the entries and the tables of `new`, the table of the same
    /// addresses in a tree that was built apart ([`VmInner::build_tables`]).
    /// Nothing here translates what they map. An empty table that one of its
    /// entries takes the place of goes to `freed`.
    fn graft(&mut self, geometry: &Geometry, mut new: Node, freed: &mut Detached) {
        for index in 0..new.table.entries {
            let entry = new.read(index);
            if let Some(child) = new.children.remove(&index) {
                if let Some(mine) = self.children.get_mut(&index) {
                    mine.graft(geometry, child, freed);
                    continue;
                }
                if geometry.format.translates(self.read(index)) {
                    self.leaves -= 1;
                }
                // Leads to `child`, whose entries are complete.
                self.children.insert(index, child);
                self.set(index, entry);
            } else if geometry.format.translates(entry) {
                let table = self.children.remove(&index);
                if table.is_some() || !geometry.format.translates(self.read(index)) {
                    self.leaves += 1;
                }
                self.set(index, entry);
                freed.extend(table);
            }
        }
    }

    /// Take the table at entry `index` out of the tree.
    fn detach(&mut self, geometry: &Geometry, level: Level, index: u64, cleared: &mut Cleared) {
        if let Some(child) = self.children.remove(&index) {
            self.set(index, geometry.format.invalid(level));
            cleared.tables.push(child);
            cleared.any = true;
        }
    }

    /// Clear pages `page..=last`, up to the end of one table of this subtree,
    /// whose root is at `level`. A table that the range covers goes as a
    /// whole, one that loses its last entry too. An entry that reaches out of
    /// the range is cleared with it ([`Node::cut`] leaves none). Returns the
    /// page to go on at.
    fn clear(
        &mut self,
        geometry: &Geometry,
        level: Level,
        mut page: u64,
        last: u64,
        cleared: &mut Cleared,
    ) -> u64 {
        let shift = geometry.level_shift(level);
        loop {
            let index = geometry.index_at(page << GPU_PAGE_SHIFT, level);
            let start = (page >> shift) << shift;
            let end = start + (1 << shift);
            if let Some(child) = self.children.get_mut(&index) {
                if let Some(below) = level.below().filter(|_| page != start || end - 1 > last) {
                    let next = child.clear(geometry, below, page, last, cleared);
                    if child.is_empty() {
                        self.detach(geometry, level, index, cleared);
                    }
                    return next;
                }
                self.detach(geometry, level, index, cleared);
            } else if geometry.format.translates(self.read(index)) {
                self.set(index, geometry.format.invalid(level));
                self.leaves -= 1;
                cleared.any = true;
            }
            page = end;
            if page > last || index + 1 == self.table.entries {
                return page;
            }
        }
    }
}

/// Entry `i` of the table that takes the place of `old`, an entry of `level`
/// that translates by itself. The new table is one fragment.
fn split_entry(geometry: &Geometry, level: Level, below: Level, old: u64, i: u64) -> u64 {
    let valid = old & PTE_VALID != 0;
    let mut entry = old & !pte_frag(0x1f);
    // GMC 12 marks a PRT entry of a leaf table with that bit too.
    if below == Level::Ptb && (valid || geometry.format == PteFormat::Nv10) {
        entry &= !geometry.format.pde_pte();
    }
    if valid {
        let phys = (old & ADDRESS) + (i << geometry.level_shift(below)) * GPU_PAGE_SIZE;
        entry = (entry & !ADDRESS) | phys;
    }
    entry | pte_frag(u64::from(geometry.level_shift(level)))
}

impl VmInner {
    /// Write the entries for `mapping`, creating tables as needed.
    pub(super) fn materialise(
        &self,
        mapping: &Mapping,
        address: &dyn Fn(u64) -> Option<(u64, u64)>,
        system: bool,
        bo_flags: u64,
    ) -> Result<(), FsError> {
        let flags = self
            .geometry
            .format
            .pte_flags(base_flags(system), mapping.vm_flags, bo_flags);
        self.write_fragments(&mut fragments(mapping, address), flags, true)
    }

    /// The entries for `mapping` in a tree of their own, for [`Self::graft`]
    /// to add to this space's. This is the part of a mapping that can fail, and
    /// it changes nothing.
    pub(super) fn build_tables(
        &self,
        mapping: &Mapping,
        address: &dyn Fn(u64) -> Option<(u64, u64)>,
        system: bool,
        bo_flags: u64,
    ) -> Result<Node, FsError> {
        let flags = self
            .geometry
            .format
            .pte_flags(base_flags(system), mapping.vm_flags, bo_flags);
        let heap = self.heap_for(self.root.lock().as_ref())?;
        let mut pieces = fragments(mapping, address);
        let mut tree = None;
        // A tree of one mapping has no table that another takes the place of.
        let mut freed = Detached::new();
        while Self::write_step(
            &self.geometry,
            &mut tree,
            heap.as_ref(),
            &mut pieces,
            flags,
            &mut freed,
        )? {}
        if let Some(heap) = &heap {
            commit(heap);
        }
        tree.ok_or(FsError::InvalidData)
    }

    /// Add `tree`, from [`Self::build_tables`], to this space's tables.
    pub(super) fn graft(&self, tree: Node) {
        let mut freed = Detached::new();
        {
            let mut root = self.root.lock();
            match root.as_mut() {
                Some(root) => root.graft(&self.geometry, tree, &mut freed),
                None => *root = Some(tree),
            }
            if let Some(heap) = self.committed_heap() {
                commit(&heap);
            }
        }
        self.retire_tables(freed);
    }

    /// Rewrite an existing mapping after a coordinated move
    /// ([`Self::prepare_move`] made its tables). The card gate excludes VA
    /// mutation, and the caller holds what the old entries pointed at for the
    /// jobs that still use them.
    pub(super) fn rewrite(
        &self,
        mapping: &Mapping,
        placement: &crate::amdgpu_gem::GemPlacement,
        bo_flags: u64,
    ) {
        let flags = self.geometry.format.pte_flags(
            base_flags(placement.system),
            mapping.vm_flags,
            bo_flags,
        );
        let address = |offset| placement.gpu_run(offset);
        self.write_fragments(&mut fragments(mapping, &address), flags, false)
            .expect("relocation validates addresses and prepares page tables");
    }

    /// Give every page of `mapping` an entry of a leaf table, so that
    /// [`Self::rewrite`] needs no memory whatever the new placement looks
    /// like. The translations do not change. While a dGPU's heap is withdrawn
    /// (suspend moves buffers then) the tables are in system memory, until
    /// `place_tables` moves them.
    pub(super) fn prepare_move(&self, mapping: &Mapping) -> Result<(), FsError> {
        let mut page = mapping.va >> GPU_PAGE_SHIFT;
        let end = page + mapping.size / GPU_PAGE_SIZE;
        while page < end {
            let mut root = self.root.lock();
            let heap = self.committed_heap();
            let Some(node) = root.as_mut() else {
                return Ok(());
            };
            let next = node.expand(&self.geometry, page, heap.as_ref());
            if let Some(heap) = &heap {
                commit(heap);
            }
            page = next?;
        }
        Ok(())
    }

    /// `grow`: the tables may be missing, and new ones go where the space's
    /// tables are.
    pub(super) fn write_fragments(
        &self,
        fragments: &mut dyn Iterator<Item = Result<Fragment, FsError>>,
        flags: u64,
        grow: bool,
    ) -> Result<(), FsError> {
        let mut freed = Detached::new();
        let result = loop {
            let mut root = self.root.lock();
            let heap = if grow {
                match self.heap_for(root.as_ref()) {
                    Ok(heap) => heap,
                    Err(error) => break Err(error),
                }
            } else {
                self.committed_heap()
            };
            let step = Self::write_step(
                &self.geometry,
                &mut root,
                heap.as_ref(),
                fragments,
                flags,
                &mut freed,
            );
            if let Some(heap) = &heap {
                commit(heap);
            }
            match step {
                Ok(true) => {}
                Ok(false) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        self.retire_tables(freed);
        result
    }

    /// Write about [`ENTRIES_PER_HOLD`] entries; false once none is left.
    fn write_step(
        geometry: &Geometry,
        root: &mut Option<Node>,
        heap: Option<&TableHeap>,
        fragments: &mut dyn Iterator<Item = Result<Fragment, FsError>>,
        flags: u64,
        freed: &mut Detached,
    ) -> Result<bool, FsError> {
        let mut written = 0;
        while written < ENTRIES_PER_HOLD {
            let Some(fragment) = fragments.next() else {
                return Ok(false);
            };
            let fragment = fragment?;
            if root.is_none() {
                let table = PageTable::new(geometry, geometry.root_level, heap)?;
                *root = Some(Node::new(table));
            }
            let root = root.as_mut().ok_or(FsError::InvalidData)?;
            written += root.map(geometry, fragment, flags, heap, freed)?;
        }
        Ok(true)
    }

    /// Make both ends of `[va, va + size)` ends of an entry, before the range
    /// is cleared or replaced: in the tables, and in those that an edit before
    /// this one still has to add. The only step of such an edit that needs
    /// memory: ENOMEM leaves every translation as it was. Jobs may run
    /// meanwhile.
    pub(super) fn cut_range(&self, va: u64, size: u64) -> Result<(), FsError> {
        for at in [va, va + size] {
            let mut root = self.root.lock();
            let heap = self.committed_heap();
            let Some(node) = root.as_mut() else {
                break;
            };
            let cut = node.cut(&self.geometry, at >> GPU_PAGE_SHIFT, heap.as_ref());
            if let Some(heap) = &heap {
                commit(heap);
            }
            cut?;
        }
        for at in [va, va + size] {
            self.cut_queued(at >> GPU_PAGE_SHIFT)?;
        }
        Ok(())
    }

    /// Restore the invalid pattern over `[va, va + size)`, whose ends
    /// [`Self::cut_range`] or the mappings themselves made, and free the
    /// tables that no longer hold anything. The work follows the tables that
    /// exist, not the size of the range. Entries that were live, a PRT range's
    /// too, count in the TLB sequence, as Linux flushes for every mapping
    /// `amdgpu_vm_clear_freed` clears.
    pub(super) fn dematerialise(&self, va: u64, size: u64) {
        // The tables a running job may still walk outlive it.
        self.release(self.take_entries(va, size));
    }

    /// [`Self::dematerialise`] that gives the caller the tables which no longer
    /// hold anything.
    pub(super) fn take_entries(&self, va: u64, size: u64) -> Detached {
        let pages = size / GPU_PAGE_SIZE;
        if pages == 0 {
            return Detached::new();
        }
        let mut page = va / GPU_PAGE_SIZE;
        let last = page + (pages - 1);
        let mut cleared = Cleared::default();
        while page <= last {
            let mut root = self.root.lock();
            let heap = self.committed_heap();
            let Some(node) = root.as_mut() else {
                break;
            };
            page = node.clear(
                &self.geometry,
                self.geometry.root_level,
                page,
                last,
                &mut cleared,
            );
            if node.is_empty() {
                cleared.tables.extend(root.take());
            }
            if let Some(heap) = &heap {
                commit(heap);
            }
        }
        if cleared.any {
            self.tlb_seq
                .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        }
        cleared.tables
    }

    /// Hold tables that left the tree until no job can walk them, and have the
    /// next one flush what was cached of them.
    fn retire_tables(&self, tables: Detached) {
        if tables.is_empty() {
            return;
        }
        self.tlb_seq
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        self.release(tables);
    }
}
