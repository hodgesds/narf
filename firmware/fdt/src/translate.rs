// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/of/address.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/c7e6e95444f8ce006354c276220cbcf1948d086a/drivers/of/address.c
//   Original authors: Benjamin Herrenschmidt (of_translate_address, from
//   arch/powerpc/kernel/prom_parse.c), Grant Likely (move to drivers/of).
//   The Linux file carries no copyright line of its own.
// Modified for NARF. Attribution updated 2026-12-12.

//! `reg` address translation through parent `ranges` (DTSpec 2.3.8).
//!
//! A node's `reg` is an address on its parent's bus. Reaching a CPU
//! physical address means walking up through every ancestor below the
//! root and mapping the address through that ancestor's `ranges`:
//!
//! * `ranges` absent: the bus is not memory mapped, the address cannot
//!   be translated (Linux `of_translate_one` returns failure).
//! * `ranges` empty: 1:1 translation at that level.
//! * otherwise: the first `<child-addr parent-addr size>` entry whose
//!   child window holds the address wins; the address is rebased onto
//!   the parent window (`of_bus_default_map` + `of_bus_default_translate`).
//!
//! This is the generic ("default") bus only. Addresses wider than two
//! cells (PCI, ISA) are rejected rather than mistranslated. On the
//! Raspberry Pi 4 this turns the `/soc` bus addresses (`0x7e201000` for
//! the PL011) into the ARM physical ones (`0xfe201000`).
//!
//! The same ancestor walk carries `dma-ranges` (DTSpec 2.3.9, Linux
//! `of_dma_get_range`): the nearest ancestor bus declaring the
//! property bounds and rebases the DMA addresses its children may
//! use. On the Pi 4 `emmc2bus` declares
//! `dma-ranges = <0x0 0xc0000000 0x0 0x0 0x40000000>` — the EMMC2
//! host reaches only the first GiB of CPU RAM, at bus addresses
//! offset by `0xc0000000` (the firmware rewrites the property per
//! SoC revision, so the values must come from the tree, never from
//! constants).

use crate::{walk_impl, Cells, Path, PropIter, MAX_PATH_DEPTH};

/// The bus context of the node a walker callback is visiting: for every
/// ancestor (root first, parent last) its own `#address-cells` /
/// `#size-cells` and its `ranges` property.
#[derive(Copy, Clone, Debug)]
pub struct Translator<'a> {
    /// `cells[i]` is ancestor `i`'s own cells (what its children use).
    pub(crate) cells: &'a [Cells],
    /// `ranges[i]` is ancestor `i`'s `ranges` (`None` when absent).
    pub(crate) ranges: &'a [Option<&'a [u8]>],
    /// `dma_ranges[i]` is ancestor `i`'s `dma-ranges` (`None` when
    /// absent; `Some(&[])` is the empty, identity form).
    pub(crate) dma_ranges: &'a [Option<&'a [u8]>],
}

/// One `dma-ranges` window: DMA (bus) addresses
/// `[bus_addr, bus_addr + size)` reach CPU physical addresses
/// `[cpu_addr, cpu_addr + size)`. `size == u64::MAX` is the empty
/// property's identity window.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DmaRange {
    pub bus_addr: u64,
    pub cpu_addr: u64,
    pub size: u64,
}

impl DmaRange {
    /// Bus address for a CPU physical buffer of `len` bytes, or
    /// `None` when the buffer is not wholly inside the window —
    /// handing the device such an address would corrupt memory
    /// outside the window, so callers must refuse (PIO fallback).
    pub fn translate_cpu(&self, phys: u64, len: u64) -> Option<u64> {
        let off = phys.checked_sub(self.cpu_addr)?;
        if off.checked_add(len)? > self.size {
            return None;
        }
        self.bus_addr.checked_add(off)
    }

    /// Highest CPU physical address inside the window, as an
    /// allocation mask bound (saturating for the identity window).
    pub fn cpu_end_mask(&self) -> u64 {
        self.cpu_addr
            .checked_add(self.size)
            .map(|end| end.saturating_sub(1))
            .unwrap_or(u64::MAX)
    }
}

/// Big-endian number of `cells` 32-bit cells at `bytes[off..]`, or
/// `None` when it does not fit a `u64` or the slice is short.
fn read_number(bytes: &[u8], off: usize, cells: u32) -> Option<u64> {
    if cells > 2 {
        return None;
    }
    let len = cells as usize * 4;
    let raw = bytes.get(off..off.checked_add(len)?)?;
    Some(raw.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64))
}

impl Translator<'_> {
    /// Translate a bus address of the visited node (as decoded from its
    /// `reg` with the walker's `Cells`) into a CPU physical address.
    /// `None` when some ancestor has no `ranges`, no `ranges` entry
    /// covers the address, or a bus uses more than two address cells.
    pub fn translate(&self, addr: u64) -> Option<u64> {
        self.translate_through(self.ranges, false, addr)
    }

    /// Translate a DMA address on the visited node's parent bus into a CPU
    /// physical address, through every ancestor's `dma-ranges` (Linux
    /// `of_translate_dma_address`). This is how the parent addresses of a
    /// node's own `dma-ranges` are read; its `reg` and `ranges` go through
    /// [`Self::translate`]. A bus that declares no `dma-ranges` passes DMA
    /// through unchanged, as an empty one does: unlike `ranges`, its absence
    /// is no refusal (the `dma-ranges` exception in `of_translate_one`).
    /// `None` when a declared one does not cover the address, or a bus uses
    /// more than two address cells. The walk goes up the tree: a "dma-mem"
    /// parent that a node names in `interconnects` is not followed.
    pub fn translate_dma(&self, addr: u64) -> Option<u64> {
        self.translate_through(self.dma_ranges, true, addr)
    }

    /// The walk of [`Self::translate`] over the ancestors' `windows`. A bus
    /// without the property passes an address through or refuses it.
    fn translate_through(
        &self,
        windows: &[Option<&[u8]>],
        absent_passes: bool,
        addr: u64,
    ) -> Option<u64> {
        let depth = self.cells.len().min(windows.len());
        if depth == 0 {
            return None;
        }
        let mut a = addr;
        // Ancestor `i` (1 = top-level node, depth - 1 = parent) maps its
        // children's addresses onto ancestor `i - 1`'s bus.
        for i in (1..depth).rev() {
            let na = self.cells[i].address;
            let ns = self.cells[i].size;
            let pna = self.cells[i - 1].address;
            if na == 0 || na > 2 || pna == 0 || pna > 2 {
                return None;
            }
            let ranges = match windows[i] {
                Some(ranges) => ranges,
                None if absent_passes => &[],
                None => return None,
            };
            if !ranges.is_empty() {
                a = map_through(ranges, a, na, ns, pna)?;
            }
            // `of_bus_default_translate` writes the result into `pna`
            // cells; a one-cell parent bus keeps the low 32 bits.
            if pna == 1 {
                a &= 0xffff_ffff;
            }
        }
        Some(a)
    }

    /// `reg` entry `index` of the visited node, decoded with `cells` (the
    /// walker's parent cells) and translated to a CPU physical address.
    /// Returns `(address, size)`.
    pub fn translate_reg(&self, cells: Cells, reg: &[u8], index: usize) -> Option<(u64, u64)> {
        let (addr, size) = cells.read_one_reg(reg, index.checked_mul(cells.entry_bytes())?)?;
        Some((self.translate(addr)?, size))
    }

    /// The `dma-ranges` window governing the visited node's DMA
    /// (Linux `of_dma_get_range`): the nearest ancestor bus
    /// declaring the property wins; its first entry is the window
    /// (Linux likewise derives the bus DMA limit and offset from
    /// the first entry). An empty property is the identity window.
    /// `None` when no ancestor declares `dma-ranges`, or the entry
    /// is malformed (wrong length, >2-cell addresses, zero size) —
    /// callers must treat that as "DMA window unknown", never as
    /// identity.
    pub fn dma_range(&self) -> Option<DmaRange> {
        let depth = self.cells.len().min(self.dma_ranges.len());
        // Ancestor `depth - 1` is the parent bus; the root (0) can
        // carry the property for top-level buses' children only
        // through those buses, so start at the parent.
        for i in (1..depth).rev() {
            let Some(raw) = self.dma_ranges[i] else {
                continue;
            };
            if raw.is_empty() {
                return Some(DmaRange {
                    bus_addr: 0,
                    cpu_addr: 0,
                    size: u64::MAX,
                });
            }
            let na = self.cells[i].address;
            let ns = self.cells[i].size;
            let pna = self.cells[i - 1].address;
            if na == 0 || na > 2 || pna == 0 || pna > 2 || ns == 0 || ns > 2 {
                return None;
            }
            let entry = (na + pna + ns) as usize * 4;
            if raw.len() < entry || raw.len() % entry != 0 {
                return None;
            }
            let bus_addr = read_number(raw, 0, na)?;
            let cpu_addr = read_number(raw, na as usize * 4, pna)?;
            let size = read_number(raw, (na + pna) as usize * 4, ns)?;
            if size == 0 {
                return None;
            }
            return Some(DmaRange {
                bus_addr,
                cpu_addr,
                size,
            });
        }
        None
    }
}

/// One `ranges` hop: the address rebased from the first entry whose child
/// window `[child, child + size)` holds it.
fn map_through(ranges: &[u8], addr: u64, na: u32, ns: u32, pna: u32) -> Option<u64> {
    let entry = (na + pna + ns) as usize * 4;
    let mut off = 0usize;
    while off + entry <= ranges.len() {
        let child = read_number(ranges, off, na)?;
        let parent = read_number(ranges, off + na as usize * 4, pna)?;
        let size = read_number(ranges, off + (na + pna) as usize * 4, ns)?;
        if addr >= child && addr - child < size {
            return parent.checked_add(addr - child);
        }
        off += entry;
    }
    None
}

/// Like [`crate::walk_with_cells`], but also hands the callback the
/// [`Translator`] for the visited node's bus.
pub fn walk_with_translation<F>(blob: &[u8], f: F)
where
    F: FnMut(&Path<'_>, PropIter<'_>, Cells, &Translator<'_>),
{
    walk_impl(blob, f);
}

/// `reg` entry `index` of the node at `path` (a full path such as
/// `/soc/serial@7e201000`), translated to a CPU physical address.
/// `(address, size)`; `None` when the node or entry is missing or the
/// address does not translate.
pub fn node_reg(blob: &[u8], path: &str, index: usize) -> Option<(u64, u64)> {
    let mut segs = [""; MAX_PATH_DEPTH];
    let n = split_path(path, &mut segs)?;
    let mut out = None;
    walk_with_translation(blob, |p, props, cells, tr| {
        if out.is_some() || !p.matches(&segs[..n]) {
            return;
        }
        let mut found = None;
        for (name, value) in props {
            if name == "reg" {
                found = tr.translate_reg(cells, value, index);
                break;
            }
        }
        out = Some(found);
    });
    out.flatten()
}

/// Split a full node path (`/soc/serial@7e201000`, a trailing `/` allowed)
/// into its segments, for [`Path::matches`]. `None` for a relative path, the
/// root itself, an empty segment, or more than `MAX_PATH_DEPTH` segments.
pub(crate) fn split_path<'p>(path: &'p str, segs: &mut [&'p str; MAX_PATH_DEPTH]) -> Option<usize> {
    let want = path.trim_end_matches('/');
    if !want.starts_with('/') || want.len() < 2 {
        return None;
    }
    let mut n = 0usize;
    for seg in want[1..].split('/') {
        if n == MAX_PATH_DEPTH || seg.is_empty() {
            return None;
        }
        segs[n] = seg;
        n += 1;
    }
    Some(n)
}

#[path = "translate_tests.rs"]
mod tests;
