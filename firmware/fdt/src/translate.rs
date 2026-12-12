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
        let depth = self.cells.len().min(self.ranges.len());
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
            let ranges = self.ranges[i]?;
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
