// SPDX-License-Identifier: MIT OR Apache-2.0
//! CRIU `pagemap-<pid>.img` / `pages-<id>.img` decode + population
//! plan — the next executor-input sub-slice of #4157 (slice 1 of
//! #4054), on top of the mm/core decode ([`crate::mm_core`]).
//!
//! This module decodes only; [`crate::production`] consumes it. It decodes the pagemap, cross-
//! checks every run against the task's VMAs, accounts the raw pages
//! image byte-for-byte, and returns the ordered [`PopulationPlan`]
//! the executor will copy from. Restore is all-or-nothing, so every
//! refusal is decidable here, before any tree is built:
//!
//! - only `PE_PRESENT` runs are restorable in slice 1. `PE_PARENT`
//!   (pages live in a parent checkpoint this image set does not
//!   carry), `PE_LAZY` (pages arrive via the lazy-pages daemon), and
//!   the legacy `in_parent` marker refuse *by name*; unknown flag
//!   bits refuse rather than being dropped;
//! - a run must lie wholly inside one non-kernel-provided VMA from
//!   `mm-<pid>.img` — a pagemap pointing outside the address space,
//!   into `[vdso]`/`[vvar]`/`[vsyscall]`, or into a `PROT_NONE`
//!   guard is a corrupt or hostile image, not a shape to approximate;
//! - runs are page-aligned, non-empty, sorted, and non-overlapping;
//! - the pages image is accounted exactly: present runs consume
//!   `nr_pages * page_size` bytes each, in pagemap order, with
//!   `PE_PAYLOAD_ALIGNED` runs starting at the next page boundary.
//!   Trailing or missing bytes refuse — a truncated pages image must
//!   not silently zero-fill the tail of a restored process.
//!
//! Format grounding: upstream CRIU `images/pagemap.proto`
//! (`pagemap_head { pages_id = 1 }`, `pagemap_entry { vaddr = 1,
//! compat_nr_pages = 2, in_parent = 3, flags = 4, nr_pages = 5 }`)
//! and the `PE_*` flag bits from `criu/include/pagemap.h`
//! (checkpoint-restore/criu @ b4ebcc721708, the slice-0 pin).
//! `compat_nr_pages` is the pre-`nr_pages` uint32 count; when both
//! are present they must agree (or the compat field is the zero
//! placeholder newer dumpers write for counts that need 64 bits).
//! An entry with no `flags` field is present by implication — that
//! is how images predating the flags field read. Compressed-page
//! fields beyond the pinned subset refuse as unknown fields, and
//! the inventory gate already refuses `compress != 0` by name.
//! Nothing is guessed; unknown fields refuse (refuse-unknown).

use alloc::string::String;
use alloc::vec::Vec;

use crate::mm_core::MmEntry;
use crate::{as_bool, as_u32, as_u64, expect_kind, ImageKind, Refusal, Result, Wire};

/// `PE_PARENT`: pages are stored in a parent checkpoint.
pub const PE_PARENT: u32 = 1 << 0;
/// `PE_LAZY`: pages may be restored on demand by the lazy daemon.
pub const PE_LAZY: u32 = 1 << 1;
/// `PE_PRESENT`: pages are stored in this checkpoint's pages image.
pub const PE_PRESENT: u32 = 1 << 2;
/// `PE_PAYLOAD_ALIGNED`: this run's payload begins at the next
/// page boundary in the pages image; readers skip the padding.
pub const PE_PAYLOAD_ALIGNED: u32 = 1 << 3;
const PE_KNOWN: u32 = PE_PARENT | PE_LAZY | PE_PRESENT | PE_PAYLOAD_ALIGNED;

/// Caps for untrusted pagemap input (see crate-level caps). The page
/// cap bounds a hostile image's claimed footprint before the pages
/// image length check runs: 4M base pages is 16 GiB, far beyond any
/// single static process slice 1 restores.
pub const MAX_PAGEMAP_ENTRIES: usize = 1_000_000;
pub const MAX_PRESENT_PAGES: u64 = 4 * 1024 * 1024;

fn unsupported(what: String) -> Refusal {
    Refusal::UnsupportedImage { what }
}

fn invalid(what: String) -> Refusal {
    Refusal::InvalidImage { what }
}

fn required<T>(v: Option<T>, message: &'static str, field: u32) -> Result<T> {
    v.ok_or(Refusal::MissingField { message, field })
}

/// One decoded `pagemap_entry`, with the effective page count and
/// flags already resolved (compat count, implied-present).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagemapEntry {
    pub vaddr: u64,
    pub nr_pages: u64,
    pub flags: u32,
}

impl PagemapEntry {
    /// One past the last byte of the run at `page_size`.
    pub fn end(&self, page_size: u64) -> Option<u64> {
        self.nr_pages
            .checked_mul(page_size)
            .and_then(|bytes| self.vaddr.checked_add(bytes))
    }
    pub fn is_present(&self) -> bool {
        self.flags & PE_PRESENT != 0
    }
}

/// Decoded `pagemap-<pid>.img`: which pages image the runs draw
/// from, plus the runs in image order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pagemap {
    pub pages_id: u32,
    pub entries: Vec<PagemapEntry>,
}

fn parse_pagemap_head(entry: &[u8]) -> Result<u32> {
    let mut wire = Wire::new(entry);
    let mut pages_id = None;
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => pages_id = Some(as_u32("pagemap_head", field, value)?),
            _ => {
                return Err(Refusal::UnknownField {
                    message: "pagemap_head",
                    field,
                })
            }
        }
    }
    required(pages_id, "pagemap_head", 1)
}

fn parse_pagemap_entry(entry: &[u8]) -> Result<PagemapEntry> {
    let mut wire = Wire::new(entry);
    let (mut vaddr, mut compat_nr_pages, mut nr_pages) = (None, None, None);
    let (mut in_parent, mut flags) = (false, None);
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => vaddr = Some(as_u64("pagemap_entry", field, value)?),
            2 => compat_nr_pages = Some(as_u32("pagemap_entry", field, value)?),
            3 => in_parent = as_bool("pagemap_entry", field, value)?,
            4 => flags = Some(as_u32("pagemap_entry", field, value)?),
            5 => nr_pages = Some(as_u64("pagemap_entry", field, value)?),
            // Compressed-page fields (block sizes etc.) live beyond
            // the pinned subset; the inventory gate refuses
            // compress != 0, so reaching one here means an image
            // outside the subset — refuse, never approximate.
            _ => {
                return Err(Refusal::UnknownField {
                    message: "pagemap_entry",
                    field,
                })
            }
        }
    }
    let vaddr = required(vaddr, "pagemap_entry", 1)?;
    let compat = u64::from(required(compat_nr_pages, "pagemap_entry", 2)?);
    let nr_pages = match nr_pages {
        Some(n) => {
            if compat != 0 && compat != n {
                return Err(invalid(alloc::format!(
                    "pagemap run at {vaddr:#x}: compat_nr_pages {compat} disagrees \
                     with nr_pages {n}"
                )));
            }
            n
        }
        None => compat,
    };
    if nr_pages == 0 {
        return Err(invalid(alloc::format!(
            "pagemap run at {vaddr:#x} covers zero pages"
        )));
    }
    // No flags field: present by implication (pre-flags images).
    // in_parent is the legacy spelling of PE_PARENT and wins over
    // an implied or explicit present bit — the pages are not here.
    let mut flags = flags.unwrap_or(PE_PRESENT);
    if in_parent {
        flags |= PE_PARENT;
    }
    if flags & !PE_KNOWN != 0 {
        return Err(unsupported(alloc::format!(
            "pagemap run at {vaddr:#x} with unknown PE flags {:#x}",
            flags & !PE_KNOWN
        )));
    }
    Ok(PagemapEntry {
        vaddr,
        nr_pages,
        flags,
    })
}

/// Decode `pagemap-<pid>.img`: head entry first, then the runs.
pub fn parse_pagemap(bytes: &[u8]) -> Result<Pagemap> {
    let image = expect_kind(bytes, ImageKind::Pagemap)?;
    let (head, runs) = image.entries.split_first().ok_or(Refusal::EntryCount {
        message: "pagemap_head",
        got: 0,
    })?;
    if runs.len() > MAX_PAGEMAP_ENTRIES {
        return Err(Refusal::TooManyEntries);
    }
    let pages_id = parse_pagemap_head(head)?;
    let mut entries = Vec::with_capacity(runs.len());
    for run in runs {
        entries.push(parse_pagemap_entry(run)?);
    }
    Ok(Pagemap { pages_id, entries })
}

/// One run the executor copies: `nr_pages` pages from
/// `pages_offset` in the pages image to `vaddr` in the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRun {
    pub vaddr: u64,
    pub nr_pages: u64,
    pub pages_offset: u64,
}

/// The complete, validated population plan for slice 1: every
/// present run in order, the pages image accounted to the byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopulationPlan {
    pub pages_id: u32,
    pub page_size: u64,
    pub runs: Vec<PageRun>,
    pub total_pages: u64,
    /// Exact pages-image length the plan consumes, padding included.
    pub pages_bytes: u64,
}

/// Validate a pagemap against the task's VMAs and the pages image,
/// or refuse naming why not.
///
/// `page_size` is the dumping host's base page size (the executor
/// resumes on the same architecture; x86_64 slice 1 is 4096). It is
/// a parameter, not a constant, so a mismatched image refuses here
/// instead of populating at the wrong stride.
pub fn plan_population(
    pagemap: &Pagemap,
    mm: &MmEntry,
    pages_image_len: u64,
    page_size: u64,
) -> Result<PopulationPlan> {
    if !page_size.is_power_of_two() || !(4096..=2 * 1024 * 1024).contains(&page_size) {
        return Err(invalid(alloc::format!(
            "page size {page_size} is not a base page size this subset restores"
        )));
    }
    let mut runs = Vec::new();
    let mut total_pages: u64 = 0;
    let mut offset: u64 = 0;
    let mut prev_end: u64 = 0;
    for entry in &pagemap.entries {
        // Revalidate what the decoder already guarantees, so a
        // hand-built Pagemap cannot smuggle unknown PE bits or a
        // zero-page run past the planner: unknown bits are state
        // this slice does not restore, never dropped silently.
        if entry.nr_pages == 0 {
            return Err(invalid(alloc::format!(
                "pagemap run at {:#x} covers zero pages",
                entry.vaddr
            )));
        }
        if entry.flags & !PE_KNOWN != 0 {
            return Err(unsupported(alloc::format!(
                "pagemap run at {:#x} with unknown PE flags {:#x}",
                entry.vaddr,
                entry.flags & !PE_KNOWN
            )));
        }
        if entry.flags & PE_PARENT != 0 {
            return Err(unsupported(alloc::format!(
                "pagemap run at {:#x} is PE_PARENT (pages in a parent checkpoint); \
                 slice 1 restores a self-contained image set only",
                entry.vaddr
            )));
        }
        if entry.flags & PE_LAZY != 0 {
            return Err(unsupported(alloc::format!(
                "pagemap run at {:#x} is PE_LAZY (lazy-pages daemon); \
                 slice 1 populates eagerly only",
                entry.vaddr
            )));
        }
        if !entry.is_present() {
            return Err(invalid(alloc::format!(
                "pagemap run at {:#x} is neither present, parent, nor lazy \
                 (flags {:#x})",
                entry.vaddr,
                entry.flags
            )));
        }
        if entry.vaddr % page_size != 0 {
            return Err(invalid(alloc::format!(
                "pagemap run at {:#x} is not page-aligned",
                entry.vaddr
            )));
        }
        let end = entry.end(page_size).ok_or_else(|| {
            invalid(alloc::format!(
                "pagemap run at {:#x} ({} pages) overflows the address space",
                entry.vaddr,
                entry.nr_pages
            ))
        })?;
        if entry.vaddr < prev_end {
            return Err(invalid(alloc::format!(
                "pagemap run at {:#x} overlaps or precedes the previous run \
                 ending at {prev_end:#x}",
                entry.vaddr
            )));
        }
        prev_end = end;
        // Wholly inside one executor-mapped VMA. Kernel-provided
        // VMAs are skipped by the executor, so present pages there
        // have nowhere to land; a PROT_NONE guard must stay a guard.
        let owner = mm
            .vmas
            .iter()
            .find(|vma| entry.vaddr >= vma.start && end <= vma.end);
        match owner {
            None => {
                return Err(invalid(alloc::format!(
                    "pagemap run [{:#x}, {end:#x}) lies outside every VMA in mm image",
                    entry.vaddr
                )))
            }
            Some(vma) if vma.is_kernel_provided() => {
                return Err(invalid(alloc::format!(
                    "pagemap run [{:#x}, {end:#x}) lies in kernel-provided VMA \
                     [{:#x}, {:#x}) the executor does not map",
                    entry.vaddr,
                    vma.start,
                    vma.end
                )))
            }
            Some(vma) if vma.prot == 0 => {
                return Err(invalid(alloc::format!(
                    "pagemap run [{:#x}, {end:#x}) lies in PROT_NONE guard VMA \
                     [{:#x}, {:#x})",
                    entry.vaddr,
                    vma.start,
                    vma.end
                )))
            }
            Some(_) => {}
        }
        total_pages = total_pages
            .checked_add(entry.nr_pages)
            .ok_or_else(|| invalid(String::from("pagemap present-page count overflows")))?;
        if total_pages > MAX_PRESENT_PAGES {
            return Err(unsupported(alloc::format!(
                "pagemap claims {total_pages} present pages, over the slice-1 \
                 cap of {MAX_PRESENT_PAGES}"
            )));
        }
        if entry.flags & PE_PAYLOAD_ALIGNED != 0 {
            offset = offset
                .checked_add(page_size - 1)
                .map(|o| o & !(page_size - 1))
                .ok_or_else(|| invalid(String::from("pages image offset overflows")))?;
        }
        runs.push(PageRun {
            vaddr: entry.vaddr,
            nr_pages: entry.nr_pages,
            pages_offset: offset,
        });
        offset = entry
            .nr_pages
            .checked_mul(page_size)
            .and_then(|bytes| offset.checked_add(bytes))
            .ok_or_else(|| invalid(String::from("pages image offset overflows")))?;
    }
    if offset != pages_image_len {
        return Err(invalid(alloc::format!(
            "pages image is {pages_image_len} bytes but the pagemap accounts \
             for {offset}; refusing a truncated or padded pages image"
        )));
    }
    Ok(PopulationPlan {
        pages_id: pagemap.pages_id,
        page_size,
        runs,
        total_pages,
        pages_bytes: offset,
    })
}
