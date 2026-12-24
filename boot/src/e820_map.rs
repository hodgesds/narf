// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! e820 memory-map validation for the bzImage handoff (#4008).
//!
//! The kexec handoff carries the memory map as e820 entries in
//! boot_params (count at 0x1e8, entries at 0x2d0). Firmware and
//! the previous kernel both write these, so the receiving side
//! validates before trusting: sorted, non-overlapping after
//! sanitisation, usable RAM identified, reserved regions never
//! handed to the allocator. This module is that sanitisation,
//! in Linux `arch/x86/kernel/e820.c` terms.

use alloc::vec::Vec;

/// e820 entry types.
pub mod e820_type {
    /// Usable RAM.
    pub const RAM: u32 = 1;
    /// Reserved.
    pub const RESERVED: u32 = 2;
    /// ACPI tables (reclaimable after parse).
    pub const ACPI: u32 = 3;
    /// ACPI NVS (must preserve).
    pub const NVS: u32 = 4;
    /// Unusable memory.
    pub const UNUSABLE: u32 = 5;
}

/// One e820 entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct E820Entry {
    /// Base address.
    pub addr: u64,
    /// Length bytes.
    pub size: u64,
    /// Entry type (`e820_type::*`).
    pub kind: u32,
}

impl E820Entry {
    /// End address (exclusive), saturating.
    pub const fn end(&self) -> u64 {
        self.addr.saturating_add(self.size)
    }

    /// Is this usable RAM?
    pub const fn is_ram(&self) -> bool {
        self.kind == e820_type::RAM
    }
}

/// Decode entries from a boot_params page.
pub fn decode_entries(data: &[u8]) -> Vec<E820Entry> {
    if data.len() < 0x2d0 {
        return Vec::new();
    }
    let count = usize::from(data[0x1e8]).min(128);
    let mut out = Vec::new();
    for i in 0..count {
        let at = 0x2d0 + i * 20;
        if at + 20 > data.len() {
            break;
        }
        let addr = u64::from_le_bytes(data[at..at + 8].try_into().unwrap_or([0; 8]));
        let size = u64::from_le_bytes(data[at + 8..at + 16].try_into().unwrap_or([0; 8]));
        let kind = u32::from_le_bytes(data[at + 16..at + 20].try_into().unwrap_or([0; 4]));
        if size > 0 {
            out.push(E820Entry { addr, size, kind });
        }
    }
    out
}

/// Sanitise a map: sort by address, drop zero-size entries, and
/// resolve overlaps in favour of the non-RAM type (a reserved
/// region overlapping RAM wins — firmware reservations are not
/// negotiable). Adjacent same-type entries merge.
pub fn sanitise(entries: &[E820Entry]) -> Vec<E820Entry> {
    let mut sorted: Vec<E820Entry> = entries.iter().copied().filter(|e| e.size > 0).collect();
    sorted.sort_by_key(|e| (e.addr, e.kind));
    let mut out: Vec<E820Entry> = Vec::new();
    for entry in sorted {
        match out.last_mut() {
            Some(last) if entry.addr < last.end() => {
                // Overlap: non-RAM wins. Trim or replace.
                if last.is_ram() && !entry.is_ram() {
                    if entry.addr > last.addr {
                        let keep = entry.addr - last.addr;
                        let tail = E820Entry {
                            addr: entry.end(),
                            size: last.end().saturating_sub(entry.end()),
                            kind: e820_type::RAM,
                        };
                        last.size = keep;
                        out.push(entry);
                        if tail.size > 0 {
                            out.push(tail);
                        }
                    } else {
                        *last = entry;
                    }
                }
                // RAM overlapping anything, or same-kind overlap:
                // the earlier entry stands.
            }
            Some(last) if entry.addr == last.end() && entry.kind == last.kind => {
                last.size += entry.size;
            }
            _ => out.push(entry),
        }
    }
    out
}

/// Total usable RAM bytes in a sanitised map.
pub fn usable_ram_bytes(entries: &[E820Entry]) -> u64 {
    entries.iter().filter(|e| e.is_ram()).map(|e| e.size).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn entry(addr: u64, size: u64, kind: u32) -> E820Entry {
        E820Entry { addr, size, kind }
    }

    #[test]
    fn sanitise_sorts_and_merges() {
        let map = vec![
            entry(0x10_0000, 0x10_0000, e820_type::RAM),
            entry(0, 0x10_0000, e820_type::RAM),
        ];
        let clean = sanitise(&map);
        assert_eq!(clean.len(), 1);
        assert_eq!(usable_ram_bytes(&clean), 0x20_0000);
    }

    #[test]
    fn reserved_overlap_wins() {
        let map = vec![
            entry(0, 0x100_0000, e820_type::RAM),
            entry(0x10_0000, 0x10_0000, e820_type::RESERVED),
        ];
        let clean = sanitise(&map);
        assert_eq!(usable_ram_bytes(&clean), 0x100_0000 - 0x10_0000);
        assert!(clean.iter().any(|e| e.kind == e820_type::RESERVED));
    }

    #[test]
    fn decode_from_boot_params() {
        let mut page = vec![0u8; 4096];
        page[0x1e8] = 1;
        page[0x2d0..0x2d8].copy_from_slice(&0u64.to_le_bytes());
        page[0x2d8..0x2e0].copy_from_slice(&0x8000_0000u64.to_le_bytes());
        page[0x2e0..0x2e4].copy_from_slice(&e820_type::RAM.to_le_bytes());
        let entries = decode_entries(&page);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].size, 0x8000_0000);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_e820_map() -> TestResult {
        let clean = sanitise(&[E820Entry {
            addr: 0,
            size: 0x10_0000,
            kind: e820_type::RAM,
        }]);
        if usable_ram_bytes(&clean) != 0x10_0000 {
            return TestResult::Fail("e820 sanitise wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/bzimage", smoke_e820_map);
}
