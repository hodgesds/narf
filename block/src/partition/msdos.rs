// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: block/partitions/msdos.c, v6.8.
// Linux kernel credits: see LICENSES.md.

//! The partitions of a DOS partition table: the primary ones, and the
//! logical ones numbered from 5.
//!
//! An extended partition is a chain of tables, each in the first block of its
//! own part of the extended partition. A table has an entry for a logical
//! partition, whose start counts from that table, and one that links to the
//! next table, whose start counts from the extended partition.
//!
//! LINUX-GAP: the partitions a BSD, Solaris x86, Minix or Unixware label
//! inside a primary partition describes are not looked for, and a disk with
//! the label of AIX is not told apart.

use alloc::format;
use alloc::vec::Vec;

use super::{parse_mbr, Found, MbrPartition, MAX_PARTITIONS, MBR_TYPE_GPT_PROTECTIVE};
use crate::registry::{BlockDeviceSync, PartitionMetadata};

/// Tables followed without finding a logical partition.
const MAX_EMPTY_LINKS: u32 = 100;
/// The first logical partition's number.
const FIRST_LOGICAL: u32 = 5;

/// `is_extended_partition`: DOS, Windows 95 (LBA) and Linux extended.
fn is_extended(entry: &MbrPartition) -> bool {
    matches!(entry.kind, 0x05 | 0x0f | 0x85)
}

/// `msdos_partition`: the partitions of the table in `sector0`, whose entries
/// are `entries`. `None` if it is no such table, nor a filesystem's boot
/// sector.
pub(super) fn partitions(
    disk: &dyn BlockDeviceSync,
    sector0: &[u8],
    entries: &[MbrPartition; 4],
) -> Option<Vec<Found>> {
    let mut out = Vec::new();
    // The signature is also a boot sector's. One of those (a FAT filesystem
    // without a partition table, say) has code or text where a table has its
    // boot indicators.
    if let Some(slot) = entries
        .iter()
        .position(|e| !matches!(e.boot_flag, 0 | 0x80))
    {
        return (slot == 0 && is_fat(sector0)).then_some(out);
    }
    // A GPT disk whose GPT was not taken is not to be taken for less.
    if entries.iter().any(|e| e.kind == MBR_TYPE_GPT_PROTECTIVE) {
        return None;
    }
    let signature = u32::from_le_bytes([sector0[440], sector0[441], sector0[442], sector0[443]]);
    let mut logical = Vec::new();
    for (partno, entry) in (1..).zip(entries) {
        if entry.sector_count == 0 {
            continue;
        }
        let start = u64::from(entry.start_lba);
        let blocks = u64::from(entry.sector_count);
        if is_extended(entry) {
            // Room for a boot loader, and too little for a filesystem by
            // mistake: 1 KiB, or a block if that is more.
            let shown = u64::from((1024 / disk.lba_size().max(1)).max(1));
            out.push(Found {
                partno,
                start,
                blocks: blocks.min(shown),
                metadata: PartitionMetadata::default(),
            });
            parse_extended(disk, start, blocks, signature, &mut logical);
            continue;
        }
        out.push(found(partno, start, blocks, signature));
    }
    out.append(&mut logical);
    Some(out)
}

/// The look of a FAT boot sector (`struct fat_boot_sector`): it has reserved
/// sectors, FATs and a valid media byte.
fn is_fat(sector0: &[u8]) -> bool {
    sector0[14..16] != [0, 0] && sector0[16] != 0 && matches!(sector0[21], 0xf0 | 0xf8..)
}

/// A partition with its PARTUUID (`set_info`).
fn found(partno: u32, start: u64, blocks: u64, signature: u32) -> Found {
    Found {
        partno,
        start,
        blocks,
        metadata: PartitionMetadata {
            partuuid: format!("{signature:08x}-{partno:02x}"),
            ..PartitionMetadata::default()
        },
    }
}

/// `parse_extended`: append the logical partitions of the extended one that
/// has `size` blocks from `first`.
fn parse_extended(
    disk: &dyn BlockDeviceSync,
    first: u64,
    size: u64,
    signature: u32,
    out: &mut Vec<Found>,
) {
    let capacity = disk.capacity();
    let mut sector = alloc::vec![0u8; disk.lba_size() as usize];
    let mut table = first;
    let mut table_size = size;
    let mut empty = 0;
    loop {
        empty += 1;
        // `read_part_sector` reads nothing past the end of the disk.
        if capacity != 0 && table >= capacity {
            return;
        }
        if empty > MAX_EMPTY_LINKS || disk.read(table, 1, &mut sector).is_err() {
            return;
        }
        let Ok(entries) = parse_mbr(&sector) else {
            return;
        };
        for (i, entry) in entries.iter().enumerate() {
            if entry.sector_count == 0 || is_extended(entry) {
                continue;
            }
            let offset = u64::from(entry.start_lba);
            let blocks = u64::from(entry.sector_count);
            let start = table + offset;
            // The last two entries sometimes hold garbage.
            if i >= 2
                && (offset + blocks > table_size || start < first || start + blocks > first + size)
            {
                continue;
            }
            let partno = FIRST_LOGICAL + out.len() as u32;
            if partno >= MAX_PARTITIONS {
                return;
            }
            out.push(found(partno, start, blocks, signature));
            empty = 0;
        }
        // The first link counts. OS/2 and DR-DOS do not put it second.
        let Some(link) = entries
            .iter()
            .find(|e| e.sector_count != 0 && is_extended(e))
        else {
            return;
        };
        table = first + u64::from(link.start_lba);
        table_size = u64::from(link.sector_count);
    }
}
